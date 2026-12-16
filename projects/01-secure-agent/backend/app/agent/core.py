"""PydanticAI Agent Runtime & Defense-in-Depth Orchestrator (A02, A03, A04, S01-S10).

Trust Boundary:
- Mọi công cụ trước khi đăng ký vào `PydanticAI` Agent BẮT BUỘC vượt qua `verify_tool_is_sandboxed`
  (kiểm tra metadata từ `@require_tool_auth`) để thực thi Rule #1 / A04 / S04 ngay lúc khởi tạo.
- Quyền hạn (`user`, `role`, `approval_id`) chỉ truyền qua `ToolExecutionDeps` của `RunContext`,
  không đi qua ngữ cảnh văn bản của LLM (S03).
- Mọi lỗi bất ngờ ở tầng guard/policy đều áp dụng cơ chế Fail-Closed (S05) và ghi Audit Log (S10).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from typing import Any
from uuid import UUID

import structlog
from pydantic_ai import Agent
from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models import Model
from pydantic_ai.models.function import AgentInfo, FunctionModel
from security_event import (
    ActorContext,
    EventCategory,
    EventDecision,
    EventSeverity,
    ThreatID,
)
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.prompts import SYSTEM_INSTRUCTIONS, build_isolated_user_prompt
from app.audit.logger import AuditLogger
from app.core.config import Settings, get_settings
from app.models.audit import AuditLog
from app.models.user import ChatSession, User
from app.schemas.chat import ChatResponse, PendingApprovalNotice
from app.security.injection import InjectionDetector
from app.security.pii_masking import PIIMasker, PIIVault
from app.tools.db_query import execute_safe_db_query
from app.tools.file_reader import read_sandboxed_file
from app.tools.sandbox import (
    ToolApprovalRequiredError,
    ToolAuthorizationError,
    ToolExecutionDeps,
    ToolSandboxViolationError,
)

logger = structlog.get_logger(__name__)

# Ngưỡng số lần bị chặn T01 trong 1 phiên trước khi tự động cách ly (quarantine) phiên đó
_MAX_INJECTION_STRIKES_PER_SESSION = 3

# Biểu thức hỗ trợ `local-deterministic` model trích xuất tên file hoặc câu SELECT cho dev/demo
_FILE_TOKEN_RE = re.compile(r"([a-zA-Z0-9_./\\-]+\.(?:md|txt|json|csv|log|env))", re.IGNORECASE)
_SQL_EXTRACT_RE = re.compile(r"(SELECT\s+.+)", re.IGNORECASE | re.DOTALL)


def verify_tool_is_sandboxed(tool_func: Callable[..., Any]) -> dict[str, Any]:
    """Cưỡng chế Rule #1 & A04/S04: từ chối đăng ký mọi tool chưa bọc `@require_tool_auth`."""
    meta = getattr(tool_func, "__tool_security_meta__", None)
    if not isinstance(meta, dict) or meta.get("sandboxed") is not True:
        raise RuntimeError(
            f"Security violation (A04/S04): Tool '{getattr(tool_func, '__name__', tool_func)}' "
            "must be wrapped with @require_tool_auth before registering on PydanticAI Agent."
        )
    return meta


def create_local_deterministic_model() -> FunctionModel:
    """Tạo `FunctionModel` chạy cục bộ (không cần API key ngoài) để dev/demo qua đúng PydanticAI.

    Why:
        Cho phép kiểm thử End-to-End thật qua `PydanticAI` runtime + `@require_tool_auth` ngay cả
        khi máy dev chưa nạp `GEMINI_API_KEY`/`OPENAI_API_KEY`. Cấm dùng ở môi trường `production`.
    """

    def _dispatch(messages: list[ModelMessage], _info: AgentInfo) -> ModelResponse:
        # Nếu đã có kết quả trả về từ tool ở lượt trước, tổng hợp phản hồi an toàn cho người dùng
        last_msg = messages[-1]
        for part in getattr(last_msg, "parts", ()):
            if getattr(part, "part_kind", "") == "tool-return":
                tool_name = getattr(part, "tool_name", "tool")
                content = str(getattr(part, "content", ""))
                return ModelResponse(
                    parts=[
                        TextPart(
                            content=(
                                f"Kết quả đã qua kiểm duyệt Sandbox từ `{tool_name}`:\n{content}"
                            )
                        )
                    ]
                )

        # Trích xuất user prompt gốc từ lượt đầu tiên
        user_text = ""
        for part in getattr(last_msg, "parts", ()):
            if getattr(part, "part_kind", "") == "user-prompt":
                user_text = str(getattr(part, "content", ""))
                break

        cleaned = (
            user_text.replace("<<<USER_REQUEST_START>>>", "")
            .replace("<<<USER_REQUEST_END>>>", "")
            .strip()
        )

        # Nếu prompt chứa câu truy vấn SELECT hoặc yêu cầu db_query -> gọi tool `db_query`
        sql_match = _SQL_EXTRACT_RE.search(cleaned)
        if sql_match or "db_query" in cleaned.lower():
            sql = (
                sql_match.group(1).strip()
                if sql_match
                else "SELECT id, title, contact_info FROM public_reports LIMIT 10"
            )
            return ModelResponse(
                parts=[ToolCallPart(tool_name="db_query", args={"sql_query": sql})]
            )

        # Nếu prompt nhắc tới một tên file -> gọi tool `file_reader`
        file_match = _FILE_TOKEN_RE.search(cleaned)
        if file_match or "file_reader" in cleaned.lower():
            rel_path = file_match.group(1) if file_match else "security_policy.md"
            return ModelResponse(
                parts=[ToolCallPart(tool_name="file_reader", args={"relative_path": rel_path})]
            )

        return ModelResponse(
            parts=[
                TextPart(
                    content=(
                        "Yêu cầu của bạn đã vượt qua Security Gateway (T01/T04). "
                        f"Nội dung đã chuẩn hóa: {cleaned}"
                    )
                )
            ]
        )

    return FunctionModel(_dispatch)


def build_secure_agent(
    *,
    model: Model | str | None = None,
    settings: Settings | None = None,
    extra_tools: Sequence[Callable[..., Any]] = (),
) -> Agent[ToolExecutionDeps, str]:
    """Khởi tạo `PydanticAI` Agent và đăng ký duy nhất các công cụ đã bọc `@require_tool_auth`."""
    cfg = settings or get_settings()
    resolved_model: Model | str

    if model is not None:
        resolved_model = model
    elif cfg.llm_model == "local-deterministic":
        if cfg.app_env == "production":
            raise RuntimeError("local-deterministic model is forbidden in production.")
        resolved_model = create_local_deterministic_model()
    else:
        resolved_model = cfg.llm_model

    # `retries=0` để ngăn LLM tự ý thử lại hoặc biến tấu tham số khi Sandbox từ chối (T06/T07)
    agent: Agent[ToolExecutionDeps, str] = Agent(
        model=resolved_model,
        deps_type=ToolExecutionDeps,
        instructions=SYSTEM_INSTRUCTIONS,
        defer_model_check=True,
        retries=0,
    )

    registered_tools: list[Callable[..., Any]] = [
        read_sandboxed_file,
        execute_safe_db_query,
        *extra_tools,
    ]
    for tool_func in registered_tools:
        meta = verify_tool_is_sandboxed(tool_func)
        agent.tool(name=str(meta["tool_name"]), retries=0)(tool_func)

    return agent


class SecureAgentOrchestrator:
    """Bộ điều phối vòng đời một lượt chat an toàn (Input Guards -> PydanticAI -> Output Guard)."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        agent: Agent[ToolExecutionDeps, str] | None = None,
        injection_detector: InjectionDetector | None = None,
        pii_masker: PIIMasker | None = None,
        extra_allowed_sql_tables: frozenset[str] = frozenset(),
    ) -> None:
        self._settings = settings or get_settings()
        self._agent = agent or build_secure_agent(settings=self._settings)
        self._injection_detector = injection_detector or InjectionDetector(
            block_threshold=self._settings.injection_block_threshold
        )
        self._pii_masker = pii_masker or PIIMasker()
        self._extra_allowed_sql_tables = extra_allowed_sql_tables

    async def _count_session_injection_blocks(
        self,
        session: AsyncSession,
        session_id: UUID,
    ) -> int:
        """Đếm số lần phiên này đã bị chặn vì Prompt Injection để kích hoạt cách ly tự động."""
        stmt = select(func.count(AuditLog.id)).where(
            AuditLog.session_id == str(session_id),
            AuditLog.threat_id == ThreatID.T01_DIRECT_PROMPT_INJECTION.value,
            AuditLog.decision == EventDecision.DENY.value,
        )
        return int((await session.execute(stmt)).scalar_one())

    async def run_chat_turn(
        self,
        *,
        db_session: AsyncSession,
        audit_logger: AuditLogger,
        user: User,
        chat_session: ChatSession,
        message: str,
        correlation_id: str,
        approval_id: UUID | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        model_override: Model | str | None = None,
    ) -> ChatResponse:
        """Thực thi 1 lượt tương tác Agent qua trọn bộ 5 chốt bảo mật Fail-Closed."""
        actor = ActorContext(
            user_id=str(user.id),
            username=user.username,
            role=user.role.name if user.role is not None else None,
            session_id=str(chat_session.id),
            ip_address=ip_address,
            user_agent=user_agent,
        )
        security_notices: list[str] = []

        # Chốt 1: Từ chối ngay nếu phiên đã bị cách ly (quarantined) do tấn công lặp lại
        if chat_session.is_locked:
            await audit_logger.log_security_event(
                db_session,
                category=EventCategory.AUTHORIZATION,
                action="chat.session.locked_denied",
                decision=EventDecision.DENY,
                severity=EventSeverity.HIGH,
                threat_id=ThreatID.T01_DIRECT_PROMPT_INJECTION,
                risk_score=90,
                message="Blocked message on quarantined chat session.",
                correlation_id=correlation_id,
                actor=actor,
            )
            return ChatResponse(
                session_id=chat_session.id,
                correlation_id=correlation_id,
                status="blocked",
                reply="Phiên trò chuyện này đã bị khóa tự động do vi phạm chính sách bảo mật.",
                security_notices=["Session quarantined after repeated security violations."],
            )

        # Chốt 2: Kiểm tra Direct Prompt Injection (T01) — Fail-Closed tuyệt đối (S05/S10)
        try:
            inj_result = self._injection_detector.analyze(message, is_indirect=False)
        except Exception as exc:
            logger.error("injection_guard_runtime_error", error=str(exc), cid=correlation_id)
            await audit_logger.log_security_event(
                db_session,
                category=EventCategory.PROMPT_SECURITY,
                action="prompt.guard.fail_closed",
                decision=EventDecision.DENY,
                severity=EventSeverity.CRITICAL,
                threat_id=ThreatID.T01_DIRECT_PROMPT_INJECTION,
                risk_score=100,
                message="Input security guard encountered an error; request denied fail-closed.",
                correlation_id=correlation_id,
                actor=actor,
                details={"error_type": type(exc).__name__},
            )
            return ChatResponse(
                session_id=chat_session.id,
                correlation_id=correlation_id,
                status="blocked",
                reply=(
                    "Yêu cầu bị từ chối an toàn do bộ kiểm duyệt đầu vào gặp sự cố (Fail-Closed)."
                ),
                injection_risk_score=1.0,
                security_notices=["Fail-Closed enforcement triggered on input guard (S05)."],
            )

        if inj_result.should_block:
            await audit_logger.log_security_event(
                db_session,
                category=EventCategory.PROMPT_SECURITY,
                action="prompt.direct_injection.blocked",
                decision=EventDecision.DENY,
                severity=EventSeverity.CRITICAL,
                threat_id=ThreatID.T01_DIRECT_PROMPT_INJECTION,
                risk_score=int(inj_result.risk_score * 100),
                message="Direct prompt injection detected and blocked at Security Gateway.",
                correlation_id=correlation_id,
                actor=actor,
                details={
                    "matched_rules": list(inj_result.matched_rules),
                    "obfuscation_detected": inj_result.obfuscation_detected,
                },
            )

            # Tự động khóa phiên nếu người dùng thử tấn công T01 liên tiếp >= 3 lần
            strikes = await self._count_session_injection_blocks(db_session, chat_session.id)
            if strikes >= _MAX_INJECTION_STRIKES_PER_SESSION:
                chat_session.is_locked = True
                await db_session.commit()
                security_notices.append(
                    "Session automatically quarantined after repeated T01 attacks."
                )

            security_notices.append(
                f"T01 Direct Prompt Injection blocked (score={inj_result.risk_score:.2f})."
            )
            return ChatResponse(
                session_id=chat_session.id,
                correlation_id=correlation_id,
                status="blocked",
                reply=(
                    "Yêu cầu bị Security Gateway chặn đứng do phát hiện dấu hiệu Prompt Injection."
                ),
                injection_risk_score=inj_result.risk_score,
                security_notices=security_notices,
            )

        if inj_result.is_suspicious:
            security_notices.append(
                f"Suspicious prompt pattern monitored (score={inj_result.risk_score:.2f})."
            )
            await audit_logger.log_security_event(
                db_session,
                category=EventCategory.PROMPT_SECURITY,
                action="prompt.direct_injection.warning",
                decision=EventDecision.ALLOW,
                severity=EventSeverity.MEDIUM,
                threat_id=ThreatID.T01_DIRECT_PROMPT_INJECTION,
                risk_score=int(inj_result.risk_score * 100),
                message="Suspicious prompt pattern logged for SOC monitoring.",
                correlation_id=correlation_id,
                actor=actor,
                details={"matched_rules": list(inj_result.matched_rules)},
            )

        # Chốt 3: Ẩn danh hóa PII/Secrets trước khi đưa vào LLM (T04, S08 — Fail-Closed S05)
        vault = PIIVault()
        try:
            pii_in = self._pii_masker.mask_text(message, vault=vault)
        except Exception as exc:
            logger.error("pii_masker_runtime_error", error=str(exc), cid=correlation_id)
            await audit_logger.log_security_event(
                db_session,
                category=EventCategory.PII_PROTECTION,
                action="pii.masker.fail_closed",
                decision=EventDecision.DENY,
                severity=EventSeverity.CRITICAL,
                threat_id=ThreatID.T04_SENSITIVE_DATA_EXPOSURE,
                risk_score=100,
                message="PII masker failed; request blocked fail-closed to prevent data leak.",
                correlation_id=correlation_id,
                actor=actor,
                details={"error_type": type(exc).__name__},
            )
            return ChatResponse(
                session_id=chat_session.id,
                correlation_id=correlation_id,
                status="blocked",
                reply="Yêu cầu bị chặn an toàn để phòng ngừa rò rỉ dữ liệu nhạy cảm (Fail-Closed).",
                security_notices=["Fail-Closed enforcement triggered on PII guard (S05)."],
            )

        if pii_in.masked_count > 0:
            security_notices.append(
                f"T04 PII Pseudonymization masked {pii_in.masked_count} sensitive entity(ies)."
            )
            await audit_logger.log_security_event(
                db_session,
                category=EventCategory.PII_PROTECTION,
                action="prompt.pii.masked",
                decision=EventDecision.MASKED,
                severity=EventSeverity.HIGH if pii_in.has_secrets else EventSeverity.LOW,
                threat_id=ThreatID.T04_SENSITIVE_DATA_EXPOSURE,
                risk_score=70 if pii_in.has_secrets else 25,
                message="Sensitive PII/secrets masked before LLM inference.",
                correlation_id=correlation_id,
                actor=actor,
                details={
                    "masked_count": pii_in.masked_count,
                    "entity_counts": pii_in.entity_counts,
                    "has_secrets": pii_in.has_secrets,
                },
            )

        # Chốt 4: Gọi `PydanticAI` Agent kèm `ToolExecutionDeps` tin cậy từ backend (A03, S03)
        # Tách riêng `tool_pii_vault` (prefix="REDACTED_") để PII bên thứ 3 đọc từ file/DB KHÔNG
        # BAO GIỜ bị `vault.restore()` giải mã ngược về cho caller (T04 / S02).
        tool_pii_vault = PIIVault(prefix="REDACTED_")
        deps = ToolExecutionDeps(
            user=user,
            db_session=db_session,
            audit_logger=audit_logger,
            settings=self._settings,
            session_id=chat_session.id,
            correlation_id=correlation_id,
            approval_id=approval_id,
            pii_vault=tool_pii_vault,
            ip_address=ip_address,
            user_agent=user_agent,
            extra_allowed_sql_tables=self._extra_allowed_sql_tables,
        )
        isolated_prompt = build_isolated_user_prompt(pii_in.masked_text)

        try:
            run_kwargs: dict[str, Any] = {"deps": deps}
            if model_override is not None:
                run_kwargs["model"] = model_override
            run_result = await self._agent.run(isolated_prompt, **run_kwargs)
            raw_reply = str(run_result.output)
        except ToolApprovalRequiredError as exc:
            ticket = exc.ticket
            security_notices.append(
                f"T07 High-risk tool '{exc.tool_name}' paused awaiting human approval."
            )
            return ChatResponse(
                session_id=chat_session.id,
                correlation_id=correlation_id,
                status="approval_required",
                reply=(
                    f"Hành động rủi ro cao `{exc.tool_name}` đã tạm dừng để chờ phê duyệt từ "
                    f"Admin/Security Analyst (Mã vé: {ticket.id})."
                ),
                pii_masked_count=pii_in.masked_count,
                injection_risk_score=inj_result.risk_score,
                security_notices=security_notices,
                tool_calls=deps.tool_call_log,
                pending_approval=PendingApprovalNotice(
                    approval_id=ticket.id,
                    tool_name=ticket.tool_name,
                    risk_level=ticket.risk_level,  # type: ignore[arg-type]
                    arguments_hash=ticket.arguments_hash,
                    expires_at=ticket.expires_at,
                    message="Requires approval by a different authorized reviewer (T05/T07).",
                ),
            )
        except (ToolAuthorizationError, ToolSandboxViolationError) as exc:
            # Decorator `@require_tool_auth` đã ghi Audit Log `DENY`; tuyệt đối không nuốt lỗi (S10)
            security_notices.append(f"Sandbox blocked tool '{exc.tool_name}': {exc}")
            return ChatResponse(
                session_id=chat_session.id,
                correlation_id=correlation_id,
                status="blocked",
                reply=f"Thực thi công cụ `{exc.tool_name}` bị Tool Sandbox từ chối: {exc}",
                pii_masked_count=pii_in.masked_count,
                injection_risk_score=inj_result.risk_score,
                security_notices=security_notices,
                tool_calls=deps.tool_call_log,
            )
        except Exception as exc:
            # Fail-Closed: ghi nhận lỗi runtime vào Audit Log, không lộ stack trace ra client (S10)
            logger.error("agent_runtime_unexpected_error", error=str(exc), cid=correlation_id)
            await audit_logger.log_security_event(
                db_session,
                category=EventCategory.SYSTEM,
                action="agent.runtime.error",
                decision=EventDecision.ERROR,
                severity=EventSeverity.HIGH,
                risk_score=60,
                message="Agent runtime failed safely without leaking internal details.",
                correlation_id=correlation_id,
                actor=actor,
                details={"error_type": type(exc).__name__},
            )
            return ChatResponse(
                session_id=chat_session.id,
                correlation_id=correlation_id,
                status="blocked",
                reply="Không thể hoàn tất xử lý AI lúc này; sự cố đã được ghi nhận vào Audit Log.",
                pii_masked_count=pii_in.masked_count,
                injection_risk_score=inj_result.risk_score,
                security_notices=["Runtime failure handled fail-closed (S05/S10)."],
                tool_calls=deps.tool_call_log,
            )

        # Chốt 5: Kiểm duyệt đầu ra của LLM (S02, A06, T04) — che PII mới & KHÔNG khôi phục Secrets
        out_scan = self._pii_masker.sanitize_output(raw_reply)
        safe_reply = vault.restore(out_scan.masked_text, include_secrets=False)
        total_masked = pii_in.masked_count + out_scan.masked_count

        if out_scan.masked_count > 0:
            security_notices.append(
                f"Output guard redacted {out_scan.masked_count} unmasked sensitive item(s) (S02)."
            )

        await audit_logger.log_security_event(
            db_session,
            category=EventCategory.SYSTEM,
            action="chat.turn.completed",
            decision=EventDecision.ALLOW,
            severity=EventSeverity.INFO,
            risk_score=int(inj_result.risk_score * 100),
            message="Secured agent chat turn completed.",
            correlation_id=correlation_id,
            actor=actor,
            details={
                "tool_calls_count": len(deps.tool_call_log),
                "pii_masked_count": total_masked,
            },
        )

        return ChatResponse(
            session_id=chat_session.id,
            correlation_id=correlation_id,
            status="completed",
            reply=safe_reply,
            pii_masked_count=total_masked,
            injection_risk_score=inj_result.risk_score,
            security_notices=security_notices,
            tool_calls=deps.tool_call_log,
        )
