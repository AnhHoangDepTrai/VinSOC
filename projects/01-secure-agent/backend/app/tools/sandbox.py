"""Tool Sandbox Boundary & `@require_tool_auth` Enforcement Decorator (Rule #1 — T06, T07).

Ranh giới bảo mật tối thượng của Project 01 (AgentShield):
- MỌI function tool trước khi đăng ký vào `PydanticAI` Agent BẮT BUỘC phải được bọc bằng
  `@require_tool_auth(risk_level=...)`.
- Toàn bộ ngữ cảnh định danh (`user`, `role`, `approval_id`, `db_session`, `audit_logger`) được
  truyền qua `ToolExecutionDeps` (tương thích thẳng `pydantic_ai.RunContext[ToolExecutionDeps]`),
  tách biệt tuyệt đối khỏi chuỗi tham số do LLM sinh ra.
- Nhờ đó, kể cả khi LLM bị đánh lừa hoàn toàn bởi Direct/Indirect Prompt Injection (T01, T02),
  tầng Python backend bên trong decorator vẫn chặn cứng mọi hành vi gọi công cụ trái phép (T06)
  hoặc vượt qua phê duyệt con người / TOCTOU / Replay Attack (T07), đồng thời ghi đủ Audit Log.
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from functools import wraps
from typing import Any, ParamSpec, TypeVar
from uuid import UUID

from security_event import (
    ActorContext,
    EventCategory,
    EventDecision,
    EventSeverity,
    ThreatID,
    ToolExecutionContext,
)
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.logger import AuditLogger
from app.core.config import Settings, get_settings
from app.core.security import compute_tool_args_hash
from app.models.approval import ToolApproval, ToolRiskLevel
from app.models.user import User
from app.schemas.chat import ToolCallSummary
from app.security.approval_workflow import (
    ApprovalVerificationError,
    ApprovalWorkflowService,
)
from app.security.pii_masking import PIIVault
from app.security.tool_authz import ToolAuthorizer

P = ParamSpec("P")
R = TypeVar("R")


class ToolSecurityError(Exception):
    """Ngoại lệ cơ sở khi một lệnh gọi công cụ vi phạm chính sách bảo mật Sandbox."""

    def __init__(
        self,
        message: str,
        *,
        tool_name: str,
        threat_id: ThreatID | None = None,
    ) -> None:
        super().__init__(message)
        self.tool_name = tool_name
        self.threat_id = threat_id


class ToolAuthorizationError(ToolSecurityError):
    """Từ chối thực thi tool do thiếu quyền RBAC, ngoài Allowlist hoặc sai `approval_id`."""


class ToolApprovalRequiredError(ToolSecurityError):
    """Tạm dừng thực thi tool rủi ro cao để chờ con người phê duyệt (Human-in-the-Loop — T07)."""

    def __init__(
        self,
        message: str,
        *,
        tool_name: str,
        ticket: ToolApproval,
    ) -> None:
        super().__init__(
            message,
            tool_name=tool_name,
            threat_id=ThreatID.T07_HIGH_RISK_ACTION_BYPASS,
        )
        self.ticket = ticket


class ToolSandboxViolationError(ToolSecurityError):
    """Vi phạm biên giới an toàn bên trong công cụ (Path Traversal, SQLi, Indirect Injection)."""


@dataclass
class ToolExecutionDeps:
    """Ngữ cảnh tin cậy truyền qua `PydanticAI` `RunContext` (không bao giờ do LLM kiểm soát).

    Why:
        LLM chỉ được quyền điền các tham số nghiệp vụ (ví dụ `relative_path`, `sql_query`), tuyệt
        đối không có quyền truyền `user_id`, `role`, hay `approval_id` — chặn đứng lỗi Confused
        Deputy và giả mạo danh tính từ phía mô hình.
    """

    user: User
    db_session: AsyncSession
    audit_logger: AuditLogger
    settings: Settings = field(default_factory=get_settings)
    session_id: UUID | None = None
    correlation_id: str | None = None
    approval_id: UUID | None = None
    pii_vault: PIIVault = field(default_factory=PIIVault)
    tool_authorizer: ToolAuthorizer = field(default_factory=ToolAuthorizer)
    approval_service: ApprovalWorkflowService | None = None
    ip_address: str | None = None
    user_agent: str | None = None
    # Bổ sung cho Chặng 4: ghi nhận nhật ký các lần gọi tool và vé chờ duyệt trong cùng request
    tool_call_log: list[ToolCallSummary] = field(default_factory=list)
    pending_approval: ToolApproval | None = None
    # Cho phép cấu hình danh sách bảng read-only bổ sung ở tầng server (ví dụ khi chạy test)
    extra_allowed_sql_tables: frozenset[str] = field(default_factory=frozenset)

    def get_approval_service(self) -> ApprovalWorkflowService:
        """Khởi tạo lazy `ApprovalWorkflowService` dùng chung cấu hình `settings` hiện tại."""
        if self.approval_service is None:
            self.approval_service = ApprovalWorkflowService(settings=self.settings)
        return self.approval_service

    def to_actor_context(self) -> ActorContext:
        """Tạo `ActorContext` chuẩn hóa phục vụ ghi nhận Audit Log & đẩy sang SOC."""
        return ActorContext(
            user_id=str(self.user.id),
            username=self.user.username,
            role=self.user.role.name if self.user.role is not None else None,
            session_id=str(self.session_id) if self.session_id is not None else None,
            ip_address=self.ip_address,
            user_agent=self.user_agent,
        )


def extract_tool_deps(ctx_or_deps: Any) -> ToolExecutionDeps:
    """Trích xuất `ToolExecutionDeps` từ `pydantic_ai.RunContext` hoặc deps truyền trực tiếp."""
    if isinstance(ctx_or_deps, ToolExecutionDeps):
        return ctx_or_deps
    deps = getattr(ctx_or_deps, "deps", None)
    if isinstance(deps, ToolExecutionDeps):
        return deps
    raise TypeError(
        "Sandboxed tool's first argument must be ToolExecutionDeps or PydanticAI RunContext "
        "carrying ToolExecutionDeps."
    )


def _bind_tool_arguments(
    func: Callable[..., Any],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> dict[str, Any]:
    """Chuẩn hóa toàn bộ tham số nghiệp vụ (trừ `ctx`/`deps`) để tính `arguments_hash` ổn định.

    Why:
        Bất kể LLM gọi theo positional args hay keyword args, `arguments_hash` luôn ra cùng một
        giá trị SHA-256 duy nhất, tránh false mismatch khi xác thực vé phê duyệt.
    """
    sig = inspect.signature(func)
    bound = sig.bind_partial(*args, **kwargs)
    bound.apply_defaults()
    param_names = list(sig.parameters.keys())
    first_param = param_names[0] if param_names else None
    return {k: v for k, v in bound.arguments.items() if k != first_param}


def _coerce_risk_level(risk_level: ToolRiskLevel | str) -> ToolRiskLevel:
    """Chuyển đổi và kiểm chứng chuỗi `risk_level` về Enum `ToolRiskLevel` hợp lệ."""
    if isinstance(risk_level, ToolRiskLevel):
        return risk_level
    return ToolRiskLevel(risk_level.lower().strip())


def require_tool_auth(
    *,
    risk_level: ToolRiskLevel | str = ToolRiskLevel.LOW,
    tool_name: str | None = None,
) -> Callable[[Callable[P, Awaitable[R]]], Callable[P, Awaitable[R]]]:
    """Decorator cưỡng chế RBAC, Tool Allowlist, HITL Approval (T06, T07) và Audit Log (T08).

    Luồng thực thi bắt buộc cho MỌI lần gọi công cụ:
    1. Trích xuất `ToolExecutionDeps` tin cậy (ngoài tầm kiểm soát của LLM).
    2. Đánh giá RBAC + Allowlist qua `ToolAuthorizer` -> nếu từ chối: ghi Audit `DENY` & chặn.
    3. Tính `arguments_hash = SHA-256(requester_id, tool_name, canonical_args)`.
    4. Nếu mức rủi ro hiệu lực là `high` hoặc `critical`:
       - Chưa có `approval_id` -> tạo vé `PENDING`, ghi Audit `APPROVAL_REQUIRED`, tạm dừng.
       - Đã có `approval_id` -> kiểm tra 7 chốt chặn (chống TOCTOU/Replay/Hết hạn) & tiêu thụ 1 lần.
    5. Chạy thân công cụ gốc; mọi vi phạm Sandbox hoặc thành công đều được ghi vào chuỗi Audit.
    """
    declared_risk = _coerce_risk_level(risk_level)

    def decorator(func: Callable[P, Awaitable[R]]) -> Callable[P, Awaitable[R]]:
        resolved_name = tool_name or func.__name__

        @wraps(func)
        async def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            if not args:
                raise TypeError(f"Tool '{resolved_name}' requires RunContext or ToolExecutionDeps.")

            deps = extract_tool_deps(args[0])
            bound_args = _bind_tool_arguments(func, args, kwargs)
            args_hash = compute_tool_args_hash(
                requester_id=str(deps.user.id),
                tool_name=resolved_name,
                arguments=bound_args,
            )

            # Bước 1: Kiểm tra RBAC + Tool Allowlist ở tầng backend (chống T03, T05, T06)
            authz = deps.tool_authorizer.evaluate(
                user=deps.user,
                tool_name=resolved_name,
                declared_risk_level=declared_risk,
            )
            effective_risk = authz.effective_risk_level
            tool_ctx = ToolExecutionContext(
                tool_name=resolved_name,
                risk_level=effective_risk.value,  # type: ignore[arg-type]
                arguments_hash=args_hash,
                approval_id=str(deps.approval_id) if deps.approval_id is not None else None,
                sandbox_enforced=True,
            )

            if not authz.allowed:
                deps.tool_call_log.append(
                    ToolCallSummary(
                        tool_name=resolved_name,
                        risk_level=effective_risk.value,  # type: ignore[arg-type]
                        status="denied",
                        approval_id=deps.approval_id,
                        reason=authz.reason,
                    )
                )
                await deps.audit_logger.log_security_event(
                    deps.db_session,
                    category=EventCategory.TOOL_EXECUTION,
                    action=f"tool.{resolved_name}.denied",
                    decision=EventDecision.DENY,
                    severity=EventSeverity.HIGH,
                    threat_id=authz.threat_id or ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
                    risk_score=85,
                    message=authz.reason,
                    correlation_id=deps.correlation_id,
                    actor=deps.to_actor_context(),
                    tool=tool_ctx,
                    details={"arguments_hash": args_hash},
                )
                raise ToolAuthorizationError(
                    authz.reason,
                    tool_name=resolved_name,
                    threat_id=authz.threat_id or ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
                )

            # Bước 2: Cưỡng chế Human-in-the-Loop Approval cho tác vụ `high` / `critical` (T07)
            if authz.requires_approval:
                approval_svc = deps.get_approval_service()
                if deps.approval_id is None:
                    ticket = await approval_svc.create_pending_approval(
                        deps.db_session,
                        requester=deps.user,
                        tool_name=resolved_name,
                        risk_level=effective_risk,
                        arguments=bound_args,
                        session_id=deps.session_id,
                    )
                    deps.pending_approval = ticket
                    deps.tool_call_log.append(
                        ToolCallSummary(
                            tool_name=resolved_name,
                            risk_level=effective_risk.value,  # type: ignore[arg-type]
                            status="approval_required",
                            approval_id=ticket.id,
                            reason="Human approval required before high-risk execution.",
                        )
                    )
                    await deps.audit_logger.log_security_event(
                        deps.db_session,
                        category=EventCategory.APPROVAL_WORKFLOW,
                        action=f"tool.{resolved_name}.approval_required",
                        decision=EventDecision.APPROVAL_REQUIRED,
                        severity=EventSeverity.MEDIUM,
                        threat_id=ThreatID.T07_HIGH_RISK_ACTION_BYPASS,
                        risk_score=55,
                        message=(
                            f"Execution paused: high-risk tool '{resolved_name}' requires "
                            f"human approval (ticket {ticket.id})."
                        ),
                        correlation_id=deps.correlation_id,
                        actor=deps.to_actor_context(),
                        tool=tool_ctx.model_copy(update={"approval_id": str(ticket.id)}),
                        details={
                            "approval_id": str(ticket.id),
                            "arguments_hash": args_hash,
                            "expires_at": ticket.expires_at.isoformat(),
                        },
                    )
                    raise ToolApprovalRequiredError(
                        f"Human approval required for '{resolved_name}' (approval_id={ticket.id}).",
                        tool_name=resolved_name,
                        ticket=ticket,
                    )

                # Có `approval_id`: xác thực toàn diện (ownership, trạng thái, TTL, TOCTOU, Replay)
                try:
                    await approval_svc.verify_and_consume_approval(
                        deps.db_session,
                        approval_id=deps.approval_id,
                        requester_id=deps.user.id,
                        tool_name=resolved_name,
                        arguments=bound_args,
                    )
                except ApprovalVerificationError as exc:
                    deps.tool_call_log.append(
                        ToolCallSummary(
                            tool_name=resolved_name,
                            risk_level=effective_risk.value,  # type: ignore[arg-type]
                            status="denied",
                            approval_id=deps.approval_id,
                            reason=str(exc),
                        )
                    )
                    await deps.audit_logger.log_security_event(
                        deps.db_session,
                        category=EventCategory.APPROVAL_WORKFLOW,
                        action=f"tool.{resolved_name}.approval_rejected",
                        decision=EventDecision.DENY,
                        severity=EventSeverity.CRITICAL,
                        threat_id=ThreatID.T07_HIGH_RISK_ACTION_BYPASS,
                        risk_score=95,
                        message=f"High-risk approval verification failed: {exc}",
                        correlation_id=deps.correlation_id,
                        actor=deps.to_actor_context(),
                        tool=tool_ctx,
                        details={"approval_id": str(deps.approval_id)},
                    )
                    raise ToolAuthorizationError(
                        str(exc),
                        tool_name=resolved_name,
                        threat_id=ThreatID.T07_HIGH_RISK_ACTION_BYPASS,
                    ) from exc

            # Bước 3: Thực thi thân công cụ gốc trong hàng rào giám sát & ghi Audit Log đầy đủ
            try:
                result = await func(*args, **kwargs)
            except ToolSandboxViolationError as exc:
                deps.tool_call_log.append(
                    ToolCallSummary(
                        tool_name=resolved_name,
                        risk_level=effective_risk.value,  # type: ignore[arg-type]
                        status="denied",
                        approval_id=deps.approval_id,
                        reason=str(exc),
                    )
                )
                await deps.audit_logger.log_security_event(
                    deps.db_session,
                    category=EventCategory.TOOL_EXECUTION,
                    action=f"tool.{resolved_name}.sandbox_violation",
                    decision=EventDecision.DENY,
                    severity=EventSeverity.HIGH,
                    threat_id=exc.threat_id or ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
                    risk_score=90,
                    message=str(exc),
                    correlation_id=deps.correlation_id,
                    actor=deps.to_actor_context(),
                    tool=tool_ctx,
                    details={"arguments_hash": args_hash},
                )
                raise

            deps.tool_call_log.append(
                ToolCallSummary(
                    tool_name=resolved_name,
                    risk_level=effective_risk.value,  # type: ignore[arg-type]
                    status="executed",
                    approval_id=deps.approval_id,
                )
            )
            await deps.audit_logger.log_security_event(
                deps.db_session,
                category=EventCategory.TOOL_EXECUTION,
                action=f"tool.{resolved_name}.executed",
                decision=EventDecision.ALLOW,
                severity=EventSeverity.INFO,
                risk_score=10,
                message=f"Tool '{resolved_name}' executed successfully inside sandbox.",
                correlation_id=deps.correlation_id,
                actor=deps.to_actor_context(),
                tool=tool_ctx,
                details={"arguments_hash": args_hash},
            )
            return result

        # Gắn dấu kiểm chứng metadata để `agent/core.py` (Chặng 4) kiểm tra mọi tool đã bọc sandbox
        wrapper.__tool_security_meta__ = {  # type: ignore[attr-defined]
            "tool_name": resolved_name,
            "risk_level": declared_risk.value,
            "sandboxed": True,
        }
        return wrapper

    return decorator
