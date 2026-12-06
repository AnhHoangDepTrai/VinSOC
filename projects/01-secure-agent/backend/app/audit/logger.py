"""Tamper-Evident Audit Logging Service & Forensic Hash-Chain Verifier (T08).

Kiến trúc bảo mật cốt lõi:
1. Serialization chống Race Condition: Mọi thao tác ghi Audit Log đều khóa tuần tự qua
   `acquire_audit_chain_lock` (`pg_advisory_xact_lock` trên PostgreSQL) để đảm bảo không bao giờ
   xảy ra hiện tượng 2 request đọc trùng `prev_hash` làm phân nhánh chuỗi (forked hash chain).
2. SHA-256 Hash Chaining: Mỗi bản ghi gắn kết chặt chẽ với bản ghi liền trước qua công thức:
   `current_hash = SHA256(prev_hash | sequence_no | canonical_payload)`.
3. Transactional Outbox Pattern: Bản ghi `AuditLog` (bất biến tuyệt đối) và `AuditExportOutbox`
   (trạng thái đẩy sang Project 02 AIGuard SOC) được ghi trong CÙNG 1 transaction DB -> không bao
   giờ mất sự kiện kể cả khi SOC bị tắt, đồng thời không bao giờ phải chạy UPDATE lên `audit_logs`.
4. Kiểm chứng toàn vẹn 5 lớp (`verify_chain`): Phát hiện sửa Genesis, thiếu/xóa dòng (gap), đứt
   liên kết `prev_hash`, giả mạo `canonical_payload`, và giả mạo cột chỉ mục (shadow-column drift).
"""

from __future__ import annotations

import hmac
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

import structlog
from security_event import (
    ActorContext,
    EventCategory,
    EventDecision,
    EventSeverity,
    SecurityEvent,
    ThreatID,
    ToolExecutionContext,
)
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import acquire_audit_chain_lock
from app.core.security import compute_audit_entry_hash
from app.models.audit import AuditExportOutbox, AuditLog, OutboxStatus
from app.schemas.audit import AuditChainViolation, ChainVerificationResult

if TYPE_CHECKING:
    from app.audit.exporter import SOCEventExporter

logger = structlog.get_logger(__name__)

# Tập các khóa nhạy cảm bắt buộc phải che (defense-in-depth) nếu caller vô tình đẩy vào `details`.
# Tránh trường hợp chính hệ thống Audit Log trở thành nguồn rò rỉ credential/secret (T04).
_SENSITIVE_DETAIL_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "authorization",
        "private_key",
        "client_secret",
        "cookie",
        "set-cookie",
    }
)
_REDACTED_VALUE = "[REDACTED_BY_AUDIT_GUARD]"
_MAX_SANITIZE_DEPTH = 6


def _sanitize_control_chars(text: str) -> str:
    """Loại bỏ ký tự điều khiển CRLF nhằm chống tấn công Log Forging / Log Injection."""
    return text.replace("\r", " ").replace("\n", " ").replace("\x00", "")


def _sanitize_audit_details(data: Any, *, _depth: int = 0) -> Any:
    """Đệ quy ẩn các trường bí mật và làm sạch control chars trước khi băm & lưu Audit Log."""
    if _depth > _MAX_SANITIZE_DEPTH:
        return "[TRUNCATED_MAX_DEPTH]"

    if isinstance(data, Mapping):
        sanitized: dict[str, Any] = {}
        for raw_key, value in data.items():
            key_str = _sanitize_control_chars(str(raw_key))
            # Nếu tên key chứa từ khóa nhạy cảm -> che hoàn toàn giá trị
            normalized_key = key_str.lower().replace("-", "_")
            if any(sensitive in normalized_key for sensitive in _SENSITIVE_DETAIL_KEYS):
                sanitized[key_str] = _REDACTED_VALUE
            else:
                sanitized[key_str] = _sanitize_audit_details(value, _depth=_depth + 1)
        return sanitized

    if isinstance(data, list | tuple):
        return [_sanitize_audit_details(item, _depth=_depth + 1) for item in data]

    if isinstance(data, str):
        return _sanitize_control_chars(data)

    return data


class AuditLogger:
    """Dịch vụ ghi nhận và kiểm chứng chuỗi Audit Log chống sửa đổi (T08)."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        exporter: SOCEventExporter | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._exporter = exporter

    async def get_chain_head(self, session: AsyncSession) -> AuditLog | None:
        """Lấy bản ghi Audit Log mới nhất theo `sequence_no` để nối chuỗi băm kế tiếp."""
        stmt = select(AuditLog).order_by(desc(AuditLog.sequence_no)).limit(1)
        result = await session.execute(stmt)
        return result.scalar_one_or_none()

    async def record_event(
        self,
        session: AsyncSession,
        event: SecurityEvent,
        *,
        enqueue_for_soc: bool = True,
        auto_commit: bool = True,
    ) -> tuple[AuditLog, SecurityEvent]:
        """Ghi 1 sự kiện bảo mật vào bảng `audit_logs` (append-only) và `audit_export_outbox`.

        Args:
            session: Async SQLAlchemy session đang mở.
            event: Sự kiện bảo mật chuẩn hóa theo `packages/shared-schemas/security_event.py`.
            enqueue_for_soc: Có xếp hàng gửi bất đồng bộ sang Project 02 AIGuard SOC hay không.
            auto_commit: Tự commit transaction sau khi ghi (False nếu caller gộp chung transaction).

        Returns:
            Tuple `(audit_row, finalized_event)` trong đó `finalized_event` đã gắn đầy đủ
            `audit_sequence_no`, `audit_prev_hash`, và `audit_current_hash`.
        """
        # Bước 1: Làm sạch dữ liệu đầu vào trước khi băm (chống log injection & rò rỉ secret)
        sanitized_details = _sanitize_audit_details(event.details)
        sanitized_message = _sanitize_control_chars(event.message)
        outbox_id: UUID | None = None

        # Bước 2: Khóa tuần tự chuỗi băm (pg_advisory_xact_lock trên Postgres / asyncio.Lock SQLite)
        # Đảm bảo hai request đồng thời không bao giờ lấy trùng `prev_hash` hoặc `sequence_no`.
        async with acquire_audit_chain_lock(session):
            head = await self.get_chain_head(session)
            if head is None:
                # Bản ghi đầu tiên trong hệ thống bắt buộc neo vào Genesis Hash cố định
                next_seq = 1
                prev_hash = self._settings.audit_genesis_hash
            else:
                next_seq = head.sequence_no + 1
                prev_hash = head.current_hash

            # Bước 3: Gắn `audit_sequence_no` và tính `canonical_payload` chuẩn hóa (JSON sort_keys)
            prepared_event = event.model_copy(
                update={
                    "environment": self._settings.app_env,
                    "message": sanitized_message,
                    "details": sanitized_details,
                    "audit_sequence_no": next_seq,
                    "audit_prev_hash": None,
                    "audit_current_hash": None,
                }
            )
            canonical_payload = prepared_event.canonical_audit_payload()

            # Bước 4: Tính `current_hash = SHA-256(prev_hash | sequence_no | canonical_payload)`
            current_hash = compute_audit_entry_hash(
                prev_hash=prev_hash,
                sequence_no=next_seq,
                canonical_payload=canonical_payload,
            )

            # Gắn trọn bộ thông tin mật mã vào SecurityEvent để Project 02 có thể kiểm chứng độc lập
            finalized_event = prepared_event.model_copy(
                update={
                    "audit_prev_hash": prev_hash,
                    "audit_current_hash": current_hash,
                }
            )

            # Bước 5: Ghi INSERT thuần vào bảng bất biến `audit_logs`
            audit_row = AuditLog(
                sequence_no=next_seq,
                event_id=finalized_event.event_id,
                correlation_id=finalized_event.correlation_id,
                prev_hash=prev_hash,
                current_hash=current_hash,
                category=finalized_event.category.value,
                action=finalized_event.action,
                decision=finalized_event.decision.value,
                severity=finalized_event.severity.value,
                threat_id=(
                    finalized_event.threat_id.value
                    if finalized_event.threat_id is not None
                    else None
                ),
                risk_score=finalized_event.risk_score,
                message=finalized_event.message,
                actor_id=finalized_event.actor.user_id,
                actor_username=finalized_event.actor.username,
                actor_role=finalized_event.actor.role,
                session_id=finalized_event.actor.session_id,
                tool_name=(
                    finalized_event.tool.tool_name
                    if finalized_event.tool is not None
                    else None
                ),
                canonical_payload=canonical_payload,
                details_json=finalized_event.details,
                created_at=finalized_event.timestamp,
            )
            session.add(audit_row)
            await session.flush()

            # Bước 6: Transactional Outbox — ghi sự kiện vào hàng đợi trong CÙNG transaction
            # để tuyệt đối không cần chạy UPDATE trên bảng bất biến `audit_logs`.
            if enqueue_for_soc:
                outbox_entry = AuditExportOutbox(
                    audit_log_id=audit_row.id,
                    event_payload_json=finalized_event.model_dump(mode="json"),
                    status=OutboxStatus.PENDING.value,
                    attempts=0,
                    next_retry_at=datetime.now(UTC),
                )
                session.add(outbox_entry)
                await session.flush()
                outbox_id = outbox_entry.id

            if auto_commit:
                await session.commit()

        # Bước 7: Đánh thức Exporter bất đồng bộ (Fail-safe: lỗi không ảnh hưởng Audit cục bộ)
        if auto_commit and enqueue_for_soc and outbox_id is not None and self._exporter is not None:
            try:
                self._exporter.notify_new_event(outbox_id)
            except Exception as exc:  # pragma: no cover - defensive isolation barrier
                logger.warning(
                    "soc_exporter_notify_failed",
                    audit_log_id=str(audit_row.id),
                    outbox_id=str(outbox_id),
                    error=str(exc),
                )

        return audit_row, finalized_event

    async def log_security_event(
        self,
        session: AsyncSession,
        *,
        category: EventCategory,
        action: str,
        decision: EventDecision,
        severity: EventSeverity,
        message: str,
        threat_id: ThreatID | None = None,
        risk_score: int = 0,
        correlation_id: str | None = None,
        actor: ActorContext | None = None,
        tool: ToolExecutionContext | None = None,
        details: dict[str, Any] | None = None,
        enqueue_for_soc: bool = True,
        auto_commit: bool = True,
    ) -> tuple[AuditLog, SecurityEvent]:
        """Helper tiện dụng xây dựng `SecurityEvent` chuẩn và ghi qua `record_event`."""
        event = SecurityEvent(
            correlation_id=correlation_id,
            environment=self._settings.app_env,
            category=category,
            action=action,
            decision=decision,
            severity=severity,
            threat_id=threat_id,
            risk_score=risk_score,
            message=message,
            actor=actor or ActorContext(),
            tool=tool,
            details=details or {},
        )
        return await self.record_event(
            session,
            event,
            enqueue_for_soc=enqueue_for_soc,
            auto_commit=auto_commit,
        )

    async def verify_chain(
        self,
        session: AsyncSession,
        *,
        batch_size: int = 500,
    ) -> ChainVerificationResult:
        """Kiểm chứng toàn bộ chuỗi băm SHA-256 trên `audit_logs` theo 5 lớp pháp chứng (T08).

        Phát hiện lập tức:
        1. Sửa đổi `prev_hash` của bản ghi đầu tiên (không khớp `audit_genesis_hash`).
        2. Xóa bản ghi ở giữa hoặc cuối (phát hiện qua lỗ hổng `sequence_no` không liên tục).
        3. Đứt gãy liên kết `row.prev_hash != previous_row.current_hash`.
        4. Sửa đổi nội dung `canonical_payload` hoặc `current_hash` (băm lại SHA-256 không khớp).
        5. Shadow-column tampering: Sửa trực tiếp các cột query (`decision`, `severity`, `message`,
           `action`, `actor_id`, `tool_name`, `threat_id`, `risk_score`) mà cố tình giữ nguyên
           `canonical_payload` và `current_hash` để qua mặt bộ kiểm tra đơn giản.
        """
        violations: list[AuditChainViolation] = []
        expected_prev_hash = self._settings.audit_genesis_hash
        expected_seq = 1

        checked_records = 0
        first_seq: int | None = None
        last_seq: int | None = None
        head_hash: str | None = None
        last_seen_seq = 0

        # Đọc phân lô (keyset pagination theo sequence_no) để tránh tràn RAM khi bảng log lớn
        while True:
            stmt = (
                select(AuditLog)
                .where(AuditLog.sequence_no > last_seen_seq)
                .order_by(AuditLog.sequence_no.asc())
                .limit(batch_size)
            )
            result = await session.execute(stmt)
            rows = list(result.scalars().all())
            if not rows:
                break

            for row in rows:
                checked_records += 1
                if first_seq is None:
                    first_seq = row.sequence_no
                last_seq = row.sequence_no
                head_hash = row.current_hash
                last_seen_seq = row.sequence_no

                # Kiểm tra 1 & 2: Tính liên tục tuyệt đối của sequence_no (1, 2, 3, ...)
                if row.sequence_no != expected_seq:
                    violations.append(
                        AuditChainViolation(
                            sequence_no=row.sequence_no,
                            audit_log_id=row.id,
                            reason=(
                                "Sequence number gap detected (possible row deletion or "
                                "reordering)"
                            ),
                            expected_value=str(expected_seq),
                            actual_value=str(row.sequence_no),
                        )
                    )

                # Kiểm tra 3: Liên kết chuỗi băm với bản ghi liền trước (hoặc Genesis ở seq=1)
                if not hmac.compare_digest(row.prev_hash, expected_prev_hash):
                    violations.append(
                        AuditChainViolation(
                            sequence_no=row.sequence_no,
                            audit_log_id=row.id,
                            reason="Hash chain link broken: prev_hash mismatch",
                            expected_value=expected_prev_hash,
                            actual_value=row.prev_hash,
                        )
                    )

                # Kiểm tra 4: Băm lại SHA-256 trên canonical_payload và so sánh hằng thời gian
                recomputed_hash = compute_audit_entry_hash(
                    prev_hash=row.prev_hash,
                    sequence_no=row.sequence_no,
                    canonical_payload=row.canonical_payload,
                )
                if not hmac.compare_digest(row.current_hash, recomputed_hash):
                    violations.append(
                        AuditChainViolation(
                            sequence_no=row.sequence_no,
                            audit_log_id=row.id,
                            reason="Payload integrity violation: current_hash mismatch",
                            expected_value=recomputed_hash,
                            actual_value=row.current_hash,
                        )
                    )

                # Kiểm tra 5: Đối chiếu các cột chỉ mục với `canonical_payload` (chống shadow drift)
                self._verify_shadow_columns(row, violations)

                # Tiến con trỏ kiểm chứng sang nút kế tiếp
                expected_prev_hash = row.current_hash
                expected_seq = row.sequence_no + 1

        return ChainVerificationResult(
            is_valid=len(violations) == 0,
            checked_records=checked_records,
            first_sequence_no=first_seq,
            last_sequence_no=last_seq,
            head_hash=head_hash,
            violations=violations,
            verified_at=datetime.now(UTC),
        )

    @staticmethod
    def _verify_shadow_columns(
        row: AuditLog,
        violations: list[AuditChainViolation],
    ) -> None:
        """Đối chiếu các cột SQL có thể truy vấn với JSON chuẩn hóa đã được bảo vệ bởi SHA-256."""
        try:
            parsed_raw = json.loads(row.canonical_payload)
            canonical_event = SecurityEvent.model_validate(parsed_raw)
        except Exception as exc:
            violations.append(
                AuditChainViolation(
                    sequence_no=row.sequence_no,
                    audit_log_id=row.id,
                    reason=f"Corrupted canonical_payload JSON/schema: {exc}",
                )
            )
            return

        expected_columns: dict[str, Any] = {
            "event_id": str(canonical_event.event_id),
            "correlation_id": canonical_event.correlation_id,
            "category": canonical_event.category.value,
            "action": canonical_event.action,
            "decision": canonical_event.decision.value,
            "severity": canonical_event.severity.value,
            "threat_id": (
                canonical_event.threat_id.value if canonical_event.threat_id is not None else None
            ),
            "risk_score": canonical_event.risk_score,
            "message": canonical_event.message,
            "actor_id": canonical_event.actor.user_id,
            "actor_username": canonical_event.actor.username,
            "actor_role": canonical_event.actor.role,
            "session_id": canonical_event.actor.session_id,
            "tool_name": (
                canonical_event.tool.tool_name if canonical_event.tool is not None else None
            ),
        }

        actual_columns: dict[str, Any] = {
            "event_id": str(row.event_id),
            "correlation_id": row.correlation_id,
            "category": row.category,
            "action": row.action,
            "decision": row.decision,
            "severity": row.severity,
            "threat_id": row.threat_id,
            "risk_score": row.risk_score,
            "message": row.message,
            "actor_id": row.actor_id,
            "actor_username": row.actor_username,
            "actor_role": row.actor_role,
            "session_id": row.session_id,
            "tool_name": row.tool_name,
        }

        for col_name, expected_val in expected_columns.items():
            actual_val = actual_columns[col_name]
            if actual_val != expected_val:
                violations.append(
                    AuditChainViolation(
                        sequence_no=row.sequence_no,
                        audit_log_id=row.id,
                        reason=f"Shadow-column tampering detected on column '{col_name}'",
                        expected_value=str(expected_val),
                        actual_value=str(actual_val),
                    )
                )

    async def list_logs(
        self,
        session: AsyncSession,
        *,
        limit: int = 50,
        offset: int = 0,
        severity: str | None = None,
        threat_id: str | None = None,
        actor_id: str | None = None,
    ) -> tuple[int, list[AuditLog]]:
        """Truy vấn danh sách Audit Log (chỉ đọc) có phân trang và lọc cơ bản cho Admin API."""
        base_stmt = select(AuditLog)
        count_stmt = select(func.count(AuditLog.id))

        if severity:
            base_stmt = base_stmt.where(AuditLog.severity == severity)
            count_stmt = count_stmt.where(AuditLog.severity == severity)
        if threat_id:
            base_stmt = base_stmt.where(AuditLog.threat_id == threat_id)
            count_stmt = count_stmt.where(AuditLog.threat_id == threat_id)
        if actor_id:
            base_stmt = base_stmt.where(AuditLog.actor_id == actor_id)
            count_stmt = count_stmt.where(AuditLog.actor_id == actor_id)

        total = int((await session.execute(count_stmt)).scalar_one())
        rows = list(
            (
                await session.execute(
                    base_stmt.order_by(desc(AuditLog.sequence_no)).offset(offset).limit(limit)
                )
            )
            .scalars()
            .all()
        )
        return total, rows
