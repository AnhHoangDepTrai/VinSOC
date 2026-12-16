"""ORM Models cho bảng `audit_logs` bất biến tuyệt đối (T08) và bảng `audit_export_outbox`."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import JSON, BigInteger, DateTime, ForeignKey, Integer, String, Text, Uuid, event
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def _utcnow() -> datetime:
    return datetime.now(UTC)


class AuditImmutabilityError(RuntimeError):
    """Ngoại lệ bắn ra khi tầng ứng dụng cố tình UPDATE hoặc DELETE bản ghi `AuditLog`."""


class OutboxStatus(StrEnum):
    """Trạng thái đẩy sự kiện bất đồng bộ từ Outbox sang Project 02 AIGuard SOC."""

    PENDING = "pending"
    DELIVERED = "delivered"
    FAILED = "failed"
    DEAD_LETTER = "dead_letter"


class AuditLog(Base):
    """Bảng Audit Log chỉ cho phép thêm mới (append-only) có chuỗi băm SHA-256 (T08).

    Bảo vệ bất biến độc lập ở 2 tầng:
    1. Tầng ORM: hook `before_update` & `before_delete` chặn mọi sửa/xóa từ code Python.
    2. Tầng DB: Trigger PostgreSQL/SQLite chặn cả câu SQL thô chạy ngoài ORM.

    Trạng thái gửi/retry được tách sang `audit_export_outbox` để `audit_logs` không bao giờ UPDATE.
    """

    __tablename__ = "audit_logs"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    sequence_no: Mapped[int] = mapped_column(BigInteger, unique=True, index=True, nullable=False)
    event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), unique=True, index=True, nullable=False, default=uuid4
    )
    correlation_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)

    # Hai cột chuỗi băm mật mã SHA-256 (bắt buộc theo GEMINI.md §3.2)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    current_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)

    # Các cột chỉ mục phục vụ lọc nhanh trên Dashboard SecurityLogs
    category: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    action: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    decision: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    threat_id: Mapped[str | None] = mapped_column(String(16), index=True, nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    message: Mapped[str] = mapped_column(Text, nullable=False)

    # Thông tin chủ thể & công cụ liên quan đến sự kiện
    actor_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    actor_username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    actor_role: Mapped[str | None] = mapped_column(String(64), nullable=True)
    session_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    tool_name: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)

    # Chuỗi JSON chuẩn tắc nguyên gốc dùng để băm lại và đối chiếu chống shadow-column tampering
    canonical_payload: Mapped[str] = mapped_column(Text, nullable=False)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )


@event.listens_for(AuditLog, "before_update")
def _prevent_audit_log_orm_update(_mapper, _connection, _target) -> None:
    raise AuditImmutabilityError(
        "AuditLog is strictly append-only: UPDATE operations are forbidden (T08)."
    )


@event.listens_for(AuditLog, "before_delete")
def _prevent_audit_log_orm_delete(_mapper, _connection, _target) -> None:
    raise AuditImmutabilityError(
        "AuditLog is strictly append-only: DELETE operations are forbidden (T08)."
    )


class AuditExportOutbox(Base):
    """Transactional Outbox bảo đảm đẩy sự kiện đáng tin cậy sang Project 02 AIGuard SOC.

    Why: Tách riêng trạng thái retry có thể thay đổi khỏi bảng bất biến `audit_logs`, giúp sự cố
    mạng phía SOC không bao giờ làm rớt cảnh báo hay gián đoạn ghi log cục bộ.
    """

    __tablename__ = "audit_export_outbox"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    audit_log_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("audit_logs.id", ondelete="RESTRICT"),
        unique=True,
        index=True,
        nullable=False,
    )
    event_payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=OutboxStatus.PENDING.value, index=True
    )
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_retry_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )
