"""ORM Models cho bảng `security_events` (idempotent) và `source_anchors` (chống cắt đuôi T08)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import JSON, BigInteger, Boolean, DateTime, Integer, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import SOCBase


def _utcnow() -> datetime:
    return datetime.now(UTC)


class StoredSecurityEvent(SOCBase):
    """Sự kiện bảo mật chuẩn hóa đã tiếp nhận và làm giàu trong AIGuard SOC.

    Why:
        Cột `event_id` đặt `unique=True` nhằm bảo đảm tiếp nhận **idempotent**: khi Outbox của
        Project 01 retry do timeout mạng, Project 02 không bao giờ tạo trùng bản ghi hay nổ cảnh
        báo trùng lặp.
    """

    __tablename__ = "security_events"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), unique=True, index=True, nullable=False
    )
    correlation_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    source_service: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    environment: Mapped[str] = mapped_column(String(32), nullable=False, default="development")

    category: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    action: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    decision: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    threat_id: Mapped[str | None] = mapped_column(String(16), index=True, nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    enriched_risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0, index=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)

    # Thông tin chủ thể, mạng & công cụ để Rule Engine / Correlator gom nhóm chuỗi tấn công
    actor_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    actor_username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    actor_role: Mapped[str | None] = mapped_column(String(64), nullable=True)
    session_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    tool_name: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)

    # Metadata đối chiếu mật mã từ bảng `audit_logs` của Project 01 (T08)
    audit_sequence_no: Mapped[int | None] = mapped_column(BigInteger, index=True, nullable=True)
    audit_prev_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    audit_current_hash: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    chain_verified: Mapped[bool | None] = mapped_column(Boolean, nullable=True)

    enrichment_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    raw_event_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    event_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )


class SourceAnchor(SOCBase):
    """Mỏ neo độc lập (External Checkpoint) chống tấn công cắt đuôi Audit Log (T08).

    Why (T08 Tail-Truncation Defense):
        Nếu kẻ tấn công có quyền DBA ở Project 01 xóa các dòng log mới nhất ở cuối bảng, chuỗi
        nội bộ Project 01 vẫn trông có vẻ liên tục. Khi AIGuard SOC lưu `max_sequence_no` độc lập,
        bất kỳ sự kiện mới nào gửi sang có `audit_sequence_no < max_sequence_no` (hoặc đụng số
        sequence đã thấy với hash khác) sẽ lập tức kích hoạt cảnh báo CRITICAL T08.
    """

    __tablename__ = "source_anchors"

    source_service: Mapped[str] = mapped_column(String(64), primary_key=True)
    max_sequence_no: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    last_head_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )
