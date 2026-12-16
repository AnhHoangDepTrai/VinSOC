"""ORM Model cho vé phê duyệt Human-in-the-Loop đối với công cụ rủi ro cao (T06, T07)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import JSON, DateTime, ForeignKey, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


def _utcnow() -> datetime:
    return datetime.now(UTC)


class ToolRiskLevel(StrEnum):
    """Phân loại mức độ rủi ro gắn trên decorator `@require_tool_auth` của mỗi công cụ."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ApprovalStatus(StrEnum):
    """Các trạng thái vòng đời của một yêu cầu phê duyệt tác vụ rủi ro cao."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CONSUMED = "consumed"


class ToolApproval(Base):
    """Vé phê duyệt Human-in-the-Loop gắn ràng buộc mật mã chống TOCTOU & Replay (T07).

    Why:
    - `arguments_hash`: băm SHA-256 `(requester_id, tool_name, canonical_args)` chống tráo tham số.
    - `expires_at`: giới hạn cửa sổ hiệu lực ngắn (TTL mặc định 15 phút).
    - `consumed_at`: bảo đảm vé đã duyệt chỉ được tiêu thụ ĐÚNG 1 LẦN (chống Replay Attack).
    """

    __tablename__ = "tool_approvals"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    requester_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    session_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("chat_sessions.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    tool_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    risk_level: Mapped[str] = mapped_column(String(32), nullable=False)
    arguments_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    arguments_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    justification: Mapped[str] = mapped_column(Text, nullable=False, default="")

    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=ApprovalStatus.PENDING.value, index=True
    )
    approver_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    decision_reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    def is_valid_for_execution(
        self,
        *,
        requester_id: UUID,
        tool_name: str,
        arguments_hash: str,
        now: datetime | None = None,
    ) -> bool:
        """Kiểm tra vé đã duyệt, còn hạn, chưa tiêu thụ và khớp đúng caller/tool/arguments_hash."""
        current = now or _utcnow()
        expires = (
            self.expires_at.replace(tzinfo=UTC)
            if self.expires_at.tzinfo is None
            else self.expires_at.astimezone(UTC)
        )
        return (
            self.status == ApprovalStatus.APPROVED.value
            and self.consumed_at is None
            and expires > current
            and self.requester_id == requester_id
            and self.tool_name == tool_name
            and self.arguments_hash == arguments_hash
        )
