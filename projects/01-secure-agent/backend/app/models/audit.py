"""ORM models for strictly append-only Audit Logs (T08) and SOC Export Outbox."""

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
    """Raised whenever application code attempts to mutate or delete an AuditLog record."""


class OutboxStatus(StrEnum):
    """Delivery lifecycle states for async event streaming to Project 02 AIGuard SOC."""

    PENDING = "pending"
    DELIVERED = "delivered"
    FAILED = "failed"
    DEAD_LETTER = "dead_letter"


class AuditLog(Base):
    """Tamper-evident append-only audit log table (T08).

    Enforced immutable at TWO independent layers:
    1. Application ORM layer via SQLAlchemy `before_update` & `before_delete` hooks.
    2. Database engine layer via PostgreSQL/SQLite BEFORE UPDATE/DELETE triggers.

    Mutable delivery metadata is intentionally isolated into `audit_export_outbox`
    so `audit_logs` NEVER requires UPDATE statements under any circumstance.
    """

    __tablename__ = "audit_logs"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    sequence_no: Mapped[int] = mapped_column(BigInteger, unique=True, index=True, nullable=False)
    event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), unique=True, index=True, nullable=False, default=uuid4
    )
    correlation_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)

    # Cryptographic hash chain columns (required by GEMINI.md Rule #2)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    current_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)

    # Indexed queryable security fields
    category: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    action: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    decision: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    threat_id: Mapped[str | None] = mapped_column(String(16), index=True, nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    message: Mapped[str] = mapped_column(Text, nullable=False)

    # Actor & tool dimensions
    actor_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    actor_username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    actor_role: Mapped[str | None] = mapped_column(String(64), nullable=True)
    session_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    tool_name: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)

    # Exact canonical JSON hashed with prev_hash & sequence_no for deterministic verification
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
    """Transactional Outbox guaranteeing reliable async delivery to Project 02 AIGuard SOC.

    Decouples mutable delivery retry state from the immutable `audit_logs` table so SOC
    outages never block local audit recording and never drop security alerts.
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
