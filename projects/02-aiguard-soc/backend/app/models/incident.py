"""ORM Models cho Quản lý Sự cố (`Incident`), bằng chứng và Báo cáo RAG (`IncidentReport`)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import SOCBase


def _utcnow() -> datetime:
    return datetime.now(UTC)


class IncidentStatus(StrEnum):
    """Vòng đời xử lý sự cố an ninh mạng trong SOC."""

    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class Incident(SOCBase):
    """Sự cố bảo mật được gom nhóm (correlated) từ một hoặc nhiều sự kiện liên quan."""

    __tablename__ = "incidents"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=IncidentStatus.OPEN.value, index=True
    )
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)

    # Khóa tương quan gom sự kiện trùng chuỗi tấn công chống bão cảnh báo (Alert Fatigue)
    correlation_key: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    primary_rule_key: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    threat_ids_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    rule_keys_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)

    actor_id: Mapped[str | None] = mapped_column(String(128), index=True, nullable=True)
    actor_username: Mapped[str | None] = mapped_column(String(128), nullable=True)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    max_risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    assignee: Mapped[str | None] = mapped_column(String(128), nullable=True)
    analyst_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")

    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )


class IncidentEventLink(SOCBase):
    """Bảng liên kết bằng chứng N-N giữa `Incident` và `StoredSecurityEvent`."""

    __tablename__ = "incident_event_links"
    __table_args__ = (UniqueConstraint("incident_id", "stored_event_id", name="uq_inc_evt_link"),)

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    stored_event_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("security_events.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    matched_rule_key: Mapped[str] = mapped_column(String(128), nullable=False)
    linked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )


class IncidentReport(SOCBase):
    """Báo cáo điều tra dựa trên bằng chứng (Evidence-Based IR Report) do RAG Copilot sinh ra."""

    __tablename__ = "incident_reports"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    root_cause: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_event_ids_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    citations_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    remediation_steps_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    markdown_report: Mapped[str] = mapped_column(Text, nullable=False)
    generated_by: Mapped[str] = mapped_column(String(64), nullable=False, default="aiguard-rag")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )
