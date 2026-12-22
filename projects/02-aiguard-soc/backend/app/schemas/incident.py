"""Pydantic Schemas cho Quản lý Sự cố (`Incident`) và Thống kê Tổng quan SOC (A06)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.event import SourceAnchorRead, StoredEventRead


class IncidentRead(BaseModel):
    """Thông tin sự cố bảo mật đã được Correlator gom nhóm."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    title: str
    description: str
    status: str
    severity: str
    correlation_key: str
    primary_rule_key: str
    threat_ids_json: list[str]
    rule_keys_json: list[str]
    actor_id: str | None
    actor_username: str | None
    event_count: int
    max_risk_score: int
    assignee: str | None
    analyst_notes: str
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime
    updated_at: datetime


class IncidentDetailResponse(BaseModel):
    """Chi tiết sự cố kèm toàn bộ danh sách sự kiện bằng chứng (Evidence Events)."""

    incident: IncidentRead
    evidence_events: list[StoredEventRead]


class IncidentListResponse(BaseModel):
    """Danh sách sự cố có phân trang."""

    total: int
    items: list[IncidentRead]


class IncidentUpdateRequest(BaseModel):
    """Yêu cầu cập nhật trạng thái điều tra sự cố từ SOC Analyst (`extra='forbid'`)."""

    model_config = ConfigDict(extra="forbid")

    status: (
        Literal["open", "investigating", "contained", "resolved", "false_positive"] | None
    ) = None
    assignee: str | None = Field(default=None, max_length=128)
    analyst_notes: str | None = Field(default=None, max_length=4000)


class SOCOverviewStats(BaseModel):
    """Chỉ số tổng quan thời gian thực cho Cyber Security Monitoring Dashboard."""

    total_events: int
    total_incidents: int
    open_incidents: int
    critical_incidents: int
    tampered_events_detected: int
    events_by_threat: dict[str, int]
    events_by_severity: dict[str, int]
    source_anchors: list[SourceAnchorRead]
