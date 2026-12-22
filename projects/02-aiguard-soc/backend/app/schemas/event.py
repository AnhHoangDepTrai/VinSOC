"""Pydantic Schemas cho tiếp nhận sự kiện và hiển thị timeline trong AIGuard SOC (A06)."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class StoredEventRead(BaseModel):
    """Dạng chỉ-đọc của sự kiện bảo mật đã làm giàu hiển thị trên SOC Dashboard."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    event_id: UUID
    correlation_id: str | None
    source_service: str
    environment: str
    category: str
    action: str
    decision: str
    severity: str
    threat_id: str | None
    risk_score: int
    enriched_risk_score: int
    message: str
    actor_id: str | None
    actor_username: str | None
    actor_role: str | None
    session_id: str | None
    ip_address: str | None
    tool_name: str | None
    audit_sequence_no: int | None
    audit_prev_hash: str | None
    audit_current_hash: str | None
    chain_verified: bool | None
    enrichment_json: dict[str, Any]
    event_timestamp: datetime
    received_at: datetime


class StoredEventListResponse(BaseModel):
    """Danh sách sự kiện có phân trang trả về cho OverviewDashboard / Timeline."""

    total: int
    items: list[StoredEventRead]


class SourceAnchorRead(BaseModel):
    """Trạng thái mỏ neo độc lập theo nguồn phát log để giám sát chống cắt đuôi T08."""

    model_config = ConfigDict(from_attributes=True)

    source_service: str
    max_sequence_no: int
    last_head_hash: str | None
    updated_at: datetime
