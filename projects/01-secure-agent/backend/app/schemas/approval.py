"""Pydantic Schemas cho quy trình phê duyệt tác vụ rủi ro cao Human-in-the-Loop (T07)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ApprovalRead(BaseModel):
    """Chi tiết vé phê duyệt bao gồm `arguments_hash` SHA-256 chống TOCTOU."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    requester_id: UUID
    session_id: UUID | None
    tool_name: str
    risk_level: str
    arguments_json: dict[str, Any]
    arguments_hash: str
    justification: str
    status: str
    approver_id: UUID | None
    decision_reason: str | None
    created_at: datetime
    expires_at: datetime
    decided_at: datetime | None
    consumed_at: datetime | None


class ApprovalDecisionRequest(BaseModel):
    """Payload ký duyệt hoặc từ chối vé từ Admin/SOC Analyst (bắt buộc nhập lý do >= 3 ký tự)."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["approved", "rejected"]
    reason: str = Field(..., min_length=3, max_length=500)


class ApprovalListResponse(BaseModel):
    """Danh sách vé phê duyệt có phân trang cho màn hình `ApprovalQueue`."""

    total: int
    items: list[ApprovalRead]
