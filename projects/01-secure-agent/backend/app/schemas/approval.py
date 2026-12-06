"""Pydantic schemas for Human-in-the-Loop high-risk tool approval workflows."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ApprovalRead(BaseModel):
    """Detailed view of a tool approval ticket."""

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
    """Payload submitted by an Admin/Security Analyst to approve or reject a ticket."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["approved", "rejected"]
    reason: str = Field(..., min_length=3, max_length=500)


class ApprovalListResponse(BaseModel):
    """Paginated listing of approval tickets."""

    total: int
    items: list[ApprovalRead]
