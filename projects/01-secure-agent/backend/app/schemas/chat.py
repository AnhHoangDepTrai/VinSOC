"""Pydantic schemas for secured Agent chat interactions."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ChatRequest(BaseModel):
    """User prompt submitted through the Security Gateway."""

    model_config = ConfigDict(extra="forbid")

    message: str = Field(..., min_length=1, max_length=8000)
    session_id: UUID | None = None
    approval_id: UUID | None = Field(
        default=None,
        description="Optional Human-in-the-Loop approval ticket ID to resume a high-risk tool.",
    )


class ToolCallSummary(BaseModel):
    """Auditable summary of a tool invocation attempted during an agent turn."""

    tool_name: str
    risk_level: Literal["low", "medium", "high", "critical"]
    status: Literal["executed", "denied", "approval_required", "error"]
    approval_id: UUID | None = None
    reason: str | None = None


class PendingApprovalNotice(BaseModel):
    """Structured notice returned when a high-risk action pauses for human approval."""

    approval_id: UUID
    tool_name: str
    risk_level: Literal["low", "medium", "high", "critical"]
    arguments_hash: str
    expires_at: datetime
    message: str


class ChatResponse(BaseModel):
    """Secured response returned by POST /api/v1/chat."""

    session_id: UUID
    correlation_id: str
    status: Literal["completed", "blocked", "approval_required"]
    reply: str
    pii_masked_count: int = Field(default=0, ge=0)
    injection_risk_score: float = Field(default=0.0, ge=0.0, le=1.0)
    security_notices: list[str] = Field(default_factory=list)
    tool_calls: list[ToolCallSummary] = Field(default_factory=list)
    pending_approval: PendingApprovalNotice | None = None
