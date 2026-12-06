"""Pydantic schemas for tamper-evident Audit Log queries and chain verification (T08)."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class AuditLogRead(BaseModel):
    """Read-only view of an immutable hash-chained audit record."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    sequence_no: int
    event_id: UUID
    correlation_id: str | None
    prev_hash: str
    current_hash: str
    category: str
    action: str
    decision: str
    severity: str
    threat_id: str | None
    risk_score: int
    message: str
    actor_id: str | None
    actor_username: str | None
    actor_role: str | None
    session_id: str | None
    tool_name: str | None
    details_json: dict[str, Any]
    created_at: datetime


class AuditLogListResponse(BaseModel):
    """Paginated response of audit log entries."""

    total: int
    items: list[AuditLogRead]


class AuditChainViolation(BaseModel):
    """Detailed diagnostic when hash-chain verification detects tampering or deletion."""

    sequence_no: int
    audit_log_id: UUID | None = None
    reason: str
    expected_value: str | None = None
    actual_value: str | None = None


class ChainVerificationResult(BaseModel):
    """Result returned by GET /api/v1/admin/audit/verify (T08)."""

    is_valid: bool
    checked_records: int = Field(..., ge=0)
    first_sequence_no: int | None = None
    last_sequence_no: int | None = None
    head_hash: str | None = None
    violations: list[AuditChainViolation] = Field(default_factory=list)
    verified_at: datetime


class RolePolicyUpdateRequest(BaseModel):
    """Admin request to update a role's tool allowlist or permissions."""

    model_config = ConfigDict(extra="forbid")

    allowed_tools: list[str] = Field(..., max_length=100)
    permissions: list[str] | None = Field(default=None, max_length=100)
