"""Standardized cross-project security event schema (Project 01 <-> Project 02).

This module is the single source of truth shared between:
- Project 01 (AgentShield): produces and exports tamper-evident security events.
- Project 02 (AIGuard SOC): ingests, normalizes, correlates, and investigates events.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator


class EventSeverity(StrEnum):
    """Normalized severity levels aligned with SIEM/SOC triage workflows."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventCategory(StrEnum):
    """High-level security telemetry categories."""

    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    PROMPT_SECURITY = "prompt_security"
    PII_PROTECTION = "pii_protection"
    TOOL_EXECUTION = "tool_execution"
    APPROVAL_WORKFLOW = "approval_workflow"
    AUDIT_INTEGRITY = "audit_integrity"
    RATE_LIMIT = "rate_limit"
    SYSTEM = "system"


class EventDecision(StrEnum):
    """Outcome enforced by AgentShield's security gateway or tool sandbox."""

    ALLOW = "allow"
    DENY = "deny"
    MASKED = "masked"
    APPROVAL_REQUIRED = "approval_required"
    ERROR = "error"


class ThreatID(StrEnum):
    """Threat taxonomy mapped to docs/threat-model.md (T01 -> T08)."""

    T01_DIRECT_PROMPT_INJECTION = "T01"
    T02_INDIRECT_PROMPT_INJECTION = "T02"
    T03_BROKEN_ACCESS_CONTROL = "T03"
    T04_SENSITIVE_DATA_EXPOSURE = "T04"
    T05_PRIVILEGE_ESCALATION = "T05"
    T06_UNAUTHORIZED_TOOL_EXECUTION = "T06"
    T07_HIGH_RISK_ACTION_BYPASS = "T07"
    T08_AUDIT_LOG_TAMPERING = "T08"


class ActorContext(BaseModel):
    """Identity and network context of the caller triggering the event."""

    model_config = ConfigDict(extra="forbid")

    user_id: str | None = Field(default=None, max_length=128)
    username: str | None = Field(default=None, max_length=128)
    role: str | None = Field(default=None, max_length=64)
    session_id: str | None = Field(default=None, max_length=128)
    ip_address: str | None = Field(default=None, max_length=64)
    user_agent: str | None = Field(default=None, max_length=256)


class ToolExecutionContext(BaseModel):
    """Structured metadata when an event involves a sandboxed agent tool."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(..., min_length=1, max_length=128)
    risk_level: Literal["low", "medium", "high", "critical"]
    arguments_hash: str | None = Field(
        default=None,
        min_length=64,
        max_length=64,
        description="SHA-256 digest of canonical tool arguments (anti-TOCTOU).",
    )
    approval_id: str | None = Field(default=None, max_length=128)
    sandbox_enforced: bool = Field(default=True)


def canonical_json_dumps(data: Any) -> str:
    """Serialize data into deterministic canonical JSON for SHA-256 hashing."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def compute_sha256_hex(payload: str) -> str:
    """Compute lowercase hexadecimal SHA-256 hash of a UTF-8 string."""
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class SecurityEvent(BaseModel):
    """Canonical security event exchanged between AgentShield (01) and AIGuard SOC (02)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    event_id: UUID = Field(default_factory=uuid4)
    correlation_id: str | None = Field(
        default=None,
        max_length=128,
        description="Shared request/trace ID used by SOC correlator to link attack chains.",
    )
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    source_service: str = Field(default="agentshield", min_length=1, max_length=64)
    environment: str = Field(default="development", min_length=1, max_length=32)

    category: EventCategory
    action: str = Field(..., min_length=1, max_length=128)
    decision: EventDecision
    severity: EventSeverity
    threat_id: ThreatID | None = None
    risk_score: int = Field(default=0, ge=0, le=100)
    message: str = Field(..., min_length=1, max_length=1000)

    actor: ActorContext = Field(default_factory=ActorContext)
    tool: ToolExecutionContext | None = None

    # Cryptographic link back to Project 01's append-only hash-chained audit table
    audit_sequence_no: int | None = Field(default=None, ge=1)
    audit_prev_hash: str | None = Field(default=None, min_length=64, max_length=64)
    audit_current_hash: str | None = Field(default=None, min_length=64, max_length=64)

    details: dict[str, Any] = Field(
        default_factory=dict,
        description="Sanitized structured telemetry (must NEVER contain raw unmasked PII/secrets).",
    )

    @field_validator("timestamp")
    @classmethod
    def ensure_utc_timestamp(cls, value: datetime) -> datetime:
        """Normalize naive timestamps to UTC and preserve timezone awareness."""
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    def canonical_audit_payload(self) -> str:
        """Return canonical JSON representation of immutable fields for hash chaining.

        Excludes audit_prev_hash / audit_current_hash themselves so the hash can be
        independently recomputed and verified by both Project 01 and Project 02.
        """
        core = self.model_dump(
            mode="json",
            exclude={"audit_prev_hash", "audit_current_hash"},
        )
        return canonical_json_dumps(core)


class IngestEventBatch(BaseModel):
    """Batch ingestion envelope accepted by Project 02 POST /api/v1/ingest."""

    model_config = ConfigDict(extra="forbid")

    events: list[SecurityEvent] = Field(..., min_length=1, max_length=500)


class IngestResponse(BaseModel):
    """Standard acknowledgement returned by Project 02 ingestion endpoint."""

    model_config = ConfigDict(extra="forbid")

    accepted: int = Field(..., ge=0)
    rejected: int = Field(default=0, ge=0)
    event_ids: list[UUID] = Field(default_factory=list)
    received_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
