"""Hợp đồng sự kiện bảo mật chuẩn hóa dùng chung giữa Project 01 và Project 02.

Single Source of Truth (P03):
- Project 01 (AgentShield): sinh và đẩy sự kiện bảo mật có liên kết chuỗi băm SHA-256.
- Project 02 (AIGuard SOC): tiếp nhận (`POST /api/v1/ingest`), tương quan và điều tra sự cố.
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
    """Mức độ nghiêm trọng chuẩn hóa phục vụ phân loại cảnh báo SIEM/SOC."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventCategory(StrEnum):
    """Nhóm phân loại sự kiện bảo mật cốt lõi."""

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
    """Quyết định cưỡng chế bởi Security Gateway hoặc Tool Sandbox."""

    ALLOW = "allow"
    DENY = "deny"
    MASKED = "masked"
    APPROVAL_REQUIRED = "approval_required"
    ERROR = "error"


class ThreatID(StrEnum):
    """Danh mục mã mối đe dọa ánh xạ trực tiếp với Threat Model (T01 -> T08)."""

    T01_DIRECT_PROMPT_INJECTION = "T01"
    T02_INDIRECT_PROMPT_INJECTION = "T02"
    T03_BROKEN_ACCESS_CONTROL = "T03"
    T04_SENSITIVE_DATA_EXPOSURE = "T04"
    T05_PRIVILEGE_ESCALATION = "T05"
    T06_UNAUTHORIZED_TOOL_EXECUTION = "T06"
    T07_HIGH_RISK_ACTION_BYPASS = "T07"
    T08_AUDIT_LOG_TAMPERING = "T08"


class ActorContext(BaseModel):
    """Ngữ cảnh định danh và địa chỉ mạng của chủ thể phát sinh sự kiện."""

    model_config = ConfigDict(extra="forbid")

    user_id: str | None = Field(default=None, max_length=128)
    username: str | None = Field(default=None, max_length=128)
    role: str | None = Field(default=None, max_length=64)
    session_id: str | None = Field(default=None, max_length=128)
    ip_address: str | None = Field(default=None, max_length=64)
    user_agent: str | None = Field(default=None, max_length=256)


class ToolExecutionContext(BaseModel):
    """Thông tin có cấu trúc khi sự kiện liên quan đến thực thi công cụ trong Sandbox."""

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
    """Tuần tự hóa JSON chuẩn tắc (sort_keys, không khoảng trắng thừa) để băm SHA-256 nhất quán."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def compute_sha256_hex(payload: str) -> str:
    """Tính mã băm SHA-256 dạng chuỗi thập lục phân chữ thường từ chuỗi UTF-8."""
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class SecurityEvent(BaseModel):
    """Sự kiện bảo mật chuẩn trao đổi giữa AgentShield (01) và AIGuard SOC (02)."""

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

    # Liên kết mật mã đối chiếu ngược về bảng `audit_logs` bất biến của Project 01 (T08)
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
        """Chuẩn hóa mọi timestamp về dạng timezone-aware UTC."""
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    def canonical_audit_payload(self) -> str:
        """Trả về JSON chuẩn tắc của các trường bất biến phục vụ tính chuỗi băm SHA-256.

        Why: Loại trừ chính `audit_prev_hash` và `audit_current_hash` để cả Project 01 và Project 02
        đều có thể tự tính lại và xác minh độc lập tính toàn vẹn sự kiện.
        """
        core = self.model_dump(
            mode="json",
            exclude={"audit_prev_hash", "audit_current_hash"},
        )
        return canonical_json_dumps(core)


class IngestEventBatch(BaseModel):
    """Gói truyền lô sự kiện bảo mật gửi tới `POST /api/v1/ingest` của Project 02."""

    model_config = ConfigDict(extra="forbid")

    events: list[SecurityEvent] = Field(..., min_length=1, max_length=500)


class IngestResponse(BaseModel):
    """Phản hồi xác nhận tiếp nhận tiêu chuẩn từ endpoint ingest của Project 02."""

    model_config = ConfigDict(extra="forbid")

    accepted: int = Field(..., ge=0)
    rejected: int = Field(default=0, ge=0)
    event_ids: list[UUID] = Field(default_factory=list)
    received_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
