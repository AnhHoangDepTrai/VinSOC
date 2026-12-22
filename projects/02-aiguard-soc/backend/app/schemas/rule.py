"""Pydantic Schemas cho quản lý luật phát hiện bất thường dạng khai báo (A06, S09)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class RuleConditionSchema(BaseModel):
    """Điều kiện khớp luật khai báo an toàn (tuyệt đối không dùng chuỗi mã Python/eval — S09)."""

    model_config = ConfigDict(extra="forbid")

    threat_ids: list[str] = Field(default_factory=list, max_length=20)
    categories: list[str] = Field(default_factory=list, max_length=20)
    decisions: list[str] = Field(default_factory=list, max_length=10)
    actions_contains: list[str] = Field(default_factory=list, max_length=20)
    min_risk_score: int = Field(default=0, ge=0, le=100)
    require_chain_failure: bool = Field(default=False)


class DetectionRuleRead(BaseModel):
    """Thông tin hiển thị của một Detection Rule."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    rule_key: str
    name: str
    description: str
    enabled: bool
    severity: str
    threat_id: str | None
    threshold_count: int
    window_seconds: int
    group_by: str
    condition_json: dict[str, object]
    created_at: datetime
    updated_at: datetime


class DetectionRuleCreate(BaseModel):
    """Payload tạo mới luật phát hiện qua Rule Manager API (`extra='forbid'`)."""

    model_config = ConfigDict(extra="forbid")

    rule_key: str = Field(..., min_length=3, max_length=128, pattern=r"^[a-z0-9_.-]+$")
    name: str = Field(..., min_length=3, max_length=200)
    description: str = Field(default="", max_length=1000)
    enabled: bool = True
    severity: Literal["info", "low", "medium", "high", "critical"] = "high"
    threat_id: str | None = Field(default=None, max_length=16)
    threshold_count: int = Field(default=1, ge=1, le=500)
    window_seconds: int = Field(default=300, ge=10, le=86400)
    group_by: Literal["actor_id", "session_id", "ip_address", "source_service", "global"] = (
        "actor_id"
    )
    condition: RuleConditionSchema = Field(default_factory=RuleConditionSchema)


class DetectionRuleUpdate(BaseModel):
    """Payload bật/tắt hoặc tinh chỉnh ngưỡng luật phát hiện (`extra='forbid'`)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    severity: Literal["info", "low", "medium", "high", "critical"] | None = None
    threshold_count: int | None = Field(default=None, ge=1, le=500)
    window_seconds: int | None = Field(default=None, ge=10, le=86400)
    description: str | None = Field(default=None, max_length=1000)
    condition: RuleConditionSchema | None = None
