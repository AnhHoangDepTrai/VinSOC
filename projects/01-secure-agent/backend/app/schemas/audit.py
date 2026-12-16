"""Pydantic Schemas cho truy vấn Audit Log, kiểm chứng chuỗi băm (T08) và cập nhật Policy."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class AuditLogRead(BaseModel):
    """Bản ghi Audit Log chỉ-đọc kèm `prev_hash` và `current_hash`."""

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
    """Danh sách Audit Log có phân trang cho màn hình `SecurityLogs`."""

    total: int
    items: list[AuditLogRead]


class AuditChainViolation(BaseModel):
    """Chi tiết dấu hiệu giả mạo hoặc xóa dòng phát hiện bởi `verify_chain()`."""

    sequence_no: int
    audit_log_id: UUID | None = None
    reason: str
    expected_value: str | None = None
    actual_value: str | None = None


class ChainVerificationResult(BaseModel):
    """Kết quả kiểm chứng toàn vẹn 5 lớp trả về từ `GET /api/v1/admin/audit/verify` (T08)."""

    is_valid: bool
    checked_records: int = Field(..., ge=0)
    first_sequence_no: int | None = None
    last_sequence_no: int | None = None
    head_hash: str | None = None
    violations: list[AuditChainViolation] = Field(default_factory=list)
    verified_at: datetime


class RolePolicyUpdateRequest(BaseModel):
    """Yêu cầu cập nhật danh sách tool allowlist và quyền RBAC của một vai trò."""

    model_config = ConfigDict(extra="forbid")

    allowed_tools: list[str] = Field(..., max_length=100)
    permissions: list[str] | None = Field(default=None, max_length=100)
