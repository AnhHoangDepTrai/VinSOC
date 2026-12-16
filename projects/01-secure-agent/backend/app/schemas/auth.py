"""Pydantic Schemas cho xác thực JWT, quản lý tài khoản và vai trò RBAC (A06)."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class RoleRead(BaseModel):
    """Thông tin công khai của vai trò RBAC cùng danh sách tool allowlist."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    description: str
    allowed_tools: list[str]
    permissions: list[str]


class UserRead(BaseModel):
    """Thông tin người dùng trả về client (TUYỆT ĐỐI không lộ `hashed_password` — S08)."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    username: str
    email: str
    is_active: bool
    role: RoleRead
    created_at: datetime


class UserCreate(BaseModel):
    """Payload tạo tài khoản mới dành riêng cho Admin (`extra='forbid'` chống Mass Assignment)."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=10, max_length=128)
    role_name: str = Field(..., min_length=2, max_length=64)


class LoginRequest(BaseModel):
    """Thông tin đăng nhập để đổi lấy JWT access token."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class TokenResponse(BaseModel):
    """Phản hồi chứa JWT access token và hồ sơ người dùng sau khi xác thực thành công."""

    access_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in_seconds: int
    user: UserRead
