"""Pydantic schemas for authentication, users, and RBAC roles."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class RoleRead(BaseModel):
    """Public representation of an RBAC role and its tool allowlist."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    description: str
    allowed_tools: list[str]
    permissions: list[str]


class UserRead(BaseModel):
    """Safe user representation (never exposes hashed_password)."""

    model_config = ConfigDict(from_attributes=True)

    id: UUID
    username: str
    email: str
    is_active: bool
    role: RoleRead
    created_at: datetime


class UserCreate(BaseModel):
    """Admin-only user provisioning payload."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=10, max_length=128)
    role_name: str = Field(..., min_length=2, max_length=64)


class LoginRequest(BaseModel):
    """Credentials submitted to obtain a JWT access token."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class TokenResponse(BaseModel):
    """JWT access token response returned on successful authentication."""

    access_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in_seconds: int
    user: UserRead
