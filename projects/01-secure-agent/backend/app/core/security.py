"""Cryptographic, password hashing, JWT, and canonical digest utilities."""

from __future__ import annotations

import hmac
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any
from uuid import uuid4

import jwt
from jwt import InvalidTokenError
from pwdlib import PasswordHash
from pydantic import BaseModel
from security_event import canonical_json_dumps, compute_sha256_hex

from app.core.config import Settings, get_settings

# Argon2id password hasher (modern replacement for deprecated passlib)
_password_hasher = PasswordHash.recommended()


class TokenKind(StrEnum):
    """Explicit JWT claim kind distinguishing access tokens from other token types."""

    ACCESS = "access"


class AuthenticationError(Exception):
    """Raised when JWT decoding or credential verification fails."""


class TokenPayload(BaseModel):
    """Validated JWT access token claims."""

    sub: str
    username: str
    role: str
    jti: str
    iss: str
    typ: str
    iat: int
    exp: int


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    if not plain_password or len(plain_password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    if not plain_password or not hashed_password:
        return False
    return _password_hasher.verify(plain_password, hashed_password)


def verify_constant_time(provided: str, expected: str) -> bool:
    """Constant-time string comparison to prevent timing side-channel attacks."""
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def create_access_token(
    *,
    user_id: str,
    username: str,
    role: str,
    settings: Settings | None = None,
    expires_delta: timedelta | None = None,
) -> str:
    """Issue a signed JWT access token with strict issuer, jti, and expiration claims."""
    cfg = settings or get_settings()
    now = datetime.now(UTC)
    expire_at = now + (expires_delta or timedelta(minutes=cfg.access_token_expire_minutes))

    payload = {
        "sub": user_id,
        "username": username,
        "role": role,
        "jti": str(uuid4()),
        "iss": cfg.jwt_issuer,
        "typ": TokenKind.ACCESS.value,
        "iat": int(now.timestamp()),
        "exp": int(expire_at.timestamp()),
    }
    return jwt.encode(payload, cfg.jwt_secret_key, algorithm=cfg.jwt_algorithm)


def decode_access_token(token: str, settings: Settings | None = None) -> TokenPayload:
    """Decode and strictly validate a JWT access token."""
    cfg = settings or get_settings()
    try:
        raw_claims = jwt.decode(
            token,
            cfg.jwt_secret_key,
            algorithms=[cfg.jwt_algorithm],
            issuer=cfg.jwt_issuer,
            options={"require": ["sub", "username", "role", "jti", "iss", "typ", "iat", "exp"]},
        )
    except InvalidTokenError as exc:
        raise AuthenticationError(f"Invalid or expired token: {exc}") from exc

    if raw_claims.get("typ") != TokenKind.ACCESS.value:
        raise AuthenticationError("Unexpected token kind.")

    return TokenPayload.model_validate(raw_claims)


def compute_tool_args_hash(
    *,
    requester_id: str,
    tool_name: str,
    arguments: dict[str, Any],
) -> str:
    """Compute SHA-256 digest binding requester, tool name, and canonical arguments.

    Used by Human-in-the-Loop approval workflow to prevent TOCTOU parameter swapping.
    """
    envelope = {
        "requester_id": requester_id,
        "tool_name": tool_name,
        "arguments": arguments,
    }
    return compute_sha256_hex(canonical_json_dumps(envelope))


def compute_audit_entry_hash(
    *,
    prev_hash: str,
    sequence_no: int,
    canonical_payload: str,
) -> str:
    """Compute deterministic SHA-256 link hash for tamper-evident audit chaining (T08)."""
    material = f"{prev_hash}|{sequence_no}|{canonical_payload}"
    return compute_sha256_hex(material)
