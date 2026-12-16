"""Tiện ích mật mã: Argon2id, PyJWT kiểm tra chặt claim, so sánh hằng thời gian & SHA-256."""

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

# Bộ băm mật khẩu Argon2id (thay thế hiện đại, an toàn hơn passlib đã lỗi thời trên Python 3.12+)
_password_hasher = PasswordHash.recommended()


class TokenKind(StrEnum):
    """Phân loại tường minh claim `typ` trong JWT để tránh dùng nhầm refresh/access token."""

    ACCESS = "access"


class AuthenticationError(Exception):
    """Ngoại lệ bắn ra khi giải mã JWT hoặc xác thực thông tin đăng nhập thất bại."""


class TokenPayload(BaseModel):
    """Các trường claim bắt buộc sau khi xác thực chữ ký JWT thành công."""

    sub: str
    username: str
    role: str
    jti: str
    iss: str
    typ: str
    iat: int
    exp: int


def hash_password(plain_password: str) -> str:
    """Băm mật khẩu dạng rõ bằng thuật toán Argon2id (không lưu plaintext — S07/S08)."""
    if not plain_password or len(plain_password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Đối chiếu mật khẩu nhập vào với chuỗi băm Argon2id lưu trong DB."""
    if not plain_password or not hashed_password:
        return False
    return _password_hasher.verify(plain_password, hashed_password)


def verify_constant_time(provided: str, expected: str) -> bool:
    """So sánh chuỗi theo thời gian hằng (`hmac.compare_digest`) chống tấn công Timing Attack."""
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def create_access_token(
    *,
    user_id: str,
    username: str,
    role: str,
    settings: Settings | None = None,
    expires_delta: timedelta | None = None,
) -> str:
    """Cấp JWT access token đã ký kèm đầy đủ claim bắt buộc (`iss`, `jti`, `typ`, `iat`, `exp`)."""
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
    """Giải mã và kiểm tra nghiêm ngặt chữ ký, thuật toán cho phép, issuer và hạn dùng JWT."""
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
    """Tính băm SHA-256 gắn chặt `(requester_id, tool_name, canonical_args)`.

    Why (T07): Chống tấn công TOCTOU — kẻ tấn công không thể xin duyệt tham số A rồi tráo tham số B.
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
    """Tính mã băm SHA-256 liên kết chuỗi Audit (`prev_hash | sequence_no | canonical_payload`)."""
    material = f"{prev_hash}|{sequence_no}|{canonical_payload}"
    return compute_sha256_hex(material)
