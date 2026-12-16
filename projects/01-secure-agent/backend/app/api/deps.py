"""FastAPI Security Gateway Dependencies: JWT Auth, Revocation, RBAC & DB Session (A01, T03, T05).

Trust Boundary:
- Mọi định danh `User`/`Role` đều được xác thực qua chữ ký JWT + kiểm tra `jti` chưa bị thu hồi
  + tải trực tiếp từ DB (`is_active == True`) trên mỗi request.
- Mọi vi phạm xác thực (401) hoặc phân quyền (403) đều ghi nhận vào chuỗi Audit Log bất biến (A08).
"""

from __future__ import annotations

import re
import time
from collections.abc import AsyncIterator, Callable
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from security_event import (
    ActorContext,
    EventCategory,
    EventDecision,
    EventSeverity,
    ThreatID,
)
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.core import SecureAgentOrchestrator
from app.audit.exporter import SOCEventExporter
from app.audit.logger import AuditLogger
from app.core.config import Settings
from app.core.security import AuthenticationError, decode_access_token
from app.models.user import User
from app.security.rbac import Permission, RBACDeniedError, RBACEngine

# Rate Limiter dùng chung toàn bộ Security Gateway (gắn vào app.state.limiter trong main.py)
limiter = Limiter(key_func=get_remote_address)

# Không tự báo lỗi ở HTTPBearer để ta chủ động ghi Audit Log cho mọi request thiếu/sai token
_bearer_scheme = HTTPBearer(auto_error=False)
_SAFE_CORRELATION_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{4,64}$")


class TokenRevocationStore:
    """Kho lưu danh sách JWT `jti` đã thu hồi (logout/khóa khẩn cấp) có tự dọn mục hết hạn."""

    def __init__(self) -> None:
        self._revoked_exp: dict[str, int] = {}

    def revoke(self, jti: str, exp_timestamp: int) -> None:
        """Đưa `jti` vào danh sách thu hồi cho tới khi token hết hạn tự nhiên."""
        self._prune_expired()
        self._revoked_exp[jti] = exp_timestamp

    def is_revoked(self, jti: str) -> bool:
        """Kiểm tra `jti` đã bị thu hồi hay chưa."""
        self._prune_expired()
        return jti in self._revoked_exp

    def _prune_expired(self) -> None:
        now = int(time.time())
        expired = [k for k, exp in self._revoked_exp.items() if exp <= now]
        for key in expired:
            del self._revoked_exp[key]


def get_app_settings(request: Request) -> Settings:
    """Lấy `Settings` đang chạy gắn trên `app.state`."""
    return request.app.state.settings


def get_audit_logger(request: Request) -> AuditLogger:
    """Lấy `AuditLogger` dùng chung gắn trên `app.state`."""
    return request.app.state.audit_logger


def get_soc_exporter(request: Request) -> SOCEventExporter:
    """Lấy `SOCEventExporter` bất đồng bộ gắn trên `app.state`."""
    return request.app.state.soc_exporter


def get_orchestrator(request: Request) -> SecureAgentOrchestrator:
    """Lấy `SecureAgentOrchestrator` gắn trên `app.state`."""
    return request.app.state.orchestrator


def get_revocation_store(request: Request) -> TokenRevocationStore:
    """Lấy kho thu hồi JWT `jti` gắn trên `app.state`."""
    return request.app.state.revocation_store


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    """Yield async SQLAlchemy session từ `app.state.session_factory` (cô lập sạch khi chạy test)."""
    async with request.app.state.session_factory() as session:
        yield session


def get_correlation_id(request: Request) -> str:
    """Trích xuất hoặc sinh `X-Correlation-ID` hợp lệ để truy vết xuyên suốt Project 01 -> 02."""
    existing = getattr(request.state, "correlation_id", None)
    if isinstance(existing, str) and existing:
        return existing

    header_val = (request.headers.get("X-Correlation-ID") or "").strip()
    if _SAFE_CORRELATION_ID_RE.match(header_val):
        cid = header_val
    else:
        cid = str(uuid4())
    request.state.correlation_id = cid
    return cid


def get_client_ip(request: Request) -> str | None:
    """Lấy IP nguồn phục vụ Audit Telemetry."""
    return request.client.host if request.client is not None else None


def get_user_agent(request: Request) -> str | None:
    """Lấy User-Agent đã cắt gọn an toàn phục vụ Audit Telemetry."""
    ua = request.headers.get("User-Agent")
    return ua[:250] if ua else None


async def get_current_user(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    audit_logger: Annotated[AuditLogger, Depends(get_audit_logger)],
    revocation_store: Annotated[TokenRevocationStore, Depends(get_revocation_store)],
    correlation_id: Annotated[str, Depends(get_correlation_id)],
) -> User:
    """Xác thực JWT Bearer token, kiểm tra revocation và tải thực thể `User` đang active từ DB."""
    auth_headers = {"WWW-Authenticate": "Bearer"}
    client_ip = get_client_ip(request)
    user_agent = get_user_agent(request)

    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization Bearer token.",
            headers=auth_headers,
        )

    try:
        claims = decode_access_token(credentials.credentials, settings=settings)
    except AuthenticationError as exc:
        await audit_logger.log_security_event(
            db,
            category=EventCategory.AUTHENTICATION,
            action="auth.token.invalid",
            decision=EventDecision.DENY,
            severity=EventSeverity.MEDIUM,
            threat_id=ThreatID.T03_BROKEN_ACCESS_CONTROL,
            risk_score=65,
            message="Rejected invalid, tampered, or expired JWT access token.",
            correlation_id=correlation_id,
            actor=ActorContext(ip_address=client_ip, user_agent=user_agent),
            details={"reason": str(exc)},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token.",
            headers=auth_headers,
        ) from exc

    # Chặn ngay lập tức các token đã bị thu hồi (sau logout hoặc khóa sự cố)
    if revocation_store.is_revoked(claims.jti):
        await audit_logger.log_security_event(
            db,
            category=EventCategory.AUTHENTICATION,
            action="auth.token.revoked_used",
            decision=EventDecision.DENY,
            severity=EventSeverity.HIGH,
            threat_id=ThreatID.T03_BROKEN_ACCESS_CONTROL,
            risk_score=80,
            message="Blocked request using a revoked JWT token.",
            correlation_id=correlation_id,
            actor=ActorContext(
                user_id=claims.sub,
                username=claims.username,
                role=claims.role,
                ip_address=client_ip,
                user_agent=user_agent,
            ),
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token has been revoked.",
            headers=auth_headers,
        )

    try:
        user_uuid = UUID(claims.sub)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed token subject.",
            headers=auth_headers,
        ) from exc

    user = await db.get(User, user_uuid)
    if user is None or not user.is_active:
        await audit_logger.log_security_event(
            db,
            category=EventCategory.AUTHENTICATION,
            action="auth.account.inactive_or_missing",
            decision=EventDecision.DENY,
            severity=EventSeverity.HIGH,
            threat_id=ThreatID.T03_BROKEN_ACCESS_CONTROL,
            risk_score=80,
            message="Blocked access for inactive or non-existent user principal.",
            correlation_id=correlation_id,
            actor=ActorContext(
                user_id=claims.sub,
                username=claims.username,
                role=claims.role,
                ip_address=client_ip,
                user_agent=user_agent,
            ),
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or unavailable.",
            headers=auth_headers,
        )

    # Lưu claims để `/auth/logout` có thể thu hồi chính xác `jti` hiện tại
    request.state.token_claims = claims
    return user


def require_permission(
    permission: Permission,
    *,
    threat_id: ThreatID = ThreatID.T03_BROKEN_ACCESS_CONTROL,
) -> Callable[..., Any]:
    """Factory tạo FastAPI dependency cưỡng chế quyền RBAC và tự động ghi Audit Log khi từ chối."""

    async def _dependency(
        request: Request,
        current_user: Annotated[User, Depends(get_current_user)],
        db: Annotated[AsyncSession, Depends(get_db_session)],
        audit_logger: Annotated[AuditLogger, Depends(get_audit_logger)],
        correlation_id: Annotated[str, Depends(get_correlation_id)],
    ) -> User:
        try:
            RBACEngine.assert_permission(current_user, permission, threat_id=threat_id)
        except RBACDeniedError as exc:
            await audit_logger.log_security_event(
                db,
                category=EventCategory.AUTHORIZATION,
                action="rbac.permission.denied",
                decision=EventDecision.DENY,
                severity=EventSeverity.HIGH,
                threat_id=exc.threat_id,
                risk_score=85,
                message=str(exc),
                correlation_id=correlation_id,
                actor=ActorContext(
                    user_id=str(current_user.id),
                    username=current_user.username,
                    role=current_user.role.name if current_user.role else None,
                    ip_address=get_client_ip(request),
                    user_agent=get_user_agent(request),
                ),
                details={"required_permission": permission.value, "path": request.url.path},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this operation.",
            ) from exc
        return current_user

    return _dependency
