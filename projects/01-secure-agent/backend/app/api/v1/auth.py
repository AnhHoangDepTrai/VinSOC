"""Authentication Gateway Endpoints: Login (Argon2id/JWT), Profile & Token Revocation."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from security_event import (
    ActorContext,
    EventCategory,
    EventDecision,
    EventSeverity,
    ThreatID,
)
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    TokenRevocationStore,
    get_app_settings,
    get_audit_logger,
    get_client_ip,
    get_correlation_id,
    get_current_user,
    get_db_session,
    get_revocation_store,
    get_user_agent,
    limiter,
)
from app.audit.logger import AuditLogger
from app.core.config import Settings
from app.core.security import create_access_token, hash_password, verify_password
from app.models.user import User
from app.schemas.auth import LoginRequest, TokenResponse, UserRead

router = APIRouter(prefix="/auth", tags=["Authentication"])

# Dummy hash Argon2id tính 1 lần lúc khởi động để cân bằng thời gian phản hồi khi user không tồn tại
# (chống timing attack dò tìm username hợp lệ).
_DUMMY_ARGON2_HASH = hash_password("dummy-timing-equalizer-value")


@router.post("/login", response_model=TokenResponse)
@limiter.limit("10/minute")
async def login(
    request: Request,
    payload: LoginRequest,
    db: Annotated[AsyncSession, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    audit_logger: Annotated[AuditLogger, Depends(get_audit_logger)],
    correlation_id: Annotated[str, Depends(get_correlation_id)],
) -> TokenResponse:
    """Xác thực mật khẩu Argon2id và cấp JWT access token (S08: tuyệt đối không log mật khẩu)."""
    stmt = select(User).where(User.username == payload.username)
    user = (await db.execute(stmt)).scalar_one_or_none()

    # Luôn chạy verify_password kể cả khi user không tồn tại để tránh lộ thông tin qua timing
    password_ok = (
        verify_password(payload.password, user.hashed_password)
        if user is not None
        else verify_password(payload.password, _DUMMY_ARGON2_HASH) and False
    )

    if user is None or not password_ok or not user.is_active:
        await audit_logger.log_security_event(
            db,
            category=EventCategory.AUTHENTICATION,
            action="auth.login.failed",
            decision=EventDecision.DENY,
            severity=EventSeverity.MEDIUM,
            threat_id=ThreatID.T03_BROKEN_ACCESS_CONTROL,
            risk_score=60,
            message="Failed login attempt (invalid credentials or inactive account).",
            correlation_id=correlation_id,
            actor=ActorContext(
                username=payload.username,
                ip_address=get_client_ip(request),
                user_agent=get_user_agent(request),
            ),
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    role_name = user.role.name if user.role is not None else "unassigned"
    token = create_access_token(
        user_id=str(user.id),
        username=user.username,
        role=role_name,
        settings=settings,
    )

    await audit_logger.log_security_event(
        db,
        category=EventCategory.AUTHENTICATION,
        action="auth.login.succeeded",
        decision=EventDecision.ALLOW,
        severity=EventSeverity.INFO,
        risk_score=0,
        message="User authenticated and issued JWT access token.",
        correlation_id=correlation_id,
        actor=ActorContext(
            user_id=str(user.id),
            username=user.username,
            role=role_name,
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request),
        ),
    )

    return TokenResponse(
        access_token=token,
        expires_in_seconds=settings.access_token_expire_minutes * 60,
        user=UserRead.model_validate(user),
    )


@router.get("/me", response_model=UserRead)
async def get_profile(
    current_user: Annotated[User, Depends(get_current_user)],
) -> UserRead:
    """Trả về thông tin định danh và quyền hạn của tài khoản đang đăng nhập."""
    return UserRead.model_validate(current_user)


@router.post("/logout", status_code=status.HTTP_200_OK)
async def logout(
    request: Request,
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    audit_logger: Annotated[AuditLogger, Depends(get_audit_logger)],
    revocation_store: Annotated[TokenRevocationStore, Depends(get_revocation_store)],
    correlation_id: Annotated[str, Depends(get_correlation_id)],
) -> dict[str, str]:
    """Thu hồi ngay lập tức JWT `jti` hiện tại và ghi nhận vào Audit Trail (A08)."""
    claims = getattr(request.state, "token_claims", None)
    if claims is not None:
        revocation_store.revoke(claims.jti, claims.exp)

    await audit_logger.log_security_event(
        db,
        category=EventCategory.AUTHENTICATION,
        action="auth.logout.revoked",
        decision=EventDecision.ALLOW,
        severity=EventSeverity.INFO,
        risk_score=0,
        message="User logged out and JWT token revoked.",
        correlation_id=correlation_id,
        actor=ActorContext(
            user_id=str(current_user.id),
            username=current_user.username,
            role=current_user.role.name if current_user.role else None,
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request),
        ),
    )
    return {"status": "logged_out"}
