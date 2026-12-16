"""Admin Governance Endpoints: Audit Logs, T08 Chain Verification, Policies & Users (A01, A08)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from security_event import (
    ActorContext,
    EventCategory,
    EventDecision,
    EventSeverity,
    SecurityEvent,
    ThreatID,
)
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    get_app_settings,
    get_audit_logger,
    get_client_ip,
    get_correlation_id,
    get_db_session,
    get_soc_exporter,
    get_user_agent,
    require_permission,
)
from app.audit.exporter import SOCEventExporter
from app.audit.logger import AuditLogger
from app.core.config import Settings
from app.core.security import hash_password
from app.models.user import Role, User
from app.schemas.audit import (
    AuditLogListResponse,
    AuditLogRead,
    ChainVerificationResult,
    RolePolicyUpdateRequest,
)
from app.schemas.auth import RoleRead, UserCreate, UserRead
from app.security.rbac import Permission
from app.security.tool_authz import DEFAULT_TOOL_CATALOG

router = APIRouter(prefix="/admin", tags=["Admin Governance & Audit"])

_VALID_PERMISSIONS = frozenset(p.value for p in Permission)
_VALID_TOOLS = frozenset(DEFAULT_TOOL_CATALOG.keys())


@router.get("/audit", response_model=AuditLogListResponse)
async def list_audit_logs(
    _current_user: Annotated[User, Depends(require_permission(Permission.AUDIT_READ))],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    audit_logger: Annotated[AuditLogger, Depends(get_audit_logger)],
    severity: str | None = None,
    threat_id: str | None = None,
    actor_id: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AuditLogListResponse:
    """Truy vấn chỉ-đọc bảng `audit_logs` phục vụ giám sát và kiểm toán."""
    total, rows = await audit_logger.list_logs(
        db,
        limit=limit,
        offset=offset,
        severity=severity,
        threat_id=threat_id,
        actor_id=actor_id,
    )
    return AuditLogListResponse(
        total=total,
        items=[AuditLogRead.model_validate(r) for r in rows],
    )


@router.get("/audit/verify", response_model=ChainVerificationResult)
async def verify_audit_chain(
    request: Request,
    current_user: Annotated[User, Depends(require_permission(Permission.AUDIT_VERIFY))],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    audit_logger: Annotated[AuditLogger, Depends(get_audit_logger)],
    exporter: Annotated[SOCEventExporter, Depends(get_soc_exporter)],
    correlation_id: Annotated[str, Depends(get_correlation_id)],
) -> ChainVerificationResult:
    """Kiểm chứng toàn vẹn 5 lớp chuỗi băm SHA-256; bắn cảnh báo T08 thẳng sang SOC nếu bị sửa."""
    result = await audit_logger.verify_chain(db)

    if not result.is_valid:
        # Out-of-Band Alert (T08): đẩy thẳng sang Project 02 không phụ thuộc DB đang bị nghi sửa
        tamper_alert = SecurityEvent(
            correlation_id=correlation_id,
            environment=settings.app_env,
            category=EventCategory.AUDIT_INTEGRITY,
            action="audit.chain.tampering_detected",
            decision=EventDecision.DENY,
            severity=EventSeverity.CRITICAL,
            threat_id=ThreatID.T08_AUDIT_LOG_TAMPERING,
            risk_score=100,
            message=(
                f"CRITICAL T08: Audit hash-chain verification detected "
                f"{len(result.violations)} integrity violation(s)."
            ),
            actor=ActorContext(
                user_id=str(current_user.id),
                username=current_user.username,
                role=current_user.role.name if current_user.role else None,
                ip_address=get_client_ip(request),
                user_agent=get_user_agent(request),
            ),
            details={
                "checked_records": result.checked_records,
                "violation_count": len(result.violations),
                "first_violation": result.violations[0].model_dump(mode="json")
                if result.violations
                else None,
            },
        )
        await exporter.export_events_direct([tamper_alert])

    return result


@router.get("/roles", response_model=list[RoleRead])
async def list_roles(
    _current_user: Annotated[User, Depends(require_permission(Permission.POLICY_MANAGE))],
    db: Annotated[AsyncSession, Depends(get_db_session)],
) -> list[RoleRead]:
    """Liệt kê tất cả vai trò RBAC và Tool Allowlist hiện hành."""
    rows = list((await db.execute(select(Role).order_by(Role.name.asc()))).scalars().all())
    return [RoleRead.model_validate(r) for r in rows]


@router.put("/roles/{role_name}/policy", response_model=RoleRead)
async def update_role_policy(
    request: Request,
    role_name: str,
    payload: RolePolicyUpdateRequest,
    current_user: Annotated[
        User,
        Depends(
            require_permission(
                Permission.POLICY_MANAGE,
                threat_id=ThreatID.T05_PRIVILEGE_ESCALATION,
            )
        ),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    audit_logger: Annotated[AuditLogger, Depends(get_audit_logger)],
    correlation_id: Annotated[str, Depends(get_correlation_id)],
) -> RoleRead:
    """Cập nhật Tool Allowlist & Permission của một vai trò (kiểm định chặt danh mục hợp lệ)."""
    role = (await db.execute(select(Role).where(Role.name == role_name))).scalar_one_or_none()
    if role is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Role not found.")

    # Chặn đăng ký tool lạ chưa được kiểm duyệt trong DEFAULT_TOOL_CATALOG (T06)
    unknown_tools = sorted(set(payload.allowed_tools) - _VALID_TOOLS)
    if unknown_tools:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown or unapproved tools: {unknown_tools}",
        )

    if payload.permissions is not None:
        unknown_perms = sorted(set(payload.permissions) - _VALID_PERMISSIONS)
        if unknown_perms:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown permissions: {unknown_perms}",
            )
        role.permissions = sorted(set(payload.permissions))

    role.allowed_tools = sorted(set(payload.allowed_tools))
    await db.flush()
    await db.commit()

    await audit_logger.log_security_event(
        db,
        category=EventCategory.AUTHORIZATION,
        action="policy.role.updated",
        decision=EventDecision.ALLOW,
        severity=EventSeverity.MEDIUM,
        risk_score=30,
        message=f"Updated RBAC policy for role '{role.name}'.",
        correlation_id=correlation_id,
        actor=ActorContext(
            user_id=str(current_user.id),
            username=current_user.username,
            role=current_user.role.name if current_user.role else None,
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request),
        ),
        details={
            "target_role": role.name,
            "allowed_tools": role.allowed_tools,
            "permissions": role.permissions,
        },
    )
    return RoleRead.model_validate(role)


@router.post("/users", response_model=UserRead, status_code=status.HTTP_201_CREATED)
async def create_user(
    request: Request,
    payload: UserCreate,
    current_user: Annotated[
        User,
        Depends(
            require_permission(
                Permission.USERS_MANAGE,
                threat_id=ThreatID.T05_PRIVILEGE_ESCALATION,
            )
        ),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    audit_logger: Annotated[AuditLogger, Depends(get_audit_logger)],
    correlation_id: Annotated[str, Depends(get_correlation_id)],
) -> UserRead:
    """Tạo tài khoản mới băm mật khẩu bằng Argon2id và ghi Audit Trail (không log password S08)."""
    role = (
        await db.execute(select(Role).where(Role.name == payload.role_name))
    ).scalar_one_or_none()
    if role is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Role '{payload.role_name}' does not exist.",
        )

    existing = (
        await db.execute(
            select(User).where(
                (User.username == payload.username) | (User.email == payload.email)
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already exists.",
        )

    new_user = User(
        username=payload.username,
        email=payload.email,
        hashed_password=hash_password(payload.password),
        role_id=role.id,
        is_active=True,
    )
    db.add(new_user)
    await db.flush()
    await db.commit()
    await db.refresh(new_user)

    await audit_logger.log_security_event(
        db,
        category=EventCategory.AUTHENTICATION,
        action="admin.user.created",
        decision=EventDecision.ALLOW,
        severity=EventSeverity.MEDIUM,
        risk_score=20,
        message=f"Provisioned user '{new_user.username}' with role '{role.name}'.",
        correlation_id=correlation_id,
        actor=ActorContext(
            user_id=str(current_user.id),
            username=current_user.username,
            role=current_user.role.name if current_user.role else None,
            ip_address=get_client_ip(request),
            user_agent=get_user_agent(request),
        ),
        details={"created_user_id": str(new_user.id), "assigned_role": role.name},
    )
    return UserRead.model_validate(new_user)
