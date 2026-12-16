"""Human-in-the-Loop Approval Workflow Endpoints (T05, T07, A01, A08)."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from security_event import (
    ActorContext,
    EventCategory,
    EventDecision,
    EventSeverity,
    ThreatID,
)
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    get_app_settings,
    get_audit_logger,
    get_client_ip,
    get_correlation_id,
    get_current_user,
    get_db_session,
    get_user_agent,
    require_permission,
)
from app.audit.logger import AuditLogger
from app.core.config import Settings
from app.models.user import User
from app.schemas.approval import (
    ApprovalDecisionRequest,
    ApprovalListResponse,
    ApprovalRead,
)
from app.security.approval_workflow import (
    ApprovalNotFoundError,
    ApprovalSelfReviewError,
    ApprovalVerificationError,
    ApprovalWorkflowService,
)
from app.security.rbac import Permission, RBACEngine

router = APIRouter(prefix="/approvals", tags=["Human-in-the-Loop Approvals"])


@router.get("", response_model=ApprovalListResponse)
async def list_approvals(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ApprovalListResponse:
    """Liệt kê vé phê duyệt: reviewer xem toàn bộ, user thường chỉ xem vé của chính mình (T03)."""
    svc = ApprovalWorkflowService(settings=settings)
    # Tự động chuyển các vé quá TTL sang `expired` trước khi hiển thị
    await svc.expire_stale_approvals(db)

    can_review_all = RBACEngine.has_permission(current_user, Permission.APPROVALS_REVIEW)
    requester_scope = None if can_review_all else current_user.id

    total, rows = await svc.list_approvals(
        db,
        status=status_filter,
        requester_id=requester_scope,
        limit=limit,
        offset=offset,
    )
    return ApprovalListResponse(
        total=total,
        items=[ApprovalRead.model_validate(r) for r in rows],
    )


@router.post("/{approval_id}/decide", response_model=ApprovalRead)
async def decide_approval(
    request: Request,
    approval_id: UUID,
    payload: ApprovalDecisionRequest,
    current_user: Annotated[
        User,
        Depends(
            require_permission(
                Permission.APPROVALS_REVIEW,
                threat_id=ThreatID.T05_PRIVILEGE_ESCALATION,
            )
        ),
    ],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    settings: Annotated[Settings, Depends(get_app_settings)],
    audit_logger: Annotated[AuditLogger, Depends(get_audit_logger)],
    correlation_id: Annotated[str, Depends(get_correlation_id)],
) -> ApprovalRead:
    """Ký duyệt hoặc từ chối vé tác vụ rủi ro cao (cưỡng chế Separation of Duties T05)."""
    svc = ApprovalWorkflowService(settings=settings)
    actor = ActorContext(
        user_id=str(current_user.id),
        username=current_user.username,
        role=current_user.role.name if current_user.role else None,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )

    try:
        ticket = await svc.decide_approval(
            db,
            approval_id=approval_id,
            approver=current_user,
            decision=payload.decision,
            reason=payload.reason,
        )
    except ApprovalNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Approval ticket not found.",
        ) from exc
    except ApprovalSelfReviewError as exc:
        await audit_logger.log_security_event(
            db,
            category=EventCategory.APPROVAL_WORKFLOW,
            action="approval.self_review.blocked",
            decision=EventDecision.DENY,
            severity=EventSeverity.CRITICAL,
            threat_id=ThreatID.T05_PRIVILEGE_ESCALATION,
            risk_score=95,
            message=str(exc),
            correlation_id=correlation_id,
            actor=actor,
            details={"approval_id": str(approval_id)},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except ApprovalVerificationError as exc:
        await audit_logger.log_security_event(
            db,
            category=EventCategory.APPROVAL_WORKFLOW,
            action="approval.decision.rejected",
            decision=EventDecision.DENY,
            severity=EventSeverity.MEDIUM,
            threat_id=ThreatID.T07_HIGH_RISK_ACTION_BYPASS,
            risk_score=65,
            message=str(exc),
            correlation_id=correlation_id,
            actor=actor,
            details={"approval_id": str(approval_id)},
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    await audit_logger.log_security_event(
        db,
        category=EventCategory.APPROVAL_WORKFLOW,
        action=f"approval.{payload.decision}",
        decision=EventDecision.ALLOW if payload.decision == "approved" else EventDecision.DENY,
        severity=EventSeverity.MEDIUM,
        risk_score=20,
        message=f"Approval ticket {approval_id} marked as '{payload.decision}'.",
        correlation_id=correlation_id,
        actor=actor,
        details={
            "approval_id": str(approval_id),
            "tool_name": ticket.tool_name,
            "arguments_hash": ticket.arguments_hash,
            "reason": payload.reason,
        },
    )
    return ApprovalRead.model_validate(ticket)
