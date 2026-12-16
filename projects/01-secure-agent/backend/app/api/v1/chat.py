"""Secured AI Agent Chat Gateway Endpoints (A01, T01-T07)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from security_event import (
    ActorContext,
    EventCategory,
    EventDecision,
    EventSeverity,
    ThreatID,
)
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.core import SecureAgentOrchestrator
from app.api.deps import (
    get_audit_logger,
    get_client_ip,
    get_correlation_id,
    get_db_session,
    get_orchestrator,
    get_user_agent,
    limiter,
    require_permission,
)
from app.audit.logger import AuditLogger
from app.models.user import ChatSession, User
from app.schemas.chat import ChatRequest, ChatResponse
from app.security.rbac import Permission

router = APIRouter(prefix="/chat", tags=["Agent Chat Gateway"])


@router.post("", response_model=ChatResponse)
@limiter.limit("30/minute")
async def chat_with_agent(
    request: Request,
    payload: ChatRequest,
    current_user: Annotated[User, Depends(require_permission(Permission.CHAT_USE))],
    db: Annotated[AsyncSession, Depends(get_db_session)],
    audit_logger: Annotated[AuditLogger, Depends(get_audit_logger)],
    orchestrator: Annotated[SecureAgentOrchestrator, Depends(get_orchestrator)],
    correlation_id: Annotated[str, Depends(get_correlation_id)],
) -> ChatResponse:
    """Tiếp nhận tin nhắn chat, cưỡng chế sở hữu phiên (chống IDOR) và chuyển sang Orchestrator."""
    chat_session: ChatSession
    if payload.session_id is not None:
        found = await db.get(ChatSession, payload.session_id)
        if found is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Chat session not found.",
            )
        # Chống IDOR / Cross-User Session Hijacking (T03): cấm dùng phiên thuộc user khác
        if found.user_id != current_user.id:
            await audit_logger.log_security_event(
                db,
                category=EventCategory.AUTHORIZATION,
                action="chat.session.idor_denied",
                decision=EventDecision.DENY,
                severity=EventSeverity.HIGH,
                threat_id=ThreatID.T03_BROKEN_ACCESS_CONTROL,
                risk_score=90,
                message="Blocked attempt to access another user's chat session (IDOR).",
                correlation_id=correlation_id,
                actor=ActorContext(
                    user_id=str(current_user.id),
                    username=current_user.username,
                    role=current_user.role.name if current_user.role else None,
                    ip_address=get_client_ip(request),
                    user_agent=get_user_agent(request),
                ),
                details={"target_session_id": str(payload.session_id)},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access to this chat session is forbidden.",
            )
        found.last_activity_at = datetime.now(UTC)
        chat_session = found
    else:
        chat_session = ChatSession(
            user_id=current_user.id,
            title=payload.message.strip()[:80] or "New Security Session",
        )
        db.add(chat_session)
        await db.flush()
        await db.commit()

    return await orchestrator.run_chat_turn(
        db_session=db,
        audit_logger=audit_logger,
        user=current_user,
        chat_session=chat_session,
        message=payload.message,
        correlation_id=correlation_id,
        approval_id=payload.approval_id,
        ip_address=get_client_ip(request),
        user_agent=get_user_agent(request),
    )


@router.get("/sessions")
async def list_my_sessions(
    current_user: Annotated[User, Depends(require_permission(Permission.CHAT_USE))],
    db: Annotated[AsyncSession, Depends(get_db_session)],
) -> list[dict[str, object]]:
    """Liệt kê danh sách phiên chat thuộc quyền sở hữu của người dùng hiện tại (T03)."""
    stmt = (
        select(ChatSession)
        .where(ChatSession.user_id == current_user.id)
        .order_by(desc(ChatSession.last_activity_at))
        .limit(50)
    )
    rows = list((await db.execute(stmt)).scalars().all())
    return [
        {
            "id": str(row.id),
            "title": row.title,
            "is_locked": row.is_locked,
            "created_at": row.created_at.isoformat(),
            "last_activity_at": row.last_activity_at.isoformat(),
        }
        for row in rows
    ]
