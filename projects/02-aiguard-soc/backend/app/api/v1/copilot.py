"""RAG Investigation Copilot & Evidence-Based Incident Report Endpoints (S01, S02)."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    get_report_generator,
    get_soc_db,
    limiter,
    verify_analyst_access,
)
from app.models.event import StoredSecurityEvent
from app.models.incident import Incident, IncidentEventLink, IncidentReport
from app.rag import EvidenceReportGenerator
from app.schemas.copilot import CopilotAskRequest, CopilotAskResponse, IncidentReportRead

router = APIRouter(prefix="/copilot", tags=["RAG Investigation Copilot"])


async def _load_incident_evidence(
    db: AsyncSession,
    incident_id: UUID,
) -> tuple[Incident, list[StoredSecurityEvent]]:
    """Tải Incident cùng danh sách bằng chứng thực tế từ bảng `security_events`."""
    incident = await db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    ev_stmt = (
        select(StoredSecurityEvent)
        .join(IncidentEventLink, IncidentEventLink.stored_event_id == StoredSecurityEvent.id)
        .where(IncidentEventLink.incident_id == incident_id)
        .order_by(desc(StoredSecurityEvent.event_timestamp))
    )
    events = list((await db.execute(ev_stmt)).scalars().all())
    return incident, events


@router.post("/ask", response_model=CopilotAskResponse)
@limiter.limit("30/minute")
async def ask_investigation_copilot(
    request: Request,
    payload: CopilotAskRequest,
    _analyst: Annotated[str, Depends(verify_analyst_access)],
    db: Annotated[AsyncSession, Depends(get_soc_db)],
    generator: Annotated[EvidenceReportGenerator, Depends(get_report_generator)],
) -> CopilotAskResponse:
    """Hỏi đáp điều tra SOC sử dụng Qdrant Playbooks (đã lọc S01) + bằng chứng sự cố thực tế."""
    incident: Incident | None = None
    evidence_events: list[StoredSecurityEvent] = []

    if payload.incident_id is not None:
        incident, evidence_events = await _load_incident_evidence(db, payload.incident_id)

    return generator.answer_question(
        question=payload.question,
        incident=incident,
        evidence_events=evidence_events,
        threat_id=payload.threat_id,
        top_k=payload.top_k,
    )


@router.post(
    "/incidents/{incident_id}/report",
    response_model=IncidentReportRead,
    status_code=status.HTTP_201_CREATED,
)
async def generate_incident_report(
    incident_id: UUID,
    _analyst: Annotated[str, Depends(verify_analyst_access)],
    db: Annotated[AsyncSession, Depends(get_soc_db)],
    generator: Annotated[EvidenceReportGenerator, Depends(get_report_generator)],
) -> IncidentReportRead:
    """Sinh và lưu báo cáo điều tra dựa trên bằng chứng cho một Incident cụ thể."""
    incident, evidence_events = await _load_incident_evidence(db, incident_id)
    report = await generator.generate_incident_report(
        db,
        incident=incident,
        evidence_events=evidence_events,
    )
    return IncidentReportRead.model_validate(report)


@router.get("/incidents/{incident_id}/reports", response_model=list[IncidentReportRead])
async def list_incident_reports(
    incident_id: UUID,
    _analyst: Annotated[str, Depends(verify_analyst_access)],
    db: Annotated[AsyncSession, Depends(get_soc_db)],
) -> list[IncidentReportRead]:
    """Liệt kê lịch sử báo cáo điều tra đã sinh cho một sự cố."""
    incident = await db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    rows = list(
        (
            await db.execute(
                select(IncidentReport)
                .where(IncidentReport.incident_id == incident_id)
                .order_by(desc(IncidentReport.created_at))
            )
        )
        .scalars()
        .all()
    )
    return [IncidentReportRead.model_validate(r) for r in rows]
