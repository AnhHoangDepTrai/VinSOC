"""Incident Management & SOC Overview Metrics Endpoints (A01)."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_soc_db, verify_analyst_access
from app.models.event import SourceAnchor, StoredSecurityEvent
from app.models.incident import Incident, IncidentEventLink, IncidentStatus
from app.schemas.event import SourceAnchorRead, StoredEventRead
from app.schemas.incident import (
    IncidentDetailResponse,
    IncidentListResponse,
    IncidentRead,
    IncidentUpdateRequest,
    SOCOverviewStats,
)

router = APIRouter(prefix="/incidents", tags=["Incidents & SOC Overview"])


@router.get("/stats", response_model=SOCOverviewStats)
async def get_soc_overview_stats(
    _analyst: Annotated[str, Depends(verify_analyst_access)],
    db: Annotated[AsyncSession, Depends(get_soc_db)],
) -> SOCOverviewStats:
    """Tổng hợp số liệu thời gian thực cho OverviewDashboard (KPI, phân bố T01–T08, mỏ neo T08)."""
    total_events = int((await db.execute(select(func.count(StoredSecurityEvent.id)))).scalar_one())
    total_incidents = int((await db.execute(select(func.count(Incident.id)))).scalar_one())
    open_incidents = int(
        (
            await db.execute(
                select(func.count(Incident.id)).where(
                    Incident.status.in_(
                        [IncidentStatus.OPEN.value, IncidentStatus.INVESTIGATING.value]
                    )
                )
            )
        ).scalar_one()
    )
    critical_incidents = int(
        (
            await db.execute(
                select(func.count(Incident.id)).where(Incident.severity == "critical")
            )
        ).scalar_one()
    )
    tampered_events = int(
        (
            await db.execute(
                select(func.count(StoredSecurityEvent.id)).where(
                    (StoredSecurityEvent.chain_verified.is_(False))
                    | (StoredSecurityEvent.threat_id == "T08")
                )
            )
        ).scalar_one()
    )

    threat_rows = (
        await db.execute(
            select(StoredSecurityEvent.threat_id, func.count(StoredSecurityEvent.id))
            .where(StoredSecurityEvent.threat_id.is_not(None))
            .group_by(StoredSecurityEvent.threat_id)
        )
    ).all()
    events_by_threat = {str(t): int(c) for t, c in threat_rows if t}

    sev_rows = (
        await db.execute(
            select(StoredSecurityEvent.severity, func.count(StoredSecurityEvent.id)).group_by(
                StoredSecurityEvent.severity
            )
        )
    ).all()
    events_by_severity = {str(s): int(c) for s, c in sev_rows}

    anchors = list((await db.execute(select(SourceAnchor))).scalars().all())
    return SOCOverviewStats(
        total_events=total_events,
        total_incidents=total_incidents,
        open_incidents=open_incidents,
        critical_incidents=critical_incidents,
        tampered_events_detected=tampered_events,
        events_by_threat=events_by_threat,
        events_by_severity=events_by_severity,
        source_anchors=[SourceAnchorRead.model_validate(a) for a in anchors],
    )


@router.get("", response_model=IncidentListResponse)
async def list_incidents(
    _analyst: Annotated[str, Depends(verify_analyst_access)],
    db: Annotated[AsyncSession, Depends(get_soc_db)],
    status_filter: Annotated[str | None, Query(alias="status")] = None,
    severity: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> IncidentListResponse:
    """Liệt kê danh sách Incident sắp xếp theo thời điểm xuất hiện gần nhất."""
    base_stmt = select(Incident)
    count_stmt = select(func.count(Incident.id))

    if status_filter:
        base_stmt = base_stmt.where(Incident.status == status_filter)
        count_stmt = count_stmt.where(Incident.status == status_filter)
    if severity:
        base_stmt = base_stmt.where(Incident.severity == severity)
        count_stmt = count_stmt.where(Incident.severity == severity)

    total = int((await db.execute(count_stmt)).scalar_one())
    rows = list(
        (
            await db.execute(
                base_stmt.order_by(desc(Incident.last_seen_at)).offset(offset).limit(limit)
            )
        )
        .scalars()
        .all()
    )
    return IncidentListResponse(total=total, items=[IncidentRead.model_validate(r) for r in rows])


@router.get("/{incident_id}", response_model=IncidentDetailResponse)
async def get_incident_detail(
    incident_id: UUID,
    _analyst: Annotated[str, Depends(verify_analyst_access)],
    db: Annotated[AsyncSession, Depends(get_soc_db)],
) -> IncidentDetailResponse:
    """Xem chi tiết một sự cố kèm toàn bộ sự kiện bằng chứng đã liên kết."""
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
    return IncidentDetailResponse(
        incident=IncidentRead.model_validate(incident),
        evidence_events=[StoredEventRead.model_validate(e) for e in events],
    )


@router.patch("/{incident_id}", response_model=IncidentRead)
async def update_incident(
    incident_id: UUID,
    payload: IncidentUpdateRequest,
    _analyst: Annotated[str, Depends(verify_analyst_access)],
    db: Annotated[AsyncSession, Depends(get_soc_db)],
) -> IncidentRead:
    """Cập nhật trạng thái điều tra, người phụ trách hoặc ghi chú pháp chứng của sự cố."""
    incident = await db.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    if payload.status is not None:
        incident.status = payload.status
    if payload.assignee is not None:
        incident.assignee = payload.assignee.strip() or None
    if payload.analyst_notes is not None:
        incident.analyst_notes = payload.analyst_notes.strip()

    await db.flush()
    await db.commit()
    await db.refresh(incident)
    return IncidentRead.model_validate(incident)
