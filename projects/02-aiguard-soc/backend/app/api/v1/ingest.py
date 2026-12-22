"""Security Event Ingestion Endpoints (`POST /api/v1/ingest` & Timeline — Rule #3, A01, T08)."""

from __future__ import annotations

from typing import Annotated, Any
from uuid import UUID

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from security_event import IngestResponse
from sqlalchemy import desc, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    get_correlator,
    get_rule_engine,
    get_soc_db,
    limiter,
    verify_analyst_access,
    verify_ingest_api_key,
)
from app.detection import IncidentCorrelator, RuleEngine
from app.ingestion import enrich_and_verify_event, parse_ingest_payload
from app.models.event import StoredSecurityEvent
from app.schemas.event import StoredEventListResponse, StoredEventRead

logger = structlog.get_logger(__name__)
router = APIRouter(prefix="/ingest", tags=["Security Event Ingestion"])


@router.post("", response_model=IngestResponse, status_code=status.HTTP_202_ACCEPTED)
@limiter.limit("120/minute")
async def ingest_security_events(
    request: Request,
    raw_payload: dict[str, Any],
    _ingest_principal: Annotated[str, Depends(verify_ingest_api_key)],
    db: Annotated[AsyncSession, Depends(get_soc_db)],
    rule_engine: Annotated[RuleEngine, Depends(get_rule_engine)],
    correlator: Annotated[IncidentCorrelator, Depends(get_correlator)],
) -> IngestResponse:
    """Tiếp nhận lô hoặc sự kiện đơn từ Project 01 (`security_event.py`), lưu idempotent & chạy SOC.

    Luồng xử lý chuẩn:
    1. `parse_ingest_payload`: chuẩn hóa & cô lập bản ghi hỏng (poison isolation).
    2. Kiểm tra idempotent theo `event_id` (chống trùng lặp khi Outbox Project 01 retry).
    3. `enrich_and_verify_event`: làm giàu IP/OWASP, kiểm chứng SHA-256 & mỏ neo `SourceAnchor`.
    4. Lưu `StoredSecurityEvent` -> đánh giá `RuleEngine` -> gom nhóm `IncidentCorrelator`.
    """
    parsed = parse_ingest_payload(raw_payload)
    if not parsed.events:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "message": "No valid security events found in payload.",
                "errors": parsed.errors[:10],
            },
        )

    accepted_ids: list[UUID] = []

    for ev in parsed.events:
        # Bước 1: Kiểm tra idempotent nhanh theo `event_id`
        already_stored = (
            await db.execute(
                select(StoredSecurityEvent.id).where(StoredSecurityEvent.event_id == ev.event_id)
            )
        ).scalar_one_or_none()
        if already_stored is not None:
            accepted_ids.append(ev.event_id)
            continue

        # Bước 2: Làm giàu & kiểm chứng tính toàn vẹn mật mã / mỏ neo độc lập (T08)
        enriched = await enrich_and_verify_event(db, ev)

        stored = StoredSecurityEvent(
            event_id=ev.event_id,
            correlation_id=ev.correlation_id,
            source_service=ev.source_service,
            environment=ev.environment,
            category=ev.category.value,
            action=ev.action,
            decision=ev.decision.value,
            severity=enriched.effective_severity,
            threat_id=enriched.effective_threat_id,
            risk_score=ev.risk_score,
            enriched_risk_score=enriched.enriched_risk_score,
            message=ev.message,
            actor_id=ev.actor.user_id,
            actor_username=ev.actor.username,
            actor_role=ev.actor.role,
            session_id=ev.actor.session_id,
            ip_address=ev.actor.ip_address,
            tool_name=ev.tool.tool_name if ev.tool is not None else None,
            audit_sequence_no=ev.audit_sequence_no,
            audit_prev_hash=ev.audit_prev_hash,
            audit_current_hash=ev.audit_current_hash,
            chain_verified=enriched.chain_verified,
            enrichment_json=enriched.enrichment_metadata,
            raw_event_json=ev.model_dump(mode="json"),
            event_timestamp=ev.timestamp,
        )

        # Dùng savepoint riêng cho từng sự kiện để xử lý an toàn trường hợp 2 request đồng thời
        # gửi trùng `event_id` cùng mili-giây (Concurrency Idempotency).
        try:
            async with db.begin_nested():
                db.add(stored)
                await db.flush()
        except IntegrityError:
            accepted_ids.append(ev.event_id)
            continue

        # Bước 3: Đánh giá luật & tương quan thành Incident (Fail-Safe cô lập từng sự kiện)
        try:
            matches = await rule_engine.evaluate_event(db, stored)
            if matches:
                await correlator.correlate(db, stored, matches)
        except Exception as exc:  # pragma: no cover - phòng vệ cô lập lỗi detection
            logger.error(
                "soc_detection_pipeline_error",
                event_id=str(ev.event_id),
                error_type=type(exc).__name__,
            )

        accepted_ids.append(ev.event_id)

    await db.commit()
    return IngestResponse(
        accepted=len(accepted_ids),
        rejected=parsed.rejected_count,
        event_ids=accepted_ids,
    )


@router.get("/events", response_model=StoredEventListResponse)
async def list_ingested_events(
    _analyst: Annotated[str, Depends(verify_analyst_access)],
    db: Annotated[AsyncSession, Depends(get_soc_db)],
    severity: str | None = None,
    threat_id: str | None = None,
    source_service: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> StoredEventListResponse:
    """Truy vấn dòng thời gian sự kiện bảo mật đã tiếp nhận cho Cyber Security Dashboard."""
    base_stmt = select(StoredSecurityEvent)
    count_stmt = select(func.count(StoredSecurityEvent.id))

    if severity:
        base_stmt = base_stmt.where(StoredSecurityEvent.severity == severity)
        count_stmt = count_stmt.where(StoredSecurityEvent.severity == severity)
    if threat_id:
        base_stmt = base_stmt.where(StoredSecurityEvent.threat_id == threat_id)
        count_stmt = count_stmt.where(StoredSecurityEvent.threat_id == threat_id)
    if source_service:
        base_stmt = base_stmt.where(StoredSecurityEvent.source_service == source_service)
        count_stmt = count_stmt.where(StoredSecurityEvent.source_service == source_service)

    total = int((await db.execute(count_stmt)).scalar_one())
    rows = list(
        (
            await db.execute(
                base_stmt.order_by(desc(StoredSecurityEvent.received_at))
                .offset(offset)
                .limit(limit)
            )
        )
        .scalars()
        .all()
    )
    return StoredEventListResponse(
        total=total,
        items=[StoredEventRead.model_validate(r) for r in rows],
    )
