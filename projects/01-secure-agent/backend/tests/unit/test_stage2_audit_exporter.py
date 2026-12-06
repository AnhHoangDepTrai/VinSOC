"""Unit & Resilience Tests for Stage 2 Cross-Project SOC Event Exporter."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from security_event import (
    ActorContext,
    EventCategory,
    EventDecision,
    EventSeverity,
    IngestEventBatch,
    ThreatID,
)
from sqlalchemy import select

from app.audit import AuditLogger, SOCEventExporter
from app.core.config import Settings
from app.core.database import (
    create_engine_from_settings,
    create_session_factory,
    init_db,
)
from app.models.audit import AuditExportOutbox, AuditLog, OutboxStatus


async def _setup_db(tmp_path, db_name: str, *, max_retries: int = 3):
    db_file = tmp_path / db_name
    cfg = Settings(
        app_env="test",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        soc_ingest_url="http://soc-internal.local/api/v1/ingest",
        soc_api_key="test-soc-ingest-key",
        soc_export_timeout_seconds=1.0,
        soc_export_max_retries=max_retries,
    )
    engine = create_engine_from_settings(cfg)
    await init_db(engine)
    session_factory = create_session_factory(engine)
    return cfg, engine, session_factory


@pytest.mark.asyncio
async def test_exporter_delivers_valid_batch_in_fifo_order(tmp_path) -> None:
    """Exporter gửi đúng schema IngestEventBatch kèm X-API-Key và đánh dấu DELIVERED."""
    cfg, engine, session_factory = await _setup_db(tmp_path, "exporter_ok.db")
    captured_requests: list[httpx.Request] = []

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        return httpx.Response(202, json={"accepted": 3, "rejected": 0})

    exporter = SOCEventExporter(
        session_factory=session_factory,
        settings=cfg,
        transport=httpx.MockTransport(_mock_handler),
    )
    audit_logger = AuditLogger(settings=cfg, exporter=exporter)

    try:
        async with session_factory() as session:
            for idx in range(1, 4):
                await audit_logger.log_security_event(
                    session,
                    category=EventCategory.TOOL_EXECUTION,
                    action=f"tool.file_reader.{idx}",
                    decision=EventDecision.ALLOW,
                    severity=EventSeverity.LOW,
                    message=f"Read document #{idx}",
                    actor=ActorContext(user_id="u-1", username="alice", role="analyst"),
                )

        result = await exporter.flush_pending_batch()
        assert result.attempted == 3
        assert result.delivered == 3
        assert result.failed == 0
        assert result.http_status == 202

        # Kiểm chứng HTTP request gửi sang Project 02 chuẩn xác từng header và body schema
        assert len(captured_requests) == 1
        req = captured_requests[0]
        assert str(req.url) == cfg.soc_ingest_url
        assert req.headers["X-API-Key"] == cfg.soc_api_key
        assert req.headers["X-Source-Service"] == "agentshield"

        batch = IngestEventBatch.model_validate(json.loads(req.content.decode("utf-8")))
        assert [ev.audit_sequence_no for ev in batch.events] == [1, 2, 3]
        assert all(ev.audit_prev_hash and ev.audit_current_hash for ev in batch.events)

        # Kiểm chứng tất cả bản ghi Outbox chuyển sang DELIVERED mà không đụng bảng audit_logs
        async with session_factory() as session:
            rows = list((await session.execute(select(AuditExportOutbox))).scalars().all())
            assert all(r.status == OutboxStatus.DELIVERED.value for r in rows)
            assert all(r.delivered_at is not None for r in rows)
            assert (await audit_logger.verify_chain(session)).is_valid is True
    finally:
        await exporter.aclose()
        await engine.dispose()


@pytest.mark.asyncio
async def test_exporter_timeout_never_breaks_local_audit_and_schedules_backoff(tmp_path) -> None:
    """Khi SOC timeout/sập, Audit Log cục bộ vẫn nguyên vẹn và Outbox hẹn retry backoff."""
    cfg, engine, session_factory = await _setup_db(tmp_path, "exporter_timeout.db", max_retries=3)

    def _timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("SOC server unreachable", request=request)

    exporter = SOCEventExporter(
        session_factory=session_factory,
        settings=cfg,
        transport=httpx.MockTransport(_timeout_handler),
    )
    audit_logger = AuditLogger(settings=cfg, exporter=exporter)

    try:
        async with session_factory() as session:
            await audit_logger.log_security_event(
                session,
                category=EventCategory.PROMPT_SECURITY,
                action="prompt.injection.blocked",
                decision=EventDecision.DENY,
                severity=EventSeverity.CRITICAL,
                threat_id=ThreatID.T01_DIRECT_PROMPT_INJECTION,
                risk_score=98,
                message="Direct prompt injection blocked",
            )

        before = datetime.now(UTC)
        res = await exporter.flush_pending_batch()
        assert res.attempted == 1
        assert res.delivered == 0
        assert res.failed == 1
        assert res.error is not None and "ConnectTimeout" in res.error

        async with session_factory() as session:
            # Audit Log cục bộ vẫn được lưu hoàn chỉnh và vượt qua verify_chain
            audit_rows = list((await session.execute(select(AuditLog))).scalars().all())
            assert len(audit_rows) == 1
            assert (await audit_logger.verify_chain(session)).is_valid is True

            # Outbox lưu trạng thái FAILED và dời lịch retry về tương lai
            outbox = (await session.execute(select(AuditExportOutbox))).scalar_one()
            assert outbox.status == OutboxStatus.FAILED.value
            assert outbox.attempts == 1
            next_retry = (
                outbox.next_retry_at.replace(tzinfo=UTC)
                if outbox.next_retry_at.tzinfo is None
                else outbox.next_retry_at
            )
            assert next_retry > before
    finally:
        await exporter.aclose()
        await engine.dispose()


@pytest.mark.asyncio
async def test_exporter_isolates_poison_pill_and_handles_dead_letter_and_circuit_breaker(
    tmp_path,
) -> None:
    """Kiểm chứng cô lập poison-pill, chống redirect, 422 dead-letter và ngắt Circuit Breaker."""
    cfg, engine, session_factory = await _setup_db(
        tmp_path, "exporter_resilience.db", max_retries=2
    )
    mode = {"status": 200}

    def _dynamic_handler(request: httpx.Request) -> httpx.Response:
        if mode["status"] == 302:
            return httpx.Response(302, headers={"Location": "http://evil.attacker.local/steal"})
        if mode["status"] == 422:
            return httpx.Response(422, json={"detail": "Schema rejected"})
        if mode["status"] == 503:
            return httpx.Response(503, text="SOC Maintenance")
        return httpx.Response(200, json={"accepted": 1})

    exporter = SOCEventExporter(
        session_factory=session_factory,
        settings=cfg,
        transport=httpx.MockTransport(_dynamic_handler),
        circuit_failure_threshold=2,
        circuit_cooldown_seconds=60.0,
    )
    audit_logger = AuditLogger(settings=cfg, exporter=exporter)

    try:
        # 1) Cô lập Poison Pill: 1 bản ghi lỗi schema + 1 bản ghi hợp lệ trong cùng lô
        async with session_factory() as session:
            row1, _ = await audit_logger.log_security_event(
                session,
                category=EventCategory.SYSTEM,
                action="sys.event.1",
                decision=EventDecision.ALLOW,
                severity=EventSeverity.INFO,
                message="Poison candidate",
            )
            await audit_logger.log_security_event(
                session,
                category=EventCategory.SYSTEM,
                action="sys.event.2",
                decision=EventDecision.ALLOW,
                severity=EventSeverity.INFO,
                message="Valid sibling event",
            )
            # Cố tình làm hỏng JSON của bản ghi Outbox #1
            outbox1 = (
                await session.execute(
                    select(AuditExportOutbox).where(AuditExportOutbox.audit_log_id == row1.id)
                )
            ).scalar_one()
            outbox1.event_payload_json = {"corrupted": "missing_required_fields"}
            await session.commit()

        res1 = await exporter.flush_pending_batch()
        assert res1.dead_lettered == 1
        assert res1.delivered == 1

        # 2) HTTP 422 -> DEAD_LETTER ngay lập tức, KHÔNG kích hoạt Circuit Breaker
        mode["status"] = 422
        async with session_factory() as session:
            await audit_logger.log_security_event(
                session,
                category=EventCategory.SYSTEM,
                action="sys.event.422",
                decision=EventDecision.ALLOW,
                severity=EventSeverity.INFO,
                message="Trigger 422",
            )
        res_422 = await exporter.flush_pending_batch()
        assert res_422.dead_lettered == 1
        assert exporter.is_circuit_open is False

        # 3) HTTP 302 Redirect -> KHÔNG follow redirect (bảo vệ X-API-Key) + HTTP 503 -> Mở Circuit
        mode["status"] = 302
        async with session_factory() as session:
            row_retry, _ = await audit_logger.log_security_event(
                session,
                category=EventCategory.SYSTEM,
                action="sys.event.retry",
                decision=EventDecision.ALLOW,
                severity=EventSeverity.INFO,
                message="Trigger redirect then 503",
            )
        res_302 = await exporter.flush_pending_batch()
        assert res_302.failed == 1
        assert res_302.http_status == 302

        # Ép đến giờ retry và chuyển sang 503 (lần lỗi thứ 2 -> chạm max_retries=2 & mở Circuit)
        mode["status"] = 503
        async with session_factory() as session:
            outbox_retry = (
                await session.execute(
                    select(AuditExportOutbox).where(AuditExportOutbox.audit_log_id == row_retry.id)
                )
            ).scalar_one()
            outbox_retry.next_retry_at = datetime.now(UTC) - timedelta(seconds=1)
            await session.commit()

        res_503 = await exporter.flush_pending_batch()
        assert res_503.dead_lettered == 1
        assert exporter.is_circuit_open is True

        # Khi Circuit Breaker đang mở, lần gọi kế tiếp bỏ qua ngay lập tức không mở socket mới
        res_skipped = await exporter.flush_pending_batch()
        assert res_skipped.skipped_circuit_open is True
    finally:
        await exporter.aclose()
        await engine.dispose()
