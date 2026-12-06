"""Red-Team Security Tests for Threat T08: Audit Log Tampering & Race Conditions.

Mô phỏng các kịch bản tấn công thực tế vào chuỗi Audit Log:
1. Tấn công đồng thời (Concurrency burst) nhằm tạo forked hash chain.
2. Log Injection (CRLF) & cố tình nhồi credential/secret vào trường details.
3. Kẻ tấn công chiếm quyền DBA, gỡ trigger DB và sửa `canonical_payload`.
4. Kẻ tấn công chiếm quyền DBA, thực hiện Shadow-Column Tampering (sửa cột UI giữ nguyên hash).
5. Kẻ tấn công chiếm quyền DBA, xóa dòng log ở giữa để xóa dấu vết xâm nhập.
6. Kẻ tấn công sửa `prev_hash` tại bản ghi Genesis (`sequence_no = 1`).
"""

from __future__ import annotations

import asyncio

import pytest
from security_event import (
    ActorContext,
    EventCategory,
    EventDecision,
    EventSeverity,
    ThreatID,
)
from sqlalchemy import select, text

from app.audit import AuditLogger
from app.core.config import Settings
from app.core.database import (
    create_engine_from_settings,
    create_session_factory,
    init_db,
)
from app.models.audit import AuditExportOutbox, AuditLog


async def _setup_test_db(tmp_path, db_name: str):
    """Khởi tạo DB SQLite tách biệt có đầy đủ bảng và DB-level immutability triggers."""
    db_file = tmp_path / db_name
    cfg = Settings(
        app_env="test",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
    )
    engine = create_engine_from_settings(cfg)
    await init_db(engine)
    session_factory = create_session_factory(engine)
    return cfg, engine, session_factory


@pytest.mark.asyncio
async def test_t08_concurrent_writes_maintain_unbroken_chain_and_redact_secrets(tmp_path) -> None:
    """Chứng minh 15 ghi đồng thời không bị race condition, chuỗi liên tục và tự che secret."""
    cfg, engine, session_factory = await _setup_test_db(tmp_path, "t08_concurrency.db")
    audit_logger = AuditLogger(settings=cfg)

    try:
        async def _write_one(idx: int) -> int:
            async with session_factory() as session:
                row, _ = await audit_logger.log_security_event(
                    session,
                    category=EventCategory.PROMPT_SECURITY,
                    action=f"prompt.scan.{idx}",
                    decision=EventDecision.DENY,
                    severity=EventSeverity.HIGH,
                    threat_id=ThreatID.T01_DIRECT_PROMPT_INJECTION,
                    risk_score=90,
                    message=f"Blocked attack #{idx}\r\nFORGED_LOG_LINE",
                    actor=ActorContext(user_id=f"u-{idx}", username=f"user{idx}", role="user"),
                    details={
                        "api_key": "sk-live-super-secret-value",
                        "nested": {"authorization": "Bearer eyJ.secret.token"},
                        "safe_note": "ok\nline2",
                    },
                )
                return row.sequence_no

        seq_numbers = await asyncio.gather(*(_write_one(i) for i in range(15)))
        assert sorted(seq_numbers) == list(range(1, 16))

        async with session_factory() as session:
            # Kiểm chứng chuỗi băm toàn vẹn 100%
            verification = await audit_logger.verify_chain(session)
            assert verification.is_valid is True
            assert verification.checked_records == 15
            assert verification.first_sequence_no == 1
            assert verification.last_sequence_no == 15
            assert verification.violations == []

            # Kiểm chứng phòng vệ chống rò rỉ secret & CRLF log forging
            first_row = (
                await session.execute(select(AuditLog).where(AuditLog.sequence_no == 1))
            ).scalar_one()
            assert "\r" not in first_row.message
            assert "\n" not in first_row.message
            assert first_row.details_json["api_key"] == "[REDACTED_BY_AUDIT_GUARD]"
            assert first_row.details_json["nested"]["authorization"] == "[REDACTED_BY_AUDIT_GUARD]"
            assert "\n" not in first_row.details_json["safe_note"]

            # Kiểm chứng Transactional Outbox đã tạo đủ 15 hàng đợi gửi sang SOC
            outbox_rows = list((await session.execute(select(AuditExportOutbox))).scalars().all())
            assert len(outbox_rows) == 15
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_t08_detects_payload_modification_after_dba_drops_trigger(tmp_path) -> None:
    """Mô phỏng kẻ tấn công có quyền DBA gỡ trigger rồi sửa `canonical_payload` ở bản ghi giữa."""
    cfg, engine, session_factory = await _setup_test_db(tmp_path, "t08_payload_tamper.db")
    audit_logger = AuditLogger(settings=cfg)

    try:
        async with session_factory() as session:
            for i in range(1, 5):
                await audit_logger.log_security_event(
                    session,
                    category=EventCategory.TOOL_EXECUTION,
                    action=f"tool.exec.{i}",
                    decision=EventDecision.ALLOW,
                    severity=EventSeverity.INFO,
                    message=f"Legitimate event {i}",
                )

            assert (await audit_logger.verify_chain(session)).is_valid is True

            # Kẻ tấn công có quyền DBA gỡ trigger bảo vệ và sửa nội dung canonical_payload
            await session.execute(text("DROP TRIGGER trg_audit_logs_no_update"))
            await session.execute(
                text(
                    "UPDATE audit_logs SET canonical_payload = :payload "
                    "WHERE sequence_no = 3"
                ),
                {"payload": '{"forged":true}'},
            )
            await session.commit()

            verification = await audit_logger.verify_chain(session)
            assert verification.is_valid is False
            reasons = [v.reason for v in verification.violations if v.sequence_no == 3]
            assert any("current_hash mismatch" in r for r in reasons)
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_t08_detects_shadow_column_tampering_without_hash_change(tmp_path) -> None:
    """Mô phỏng tấn công tinh vi: sửa cột `decision`/`severity` nhưng giữ nguyên payload & hash."""
    cfg, engine, session_factory = await _setup_test_db(tmp_path, "t08_shadow_tamper.db")
    audit_logger = AuditLogger(settings=cfg)

    try:
        async with session_factory() as session:
            await audit_logger.log_security_event(
                session,
                category=EventCategory.AUTHORIZATION,
                action="rbac.admin.denied",
                decision=EventDecision.DENY,
                severity=EventSeverity.CRITICAL,
                threat_id=ThreatID.T05_PRIVILEGE_ESCALATION,
                risk_score=95,
                message="Privilege escalation blocked",
            )

            # Kẻ tấn công gỡ trigger và chỉ sửa các cột index hiển thị trên Dashboard
            await session.execute(text("DROP TRIGGER trg_audit_logs_no_update"))
            await session.execute(
                text(
                    "UPDATE audit_logs SET decision = 'allow', severity = 'info' "
                    "WHERE sequence_no = 1"
                )
            )
            await session.commit()

            verification = await audit_logger.verify_chain(session)
            assert verification.is_valid is False
            reasons = [v.reason for v in verification.violations]
            assert any("column 'decision'" in r for r in reasons)
            assert any("column 'severity'" in r for r in reasons)
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_t08_detects_middle_row_deletion_and_genesis_tampering(tmp_path) -> None:
    """Mô phỏng kẻ tấn công xóa bản ghi số 2 ở giữa và sửa `prev_hash` tại Genesis."""
    cfg, engine, session_factory = await _setup_test_db(tmp_path, "t08_delete_and_genesis.db")
    audit_logger = AuditLogger(settings=cfg)

    try:
        async with session_factory() as session:
            for i in range(1, 4):
                await audit_logger.log_security_event(
                    session,
                    category=EventCategory.PROMPT_SECURITY,
                    action=f"scan.{i}",
                    decision=EventDecision.ALLOW,
                    severity=EventSeverity.INFO,
                    message=f"Record {i}",
                    enqueue_for_soc=False,
                )

            # Gỡ trigger và xóa dòng #2 + sửa Genesis prev_hash ở dòng #1
            await session.execute(text("DROP TRIGGER trg_audit_logs_no_delete"))
            await session.execute(text("DROP TRIGGER trg_audit_logs_no_update"))
            await session.execute(text("DELETE FROM audit_logs WHERE sequence_no = 2"))
            await session.execute(
                text("UPDATE audit_logs SET prev_hash = :forged_hash WHERE sequence_no = 1"),
                {"forged_hash": "f" * 64},
            )
            await session.commit()

            verification = await audit_logger.verify_chain(session)
            assert verification.is_valid is False
            # Dòng #1 bị phát hiện sai Genesis prev_hash & current_hash
            seq1_reasons = [v.reason for v in verification.violations if v.sequence_no == 1]
            assert any("prev_hash mismatch" in r for r in seq1_reasons)
            # Dòng #3 bị phát hiện lỗ hổng sequence_no (nhảy từ 1 lên 3) và đứt liên kết prev_hash
            seq3_reasons = [v.reason for v in verification.violations if v.sequence_no == 3]
            assert any("Sequence number gap" in r for r in seq3_reasons)
            assert any("prev_hash mismatch" in r for r in seq3_reasons)
    finally:
        await engine.dispose()
