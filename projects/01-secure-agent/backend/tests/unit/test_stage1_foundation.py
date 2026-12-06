"""Unit tests verifying Stage 1: Shared Schema, Core Security, Models & Hardening Mitigations."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from pydantic import ValidationError
from security_event import (
    ActorContext,
    EventCategory,
    EventDecision,
    EventSeverity,
    SecurityEvent,
    ThreatID,
    ToolExecutionContext,
)
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, OperationalError

from app.core.config import Settings
from app.core.database import (
    create_engine_from_settings,
    create_session_factory,
    init_db,
)
from app.core.security import (
    AuthenticationError,
    compute_audit_entry_hash,
    compute_tool_args_hash,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.models import (
    ApprovalStatus,
    AuditExportOutbox,
    AuditImmutabilityError,
    AuditLog,
    ChatSession,
    OutboxStatus,
    Role,
    RoleName,
    ToolApproval,
    ToolRiskLevel,
    User,
)


def test_shared_security_event_canonical_and_strict() -> None:
    """SecurityEvent forbids unknown fields and produces deterministic canonical JSON."""
    fixed_time = datetime(2026, 11, 30, 8, 0, 0, tzinfo=UTC)
    shared_id = uuid4()

    ev1 = SecurityEvent(
        event_id=shared_id,
        timestamp=fixed_time,
        category=EventCategory.TOOL_EXECUTION,
        action="tool.db_query.denied",
        decision=EventDecision.DENY,
        severity=EventSeverity.HIGH,
        threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
        risk_score=85,
        message="Blocked unauthorized db_query execution",
        actor=ActorContext(user_id="u-1", username="alice", role="standard_user"),
        tool=ToolExecutionContext(
            tool_name="db_query",
            risk_level="high",
            arguments_hash="a" * 64,
        ),
        details={"b": 2, "a": 1},
    )
    ev2 = SecurityEvent(
        event_id=shared_id,
        timestamp=fixed_time,
        category=EventCategory.TOOL_EXECUTION,
        action="tool.db_query.denied",
        decision=EventDecision.DENY,
        severity=EventSeverity.HIGH,
        threat_id=ThreatID.T06_UNAUTHORIZED_TOOL_EXECUTION,
        risk_score=85,
        message="Blocked unauthorized db_query execution",
        actor=ActorContext(user_id="u-1", username="alice", role="standard_user"),
        tool=ToolExecutionContext(
            tool_name="db_query",
            risk_level="high",
            arguments_hash="a" * 64,
        ),
        audit_prev_hash="0" * 64,
        audit_current_hash="f" * 64,
        details={"a": 1, "b": 2},
    )

    assert ev1.canonical_audit_payload() == ev2.canonical_audit_payload()

    with pytest.raises(ValidationError):
        SecurityEvent(
            category=EventCategory.SYSTEM,
            action="test",
            decision=EventDecision.ALLOW,
            severity=EventSeverity.INFO,
            message="unexpected field test",
            unexpected_extra_field="boom",  # type: ignore[call-arg]
        )


def test_production_settings_reject_unsafe_defaults() -> None:
    """Production configuration refuses default secrets, weak JWT algorithms, and SQLite."""
    with pytest.raises(ValidationError):
        Settings(app_env="production", debug=False)

    with pytest.raises(ValidationError):
        Settings(app_env="development", jwt_algorithm="none")

    with pytest.raises(ValidationError):
        Settings(app_env="development", audit_genesis_hash="not-a-valid-sha256")

    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            debug=False,
            jwt_secret_key="s" * 48,
            soc_api_key="prod-secret-token-value",
            database_url="sqlite+aiosqlite:///:memory:",
        )


def test_argon2_jwt_and_toctou_hash_utilities() -> None:
    """Verify Argon2id password hashing, strict JWT validation, and anti-TOCTOU args hash."""
    hashed = hash_password("StrongP@ssword2026!")
    assert hashed.startswith("$argon2")
    assert verify_password("StrongP@ssword2026!", hashed) is True
    assert verify_password("WrongPassword!", hashed) is False

    cfg = Settings(
        app_env="test",
        jwt_secret_key="x" * 48,
        database_url="sqlite+aiosqlite:///:memory:",
    )
    token = create_access_token(
        user_id="user-123",
        username="analyst1",
        role="security_analyst",
        settings=cfg,
    )
    claims = decode_access_token(token, settings=cfg)
    assert claims.sub == "user-123"
    assert claims.role == "security_analyst"

    # Tampered token must be rejected
    with pytest.raises(AuthenticationError):
        decode_access_token(token + "tamper", settings=cfg)

    # Expired token must be rejected
    expired = create_access_token(
        user_id="user-123",
        username="analyst1",
        role="security_analyst",
        settings=cfg,
        expires_delta=timedelta(seconds=-5),
    )
    with pytest.raises(AuthenticationError):
        decode_access_token(expired, settings=cfg)

    # Anti-TOCTOU args hash is order-independent yet detects any argument change
    h1 = compute_tool_args_hash(
        requester_id="u1",
        tool_name="db_query",
        arguments={"limit": 10, "table": "incidents"},
    )
    h2 = compute_tool_args_hash(
        requester_id="u1",
        tool_name="db_query",
        arguments={"table": "incidents", "limit": 10},
    )
    h3 = compute_tool_args_hash(
        requester_id="u1",
        tool_name="db_query",
        arguments={"table": "users", "limit": 10},
    )
    assert h1 == h2
    assert h1 != h3


@pytest.mark.asyncio
async def test_audit_dual_layer_immutability_outbox_and_approval_guards(tmp_path) -> None:
    """Prove AuditLog blocks ORM & raw SQL UPDATE/DELETE while Outbox & Approvals work cleanly."""
    db_file = tmp_path / "stage1_test.db"
    cfg = Settings(
        app_env="test",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
    )
    test_engine = create_engine_from_settings(cfg)
    await init_db(test_engine)
    session_factory = create_session_factory(test_engine)

    try:
        async with session_factory() as session:
            role = Role(
                name=RoleName.SECURITY_ANALYST.value,
                description="SOC analyst role",
                allowed_tools=["file_reader", "db_query"],
                permissions=["chat:use", "approvals:review", "audit:read"],
            )
            session.add(role)
            await session.flush()

            user = User(
                username="analyst_01",
                email="analyst01@vinsoc.local",
                hashed_password=hash_password("SecureAnalyst#2026"),
                role_id=role.id,
            )
            session.add(user)
            await session.flush()

            chat_session = ChatSession(user_id=user.id, title="Red Team Run")
            session.add(chat_session)
            await session.flush()

            # 1) ToolApproval TOCTOU & Anti-Replay verification
            args = {"query": "SELECT id, title FROM alerts LIMIT 5"}
            args_hash = compute_tool_args_hash(
                requester_id=str(user.id),
                tool_name="db_query",
                arguments=args,
            )
            now = datetime.now(UTC)
            approval = ToolApproval(
                requester_id=user.id,
                session_id=chat_session.id,
                tool_name="db_query",
                risk_level=ToolRiskLevel.HIGH.value,
                arguments_json=args,
                arguments_hash=args_hash,
                justification="Investigate alert spike",
                status=ApprovalStatus.APPROVED.value,
                approver_id=user.id,
                decided_at=now,
                expires_at=now + timedelta(minutes=15),
            )
            session.add(approval)
            await session.flush()

            assert approval.is_valid_for_execution(
                requester_id=user.id,
                tool_name="db_query",
                arguments_hash=args_hash,
                now=now,
            )
            # TOCTOU: altered arguments hash must fail
            assert not approval.is_valid_for_execution(
                requester_id=user.id,
                tool_name="db_query",
                arguments_hash="b" * 64,
                now=now,
            )
            # Expired approval must fail
            assert not approval.is_valid_for_execution(
                requester_id=user.id,
                tool_name="db_query",
                arguments_hash=args_hash,
                now=now + timedelta(minutes=20),
            )
            # Consumed approval (replay) must fail
            approval.consumed_at = now
            assert not approval.is_valid_for_execution(
                requester_id=user.id,
                tool_name="db_query",
                arguments_hash=args_hash,
                now=now,
            )

            # 2) Append-Only AuditLog + Decoupled Outbox
            event = SecurityEvent(
                category=EventCategory.TOOL_EXECUTION,
                action="tool.db_query.allowed",
                decision=EventDecision.ALLOW,
                severity=EventSeverity.INFO,
                message="Approved high-risk query executed",
                actor=ActorContext(
                    user_id=str(user.id),
                    username=user.username,
                    role=role.name,
                    session_id=str(chat_session.id),
                ),
                audit_sequence_no=1,
            )
            canonical = event.canonical_audit_payload()
            entry_hash = compute_audit_entry_hash(
                prev_hash=cfg.audit_genesis_hash,
                sequence_no=1,
                canonical_payload=canonical,
            )

            audit_row = AuditLog(
                sequence_no=1,
                event_id=event.event_id,
                prev_hash=cfg.audit_genesis_hash,
                current_hash=entry_hash,
                category=event.category.value,
                action=event.action,
                decision=event.decision.value,
                severity=event.severity.value,
                risk_score=event.risk_score,
                message=event.message,
                actor_id=str(user.id),
                actor_username=user.username,
                actor_role=role.name,
                session_id=str(chat_session.id),
                canonical_payload=canonical,
                details_json={},
            )
            session.add(audit_row)
            await session.flush()

            outbox_row = AuditExportOutbox(
                audit_log_id=audit_row.id,
                event_payload_json=event.model_dump(mode="json"),
            )
            session.add(outbox_row)
            await session.commit()
            audit_row_id = audit_row.id

            # Outbox delivery status updates cleanly WITHOUT modifying immutable audit_logs
            outbox_row.status = OutboxStatus.DELIVERED.value
            outbox_row.attempts = 1
            outbox_row.delivered_at = datetime.now(UTC)
            await session.commit()
            assert outbox_row.status == OutboxStatus.DELIVERED.value

            # Layer 1 (ORM): UPDATE on AuditLog must raise AuditImmutabilityError
            audit_row.message = "tampered by attacker"
            with pytest.raises(AuditImmutabilityError):
                await session.flush()
            await session.rollback()

            # Layer 1 (ORM): DELETE on AuditLog must raise AuditImmutabilityError
            refetched = await session.get(AuditLog, audit_row_id)
            assert refetched is not None
            await session.delete(refetched)
            with pytest.raises(AuditImmutabilityError):
                await session.flush()
            await session.rollback()

            # Layer 2 (DB Trigger): Raw SQL UPDATE bypassing ORM must still be blocked
            with pytest.raises((IntegrityError, OperationalError)):
                await session.execute(
                    text("UPDATE audit_logs SET message = 'raw sql tamper' WHERE sequence_no = 1")
                )
            await session.rollback()

            # Layer 2 (DB Trigger): Raw SQL DELETE bypassing ORM must still be blocked
            with pytest.raises((IntegrityError, OperationalError)):
                await session.execute(text("DELETE FROM audit_logs WHERE sequence_no = 1"))
            await session.rollback()
    finally:
        await test_engine.dispose()
