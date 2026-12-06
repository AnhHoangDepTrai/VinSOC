"""Async SQLAlchemy engine, session factory, advisory locking, and DB immutability triggers."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import MetaData, event, text
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.core.config import Settings, get_settings

# Deterministic constraint naming conventions for Alembic migrations
NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

# Fixed 64-bit PostgreSQL advisory lock namespace for serializing audit hash-chain appends
_PG_AUDIT_CHAIN_LOCK_ID = 7_100_000_008

# Process-local fallback lock when running against SQLite (dev / unit / red-team tests)
_SQLITE_AUDIT_CHAIN_LOCK = asyncio.Lock()


class Base(DeclarativeBase):
    """Base declarative class shared by all SQLAlchemy ORM models."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def create_engine_from_settings(settings: Settings | None = None) -> AsyncEngine:
    """Build an AsyncEngine tailored for PostgreSQL (asyncpg) or SQLite (aiosqlite)."""
    cfg = settings or get_settings()

    if cfg.is_sqlite:
        engine = create_async_engine(
            cfg.database_url,
            echo=cfg.debug,
            connect_args={"check_same_thread": False},
        )

        @event.listens_for(engine.sync_engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.close()

        return engine

    return create_async_engine(
        cfg.database_url,
        echo=cfg.debug,
        pool_size=cfg.db_pool_size,
        max_overflow=cfg.db_max_overflow,
        pool_pre_ping=True,
    )


def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Create a configured async_sessionmaker bound to the given engine."""
    return async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


engine = create_engine_from_settings()
AsyncSessionLocal = create_session_factory(engine)


async def get_db() -> AsyncIterator[AsyncSession]:
    """FastAPI dependency yielding an async database session."""
    async with AsyncSessionLocal() as session:
        yield session


@asynccontextmanager
async def acquire_audit_chain_lock(session: AsyncSession) -> AsyncIterator[None]:
    """Serialize hash-chain writes to eliminate forked-chain race conditions under concurrency.

    - PostgreSQL: uses transaction-scoped `pg_advisory_xact_lock`, safe across multiple workers.
    - SQLite: uses an asyncio.Lock for deterministic serialization in local/test runs.
    """
    dialect_name = session.bind.dialect.name if session.bind is not None else ""
    if dialect_name == "postgresql":
        await session.execute(
            text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {"lock_id": _PG_AUDIT_CHAIN_LOCK_ID},
        )
        yield
    else:
        async with _SQLITE_AUDIT_CHAIN_LOCK:
            yield


async def install_audit_immutability_triggers(conn: AsyncConnection) -> None:
    """Install database-level triggers forbidding UPDATE and DELETE on audit_logs (T08).

    Works on both PostgreSQL (production) and SQLite (tests) so even raw SQL mutations
    outside SQLAlchemy ORM are rejected at the storage engine boundary.
    """
    dialect_name = conn.dialect.name

    if dialect_name == "postgresql":
        await conn.execute(
            text(
                """
                CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
                RETURNS trigger AS $$
                BEGIN
                    RAISE EXCEPTION
                        'audit_logs is append-only: % is forbidden (T08)', TG_OP;
                END;
                $$ LANGUAGE plpgsql;
                """
            )
        )
        await conn.execute(
            text("DROP TRIGGER IF EXISTS trg_audit_logs_no_update_delete ON audit_logs;")
        )
        await conn.execute(
            text(
                """
                CREATE TRIGGER trg_audit_logs_no_update_delete
                BEFORE UPDATE OR DELETE ON audit_logs
                FOR EACH ROW
                EXECUTE FUNCTION prevent_audit_log_mutation();
                """
            )
        )
    elif dialect_name == "sqlite":
        await conn.execute(
            text(
                """
                CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_update
                BEFORE UPDATE ON audit_logs
                BEGIN
                    SELECT RAISE(ABORT, 'audit_logs is append-only: UPDATE forbidden (T08)');
                END;
                """
            )
        )
        await conn.execute(
            text(
                """
                CREATE TRIGGER IF NOT EXISTS trg_audit_logs_no_delete
                BEFORE DELETE ON audit_logs
                BEGIN
                    SELECT RAISE(ABORT, 'audit_logs is append-only: DELETE forbidden (T08)');
                END;
                """
            )
        )


async def init_db(target_engine: AsyncEngine | None = None) -> None:
    """Create schema tables and enforce database-level audit append-only triggers."""
    import app.models  # noqa: F401  # Ensure all ORM models register on Base.metadata

    active_engine = target_engine or engine
    async with active_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await install_audit_immutability_triggers(conn)
