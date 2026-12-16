"""Tầng kết nối Async SQLAlchemy, khóa tuần tự Hash Chain và Trigger bất biến DB (T08).

Trust Boundary:
- Dùng khóa tuần tự (`pg_advisory_xact_lock` trên PostgreSQL / `WeakKeyDictionary` Lock trên SQLite)
  để chống Race Condition đứt chuỗi băm khi nhiều request ghi Audit Log cùng thời điểm.
- Cài đặt Trigger ở ngay tầng cơ sở dữ liệu nhằm chặn UPDATE/DELETE cả khi kẻ tấn công bỏ qua ORM.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from weakref import WeakKeyDictionary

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

# Quy ước đặt tên constraint nhất quán để Alembic sinh migration ổn định
NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

# Khóa tư vấn (advisory lock) 64-bit cố định trên PostgreSQL để tuần tự hóa ghi Audit Log
_PG_AUDIT_CHAIN_LOCK_ID = 7_100_000_008

# Khóa theo từng event loop cho SQLite (tránh lỗi Lock bound to different event loop khi test)
_SQLITE_AUDIT_CHAIN_LOCKS: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
    WeakKeyDictionary()
)


def _get_sqlite_audit_chain_lock() -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    lock = _SQLITE_AUDIT_CHAIN_LOCKS.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        _SQLITE_AUDIT_CHAIN_LOCKS[loop] = lock
    return lock


class Base(DeclarativeBase):
    """Lớp cơ sở (DeclarativeBase) dùng chung cho toàn bộ ORM model."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def create_engine_from_settings(settings: Settings | None = None) -> AsyncEngine:
    """Khởi tạo AsyncEngine phù hợp cho PostgreSQL (asyncpg) hoặc SQLite (aiosqlite).

    Why: SQLite tắt kiểm tra khóa ngoại theo mặc định nên cần bật tường minh PRAGMA foreign_keys
    và WAL mode để tăng độ an toàn toàn vẹn dữ liệu khi chạy test cục bộ.
    """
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
    """Tạo `async_sessionmaker` gắn vào engine (tắt expire_on_commit tránh lỗi lazy-load async)."""
    return async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


engine = create_engine_from_settings()
AsyncSessionLocal = create_session_factory(engine)


async def get_db() -> AsyncIterator[AsyncSession]:
    """Dependency cung cấp một phiên AsyncSession cho mỗi request."""
    async with AsyncSessionLocal() as session:
        yield session


@asynccontextmanager
async def acquire_audit_chain_lock(session: AsyncSession) -> AsyncIterator[None]:
    """Khóa tuần tự thao tác ghi Audit Log để loại bỏ hoàn toàn race condition phân nhánh chuỗi.

    - PostgreSQL: dùng `pg_advisory_xact_lock` theo transaction (tự mở khi commit/rollback).
    - SQLite: dùng `asyncio.Lock` theo từng event loop cho môi trường dev/test cục bộ.
    """
    dialect_name = session.bind.dialect.name if session.bind is not None else ""
    if dialect_name == "postgresql":
        await session.execute(
            text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {"lock_id": _PG_AUDIT_CHAIN_LOCK_ID},
        )
        yield
    else:
        async with _get_sqlite_audit_chain_lock():
            yield


async def install_audit_immutability_triggers(conn: AsyncConnection) -> None:
    """Cài đặt Trigger tầng DB cấm tuyệt đối lệnh UPDATE và DELETE trên bảng `audit_logs` (T08).

    Hỗ trợ cả PostgreSQL (production) lẫn SQLite (test) để ngay cả câu SQL thô chạy ngoài ORM
    cũng bị storage engine từ chối tại chỗ.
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
    """Khởi tạo toàn bộ bảng ORM và kích hoạt Trigger bảo vệ tính bất biến cho `audit_logs`."""
    import app.models  # noqa: F401  # Nạp toàn bộ ORM model vào Base.metadata trước khi tạo bảng

    active_engine = target_engine or engine
    async with active_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await install_audit_immutability_triggers(conn)
