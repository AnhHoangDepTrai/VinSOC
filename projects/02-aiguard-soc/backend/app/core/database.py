"""Tầng kết nối Async SQLAlchemy độc lập cho Project 02 — AIGuard SOC (P03, A05)."""

from __future__ import annotations

from sqlalchemy import MetaData, event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.core.config import SOCSettings, get_soc_settings

NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class SOCBase(DeclarativeBase):
    """Lớp cơ sở ORM riêng của cơ sở dữ liệu `aiguard_soc`."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def create_soc_engine(settings: SOCSettings | None = None) -> AsyncEngine:
    """Khởi tạo AsyncEngine cho PostgreSQL (`aiguard_soc`) hoặc SQLite (test cô lập)."""
    cfg = settings or get_soc_settings()
    if cfg.is_sqlite:
        engine = create_async_engine(
            cfg.database_url,
            echo=cfg.debug,
            connect_args={"check_same_thread": False},
        )

        @event.listens_for(engine.sync_engine, "connect")
        def _sqlite_pragmas(dbapi_connection, _connection_record) -> None:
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


def create_soc_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Tạo `async_sessionmaker` gắn vào engine `aiguard_soc`."""
    return async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )


async def init_soc_db(target_engine: AsyncEngine) -> None:
    """Khởi tạo toàn bộ bảng ORM cho cơ sở dữ liệu `aiguard_soc`."""
    import app.models  # noqa: F401

    async with target_engine.begin() as conn:
        await conn.run_sync(SOCBase.metadata.create_all)
