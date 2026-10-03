"""SQLAlchemy async & sync session management.

Provides engine factories and session dependency for FastAPI.
Defaults to zero-configuration SQLite; supports PostgreSQL optionally.
"""

from __future__ import annotations

from collections.abc import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger("db.session")


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""
    pass


# ── Engine & Session Factories ────────────────────────────────────────────

_async_engine: AsyncEngine | None = None
_async_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_async_engine() -> AsyncEngine:
    """Return (or create) the async engine singleton."""
    global _async_engine
    if _async_engine is None:
        settings = get_settings()
        db_url = settings.database_url
        engine_kwargs: dict[str, object] = {
            "echo": settings.db_echo,
        }
        # SQLite does not support connection pool sizing or pre-ping
        if not db_url.startswith("sqlite"):
            engine_kwargs["pool_size"] = settings.db_pool_size
            engine_kwargs["max_overflow"] = settings.db_max_overflow
            engine_kwargs["pool_pre_ping"] = True

        _async_engine = create_async_engine(db_url, **engine_kwargs)
    return _async_engine


def get_async_session_factory() -> async_sessionmaker[AsyncSession]:
    """Return (or create) the async session factory singleton."""
    global _async_session_factory
    if _async_session_factory is None:
        engine = get_async_engine()
        _async_session_factory = async_sessionmaker(
            bind=engine,
            class_=AsyncSession,
            expire_on_commit=False,
        )
    return _async_session_factory


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency that yields an async database session."""
    factory = get_async_session_factory()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


# ── Lifecycle helpers ─────────────────────────────────────────────────────

async def init_db() -> None:
    """Run on startup: create tables and database extensions if supported."""
    engine = get_async_engine()
    async with engine.begin() as conn:
        # Enable full-text-search helpers only if running on PostgreSQL
        if engine.dialect.name == "postgresql":
            await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
        # Create all tables from ORM models
        await conn.run_sync(Base.metadata.create_all)
    logger.info("database_initialized", dialect=engine.dialect.name)


async def close_db() -> None:
    """Dispose engine on application shutdown."""
    global _async_engine, _async_session_factory
    if _async_engine is not None:
        await _async_engine.dispose()
        _async_engine = None
        _async_session_factory = None
    logger.info("database_closed")


async def check_db_health() -> bool:
    """Return True if the database is reachable."""
    try:
        engine = get_async_engine()
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception as exc:
        logger.error("database_health_check_failed", error=str(exc))
        return False
