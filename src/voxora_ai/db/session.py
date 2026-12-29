"""Async SQLAlchemy engine, startup role safety check, and fail-closed RLS transactions."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from voxora_ai.core.config import Settings
from voxora_ai.db.rls import TENANT_ID_SETTING


def create_db_engine(settings: Settings) -> AsyncEngine:
    """Create the async SQLAlchemy engine for the separate AI / Vector DB with safe timeouts."""
    return create_async_engine(
        settings.ai_database_url,
        pool_size=settings.ai_db_pool_size,
        max_overflow=settings.ai_db_max_overflow,
        pool_timeout=settings.ai_db_pool_timeout_seconds,
        pool_recycle=settings.ai_db_pool_recycle_seconds,
        pool_pre_ping=True,
        connect_args={
            "server_settings": {
                "statement_timeout": str(settings.ai_db_statement_timeout_ms),
                "lock_timeout": str(settings.ai_db_lock_timeout_ms),
                "idle_in_transaction_session_timeout": str(settings.ai_db_idle_tx_timeout_ms),
            }
        },
    )


def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Create an async session factory with expire_on_commit disabled."""
    return async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


async def verify_runtime_role_is_not_bypass_rls(engine: AsyncEngine) -> None:
    """Fail fast at startup if the runtime DB role is superuser or has BYPASSRLS."""
    async with engine.connect() as conn:
        row = (
            await conn.execute(
                text(
                    "SELECT rolsuper, rolbypassrls "
                    "FROM pg_catalog.pg_roles "
                    "WHERE rolname = current_user"
                )
            )
        ).one_or_none()
    if row is None:
        raise RuntimeError("Could not inspect current PostgreSQL role privileges")
    rolsuper, rolbypassrls = bool(row[0]), bool(row[1])
    if rolsuper or rolbypassrls:
        raise RuntimeError(
            "Unsafe AI / Vector DB runtime role: rolsuper and rolbypassrls must both be FALSE"
        )


@asynccontextmanager
async def tenant_scoped_db_tx(
    session_factory: async_sessionmaker[AsyncSession],
    organization_id: UUID,
) -> AsyncIterator[AsyncSession]:
    """Open a DB transaction pinned to one verified tenant via transaction-local RLS GUC.

    Not a user login session. `set_config(..., is_local=true)` resets automatically on
    commit or rollback so pooled connections can never bleed Tenant A into Tenant B.
    """
    async with session_factory() as session, session.begin():
        await session.execute(
            text("SELECT set_config(:setting_name, :org_id, true)"),
            {"setting_name": TENANT_ID_SETTING, "org_id": str(organization_id)},
        )
        yield session


# Backwards-compatible alias
tenant_scoped_session = tenant_scoped_db_tx


async def check_database_ready(engine: AsyncEngine) -> bool:
    """Verify AI / Vector DB connectivity without leaking credentials."""
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False
