"""Async engine and session factory over ``DATABASE_URL``."""

from __future__ import annotations

import re
from collections.abc import AsyncIterator

from sentinelforge_shared.config import SharedSettings
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

_SCHEME = re.compile(r"^postgres(?:ql)?(?:\+\w+)?://")


class DatabaseNotConfiguredError(RuntimeError):
    pass


def async_database_url(url: str) -> str:
    """Any ``postgres://`` or ``postgresql+<driver>://`` URL, rewritten for asyncpg."""
    if not url:
        raise DatabaseNotConfiguredError("DATABASE_URL is not set")
    return _SCHEME.sub("postgresql+asyncpg://", url)


def create_engine(settings: SharedSettings, **kwargs: object) -> AsyncEngine:
    options: dict[str, object] = {"pool_pre_ping": True, "pool_size": 5, "max_overflow": 5}
    options.update(kwargs)
    return create_async_engine(async_database_url(settings.database_url), **options)


def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    # expire_on_commit=False: a committed row stays readable without a second round trip.
    return async_sessionmaker(engine, expire_on_commit=False)


async def session_scope(
    factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """One transaction: committed on success, rolled back on any exception."""
    async with factory() as session, session.begin():
        yield session
