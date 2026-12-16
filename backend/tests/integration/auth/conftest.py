"""Fixtures for committed authentication transaction tests."""

from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from app.database.session import create_session_factory
from app.models.user import User
from app.services.refresh_token import RefreshTokenService
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)


@dataclass
class MutableClock:
    """Deterministic clock for session expiration tests."""

    current: datetime

    def __call__(self) -> datetime:
        return self.current


@pytest.fixture
def refresh_clock() -> MutableClock:
    return MutableClock(current=datetime.now(UTC))


@pytest.fixture
def refresh_session_factory(
    test_engine: AsyncEngine,
) -> async_sessionmaker[AsyncSession]:
    return create_session_factory(test_engine)


@pytest_asyncio.fixture
async def refresh_user(
    refresh_session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[UUID]:
    user_id = uuid4()

    try:
        async with refresh_session_factory.begin() as session:
            session.add(
                User(
                    id=user_id,
                    email=f"refresh-{user_id}@example.com",
                    full_name="Refresh Token Test User",
                    password_hash="test-only-placeholder",
                    is_active=True,
                )
            )

        yield user_id

    finally:
        async with refresh_session_factory.begin() as session:
            await session.execute(delete(User).where(User.id == user_id))


@pytest.fixture
def refresh_service(
    refresh_session_factory: async_sessionmaker[AsyncSession],
    refresh_clock: MutableClock,
) -> RefreshTokenService:
    return RefreshTokenService(
        refresh_session_factory,
        expire_days=7,
        clock=refresh_clock,
    )
