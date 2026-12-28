import os
from collections.abc import AsyncIterator
from secrets import token_hex

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
)

# Configure an isolated application environment
# before importing application modules.
os.environ["APP_ENV"] = "testing"
os.environ["DEBUG"] = "false"
os.environ["JWT_SECRET_KEY"] = token_hex(32)

from app.api.v1.endpoints import health  # noqa: E402
from app.core.config import settings  # noqa: E402
from app.database import session as database_session  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture
def test_database_url() -> str:
    if settings.test_database_url is None:
        pytest.fail("TEST_DATABASE_URL is required for database tests")

    return settings.test_database_url.get_secret_value()


@pytest_asyncio.fixture
async def test_engine(
    test_database_url: str,
) -> AsyncIterator[AsyncEngine]:
    engine = database_session.create_database_engine(test_database_url)

    try:
        async with engine.connect() as connection:
            result = await connection.execute(
                text("SELECT current_database(), current_user")
            )

            database_name, database_user = result.one()

            if database_name != "incidentiq_test":
                pytest.fail("Unsafe test database connection")

            if database_user != "incident_test":
                pytest.fail("Unsafe test database role")

        yield engine

    finally:
        await engine.dispose()


@pytest_asyncio.fixture
async def db_session(
    test_engine: AsyncEngine,
) -> AsyncIterator[AsyncSession]:
    async with test_engine.connect() as connection:
        transaction = await connection.begin()

        session = AsyncSession(
            bind=connection,
            expire_on_commit=False,
            autoflush=False,
            join_transaction_mode="create_savepoint",
        )

        try:
            yield session

        finally:
            try:
                await session.close()

            finally:
                if transaction.is_active:
                    await transaction.rollback()


@pytest_asyncio.fixture
async def client(
    monkeypatch,
) -> AsyncIterator[AsyncClient]:
    # Used by API tests that do not require a database.
    async def reject_database_access():
        raise RuntimeError("Use db_client for database-dependent API tests")

    previous_overrides = app.dependency_overrides.copy()

    app.dependency_overrides[database_session.get_db] = reject_database_access

    # Prevent accidental direct readiness queries.
    monkeypatch.setattr(
        health,
        "engine",
        None,
    )

    try:
        transport = ASGITransport(app=app)

        async with AsyncClient(
            transport=transport,
            base_url="http://test",
        ) as test_client:
            yield test_client

    finally:
        app.dependency_overrides.clear()

        app.dependency_overrides.update(previous_overrides)


@pytest_asyncio.fixture
async def db_client(
    db_session: AsyncSession,
    test_engine: AsyncEngine,
    monkeypatch,
) -> AsyncIterator[AsyncClient]:
    async def override_get_db():
        yield db_session

    previous_overrides = app.dependency_overrides.copy()

    app.dependency_overrides[database_session.get_db] = override_get_db

    # The Phase 1 readiness endpoint imports
    # the engine directly rather than using get_db.
    monkeypatch.setattr(
        health,
        "engine",
        test_engine,
    )

    try:
        transport = ASGITransport(app=app)

        async with AsyncClient(
            transport=transport,
            base_url="http://test",
        ) as test_client:
            yield test_client

    finally:
        app.dependency_overrides.clear()

        app.dependency_overrides.update(previous_overrides)
