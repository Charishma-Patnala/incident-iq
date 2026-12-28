from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from app.api.dependencies.auth import get_auth_service
from app.api.dependencies.current_user import get_current_user_db
from app.database.session import create_session_factory
from app.main import app
from app.models.user import User
from app.schemas.auth import RegisterRequest
from app.security.jwt import JWTService, get_jwt_service
from app.security.password import PasswordService
from app.services.auth import AuthenticationService
from app.services.refresh_token import RefreshTokenService
from httpx import ASGITransport, AsyncClient
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)


@dataclass
class AuthTestContext:
    service: AuthenticationService
    factory: async_sessionmaker[AsyncSession]
    passwords: PasswordService
    jwt: JWTService
    refresh: RefreshTokenService
    emails: set[str] = field(default_factory=set)

    def registration(
        self,
        *,
        password: str = "integration-test-password-123",
        full_name: str = "Integration Test User",
    ) -> RegisterRequest:
        email = f"auth14-{uuid4().hex}@example.com"

        self.emails.add(email)

        return RegisterRequest(
            email=email,
            full_name=full_name,
            password=password,
        )


@pytest.fixture
def auth14_password_service():
    """Use reduced Argon2id costs exclusively in automated tests."""
    return PasswordService(
        password_hasher=PasswordHash(
            (
                Argon2Hasher(
                    memory_cost=1024,
                    time_cost=2,
                    parallelism=1,
                    hash_len=32,
                    salt_len=16,
                ),
            )
        ),
        max_concurrent_operations=2,
    )


@pytest_asyncio.fixture
async def auth14_context(
    test_engine,
    auth14_password_service,
) -> AsyncIterator[AuthTestContext]:
    factory = create_session_factory(test_engine)
    jwt_service = get_jwt_service()

    refresh_service = RefreshTokenService(
        factory,
        expire_days=7,
    )

    service = AuthenticationService(
        factory,
        password_service=auth14_password_service,
        jwt_service=jwt_service,
        refresh_token_service=refresh_service,
    )

    context = AuthTestContext(
        service=service,
        factory=factory,
        passwords=auth14_password_service,
        jwt=jwt_service,
        refresh=refresh_service,
    )

    try:
        yield context

    finally:
        if context.emails:
            async with factory.begin() as session:
                await session.execute(
                    delete(User).where(User.email.in_(context.emails))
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


@pytest_asyncio.fixture
async def registration_client(
    auth14_context: AuthTestContext,
) -> AsyncIterator[AsyncClient]:
    """Provide an API client backed by the verified test database."""

    async def override_auth_service() -> AuthenticationService:
        return auth14_context.service

    previous_overrides = app.dependency_overrides.copy()

    app.dependency_overrides[get_auth_service] = override_auth_service

    try:
        transport = ASGITransport(
            app=app,
            raise_app_exceptions=False,
        )

        async with AsyncClient(
            transport=transport,
            base_url="http://test",
        ) as client:
            yield client

    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous_overrides)


@pytest_asyncio.fixture
async def profile_client(
    registration_client: AsyncClient,
    auth14_context: AuthTestContext,
) -> AsyncIterator[AsyncClient]:
    """Provide an authenticated API client using the test database."""

    async def override_current_user_db() -> AsyncIterator[AsyncSession]:
        """Create an independent test session for each request."""

        async with auth14_context.factory() as session:
            yield session

    previous_overrides = app.dependency_overrides.copy()

    app.dependency_overrides[get_current_user_db] = override_current_user_db

    try:
        yield registration_client

    finally:
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous_overrides)
