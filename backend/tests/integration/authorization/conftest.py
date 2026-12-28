"""PostgreSQL-backed fixtures for organization authorization tests."""

from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from typing import Annotated
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from app.api.dependencies.auth import get_auth_service
from app.api.dependencies.authorization import (
    OrganizationContextDependency,
    require_all_permissions,
    require_any_permission,
    require_permission,
    require_roles,
)
from app.api.dependencies.current_user import get_current_user_db
from app.core.exception_handlers import (
    AccessAuthenticationError,
    AuthorizationError,
    access_authentication_exception_handler,
    authorization_exception_handler,
    internal_server_error_handler,
    request_validation_exception_handler,
)
from app.database.session import create_session_factory
from app.main import app
from app.models.membership import OrganizationMembership
from app.models.organization import Organization
from app.models.user import User
from app.schemas.auth import AuthResponse, RegisterRequest
from app.schemas.organization import OrganizationResponse
from app.security.authorization import AuthorizationContext
from app.security.jwt import JWTService, get_jwt_service
from app.security.password import PasswordService
from app.security.permissions import Permission
from app.security.roles import Role
from app.services.auth import AuthenticationService
from app.services.refresh_token import RefreshTokenService
from fastapi import Depends, FastAPI
from fastapi.exceptions import RequestValidationError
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
class RBACTestContext:
    """Manage committed test data and authentication services."""

    factory: async_sessionmaker[AsyncSession]
    service: AuthenticationService
    jwt: JWTService

    emails: set[str] = field(default_factory=set)
    organization_ids: set[UUID] = field(default_factory=set)

    async def create_user(self) -> AuthResponse:
        """Register a unique user using the real authentication service."""

        email = f"rbac19-{uuid4().hex}@example.com"

        self.emails.add(email)

        return await self.service.register(
            RegisterRequest(
                email=email,
                full_name="RBAC Integration Test User",
                password="rbac-integration-test-password-123",
            )
        )

    async def create_organization(
        self,
        *,
        name: str = "RBAC Integration Organization",
    ) -> OrganizationResponse:
        """Create a committed organization with a unique identity."""

        organization_id = uuid4()

        self.organization_ids.add(organization_id)

        async with self.factory.begin() as session:
            organization = Organization(
                id=organization_id,
                name=name,
                slug=f"rbac19-{organization_id.hex}",
            )

            session.add(organization)

            await session.flush()
            await session.refresh(organization)

            result = OrganizationResponse.model_validate(organization)

        return result

    async def add_membership(
        self,
        *,
        user_id: UUID,
        organization_id: UUID,
        role: Role,
    ) -> UUID:
        """Create a committed organization membership."""

        membership_id = uuid4()

        async with self.factory.begin() as session:
            session.add(
                OrganizationMembership(
                    id=membership_id,
                    user_id=user_id,
                    organization_id=organization_id,
                    role=role.value,
                )
            )

        return membership_id

    @staticmethod
    def headers(account: AuthResponse) -> dict[str, str]:
        """Build request-specific Bearer authentication headers."""

        token = account.tokens.access_token.get_secret_value()

        return {"Authorization": f"Bearer {token}"}

    async def cleanup(self) -> None:
        """Remove only records created by this test context."""

        async with self.factory.begin() as session:
            if self.organization_ids:
                await session.execute(
                    delete(Organization).where(
                        Organization.id.in_(self.organization_ids)
                    )
                )

            if self.emails:
                await session.execute(delete(User).where(User.email.in_(self.emails)))


@pytest.fixture
def rbac_password_service() -> PasswordService:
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
async def rbac_context(
    test_engine: AsyncEngine,
    rbac_password_service: PasswordService,
) -> AsyncIterator[RBACTestContext]:
    """Provide an isolated, committed RBAC test data context."""

    factory = create_session_factory(test_engine)

    jwt_service = get_jwt_service()

    refresh_service = RefreshTokenService(
        factory,
        expire_days=7,
    )

    auth_service = AuthenticationService(
        factory,
        password_service=rbac_password_service,
        jwt_service=jwt_service,
        refresh_token_service=refresh_service,
    )

    context = RBACTestContext(
        factory=factory,
        service=auth_service,
        jwt=jwt_service,
    )

    try:
        yield context

    finally:
        await context.cleanup()


@pytest_asyncio.fixture
async def rbac_client(
    rbac_context: RBACTestContext,
) -> AsyncIterator[AsyncClient]:
    """Exercise the production application using the test database."""

    async def override_auth_service() -> AuthenticationService:
        return rbac_context.service

    async def override_current_user_db() -> AsyncIterator[AsyncSession]:
        async with rbac_context.factory() as session:
            yield session

    previous_overrides = app.dependency_overrides.copy()

    app.dependency_overrides[get_auth_service] = override_auth_service

    app.dependency_overrides[get_current_user_db] = override_current_user_db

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


def context_payload(
    context: AuthorizationContext,
) -> dict:
    """Serialize an authorization context for test-only routes."""

    return {
        "user_id": str(context.user_id),
        "organization_id": str(context.organization_id),
        "membership_id": str(context.membership_id),
        "role": context.role.value,
        "permissions": sorted(permission.value for permission in context.permissions),
    }


def create_policy_test_app() -> FastAPI:
    """Create isolated routes for testing authorization policies."""

    test_app = FastAPI(debug=False)

    test_app.add_exception_handler(
        RequestValidationError,
        request_validation_exception_handler,
    )

    test_app.add_exception_handler(
        AccessAuthenticationError,
        access_authentication_exception_handler,
    )

    test_app.add_exception_handler(
        AuthorizationError,
        authorization_exception_handler,
    )

    test_app.add_exception_handler(
        Exception,
        internal_server_error_handler,
    )

    @test_app.get("/policies/{organization_id}/context")
    async def read_context(
        context: OrganizationContextDependency,
    ) -> dict:
        return context_payload(context)

    @test_app.get("/policies/{organization_id}/admin")
    async def admin_only(
        context: Annotated[
            AuthorizationContext,
            Depends(require_roles(Role.ADMIN)),
        ],
    ) -> dict:
        return context_payload(context)

    @test_app.get("/policies/{organization_id}/engineer")
    async def engineer_only(
        context: Annotated[
            AuthorizationContext,
            Depends(require_roles(Role.ENGINEER)),
        ],
    ) -> dict:
        return context_payload(context)

    @test_app.get("/policies/{organization_id}/management")
    async def management_roles(
        context: Annotated[
            AuthorizationContext,
            Depends(
                require_roles(
                    Role.ADMIN,
                    Role.MANAGER,
                )
            ),
        ],
    ) -> dict:
        return context_payload(context)

    @test_app.get("/policies/{organization_id}/create")
    async def create_permission(
        context: Annotated[
            AuthorizationContext,
            Depends(require_permission(Permission.INCIDENT_CREATE)),
        ],
    ) -> dict:
        return context_payload(context)

    @test_app.get("/policies/{organization_id}/assign")
    async def assign_permission(
        context: Annotated[
            AuthorizationContext,
            Depends(require_permission(Permission.INCIDENT_ASSIGN)),
        ],
    ) -> dict:
        return context_payload(context)

    @test_app.get("/policies/{organization_id}/all")
    async def all_permissions(
        context: Annotated[
            AuthorizationContext,
            Depends(
                require_all_permissions(
                    Permission.INCIDENT_CREATE,
                    Permission.INCIDENT_ASSIGN,
                )
            ),
        ],
    ) -> dict:
        return context_payload(context)

    @test_app.get("/policies/{organization_id}/any")
    async def any_permission(
        context: Annotated[
            AuthorizationContext,
            Depends(
                require_any_permission(
                    Permission.INCIDENT_CREATE,
                    Permission.MEMBER_MANAGE,
                )
            ),
        ],
    ) -> dict:
        return context_payload(context)

    return test_app


@pytest_asyncio.fixture
async def rbac_policy_client(
    rbac_context: RBACTestContext,
) -> AsyncIterator[AsyncClient]:
    """Exercise real RBAC dependencies through test-only HTTP routes."""

    test_app = create_policy_test_app()

    async def override_current_user_db() -> AsyncIterator[AsyncSession]:
        async with rbac_context.factory() as session:
            yield session

    test_app.dependency_overrides[get_current_user_db] = override_current_user_db

    try:
        transport = ASGITransport(
            app=test_app,
            raise_app_exceptions=False,
        )

        async with AsyncClient(
            transport=transport,
            base_url="http://test",
        ) as client:
            yield client

    finally:
        test_app.dependency_overrides.clear()
