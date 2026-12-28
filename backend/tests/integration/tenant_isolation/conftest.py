"""PostgreSQL fixtures for tenant isolation integration tests."""

from collections.abc import AsyncIterator
from dataclasses import dataclass
from uuid import uuid4

import pytest
from app.api.dependencies.current_user import get_current_user_db
from app.database.session import create_session_factory
from app.main import app
from app.models.membership import OrganizationMembership
from app.models.organization import Organization
from app.models.user import User
from app.security.authorization import AuthorizationContext
from app.security.roles import Role
from concurrency_fixtures import (
    ConcurrentTenantData,
    cleanup_concurrent_tenants,
    make_concurrent_tenant_data,
    seed_concurrent_tenants,
)
from httpx import ASGITransport, AsyncClient
from security_fixtures import (
    AdversarialTenantData,
    create_security_identity,
)
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)


@dataclass(frozen=True, slots=True)
class TenantTestData:
    """Related database records for tenant isolation tests."""

    organization_a: Organization
    organization_b: Organization
    organization_c: Organization

    user_a: User
    user_b: User
    user_c: User
    user_d: User
    user_e: User
    user_f: User

    membership_a_a: OrganizationMembership
    membership_b_b: OrganizationMembership
    membership_c_a: OrganizationMembership
    membership_c_b: OrganizationMembership
    membership_e_a: OrganizationMembership
    membership_e_b: OrganizationMembership

    @property
    def organizations(self) -> tuple[Organization, ...]:
        """Return every organization created by this fixture."""

        return (
            self.organization_a,
            self.organization_b,
            self.organization_c,
        )

    @property
    def users(self) -> tuple[User, ...]:
        """Return every user created by this fixture."""

        return (
            self.user_a,
            self.user_b,
            self.user_c,
            self.user_d,
            self.user_e,
            self.user_f,
        )

    @property
    def memberships(self) -> tuple[OrganizationMembership, ...]:
        """Return every membership created by this fixture."""

        return (
            self.membership_a_a,
            self.membership_b_b,
            self.membership_c_a,
            self.membership_c_b,
            self.membership_e_a,
            self.membership_e_b,
        )

    @staticmethod
    def context_for(
        membership: OrganizationMembership,
    ) -> AuthorizationContext:
        """Construct a context from a persisted test membership."""

        return AuthorizationContext(
            user_id=membership.user_id,
            organization_id=membership.organization_id,
            membership_id=membership.id,
            role=Role(membership.role),
        )

    @property
    def context_a(self) -> AuthorizationContext:
        """Return the administrator context for organization A."""

        return self.context_for(self.membership_a_a)

    @property
    def context_b(self) -> AuthorizationContext:
        """Return the administrator context for organization B."""

        return self.context_for(self.membership_b_b)

    @property
    def context_c_a(self) -> AuthorizationContext:
        """Return shared user C's organization A context."""

        return self.context_for(self.membership_c_a)

    @property
    def context_c_b(self) -> AuthorizationContext:
        """Return shared user C's organization B context."""

        return self.context_for(self.membership_c_b)

    @property
    def context_e_a(self) -> AuthorizationContext:
        """Return shared user E's organization A context."""

        return self.context_for(self.membership_e_a)

    @property
    def context_e_b(self) -> AuthorizationContext:
        """Return shared user E's organization B context."""

        return self.context_for(self.membership_e_b)


def make_organization(label: str) -> Organization:
    """Create an organization with a unique test identifier."""

    organization_id = uuid4()

    return Organization(
        id=organization_id,
        name=f"Tenant Integration Organization {label}",
        slug=f"tenant20-{organization_id.hex}",
    )


def make_user(label: str) -> User:
    """Create a synthetic user for repository testing."""

    user_id = uuid4()

    return User(
        id=user_id,
        email=f"tenant20-{user_id.hex}@example.com",
        full_name=f"Tenant Integration User {label}",
        password_hash="integration-fixture-not-a-valid-password-hash",
        is_active=True,
    )


def make_membership(
    *,
    user: User,
    organization: Organization,
    role: Role,
) -> OrganizationMembership:
    """Create a membership connecting a user to an organization."""

    return OrganizationMembership(
        id=uuid4(),
        user_id=user.id,
        organization_id=organization.id,
        role=role.value,
    )


@pytest.fixture
async def tenant_data(
    db_session: AsyncSession,
) -> TenantTestData:
    """Insert tenant test records inside the existing test transaction."""

    identity = (
        await db_session.execute(text("SELECT current_database(), current_user"))
    ).one()

    if tuple(identity) != ("incidentiq_test", "incident_test"):
        raise RuntimeError(
            "Tenant integration tests require the dedicated test database"
        )

    organization_a = make_organization("A")
    organization_b = make_organization("B")
    organization_c = make_organization("C")

    user_a = make_user("A")
    user_b = make_user("B")
    user_c = make_user("C")
    user_d = make_user("D")
    user_e = make_user("E")
    user_f = make_user("F")

    db_session.add_all(
        [
            organization_a,
            organization_b,
            organization_c,
            user_a,
            user_b,
            user_c,
            user_d,
            user_e,
            user_f,
        ]
    )

    await db_session.flush()

    membership_a_a = make_membership(
        user=user_a,
        organization=organization_a,
        role=Role.ADMIN,
    )

    membership_b_b = make_membership(
        user=user_b,
        organization=organization_b,
        role=Role.ADMIN,
    )

    membership_c_a = make_membership(
        user=user_c,
        organization=organization_a,
        role=Role.ENGINEER,
    )

    membership_c_b = make_membership(
        user=user_c,
        organization=organization_b,
        role=Role.VIEWER,
    )

    membership_e_a = make_membership(
        user=user_e,
        organization=organization_a,
        role=Role.VIEWER,
    )

    membership_e_b = make_membership(
        user=user_e,
        organization=organization_b,
        role=Role.MANAGER,
    )

    db_session.add_all(
        [
            membership_a_a,
            membership_b_b,
            membership_c_a,
            membership_c_b,
            membership_e_a,
            membership_e_b,
        ]
    )

    await db_session.flush()

    return TenantTestData(
        organization_a=organization_a,
        organization_b=organization_b,
        organization_c=organization_c,
        user_a=user_a,
        user_b=user_b,
        user_c=user_c,
        user_d=user_d,
        user_e=user_e,
        user_f=user_f,
        membership_a_a=membership_a_a,
        membership_b_b=membership_b_b,
        membership_c_a=membership_c_a,
        membership_c_b=membership_c_b,
        membership_e_a=membership_e_a,
        membership_e_b=membership_e_b,
    )


@pytest.fixture
def adversarial_data(
    tenant_data: TenantTestData,
) -> AdversarialTenantData:
    """Reuse persisted tenant fixtures with signed access tokens."""

    return AdversarialTenantData(
        user_a=create_security_identity(tenant_data.user_a.id),
        user_b=create_security_identity(tenant_data.user_b.id),
        user_c=create_security_identity(tenant_data.user_c.id),
        user_d=create_security_identity(tenant_data.user_d.id),
        user_e=create_security_identity(tenant_data.user_e.id),
        user_f=create_security_identity(tenant_data.user_f.id),
        organization_a_id=tenant_data.organization_a.id,
        organization_b_id=tenant_data.organization_b.id,
        organization_c_id=tenant_data.organization_c.id,
        unknown_organization_id=uuid4(),
    )


@pytest.fixture
async def security_client(
    db_session: AsyncSession,
) -> AsyncIterator[AsyncClient]:
    """Exercise production authorization using the test session."""

    async def override_current_user_db() -> AsyncIterator[AsyncSession]:
        yield db_session

    original_overrides = app.dependency_overrides.copy()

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
        app.dependency_overrides.update(original_overrides)


@pytest.fixture
def concurrency_session_factory(
    test_engine: AsyncEngine,
) -> async_sessionmaker[AsyncSession]:
    return create_session_factory(test_engine)


@pytest.fixture
async def concurrent_tenant_data(
    concurrency_session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[ConcurrentTenantData]:
    data = make_concurrent_tenant_data()

    try:
        await seed_concurrent_tenants(
            concurrency_session_factory,
            data,
        )

        yield data

    finally:
        await cleanup_concurrent_tenants(
            concurrency_session_factory,
            data,
        )


@pytest.fixture
async def concurrent_security_client(
    concurrency_session_factory: async_sessionmaker[AsyncSession],
    concurrent_tenant_data: ConcurrentTenantData,
) -> AsyncIterator[AsyncClient]:
    async def override_current_user_db() -> AsyncIterator[AsyncSession]:
        async with concurrency_session_factory() as session:
            yield session

    original_overrides = app.dependency_overrides.copy()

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
        app.dependency_overrides.update(original_overrides)
