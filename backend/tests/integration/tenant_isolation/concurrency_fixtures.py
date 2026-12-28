import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from uuid import UUID, uuid4

from app.models.membership import OrganizationMembership
from app.models.organization import Organization
from app.models.user import User
from app.security.authorization import AuthorizationContext
from app.security.roles import Role
from security_fixtures import SecurityIdentity, create_security_identity
from sqlalchemy import delete, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

DEFAULT_CONCURRENCY_TIMEOUT = 15.0


@dataclass(frozen=True, slots=True)
class ConcurrentMembership:
    id: UUID
    user_id: UUID
    organization_id: UUID
    role: Role

    def authorization_context(self) -> AuthorizationContext:
        return AuthorizationContext(
            user_id=self.user_id,
            organization_id=self.organization_id,
            membership_id=self.id,
            role=self.role,
        )


@dataclass(frozen=True, slots=True)
class ConcurrentTenantData:
    organization_a_id: UUID
    organization_b_id: UUID
    organization_c_id: UUID
    unknown_organization_id: UUID

    user_a: SecurityIdentity
    user_b: SecurityIdentity
    user_c: SecurityIdentity
    user_d: SecurityIdentity
    user_e: SecurityIdentity
    user_f: SecurityIdentity

    membership_a_a: ConcurrentMembership
    membership_b_b: ConcurrentMembership
    membership_c_a: ConcurrentMembership
    membership_c_b: ConcurrentMembership
    membership_e_a: ConcurrentMembership
    membership_e_b: ConcurrentMembership

    @property
    def organization_ids(self) -> tuple[UUID, ...]:
        return (
            self.organization_a_id,
            self.organization_b_id,
            self.organization_c_id,
        )

    @property
    def identities(self) -> tuple[SecurityIdentity, ...]:
        return (
            self.user_a,
            self.user_b,
            self.user_c,
            self.user_d,
            self.user_e,
            self.user_f,
        )

    @property
    def user_ids(self) -> tuple[UUID, ...]:
        return tuple(identity.user_id for identity in self.identities)

    @property
    def memberships(self) -> tuple[ConcurrentMembership, ...]:
        return (
            self.membership_a_a,
            self.membership_b_b,
            self.membership_c_a,
            self.membership_c_b,
            self.membership_e_a,
            self.membership_e_b,
        )

    @property
    def context_a(self) -> AuthorizationContext:
        return self.membership_a_a.authorization_context()

    @property
    def context_b(self) -> AuthorizationContext:
        return self.membership_b_b.authorization_context()

    @property
    def context_c_a(self) -> AuthorizationContext:
        return self.membership_c_a.authorization_context()

    @property
    def context_c_b(self) -> AuthorizationContext:
        return self.membership_c_b.authorization_context()

    @property
    def context_e_a(self) -> AuthorizationContext:
        return self.membership_e_a.authorization_context()

    @property
    def context_e_b(self) -> AuthorizationContext:
        return self.membership_e_b.authorization_context()


async def verify_concurrency_database(
    session: AsyncSession,
) -> None:
    result = await session.execute(text("SELECT current_database(), current_user"))

    database_name, database_user = result.one()

    if database_name != "incidentiq_test" or database_user != "incident_test":
        raise RuntimeError("Concurrency fixtures require the dedicated test database")


def make_concurrent_tenant_data() -> ConcurrentTenantData:
    organization_a_id = uuid4()
    organization_b_id = uuid4()
    organization_c_id = uuid4()

    user_a, user_b, user_c, user_d, user_e, user_f = (
        create_security_identity(uuid4()) for _ in range(6)
    )

    return ConcurrentTenantData(
        organization_a_id=organization_a_id,
        organization_b_id=organization_b_id,
        organization_c_id=organization_c_id,
        unknown_organization_id=uuid4(),
        user_a=user_a,
        user_b=user_b,
        user_c=user_c,
        user_d=user_d,
        user_e=user_e,
        user_f=user_f,
        membership_a_a=ConcurrentMembership(
            uuid4(),
            user_a.user_id,
            organization_a_id,
            Role.ADMIN,
        ),
        membership_b_b=ConcurrentMembership(
            uuid4(),
            user_b.user_id,
            organization_b_id,
            Role.ADMIN,
        ),
        membership_c_a=ConcurrentMembership(
            uuid4(),
            user_c.user_id,
            organization_a_id,
            Role.ENGINEER,
        ),
        membership_c_b=ConcurrentMembership(
            uuid4(),
            user_c.user_id,
            organization_b_id,
            Role.VIEWER,
        ),
        membership_e_a=ConcurrentMembership(
            uuid4(),
            user_e.user_id,
            organization_a_id,
            Role.VIEWER,
        ),
        membership_e_b=ConcurrentMembership(
            uuid4(),
            user_e.user_id,
            organization_b_id,
            Role.MANAGER,
        ),
    )


async def seed_concurrent_tenants(
    session_factory: async_sessionmaker[AsyncSession],
    data: ConcurrentTenantData,
) -> None:
    async with session_factory.begin() as session:
        await verify_concurrency_database(session)

        organizations = [
            Organization(
                id=organization_id,
                name=f"Concurrency Test Organization {label}",
                slug=f"concurrency20-{organization_id.hex}",
            )
            for label, organization_id in zip(
                ("A", "B", "C"),
                data.organization_ids,
                strict=True,
            )
        ]

        users = [
            User(
                id=identity.user_id,
                email=(f"concurrency20-{identity.user_id.hex}@example.com"),
                full_name=f"Concurrency Test User {label}",
                password_hash="concurrency-fixture-not-a-password-hash",
                is_active=True,
            )
            for label, identity in zip(
                ("A", "B", "C", "D", "E", "F"),
                data.identities,
                strict=True,
            )
        ]

        session.add_all(organizations)
        session.add_all(users)

        await session.flush()

        memberships = [
            OrganizationMembership(
                id=membership.id,
                user_id=membership.user_id,
                organization_id=membership.organization_id,
                role=membership.role.value,
            )
            for membership in data.memberships
        ]

        session.add_all(memberships)

        await session.flush()


async def cleanup_concurrent_tenants(
    session_factory: async_sessionmaker[AsyncSession],
    data: ConcurrentTenantData,
) -> None:
    async with session_factory.begin() as session:
        await verify_concurrency_database(session)

        await session.execute(
            delete(OrganizationMembership).where(
                OrganizationMembership.organization_id.in_(data.organization_ids)
            )
        )

        await session.execute(
            delete(Organization).where(Organization.id.in_(data.organization_ids))
        )

        await session.execute(delete(User).where(User.id.in_(data.user_ids)))


class AsyncRendezvous:
    """One-shot synchronization point for asynchronous tasks."""

    def __init__(
        self,
        parties: int,
        *,
        timeout: float = DEFAULT_CONCURRENCY_TIMEOUT,
    ) -> None:
        if type(parties) is not int or parties < 2:
            raise ValueError("At least two parties are required")

        if not timeout > 0:
            raise ValueError("Timeout must be positive")

        self._parties = parties
        self._timeout = timeout
        self._arrived = 0
        self._lock = asyncio.Lock()
        self._released = asyncio.Event()
        self._broken = False

    @property
    def arrived(self) -> int:
        return self._arrived

    @property
    def released(self) -> bool:
        return self._released.is_set() and not self._broken

    async def wait(self) -> None:
        async with self._lock:
            if self._broken:
                raise RuntimeError("Rendezvous is broken")

            if self._arrived >= self._parties:
                raise RuntimeError("Rendezvous is already full")

            self._arrived += 1

            if self._arrived == self._parties:
                self._released.set()

        try:
            await asyncio.wait_for(
                self._released.wait(),
                timeout=self._timeout,
            )
        except (TimeoutError, asyncio.CancelledError):
            self._broken = True
            self._released.set()
            raise

        if self._broken:
            raise RuntimeError("Rendezvous is broken")


async def run_concurrently[T](
    *operations: Callable[[], Awaitable[T]],
    timeout: float = DEFAULT_CONCURRENCY_TIMEOUT,
) -> list[T]:
    if not operations:
        raise ValueError("At least one operation is required")

    if not timeout > 0:
        raise ValueError("Timeout must be positive")

    async def invoke(
        operation: Callable[[], Awaitable[T]],
    ) -> T:
        return await operation()

    tasks: list[asyncio.Task[T]] = []

    try:
        async with asyncio.timeout(timeout):
            async with asyncio.TaskGroup() as group:
                for operation in operations:
                    tasks.append(group.create_task(invoke(operation)))

    except BaseException:
        # TaskGroup cancels and awaits unfinished child tasks
        # before propagating failures to the caller.
        raise

    return [task.result() for task in tasks]
