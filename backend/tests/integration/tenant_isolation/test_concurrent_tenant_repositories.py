import asyncio
from dataclasses import dataclass
from uuid import UUID

import pytest
from app.models.membership import OrganizationMembership
from app.models.organization import Organization
from app.repositories.membership import MembershipRepository
from app.repositories.organization import OrganizationRepository
from app.security.authorization import AuthorizationContext
from app.security.exceptions import TenantIsolationError
from concurrency_fixtures import (
    AsyncRendezvous,
    ConcurrentTenantData,
    run_concurrently,
)
from sqlalchemy import select, text, true
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


@dataclass(frozen=True, slots=True)
class MembershipSnapshot:
    membership_id: UUID
    user_id: UUID
    organization_id: UUID
    role: str


def membership_snapshot(
    membership: OrganizationMembership | None,
) -> MembershipSnapshot | None:
    if membership is None:
        return None

    return MembershipSnapshot(
        membership_id=membership.id,
        user_id=membership.user_id,
        organization_id=membership.organization_id,
        role=membership.role,
    )


def get_context(
    data: ConcurrentTenantData,
    context_name: str,
) -> AuthorizationContext:
    return getattr(data, context_name)


def expected_memberships(
    data: ConcurrentTenantData,
    organization_id: UUID,
) -> set[MembershipSnapshot]:
    return {
        MembershipSnapshot(
            membership_id=membership.id,
            user_id=membership.user_id,
            organization_id=membership.organization_id,
            role=membership.role.value,
        )
        for membership in data.memberships
        if membership.organization_id == organization_id
    }


async def read_organization(
    factory: async_sessionmaker[AsyncSession],
    context: AuthorizationContext,
    rendezvous: AsyncRendezvous,
) -> UUID | None:
    async with factory() as session:
        async with session.begin():
            repository = OrganizationRepository(
                session=session,
                context=context,
            )

            await session.execute(text("SELECT 1"))
            await rendezvous.wait()

            organization = await repository.get_current()

            if organization is None:
                return None

            return organization.id


async def read_membership_by_id(
    factory: async_sessionmaker[AsyncSession],
    context: AuthorizationContext,
    membership_id: UUID,
    rendezvous: AsyncRendezvous,
) -> MembershipSnapshot | None:
    async with factory() as session:
        async with session.begin():
            repository = MembershipRepository(
                session=session,
                context=context,
            )

            await session.execute(text("SELECT 1"))
            await rendezvous.wait()

            membership = await repository.get_by_id(membership_id)

            return membership_snapshot(membership)


async def read_membership_by_user(
    factory: async_sessionmaker[AsyncSession],
    context: AuthorizationContext,
    user_id: UUID,
    rendezvous: AsyncRendezvous,
) -> MembershipSnapshot | None:
    async with factory() as session:
        async with session.begin():
            repository = MembershipRepository(
                session=session,
                context=context,
            )

            await session.execute(text("SELECT 1"))
            await rendezvous.wait()

            membership = await repository.get_by_user_id(user_id)

            return membership_snapshot(membership)


async def read_membership_list(
    factory: async_sessionmaker[AsyncSession],
    context: AuthorizationContext,
    rendezvous: AsyncRendezvous,
) -> list[MembershipSnapshot]:
    async with factory() as session:
        async with session.begin():
            repository = MembershipRepository(
                session=session,
                context=context,
            )

            await session.execute(text("SELECT 1"))
            await rendezvous.wait()

            memberships = await repository.list_memberships()

            return [
                MembershipSnapshot(
                    membership_id=membership.id,
                    user_id=membership.user_id,
                    organization_id=membership.organization_id,
                    role=membership.role,
                )
                for membership in memberships
            ]


class TestConcurrentOrganizationRepository:
    @pytest.mark.parametrize(
        ("first_context", "second_context"),
        [
            ("context_a", "context_b"),
            ("context_b", "context_a"),
            ("context_c_a", "context_c_b"),
            ("context_e_a", "context_e_b"),
            ("context_a", "context_e_a"),
            ("context_b", "context_c_b"),
            ("context_a", "context_a"),
            ("context_b", "context_b"),
        ],
    )
    async def test_concurrent_organization_reads(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        first_context,
        second_context,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        first = get_context(data, first_context)
        second = get_context(data, second_context)

        rendezvous = AsyncRendezvous(2)

        results = await run_concurrently(
            lambda: read_organization(factory, first, rendezvous),
            lambda: read_organization(factory, second, rendezvous),
        )

        assert results == [
            first.organization_id,
            second.organization_id,
        ]

        assert rendezvous.arrived == 2
        assert rendezvous.released


class TestConcurrentMembershipByID:
    @pytest.mark.parametrize(
        ("context_name", "membership_name", "allowed"),
        [
            ("context_a", "membership_a_a", True),
            ("context_a", "membership_c_a", True),
            ("context_a", "membership_e_a", True),
            ("context_b", "membership_b_b", True),
            ("context_b", "membership_c_b", True),
            ("context_b", "membership_e_b", True),
            ("context_a", "membership_b_b", False),
            ("context_a", "membership_c_b", False),
            ("context_a", "membership_e_b", False),
            ("context_b", "membership_a_a", False),
            ("context_b", "membership_c_a", False),
            ("context_b", "membership_e_a", False),
        ],
    )
    async def test_membership_id_isolation(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        context_name,
        membership_name,
        allowed,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        context = get_context(data, context_name)
        target = getattr(data, membership_name)
        owner_context = target.authorization_context()

        rendezvous = AsyncRendezvous(2)

        requested, owner = await run_concurrently(
            lambda: read_membership_by_id(
                factory,
                context,
                target.id,
                rendezvous,
            ),
            lambda: read_membership_by_id(
                factory,
                owner_context,
                target.id,
                rendezvous,
            ),
        )

        expected = MembershipSnapshot(
            membership_id=target.id,
            user_id=target.user_id,
            organization_id=target.organization_id,
            role=target.role.value,
        )

        assert owner == expected

        if allowed:
            assert requested == expected
        else:
            assert requested is None

        assert rendezvous.released


class TestConcurrentMembershipByUser:
    @pytest.mark.parametrize(
        ("context_name", "user_name", "allowed"),
        [
            ("context_a", "user_a", True),
            ("context_a", "user_b", False),
            ("context_a", "user_c", True),
            ("context_a", "user_d", False),
            ("context_a", "user_e", True),
            ("context_a", "user_f", False),
            ("context_b", "user_a", False),
            ("context_b", "user_b", True),
            ("context_b", "user_c", True),
            ("context_b", "user_d", False),
            ("context_b", "user_e", True),
            ("context_b", "user_f", False),
        ],
    )
    async def test_user_membership_isolation(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        context_name,
        user_name,
        allowed,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        context = get_context(data, context_name)
        identity = getattr(data, user_name)

        other_context = (
            data.context_b
            if context.organization_id == data.organization_a_id
            else data.context_a
        )

        rendezvous = AsyncRendezvous(2)

        requested, other = await run_concurrently(
            lambda: read_membership_by_user(
                factory,
                context,
                identity.user_id,
                rendezvous,
            ),
            lambda: read_membership_by_user(
                factory,
                other_context,
                identity.user_id,
                rendezvous,
            ),
        )

        expected_requested = next(
            (
                membership
                for membership in expected_memberships(
                    data,
                    context.organization_id,
                )
                if membership.user_id == identity.user_id
            ),
            None,
        )

        expected_other = next(
            (
                membership
                for membership in expected_memberships(
                    data,
                    other_context.organization_id,
                )
                if membership.user_id == identity.user_id
            ),
            None,
        )

        assert (expected_requested is not None) is allowed
        assert requested == expected_requested
        assert other == expected_other

        if requested is not None and other is not None:
            assert requested.organization_id != other.organization_id
            assert requested.membership_id != other.membership_id

        assert rendezvous.released


class TestConcurrentMembershipListing:
    @pytest.mark.parametrize(
        ("first_context", "second_context"),
        [
            ("context_a", "context_b"),
            ("context_b", "context_a"),
            ("context_c_a", "context_c_b"),
            ("context_e_a", "context_e_b"),
            ("context_a", "context_c_a"),
            ("context_b", "context_e_b"),
            ("context_a", "context_a"),
            ("context_b", "context_b"),
        ],
    )
    async def test_concurrent_membership_lists(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        first_context,
        second_context,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        first = get_context(data, first_context)
        second = get_context(data, second_context)

        rendezvous = AsyncRendezvous(2)

        first_rows, second_rows = await run_concurrently(
            lambda: read_membership_list(factory, first, rendezvous),
            lambda: read_membership_list(factory, second, rendezvous),
        )

        assert len(first_rows) == 3
        assert len(second_rows) == 3

        assert set(first_rows) == expected_memberships(
            data,
            first.organization_id,
        )

        assert set(second_rows) == expected_memberships(
            data,
            second.organization_id,
        )

        first_ids = {row.membership_id for row in first_rows}

        second_ids = {row.membership_id for row in second_rows}

        if first.organization_id != second.organization_id:
            assert first_ids.isdisjoint(second_ids)
        else:
            assert first_ids == second_ids

        assert rendezvous.released


class TestConcurrentRepositoryOverlap:
    @pytest.mark.parametrize(
        "context_names",
        [
            ("context_a", "context_b"),
            ("context_c_a", "context_c_b"),
            ("context_a", "context_b", "context_e_a"),
            (
                "context_a",
                "context_b",
                "context_c_a",
                "context_e_b",
            ),
        ],
    )
    async def test_repository_sql_execution_overlap(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        monkeypatch,
        context_names,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        rendezvous = AsyncRendezvous(len(context_names))

        original_execute = AsyncSession.execute

        observed_sessions = []
        observed_backend_pids = []

        async def synchronized_execute(
            session,
            statement,
            *args,
            **kwargs,
        ):
            if (
                isinstance(statement, type(select(Organization)))
                and Organization.__table__ in statement.get_final_froms()
            ):
                pid_result = await original_execute(
                    session,
                    text("SELECT pg_backend_pid()"),
                )

                observed_sessions.append(session)
                observed_backend_pids.append(pid_result.scalar_one())

                await rendezvous.wait()

            return await original_execute(
                session,
                statement,
                *args,
                **kwargs,
            )

        monkeypatch.setattr(
            AsyncSession,
            "execute",
            synchronized_execute,
        )

        async def operation(context):
            async with factory() as session:
                async with session.begin():
                    repository = OrganizationRepository(
                        session=session,
                        context=context,
                    )

                    organization = await repository.get_current()

                    assert organization is not None

                    return organization.id

        contexts = [get_context(data, name) for name in context_names]

        results = await run_concurrently(
            *(lambda context=context: operation(context) for context in contexts)
        )

        assert results == [context.organization_id for context in contexts]

        assert rendezvous.arrived == len(contexts)
        assert rendezvous.released

        assert len({id(session) for session in observed_sessions}) == len(contexts)

        assert len(set(observed_backend_pids)) == len(contexts)


class TestConcurrentIdentityMapIsolation:
    @pytest.mark.parametrize(
        ("first_context", "second_context"),
        [
            ("context_a", "context_a"),
            ("context_b", "context_b"),
            ("context_a", "context_c_a"),
            ("context_b", "context_e_b"),
        ],
    )
    async def test_same_row_has_independent_orm_instances(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        first_context,
        second_context,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        first = get_context(data, first_context)
        second = get_context(data, second_context)

        loaded = AsyncRendezvous(2)
        changed = asyncio.Event()
        observed = asyncio.Event()

        async def mutate_local_object():
            async with factory() as session:
                repository = OrganizationRepository(
                    session=session,
                    context=first,
                )

                organization = await repository.get_current()

                assert organization is not None

                original_name = organization.name

                await loaded.wait()

                organization.name = "Local unflushed mutation"

                changed.set()

                await asyncio.wait_for(
                    observed.wait(),
                    timeout=10,
                )

                assert organization.name == "Local unflushed mutation"

                await session.rollback()

                return organization, original_name

        async def observe_independent_object():
            async with factory() as session:
                repository = OrganizationRepository(
                    session=session,
                    context=second,
                )

                organization = await repository.get_current()

                assert organization is not None

                await loaded.wait()

                await asyncio.wait_for(
                    changed.wait(),
                    timeout=10,
                )

                original_name = organization.name

                assert original_name != "Local unflushed mutation"

                observed.set()

                return organization, original_name

        first_result, second_result = await run_concurrently(
            mutate_local_object,
            observe_independent_object,
        )

        first_object, first_name = first_result
        second_object, second_name = second_result

        assert first_object is not second_object
        assert first_name == second_name

        async with factory() as session:
            repository = OrganizationRepository(
                session=session,
                context=first,
            )

            organization = await repository.get_current()

            assert organization is not None
            assert organization.name == first_name


class TestConcurrentOwnershipValidation:
    @pytest.mark.parametrize(
        ("context_name", "foreign_membership_name"),
        [
            ("context_a", "membership_b_b"),
            ("context_b", "membership_a_a"),
            ("context_c_a", "membership_c_b"),
            ("context_e_b", "membership_e_a"),
        ],
    )
    async def test_faulty_predicate_cannot_expose_foreign_row(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        monkeypatch,
        context_name,
        foreign_membership_name,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        context = get_context(data, context_name)

        foreign = getattr(
            data,
            foreign_membership_name,
        )

        rendezvous = AsyncRendezvous(2)

        async def faulty_repository_operation():
            async with factory() as session:
                repository = MembershipRepository(
                    session=session,
                    context=context,
                )

                # Deliberately disable only this instance's
                # SQL-level tenant predicate.
                monkeypatch.setattr(
                    repository,
                    "_tenant_predicate",
                    lambda column: true(),
                )

                await session.execute(text("SELECT 1"))
                await rendezvous.wait()

                with pytest.raises(TenantIsolationError):
                    await repository.get_by_id(foreign.id)

                return "ownership-rejected"

        async def unaffected_repository_operation():
            return await read_membership_by_id(
                factory,
                foreign.authorization_context(),
                foreign.id,
                rendezvous,
            )

        rejected, unaffected = await run_concurrently(
            faulty_repository_operation,
            unaffected_repository_operation,
        )

        assert rejected == "ownership-rejected"

        assert unaffected == MembershipSnapshot(
            membership_id=foreign.id,
            user_id=foreign.user_id,
            organization_id=foreign.organization_id,
            role=foreign.role.value,
        )

        assert rendezvous.released


class TestConcurrentTransactionIndependence:
    @pytest.mark.parametrize(
        ("writer_context", "reader_context"),
        [
            ("context_a", "context_b"),
            ("context_b", "context_a"),
            ("context_c_a", "context_c_b"),
            ("context_e_b", "context_e_a"),
        ],
    )
    async def test_rollback_does_not_affect_other_session(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        writer_context,
        reader_context,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        writer = get_context(data, writer_context)
        reader = get_context(data, reader_context)

        writer_flushed = asyncio.Event()
        reader_started = asyncio.Event()
        writer_rolled_back = asyncio.Event()

        async def write_then_rollback():
            async with factory() as session:
                repository = OrganizationRepository(
                    session=session,
                    context=writer,
                )

                organization = await repository.get_current()

                assert organization is not None

                original_name = organization.name

                organization.name = "Uncommitted concurrency mutation"

                await session.flush()

                writer_flushed.set()

                await asyncio.wait_for(
                    reader_started.wait(),
                    timeout=10,
                )

                await session.rollback()

                writer_rolled_back.set()

                return original_name

        async def read_during_and_after_rollback():
            await asyncio.wait_for(
                writer_flushed.wait(),
                timeout=10,
            )

            async with factory() as session:
                async with session.begin():
                    repository = OrganizationRepository(
                        session=session,
                        context=reader,
                    )

                    before = await repository.get_current()

                    assert before is not None

                    before_snapshot = (
                        before.id,
                        before.name,
                    )

                    reader_started.set()

                    await asyncio.wait_for(
                        writer_rolled_back.wait(),
                        timeout=10,
                    )

                    assert session.in_transaction()

                    after = await repository.get_current()

                    assert after is not None

                    after_snapshot = (
                        after.id,
                        after.name,
                    )

                    assert before_snapshot == after_snapshot

                    return after_snapshot

        original_name, reader_result = await run_concurrently(
            write_then_rollback,
            read_during_and_after_rollback,
        )

        assert reader_result[0] == reader.organization_id

        assert reader_result[1] != "Uncommitted concurrency mutation"

        async with factory() as session:
            repository = OrganizationRepository(
                session=session,
                context=writer,
            )

            organization = await repository.get_current()

            assert organization is not None
            assert organization.name == original_name


class TestConcurrentRepositoryRepeatability:
    @pytest.mark.parametrize(
        ("first_context", "second_context"),
        [
            ("context_a", "context_b"),
            ("context_b", "context_a"),
            ("context_c_a", "context_c_b"),
            ("context_e_a", "context_e_b"),
        ],
    )
    async def test_repeated_repository_operations(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        first_context,
        second_context,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        first = get_context(data, first_context)
        second = get_context(data, second_context)

        for _ in range(5):
            rendezvous = AsyncRendezvous(4)

            results = await run_concurrently(
                lambda: read_organization(
                    factory,
                    first,
                    rendezvous,
                ),
                lambda: read_organization(
                    factory,
                    second,
                    rendezvous,
                ),
                lambda: read_membership_list(
                    factory,
                    first,
                    rendezvous,
                ),
                lambda: read_membership_list(
                    factory,
                    second,
                    rendezvous,
                ),
            )

            first_org, second_org, first_rows, second_rows = results

            assert first_org == first.organization_id
            assert second_org == second.organization_id

            assert set(first_rows) == expected_memberships(
                data,
                first.organization_id,
            )

            assert set(second_rows) == expected_memberships(
                data,
                second.organization_id,
            )

            assert rendezvous.arrived == 4
            assert rendezvous.released
