import asyncio
from uuid import UUID

import pytest
from app.models.organization import Organization
from app.repositories.membership import MembershipRepository
from app.repositories.organization import OrganizationRepository
from app.security.authorization import AuthorizationContext
from app.security.exceptions import TenantIsolationError
from app.security.permissions import Permission
from concurrency_fixtures import (
    AsyncRendezvous,
    ConcurrentTenantData,
    run_concurrently,
)
from httpx import AsyncClient
from security_fixtures import organization_url
from sqlalchemy import text, true
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

WAIT_TIMEOUT = 10.0

CONTEXT_PAIRS = [
    ("context_a", "context_b"),
    ("context_b", "context_a"),
    ("context_c_a", "context_c_b"),
    ("context_c_b", "context_c_a"),
    ("context_e_a", "context_e_b"),
    ("context_e_b", "context_e_a"),
]

HTTP_PAIRS = [
    ("user_a", "organization_a_id", "user_b", "organization_b_id"),
    ("user_b", "organization_b_id", "user_a", "organization_a_id"),
    ("user_c", "organization_a_id", "user_c", "organization_b_id"),
    ("user_c", "organization_b_id", "user_c", "organization_a_id"),
    ("user_e", "organization_a_id", "user_e", "organization_b_id"),
    ("user_e", "organization_b_id", "user_e", "organization_a_id"),
]

INTERNAL_ERROR_BODY = {
    "detail": {
        "code": "INTERNAL_SERVER_ERROR",
        "message": "An unexpected error occurred",
    },
}

FORBIDDEN_ERROR_BODY = {
    "detail": {
        "code": "INSUFFICIENT_PERMISSIONS",
        "message": "You do not have permission to perform this action",
    },
}

SYNTHETIC_SECRET = "synthetic-failure-private-marker"


def get_context(
    data: ConcurrentTenantData,
    name: str,
) -> AuthorizationContext:
    return getattr(data, name)


def expected_membership_ids(
    data: ConcurrentTenantData,
    organization_id: UUID,
) -> set[UUID]:
    return {
        membership.id
        for membership in data.memberships
        if membership.organization_id == organization_id
    }


async def wait_for_event(event: asyncio.Event) -> None:
    await asyncio.wait_for(
        event.wait(),
        timeout=WAIT_TIMEOUT,
    )


async def assert_organization(
    session: AsyncSession,
    context: AuthorizationContext,
) -> Organization:
    repository = OrganizationRepository(
        session=session,
        context=context,
    )

    organization = await repository.get_current()

    assert organization is not None
    assert organization.id == context.organization_id

    return organization


async def assert_memberships(
    session: AsyncSession,
    context: AuthorizationContext,
    data: ConcurrentTenantData,
) -> None:
    repository = MembershipRepository(
        session=session,
        context=context,
    )

    memberships = await repository.list_memberships()

    assert len(memberships) == 3

    assert {membership.id for membership in memberships} == expected_membership_ids(
        data,
        context.organization_id,
    )

    assert all(
        membership.organization_id == context.organization_id
        for membership in memberships
    )


async def assert_fresh_session(
    factory: async_sessionmaker[AsyncSession],
    context: AuthorizationContext,
    data: ConcurrentTenantData,
) -> None:
    async with factory() as session:
        async with session.begin():
            result = await session.execute(text("SELECT 1"))

            assert result.scalar_one() == 1

            await assert_organization(session, context)

            await assert_memberships(
                session,
                context,
                data,
            )


async def read_healthy_tenant(
    factory: async_sessionmaker[AsyncSession],
    context: AuthorizationContext,
    data: ConcurrentTenantData,
    rendezvous: AsyncRendezvous,
) -> UUID:
    async with factory() as session:
        async with session.begin():
            await session.execute(text("SELECT 1"))

            await rendezvous.wait()

            organization = await assert_organization(
                session,
                context,
            )

            await assert_memberships(
                session,
                context,
                data,
            )

            return organization.id


def assert_context_unchanged(
    context: AuthorizationContext,
    snapshot: tuple,
) -> None:
    assert (
        context.user_id,
        context.organization_id,
        context.membership_id,
        context.role,
        context.permissions,
    ) == snapshot


def context_snapshot(
    context: AuthorizationContext,
) -> tuple:
    return (
        context.user_id,
        context.organization_id,
        context.membership_id,
        context.role,
        context.permissions,
    )


class TestConcurrentDatabaseFailures:
    @pytest.mark.parametrize(
        ("failed_context_name", "healthy_context_name"),
        CONTEXT_PAIRS,
    )
    async def test_database_failure_is_tenant_local(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        failed_context_name,
        healthy_context_name,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        failed_context = get_context(
            data,
            failed_context_name,
        )

        healthy_context = get_context(
            data,
            healthy_context_name,
        )

        rendezvous = AsyncRendezvous(2)
        failure_observed = asyncio.Event()

        async def failing_operation():
            async with factory() as session:
                with pytest.raises(DBAPIError):
                    async with session.begin():
                        await assert_organization(
                            session,
                            failed_context,
                        )

                        await rendezvous.wait()

                        try:
                            await session.execute(text("SELECT 1 / 0"))
                        except DBAPIError:
                            failure_observed.set()
                            raise

                assert not session.in_transaction()

                async with session.begin():
                    await assert_organization(
                        session,
                        failed_context,
                    )

                return failed_context.organization_id

        async def healthy_operation():
            async with factory() as session:
                async with session.begin():
                    await session.execute(text("SELECT 1"))

                    await rendezvous.wait()

                    await wait_for_event(failure_observed)

                    organization = await assert_organization(
                        session,
                        healthy_context,
                    )

                    await assert_memberships(
                        session,
                        healthy_context,
                        data,
                    )

                    return organization.id

        results = await run_concurrently(
            failing_operation,
            healthy_operation,
        )

        assert rendezvous.released
        assert failure_observed.is_set()

        assert results == [
            failed_context.organization_id,
            healthy_context.organization_id,
        ]

        await assert_fresh_session(
            factory,
            failed_context,
            data,
        )


class TestConcurrentApplicationFailures:
    @pytest.mark.parametrize(
        ("failed_context_name", "healthy_context_name"),
        CONTEXT_PAIRS,
    )
    async def test_application_failure_rolls_back_changes(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        failed_context_name,
        healthy_context_name,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        failed_context = get_context(
            data,
            failed_context_name,
        )

        healthy_context = get_context(
            data,
            healthy_context_name,
        )

        rendezvous = AsyncRendezvous(2)
        mutation_flushed = asyncio.Event()
        healthy_read = asyncio.Event()

        async def failing_operation():
            async with factory() as session:
                original_name = None

                with pytest.raises(
                    RuntimeError,
                    match=SYNTHETIC_SECRET,
                ):
                    async with session.begin():
                        organization = await assert_organization(
                            session,
                            failed_context,
                        )

                        original_name = organization.name

                        await rendezvous.wait()

                        organization.name = SYNTHETIC_SECRET

                        await session.flush()

                        mutation_flushed.set()

                        await wait_for_event(healthy_read)

                        raise RuntimeError(SYNTHETIC_SECRET)

                assert not session.in_transaction()

                async with session.begin():
                    recovered = await assert_organization(
                        session,
                        failed_context,
                    )

                    assert recovered.name == original_name

                return original_name

        async def healthy_operation():
            async with factory() as session:
                async with session.begin():
                    await session.execute(text("SELECT 1"))

                    await rendezvous.wait()

                    await wait_for_event(mutation_flushed)

                    organization = await assert_organization(
                        session,
                        healthy_context,
                    )

                    assert organization.name != SYNTHETIC_SECRET

                    await assert_memberships(
                        session,
                        healthy_context,
                        data,
                    )

                    healthy_read.set()

                    return organization.id

        original_name, healthy_id = await run_concurrently(
            failing_operation,
            healthy_operation,
        )

        assert rendezvous.released
        assert mutation_flushed.is_set()
        assert healthy_read.is_set()

        assert healthy_id == healthy_context.organization_id

        async with factory() as session:
            organization = await assert_organization(
                session,
                failed_context,
            )

            assert organization.name == original_name


class TestConcurrentOwnershipFailures:
    @pytest.mark.parametrize(
        ("failed_context_name", "healthy_context_name"),
        CONTEXT_PAIRS,
    )
    async def test_ownership_failure_does_not_escape_tenant(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        monkeypatch,
        failed_context_name,
        healthy_context_name,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        failed_context = get_context(
            data,
            failed_context_name,
        )

        healthy_context = get_context(
            data,
            healthy_context_name,
        )

        rendezvous = AsyncRendezvous(2)

        foreign_membership_id = healthy_context.membership_id

        async def failing_operation():
            async with factory() as session:
                async with session.begin():
                    repository = MembershipRepository(
                        session=session,
                        context=failed_context,
                    )

                    assert await repository.get_by_id(foreign_membership_id) is None

                    monkeypatch.setattr(
                        repository,
                        "_tenant_predicate",
                        lambda column: true(),
                    )

                    await rendezvous.wait()

                    with pytest.raises(TenantIsolationError):
                        await repository.get_by_id(foreign_membership_id)

                    recovered_repository = MembershipRepository(
                        session=session,
                        context=failed_context,
                    )

                    own_membership = await recovered_repository.get_by_id(
                        failed_context.membership_id
                    )

                    assert own_membership is not None

                    assert (
                        own_membership.organization_id == failed_context.organization_id
                    )

                    return own_membership.id

        async def healthy_operation():
            async with factory() as session:
                async with session.begin():
                    await session.execute(text("SELECT 1"))

                    await rendezvous.wait()

                    repository = MembershipRepository(
                        session=session,
                        context=healthy_context,
                    )

                    membership = await repository.get_by_id(foreign_membership_id)

                    assert membership is not None

                    assert membership.organization_id == healthy_context.organization_id

                    return membership.id

        results = await run_concurrently(
            failing_operation,
            healthy_operation,
        )

        assert rendezvous.released

        assert results == [
            failed_context.membership_id,
            healthy_context.membership_id,
        ]

        await assert_fresh_session(
            factory,
            failed_context,
            data,
        )


class TestConcurrentTransactionRecovery:
    @pytest.mark.parametrize(
        ("failed_context_name", "healthy_context_name"),
        CONTEXT_PAIRS,
    )
    async def test_aborted_transaction_requires_rollback(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        failed_context_name,
        healthy_context_name,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        failed_context = get_context(
            data,
            failed_context_name,
        )

        healthy_context = get_context(
            data,
            healthy_context_name,
        )

        rendezvous = AsyncRendezvous(2)
        transaction_aborted = asyncio.Event()
        healthy_completed = asyncio.Event()

        async def failing_operation():
            async with factory() as session:
                await session.begin()

                await assert_organization(
                    session,
                    failed_context,
                )

                await rendezvous.wait()

                with pytest.raises(DBAPIError) as failure:
                    await session.execute(text("SELECT 1 / 0"))

                assert failure.value.orig.sqlstate == "22012"

                with pytest.raises(DBAPIError) as aborted:
                    await session.execute(text("SELECT 1"))

                assert aborted.value.orig.sqlstate == "25P02"

                transaction_aborted.set()

                await wait_for_event(healthy_completed)

                await session.rollback()

                assert not session.in_transaction()

                async with session.begin():
                    result = await session.execute(text("SELECT 1"))

                    assert result.scalar_one() == 1

                    await assert_organization(
                        session,
                        failed_context,
                    )

                    await assert_memberships(
                        session,
                        failed_context,
                        data,
                    )

                return failed_context.organization_id

        async def healthy_operation():
            async with factory() as session:
                async with session.begin():
                    await session.execute(text("SELECT 1"))

                    await rendezvous.wait()

                    await wait_for_event(transaction_aborted)

                    organization = await assert_organization(
                        session,
                        healthy_context,
                    )

                    await assert_memberships(
                        session,
                        healthy_context,
                        data,
                    )

                    healthy_completed.set()

                    return organization.id

        results = await run_concurrently(
            failing_operation,
            healthy_operation,
        )

        assert transaction_aborted.is_set()
        assert healthy_completed.is_set()

        assert results == [
            failed_context.organization_id,
            healthy_context.organization_id,
        ]


class TestConcurrentCancellationRecovery:
    @pytest.mark.parametrize(
        ("cancelled_context_name", "healthy_context_name"),
        CONTEXT_PAIRS,
    )
    async def test_cancelled_task_releases_transaction(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        cancelled_context_name,
        healthy_context_name,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        cancelled_context = get_context(
            data,
            cancelled_context_name,
        )

        healthy_context = get_context(
            data,
            healthy_context_name,
        )

        mutation_flushed = asyncio.Event()
        healthy_started = asyncio.Event()
        cancelled_cleanup = asyncio.Event()
        never_released = asyncio.Event()

        async with factory() as session:
            organization = await assert_organization(
                session,
                cancelled_context,
            )

            original_name = organization.name

        async def cancellable_operation():
            try:
                async with factory() as session:
                    async with session.begin():
                        organization = await assert_organization(
                            session,
                            cancelled_context,
                        )

                        organization.name = SYNTHETIC_SECRET

                        await session.flush()

                        mutation_flushed.set()

                        await never_released.wait()
            finally:
                cancelled_cleanup.set()

        async def healthy_operation():
            await wait_for_event(mutation_flushed)

            async with factory() as session:
                async with session.begin():
                    await session.execute(text("SELECT 1"))

                    healthy_started.set()

                    await wait_for_event(cancelled_cleanup)

                    organization = await assert_organization(
                        session,
                        healthy_context,
                    )

                    await assert_memberships(
                        session,
                        healthy_context,
                        data,
                    )

                    return organization.id

        cancelled_task = asyncio.create_task(cancellable_operation())

        healthy_task = asyncio.create_task(healthy_operation())

        try:
            await wait_for_event(mutation_flushed)

            await wait_for_event(healthy_started)

            cancelled_task.cancel()

            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(
                    cancelled_task,
                    timeout=WAIT_TIMEOUT,
                )

            healthy_id = await asyncio.wait_for(
                healthy_task,
                timeout=WAIT_TIMEOUT,
            )

            assert healthy_id == healthy_context.organization_id

            assert cancelled_task.cancelled()
            assert cancelled_cleanup.is_set()

        finally:
            for task in (cancelled_task, healthy_task):
                if not task.done():
                    task.cancel()

            await asyncio.gather(
                cancelled_task,
                healthy_task,
                return_exceptions=True,
            )

        async with factory() as session:
            recovered = await assert_organization(
                session,
                cancelled_context,
            )

            assert recovered.name == original_name

        await assert_fresh_session(
            factory,
            cancelled_context,
            data,
        )


class TestConcurrentContextContamination:
    @pytest.mark.parametrize(
        ("failed_context_name", "healthy_context_name"),
        CONTEXT_PAIRS,
    )
    async def test_failure_does_not_mutate_context(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        failed_context_name,
        healthy_context_name,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        failed_context = get_context(
            data,
            failed_context_name,
        )

        healthy_context = get_context(
            data,
            healthy_context_name,
        )

        failed_snapshot = context_snapshot(failed_context)
        healthy_snapshot = context_snapshot(healthy_context)

        failed_permissions = {
            permission: failed_context.has_permission(permission)
            for permission in Permission
        }

        healthy_permissions = {
            permission: healthy_context.has_permission(permission)
            for permission in Permission
        }

        rendezvous = AsyncRendezvous(2)

        async def failing_operation():
            async with factory() as session:
                with pytest.raises(RuntimeError):
                    async with session.begin():
                        await assert_organization(
                            session,
                            failed_context,
                        )

                        await rendezvous.wait()

                        raise RuntimeError(SYNTHETIC_SECRET)

                assert_context_unchanged(
                    failed_context,
                    failed_snapshot,
                )

                return failed_context.organization_id

        async def healthy_operation():
            return await read_healthy_tenant(
                factory,
                healthy_context,
                data,
                rendezvous,
            )

        results = await run_concurrently(
            failing_operation,
            healthy_operation,
        )

        assert results == [
            failed_context.organization_id,
            healthy_context.organization_id,
        ]

        assert_context_unchanged(
            failed_context,
            failed_snapshot,
        )

        assert_context_unchanged(
            healthy_context,
            healthy_snapshot,
        )

        for permission in Permission:
            assert (
                failed_context.has_permission(permission)
                == failed_permissions[permission]
            )

            assert (
                healthy_context.has_permission(permission)
                == healthy_permissions[permission]
            )

        await assert_fresh_session(
            factory,
            failed_context,
            data,
        )

        await assert_fresh_session(
            factory,
            healthy_context,
            data,
        )


class TestConcurrentHTTPFailureIsolation:
    @pytest.mark.parametrize(
        (
            "failed_identity_name",
            "failed_org_name",
            "healthy_identity_name",
            "healthy_org_name",
        ),
        HTTP_PAIRS,
    )
    async def test_http_failure_is_sanitized_and_isolated(
        self,
        concurrent_security_client: AsyncClient,
        concurrent_tenant_data,
        monkeypatch,
        failed_identity_name,
        failed_org_name,
        healthy_identity_name,
        healthy_org_name,
    ):
        client = concurrent_security_client
        data = concurrent_tenant_data

        failed_identity = getattr(
            data,
            failed_identity_name,
        )

        healthy_identity = getattr(
            data,
            healthy_identity_name,
        )

        failed_org_id = getattr(data, failed_org_name)
        healthy_org_id = getattr(data, healthy_org_name)

        rendezvous = AsyncRendezvous(2)

        original_get_current = OrganizationRepository.get_current

        async def injected_get_current(repository):
            await rendezvous.wait()

            if repository.organization_id == failed_org_id:
                raise SQLAlchemyError(SYNTHETIC_SECRET)

            return await original_get_current(repository)

        with monkeypatch.context() as patch:
            patch.setattr(
                OrganizationRepository,
                "get_current",
                injected_get_current,
            )

            async def failed_request():
                return await client.get(
                    organization_url(failed_org_id),
                    headers=failed_identity.authorization_headers(),
                )

            async def healthy_request():
                return await client.get(
                    organization_url(healthy_org_id),
                    headers=healthy_identity.authorization_headers(),
                )

            failed_response, healthy_response = await run_concurrently(
                failed_request,
                healthy_request,
            )

        assert rendezvous.released

        assert failed_response.status_code == 500
        assert failed_response.json() == INTERNAL_ERROR_BODY

        assert healthy_response.status_code == 200

        assert UUID(healthy_response.json()["id"]) == healthy_org_id

        assert SYNTHETIC_SECRET not in failed_response.text
        assert SYNTHETIC_SECRET not in healthy_response.text

        assert str(failed_org_id) not in healthy_response.text
        assert str(healthy_org_id) not in failed_response.text

        for response in (failed_response, healthy_response):
            assert "no-store" in response.headers["cache-control"].lower()

            assert response.headers["pragma"] == "no-cache"

            assert response.headers.get("x-request-id")

        assert (
            failed_response.headers["x-request-id"]
            != healthy_response.headers["x-request-id"]
        )

        recovered_response = await client.get(
            organization_url(failed_org_id),
            headers=failed_identity.authorization_headers(),
        )

        assert recovered_response.status_code == 200

        assert UUID(recovered_response.json()["id"]) == failed_org_id

        forbidden_response = await client.get(
            organization_url(data.organization_c_id),
            headers=failed_identity.authorization_headers(),
        )

        assert forbidden_response.status_code == 403

        assert forbidden_response.json() == FORBIDDEN_ERROR_BODY


class TestRepeatedFailureRecovery:
    @pytest.mark.parametrize(
        ("failed_context_name", "healthy_context_name"),
        CONTEXT_PAIRS,
    )
    async def test_repeated_failures_preserve_tenant_isolation(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        failed_context_name,
        healthy_context_name,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        failed_context = get_context(
            data,
            failed_context_name,
        )

        healthy_context = get_context(
            data,
            healthy_context_name,
        )

        failed_snapshot = context_snapshot(failed_context)
        healthy_snapshot = context_snapshot(healthy_context)

        for round_number in range(5):
            rendezvous = AsyncRendezvous(2)

            async def failing_operation():
                async with factory() as session:
                    if round_number % 2 == 0:
                        with pytest.raises(DBAPIError):
                            async with session.begin():
                                await assert_organization(
                                    session,
                                    failed_context,
                                )

                                await rendezvous.wait()

                                await session.execute(text("SELECT 1 / 0"))
                    else:
                        with pytest.raises(RuntimeError):
                            async with session.begin():
                                await assert_organization(
                                    session,
                                    failed_context,
                                )

                                await rendezvous.wait()

                                raise RuntimeError(SYNTHETIC_SECRET)

                    assert not session.in_transaction()

                    async with session.begin():
                        organization = await assert_organization(
                            session,
                            failed_context,
                        )

                        await assert_memberships(
                            session,
                            failed_context,
                            data,
                        )

                        return organization.id

            async def healthy_operation():
                return await read_healthy_tenant(
                    factory,
                    healthy_context,
                    data,
                    rendezvous,
                )

            results = await run_concurrently(
                failing_operation,
                healthy_operation,
            )

            assert rendezvous.released

            assert results == [
                failed_context.organization_id,
                healthy_context.organization_id,
            ]

            assert_context_unchanged(
                failed_context,
                failed_snapshot,
            )

            assert_context_unchanged(
                healthy_context,
                healthy_snapshot,
            )

        await assert_fresh_session(
            factory,
            failed_context,
            data,
        )

        await assert_fresh_session(
            factory,
            healthy_context,
            data,
        )
