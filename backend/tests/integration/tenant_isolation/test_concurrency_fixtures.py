import asyncio
from dataclasses import FrozenInstanceError
from unittest.mock import AsyncMock, Mock
from uuid import UUID

import pytest
from app.models.membership import OrganizationMembership
from app.models.organization import Organization
from app.models.user import User
from app.security.jwt import get_jwt_service
from app.security.roles import Role
from concurrency_fixtures import (
    AsyncRendezvous,
    ConcurrentTenantData,
    cleanup_concurrent_tenants,
    make_concurrent_tenant_data,
    run_concurrently,
    seed_concurrent_tenants,
    verify_concurrency_database,
)
from httpx import AsyncClient
from security_fixtures import organization_url
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


class TestConcurrencyDatabaseSafety:
    async def test_correct_database_identity(
        self,
        concurrency_session_factory: async_sessionmaker[AsyncSession],
    ) -> None:
        async with concurrency_session_factory() as session:
            await verify_concurrency_database(session)

    @pytest.mark.parametrize(
        ("database_name", "database_user"),
        [
            ("incidentiq", "incident_test"),
            ("incidentiq_test", "incident_admin"),
            ("incidentiq", "incident_admin"),
            ("postgres", "postgres"),
        ],
    )
    async def test_incorrect_database_identity_is_rejected(
        self,
        database_name: str,
        database_user: str,
    ) -> None:
        result = Mock()
        result.one.return_value = (
            database_name,
            database_user,
        )

        session = AsyncMock(spec=AsyncSession)
        session.execute.return_value = result

        with pytest.raises(
            RuntimeError,
            match="dedicated test database",
        ):
            await verify_concurrency_database(session)


class TestConcurrentFixtureMetadata:
    def test_expected_fixture_counts(
        self,
        concurrent_tenant_data: ConcurrentTenantData,
    ) -> None:
        assert len(concurrent_tenant_data.organization_ids) == 3
        assert len(concurrent_tenant_data.identities) == 6
        assert len(concurrent_tenant_data.memberships) == 6

    def test_unique_organization_identifiers(
        self,
        concurrent_tenant_data: ConcurrentTenantData,
    ) -> None:
        assert len(set(concurrent_tenant_data.organization_ids)) == 3

    def test_unique_user_identifiers(
        self,
        concurrent_tenant_data: ConcurrentTenantData,
    ) -> None:
        assert len(set(concurrent_tenant_data.user_ids)) == 6

    def test_unique_membership_identifiers(
        self,
        concurrent_tenant_data: ConcurrentTenantData,
    ) -> None:
        membership_ids = {
            membership.id for membership in concurrent_tenant_data.memberships
        }

        assert len(membership_ids) == 6

    def test_unknown_organization_identifier(
        self,
        concurrent_tenant_data: ConcurrentTenantData,
    ) -> None:
        assert isinstance(
            concurrent_tenant_data.unknown_organization_id,
            UUID,
        )

        assert (
            concurrent_tenant_data.unknown_organization_id
            not in concurrent_tenant_data.organization_ids
        )

    def test_fixture_metadata_is_immutable(
        self,
        concurrent_tenant_data: ConcurrentTenantData,
    ) -> None:
        with pytest.raises(FrozenInstanceError):
            setattr(
                concurrent_tenant_data,
                "organization_a_id",
                concurrent_tenant_data.organization_b_id,
            )

    def test_membership_metadata_is_immutable(
        self,
        concurrent_tenant_data: ConcurrentTenantData,
    ) -> None:
        with pytest.raises(FrozenInstanceError):
            setattr(
                concurrent_tenant_data.membership_a_a,
                "role",
                Role.VIEWER,
            )

    @pytest.mark.parametrize(
        ("context_name", "user_name", "organization_name", "role"),
        [
            ("context_a", "user_a", "a", Role.ADMIN),
            ("context_b", "user_b", "b", Role.ADMIN),
            ("context_c_a", "user_c", "a", Role.ENGINEER),
            ("context_c_b", "user_c", "b", Role.VIEWER),
            ("context_e_a", "user_e", "a", Role.VIEWER),
            ("context_e_b", "user_e", "b", Role.MANAGER),
        ],
    )
    def test_authorization_context_metadata(
        self,
        concurrent_tenant_data: ConcurrentTenantData,
        context_name: str,
        user_name: str,
        organization_name: str,
        role: Role,
    ) -> None:
        context = getattr(
            concurrent_tenant_data,
            context_name,
        )

        identity = getattr(
            concurrent_tenant_data,
            user_name,
        )

        organization_id = getattr(
            concurrent_tenant_data,
            f"organization_{organization_name}_id",
        )

        assert context.user_id == identity.user_id
        assert context.organization_id == organization_id
        assert context.role is role

        membership = next(
            item
            for item in concurrent_tenant_data.memberships
            if item.id == context.membership_id
        )

        assert membership.user_id == context.user_id
        assert membership.organization_id == context.organization_id
        assert membership.role is context.role

    @pytest.mark.parametrize(
        "user_name",
        [
            "user_a",
            "user_b",
            "user_c",
            "user_d",
            "user_e",
            "user_f",
        ],
    )
    def test_valid_security_identity(
        self,
        concurrent_tenant_data: ConcurrentTenantData,
        user_name: str,
    ) -> None:
        identity = getattr(
            concurrent_tenant_data,
            user_name,
        )

        claims = get_jwt_service().decode_access_token(identity.access_token)

        assert claims.user_id == identity.user_id


class TestCommittedFixtureVisibility:
    @pytest.mark.parametrize(
        "organization_name",
        ["a", "b", "c"],
    )
    async def test_organization_visible_in_new_session(
        self,
        concurrency_session_factory: async_sessionmaker[AsyncSession],
        concurrent_tenant_data: ConcurrentTenantData,
        organization_name: str,
    ) -> None:
        organization_id = getattr(
            concurrent_tenant_data,
            f"organization_{organization_name}_id",
        )

        async with concurrency_session_factory() as session:
            organization = await session.get(
                Organization,
                organization_id,
            )

            assert organization is not None
            assert organization.id == organization_id

    @pytest.mark.parametrize(
        "user_name",
        [
            "user_a",
            "user_b",
            "user_c",
            "user_d",
            "user_e",
            "user_f",
        ],
    )
    async def test_user_visible_in_new_session(
        self,
        concurrency_session_factory: async_sessionmaker[AsyncSession],
        concurrent_tenant_data: ConcurrentTenantData,
        user_name: str,
    ) -> None:
        identity = getattr(
            concurrent_tenant_data,
            user_name,
        )

        async with concurrency_session_factory() as session:
            user = await session.get(
                User,
                identity.user_id,
            )

            assert user is not None
            assert user.is_active is True

    @pytest.mark.parametrize(
        "membership_name",
        [
            "membership_a_a",
            "membership_b_b",
            "membership_c_a",
            "membership_c_b",
            "membership_e_a",
            "membership_e_b",
        ],
    )
    async def test_membership_visible_in_new_session(
        self,
        concurrency_session_factory: async_sessionmaker[AsyncSession],
        concurrent_tenant_data: ConcurrentTenantData,
        membership_name: str,
    ) -> None:
        expected = getattr(
            concurrent_tenant_data,
            membership_name,
        )

        async with concurrency_session_factory() as session:
            membership = await session.get(
                OrganizationMembership,
                expected.id,
            )

            assert membership is not None
            assert membership.user_id == expected.user_id
            assert membership.organization_id == expected.organization_id
            assert membership.role == expected.role.value

    async def test_empty_organization_has_no_memberships(
        self,
        concurrency_session_factory: async_sessionmaker[AsyncSession],
        concurrent_tenant_data: ConcurrentTenantData,
    ) -> None:
        async with concurrency_session_factory() as session:
            count = await session.scalar(
                select(func.count())
                .select_from(OrganizationMembership)
                .where(
                    OrganizationMembership.organization_id
                    == concurrent_tenant_data.organization_c_id
                )
            )

            assert count == 0

    @pytest.mark.parametrize(
        "user_name",
        ["user_d", "user_f"],
    )
    async def test_nonmember_has_no_memberships(
        self,
        concurrency_session_factory: async_sessionmaker[AsyncSession],
        concurrent_tenant_data: ConcurrentTenantData,
        user_name: str,
    ) -> None:
        identity = getattr(
            concurrent_tenant_data,
            user_name,
        )

        async with concurrency_session_factory() as session:
            count = await session.scalar(
                select(func.count())
                .select_from(OrganizationMembership)
                .where(OrganizationMembership.user_id == identity.user_id)
            )

            assert count == 0

    async def test_unknown_organization_is_not_persisted(
        self,
        concurrency_session_factory: async_sessionmaker[AsyncSession],
        concurrent_tenant_data: ConcurrentTenantData,
    ) -> None:
        async with concurrency_session_factory() as session:
            organization = await session.get(
                Organization,
                concurrent_tenant_data.unknown_organization_id,
            )

            assert organization is None


class TestIndependentSessions:
    @pytest.mark.parametrize("task_count", [2, 3, 4])
    async def test_overlapping_sessions_are_independent(
        self,
        concurrency_session_factory: async_sessionmaker[AsyncSession],
        task_count: int,
    ) -> None:
        rendezvous = AsyncRendezvous(task_count)

        async def operation() -> tuple[AsyncSession, int]:
            async with concurrency_session_factory() as session:
                backend_pid = await session.scalar(text("SELECT pg_backend_pid()"))

                assert isinstance(backend_pid, int)
                assert session.in_transaction()

                await rendezvous.wait()

                return session, backend_pid

        results = await run_concurrently(*([operation] * task_count))

        sessions = [session for session, _ in results]
        backend_pids = [pid for _, pid in results]

        assert len({id(session) for session in sessions}) == task_count
        assert len(set(backend_pids)) == task_count
        assert rendezvous.arrived == task_count
        assert rendezvous.released

        assert all(not session.in_transaction() for session in sessions)

    async def test_rollback_does_not_rollback_other_session(
        self,
        concurrency_session_factory: async_sessionmaker[AsyncSession],
        concurrent_tenant_data: ConcurrentTenantData,
    ) -> None:
        rendezvous = AsyncRendezvous(2)

        async def rollback_operation() -> bool:
            async with concurrency_session_factory() as session:
                await session.execute(text("SELECT 1"))

                await rendezvous.wait()

                await session.rollback()

                return not session.in_transaction()

        async def read_operation() -> bool:
            async with concurrency_session_factory() as session:
                await session.execute(text("SELECT 1"))

                await rendezvous.wait()

                organization = await session.get(
                    Organization,
                    concurrent_tenant_data.organization_a_id,
                )

                return organization is not None and session.in_transaction()

        results = await run_concurrently(
            rollback_operation,
            read_operation,
        )

        assert results == [True, True]


class TestAsyncRendezvous:
    @pytest.mark.parametrize("parties", [2, 3, 4])
    async def test_all_participants_are_released(
        self,
        parties: int,
    ) -> None:
        rendezvous = AsyncRendezvous(parties)

        async def operation() -> int:
            await rendezvous.wait()

            return rendezvous.arrived

        results = await run_concurrently(*([operation] * parties))

        assert results == [parties] * parties
        assert rendezvous.released

    @pytest.mark.parametrize(
        "parties",
        [0, 1, -1, True, 2.5],
    )
    def test_invalid_participant_count(
        self,
        parties: int,
    ) -> None:
        with pytest.raises(ValueError):
            AsyncRendezvous(parties)

    @pytest.mark.parametrize("timeout", [0, -1])
    def test_invalid_timeout(
        self,
        timeout: float,
    ) -> None:
        with pytest.raises(ValueError):
            AsyncRendezvous(2, timeout=timeout)

    async def test_rendezvous_timeout(self) -> None:
        rendezvous = AsyncRendezvous(
            2,
            timeout=0.05,
        )

        with pytest.raises(TimeoutError):
            await rendezvous.wait()

        assert not rendezvous.released

        with pytest.raises(
            RuntimeError,
            match="broken",
        ):
            await rendezvous.wait()

    async def test_rendezvous_cannot_be_overfilled(self) -> None:
        rendezvous = AsyncRendezvous(2)

        await run_concurrently(
            rendezvous.wait,
            rendezvous.wait,
        )

        with pytest.raises(
            RuntimeError,
            match="already full",
        ):
            await rendezvous.wait()


class TestConcurrentTaskRunner:
    async def test_results_preserve_operation_order(self) -> None:
        rendezvous = AsyncRendezvous(2)

        async def first() -> str:
            await rendezvous.wait()
            return "first"

        async def second() -> str:
            await rendezvous.wait()
            return "second"

        results = await run_concurrently(
            first,
            second,
        )

        assert results == ["first", "second"]

    async def test_empty_operation_list_is_rejected(self) -> None:
        with pytest.raises(ValueError):
            await run_concurrently()

    @pytest.mark.parametrize("timeout", [0, -1])
    async def test_invalid_runner_timeout(
        self,
        timeout: float,
    ) -> None:
        async def operation() -> None:
            return None

        with pytest.raises(ValueError):
            await run_concurrently(
                operation,
                timeout=timeout,
            )

    async def test_timeout_cancels_unfinished_task(self) -> None:
        blocked = asyncio.Event()
        finalized = asyncio.Event()

        async def operation() -> None:
            try:
                await blocked.wait()
            finally:
                finalized.set()

        with pytest.raises(TimeoutError):
            await run_concurrently(
                operation,
                timeout=0.05,
            )

        assert finalized.is_set()

    async def test_failure_cancels_and_awaits_sibling(self) -> None:
        started = asyncio.Event()
        blocked = asyncio.Event()
        finalized = asyncio.Event()

        async def waiting_operation() -> None:
            try:
                started.set()

                await blocked.wait()

            finally:
                finalized.set()

        async def failing_operation() -> None:
            await started.wait()

            raise RuntimeError("Synthetic concurrency test failure")

        with pytest.raises(ExceptionGroup) as error:
            await run_concurrently(
                waiting_operation,
                failing_operation,
            )

        assert any(
            isinstance(exception, RuntimeError) for exception in error.value.exceptions
        )

        assert finalized.is_set()


class TestCommittedFixtureCleanup:
    async def test_cleanup_removes_seeded_records(
        self,
        concurrency_session_factory: async_sessionmaker[AsyncSession],
    ) -> None:
        data = make_concurrent_tenant_data()

        try:
            await seed_concurrent_tenants(
                concurrency_session_factory,
                data,
            )

            async with concurrency_session_factory() as session:
                organization = await session.get(
                    Organization,
                    data.organization_a_id,
                )

                assert organization is not None

        finally:
            await cleanup_concurrent_tenants(
                concurrency_session_factory,
                data,
            )

        async with concurrency_session_factory() as session:
            for organization_id in data.organization_ids:
                assert (
                    await session.get(
                        Organization,
                        organization_id,
                    )
                    is None
                )

            for user_id in data.user_ids:
                assert await session.get(User, user_id) is None

            for membership in data.memberships:
                assert (
                    await session.get(
                        OrganizationMembership,
                        membership.id,
                    )
                    is None
                )

    async def test_cleanup_is_idempotent(
        self,
        concurrency_session_factory: async_sessionmaker[AsyncSession],
    ) -> None:
        data = make_concurrent_tenant_data()

        try:
            await seed_concurrent_tenants(
                concurrency_session_factory,
                data,
            )

        finally:
            await cleanup_concurrent_tenants(
                concurrency_session_factory,
                data,
            )

        await cleanup_concurrent_tenants(
            concurrency_session_factory,
            data,
        )

    async def test_cleanup_preserves_unrelated_fixture(
        self,
        concurrency_session_factory: async_sessionmaker[AsyncSession],
        concurrent_tenant_data: ConcurrentTenantData,
    ) -> None:
        temporary_data = make_concurrent_tenant_data()

        try:
            await seed_concurrent_tenants(
                concurrency_session_factory,
                temporary_data,
            )

        finally:
            await cleanup_concurrent_tenants(
                concurrency_session_factory,
                temporary_data,
            )

        async with concurrency_session_factory() as session:
            for organization_id in concurrent_tenant_data.organization_ids:
                assert (
                    await session.get(
                        Organization,
                        organization_id,
                    )
                    is not None
                )

            for user_id in concurrent_tenant_data.user_ids:
                assert await session.get(User, user_id) is not None

            for membership in concurrent_tenant_data.memberships:
                assert (
                    await session.get(
                        OrganizationMembership,
                        membership.id,
                    )
                    is not None
                )


class TestConcurrentSecurityClient:
    @pytest.mark.parametrize(
        ("user_name", "organization_name"),
        [
            ("user_a", "a"),
            ("user_b", "b"),
            ("user_c", "a"),
            ("user_c", "b"),
            ("user_e", "a"),
            ("user_e", "b"),
        ],
    )
    async def test_authorized_request(
        self,
        concurrent_security_client: AsyncClient,
        concurrent_tenant_data: ConcurrentTenantData,
        user_name: str,
        organization_name: str,
    ) -> None:
        identity = getattr(
            concurrent_tenant_data,
            user_name,
        )

        organization_id = getattr(
            concurrent_tenant_data,
            f"organization_{organization_name}_id",
        )

        response = await concurrent_security_client.get(
            organization_url(organization_id),
            headers=identity.authorization_headers(),
        )

        assert response.status_code == 200
        assert response.json()["id"] == str(organization_id)

    @pytest.mark.parametrize(
        ("user_name", "organization_name"),
        [
            ("user_a", "b"),
            ("user_b", "a"),
            ("user_d", "a"),
            ("user_f", "b"),
        ],
    )
    async def test_foreign_request_is_denied(
        self,
        concurrent_security_client: AsyncClient,
        concurrent_tenant_data: ConcurrentTenantData,
        user_name: str,
        organization_name: str,
    ) -> None:
        identity = getattr(
            concurrent_tenant_data,
            user_name,
        )

        organization_id = getattr(
            concurrent_tenant_data,
            f"organization_{organization_name}_id",
        )

        response = await concurrent_security_client.get(
            organization_url(organization_id),
            headers=identity.authorization_headers(),
        )

        assert response.status_code == 403

        assert response.json() == {
            "detail": {
                "code": "INSUFFICIENT_PERMISSIONS",
                "message": ("You do not have permission to perform this action"),
            }
        }

    async def test_missing_authentication_is_rejected(
        self,
        concurrent_security_client: AsyncClient,
        concurrent_tenant_data: ConcurrentTenantData,
    ) -> None:
        response = await concurrent_security_client.get(
            organization_url(concurrent_tenant_data.organization_a_id)
        )

        assert response.status_code == 401

    async def test_two_concurrent_authorized_requests(
        self,
        concurrent_security_client: AsyncClient,
        concurrent_tenant_data: ConcurrentTenantData,
    ) -> None:
        rendezvous = AsyncRendezvous(2)

        async def request_a() -> tuple[int, str]:
            await rendezvous.wait()

            response = await concurrent_security_client.get(
                organization_url(concurrent_tenant_data.organization_a_id),
                headers=(concurrent_tenant_data.user_a.authorization_headers()),
            )

            return (
                response.status_code,
                response.json().get("id"),
            )

        async def request_b() -> tuple[int, str]:
            await rendezvous.wait()

            response = await concurrent_security_client.get(
                organization_url(concurrent_tenant_data.organization_b_id),
                headers=(concurrent_tenant_data.user_b.authorization_headers()),
            )

            return (
                response.status_code,
                response.json().get("id"),
            )

        results = await run_concurrently(
            request_a,
            request_b,
        )

        assert results == [
            (
                200,
                str(concurrent_tenant_data.organization_a_id),
            ),
            (
                200,
                str(concurrent_tenant_data.organization_b_id),
            ),
        ]
