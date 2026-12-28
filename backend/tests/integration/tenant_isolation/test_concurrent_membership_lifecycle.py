import asyncio
from dataclasses import dataclass
from uuid import UUID, uuid4

import pytest
from app.api.dependencies.authorization import get_organization_context
from app.core.exception_handlers import AuthorizationError
from app.models.membership import OrganizationMembership
from app.repositories.membership import MembershipRepository
from app.repositories.user import UserRepository
from app.schemas.user import UserResponse
from app.security.authorization import AuthorizationContext
from app.security.permissions import Permission
from app.security.roles import Role
from concurrency_fixtures import (
    AsyncRendezvous,
    ConcurrentTenantData,
    run_concurrently,
    verify_concurrency_database,
)
from security_fixtures import organization_url
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

EVENT_TIMEOUT = 10.0


@dataclass(frozen=True, slots=True)
class AuthorizationSnapshot:
    user_id: UUID
    organization_id: UUID
    membership_id: UUID
    role: Role
    permissions: frozenset[Permission]


@dataclass(frozen=True, slots=True)
class MembershipChange:
    membership_id: UUID
    user_id: UUID
    organization_id: UUID
    new_role: Role


def snapshot_context(
    context: AuthorizationContext,
) -> AuthorizationSnapshot:
    return AuthorizationSnapshot(
        user_id=context.user_id,
        organization_id=context.organization_id,
        membership_id=context.membership_id,
        role=context.role,
        permissions=context.permissions,
    )


async def wait_for_event(event: asyncio.Event) -> None:
    await asyncio.wait_for(
        event.wait(),
        timeout=EVENT_TIMEOUT,
    )


async def resolve_context_in_session(
    session: AsyncSession,
    user_id: UUID,
    organization_id: UUID,
) -> AuthorizationContext:
    repository = UserRepository(session)

    user = await repository.get_active_by_id(user_id)

    assert user is not None

    current_user = UserResponse.model_validate(user)

    return await get_organization_context(
        organization_id=organization_id,
        current_user=current_user,
        session=session,
    )


async def resolve_context(
    factory: async_sessionmaker[AsyncSession],
    user_id: UUID,
    organization_id: UUID,
) -> AuthorizationContext:
    async with factory() as session:
        return await resolve_context_in_session(
            session,
            user_id,
            organization_id,
        )


async def resolve_optional_context(
    factory: async_sessionmaker[AsyncSession],
    user_id: UUID,
    organization_id: UUID,
) -> AuthorizationContext | None:
    try:
        return await resolve_context(
            factory,
            user_id,
            organization_id,
        )
    except AuthorizationError:
        return None


async def change_membership_role(
    session: AsyncSession,
    change: MembershipChange,
) -> None:
    await verify_concurrency_database(session)

    statement = (
        update(OrganizationMembership)
        .where(
            OrganizationMembership.id == change.membership_id,
            OrganizationMembership.user_id == change.user_id,
            OrganizationMembership.organization_id == change.organization_id,
        )
        .values(role=change.new_role.value)
        .returning(OrganizationMembership.id)
    )

    result = await session.execute(statement)

    assert result.scalar_one() == change.membership_id


async def remove_membership(
    session: AsyncSession,
    membership_id: UUID,
    user_id: UUID,
    organization_id: UUID,
) -> None:
    await verify_concurrency_database(session)

    statement = (
        delete(OrganizationMembership)
        .where(
            OrganizationMembership.id == membership_id,
            OrganizationMembership.user_id == user_id,
            OrganizationMembership.organization_id == organization_id,
        )
        .returning(OrganizationMembership.id)
    )

    result = await session.execute(statement)

    assert result.scalar_one() == membership_id


async def create_membership(
    session: AsyncSession,
    membership_id: UUID,
    user_id: UUID,
    organization_id: UUID,
    role: Role,
) -> None:
    await verify_concurrency_database(session)

    membership = OrganizationMembership(
        id=membership_id,
        user_id=user_id,
        organization_id=organization_id,
        role=role.value,
    )

    session.add(membership)

    await session.flush()


def get_membership_pair(
    data: ConcurrentTenantData,
    first_name: str,
    second_name: str,
):
    first = getattr(data, first_name)
    second = getattr(data, second_name)

    assert first.user_id == second.user_id
    assert first.organization_id != second.organization_id

    return first, second


def assert_membership_context(
    context: AuthorizationContext,
    membership,
    expected_role: Role | None = None,
) -> None:
    assert context.user_id == membership.user_id

    assert context.organization_id == membership.organization_id

    assert context.membership_id == membership.id

    role = membership.role if expected_role is None else expected_role

    assert context.role is role


async def assert_membership_absent(
    factory: async_sessionmaker[AsyncSession],
    user_id: UUID,
    organization_id: UUID,
) -> None:
    async with factory() as session:
        result = await session.execute(
            select(OrganizationMembership.id).where(
                OrganizationMembership.user_id == user_id,
                OrganizationMembership.organization_id == organization_id,
            )
        )

        assert result.scalar_one_or_none() is None


async def run_membership_transition(
    factory: async_sessionmaker[AsyncSession],
    mutate,
    observe_before,
    observe_after,
    *,
    commit: bool,
):
    mutation_ready = asyncio.Event()
    before_observed = asyncio.Event()
    transaction_finished = asyncio.Event()

    async def writer():
        async with factory() as session:
            await session.begin()

            await mutate(session)

            mutation_ready.set()

            await wait_for_event(before_observed)

            if commit:
                await session.commit()
            else:
                await session.rollback()

            transaction_finished.set()

    async def reader():
        await wait_for_event(mutation_ready)

        before = await observe_before()

        before_observed.set()

        await wait_for_event(transaction_finished)

        after = await observe_after()

        return before, after

    _, observations = await run_concurrently(
        writer,
        reader,
    )

    return observations


class TestSharedUserAuthorizationContexts:
    @pytest.mark.parametrize(
        ("first_name", "second_name"),
        [
            ("membership_c_a", "membership_c_b"),
            ("membership_c_b", "membership_c_a"),
            ("membership_e_a", "membership_e_b"),
            ("membership_e_b", "membership_e_a"),
        ],
    )
    async def test_concurrent_shared_user_contexts(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        first_name,
        second_name,
    ):
        factory = concurrency_session_factory

        first, second = get_membership_pair(
            concurrent_tenant_data,
            first_name,
            second_name,
        )

        rendezvous = AsyncRendezvous(2)

        async def operation(membership):
            async with factory() as session:
                await verify_concurrency_database(session)

                await rendezvous.wait()

                return await resolve_context_in_session(
                    session,
                    membership.user_id,
                    membership.organization_id,
                )

        first_context, second_context = await run_concurrently(
            lambda: operation(first),
            lambda: operation(second),
        )

        assert_membership_context(first_context, first)
        assert_membership_context(second_context, second)

        assert first_context.user_id == second_context.user_id

        assert first_context.organization_id != second_context.organization_id

        assert first_context.membership_id != second_context.membership_id

        assert first_context.role != second_context.role

        assert first_context is not second_context

        assert rendezvous.released

    @pytest.mark.parametrize(
        ("first_name", "second_name", "permission"),
        [
            (
                "membership_c_a",
                "membership_c_b",
                Permission.INCIDENT_CREATE,
            ),
            (
                "membership_e_b",
                "membership_e_a",
                Permission.INCIDENT_ASSIGN,
            ),
        ],
    )
    async def test_shared_user_permissions_are_tenant_specific(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        first_name,
        second_name,
        permission,
    ):
        factory = concurrency_session_factory

        first, second = get_membership_pair(
            concurrent_tenant_data,
            first_name,
            second_name,
        )

        allowed, denied = await run_concurrently(
            lambda: resolve_context(
                factory,
                first.user_id,
                first.organization_id,
            ),
            lambda: resolve_context(
                factory,
                second.user_id,
                second.organization_id,
            ),
        )

        assert allowed.has_permission(permission)

        assert not denied.has_permission(permission)


class TestConcurrentRoleChanges:
    @pytest.mark.parametrize(
        ("target_name", "other_name", "new_role"),
        [
            (
                "membership_c_a",
                "membership_c_b",
                Role.VIEWER,
            ),
            (
                "membership_c_a",
                "membership_c_b",
                Role.ADMIN,
            ),
            (
                "membership_c_b",
                "membership_c_a",
                Role.ENGINEER,
            ),
            (
                "membership_c_b",
                "membership_c_a",
                Role.MANAGER,
            ),
            (
                "membership_e_a",
                "membership_e_b",
                Role.ENGINEER,
            ),
            (
                "membership_e_a",
                "membership_e_b",
                Role.ADMIN,
            ),
            (
                "membership_e_b",
                "membership_e_a",
                Role.VIEWER,
            ),
            (
                "membership_e_b",
                "membership_e_a",
                Role.ADMIN,
            ),
        ],
    )
    async def test_committed_role_change_is_tenant_specific(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        target_name,
        other_name,
        new_role,
    ):
        factory = concurrency_session_factory

        target, other = get_membership_pair(
            concurrent_tenant_data,
            target_name,
            other_name,
        )

        assert target.role != new_role

        change = MembershipChange(
            membership_id=target.id,
            user_id=target.user_id,
            organization_id=target.organization_id,
            new_role=new_role,
        )

        async def mutate(session):
            await change_membership_role(session, change)

        async def observe():
            return await run_concurrently(
                lambda: resolve_context(
                    factory,
                    target.user_id,
                    target.organization_id,
                ),
                lambda: resolve_context(
                    factory,
                    other.user_id,
                    other.organization_id,
                ),
            )

        before, after = await run_membership_transition(
            factory,
            mutate,
            observe,
            observe,
            commit=True,
        )

        before_target, before_other = before
        after_target, after_other = after

        assert_membership_context(before_target, target)

        assert_membership_context(
            after_target,
            target,
            new_role,
        )

        assert_membership_context(before_other, other)
        assert_membership_context(after_other, other)

        assert snapshot_context(before_other) == snapshot_context(after_other)

        assert before_target.permissions != after_target.permissions


class TestConcurrentMembershipDeletion:
    @pytest.mark.parametrize(
        ("target_name", "other_name"),
        [
            ("membership_c_a", "membership_c_b"),
            ("membership_c_b", "membership_c_a"),
            ("membership_e_a", "membership_e_b"),
            ("membership_e_b", "membership_e_a"),
        ],
    )
    async def test_deletion_revokes_only_target_tenant(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        target_name,
        other_name,
    ):
        factory = concurrency_session_factory

        target, other = get_membership_pair(
            concurrent_tenant_data,
            target_name,
            other_name,
        )

        async def mutate(session):
            await remove_membership(
                session,
                target.id,
                target.user_id,
                target.organization_id,
            )

        async def observe():
            return await run_concurrently(
                lambda: resolve_optional_context(
                    factory,
                    target.user_id,
                    target.organization_id,
                ),
                lambda: resolve_context(
                    factory,
                    other.user_id,
                    other.organization_id,
                ),
            )

        before, after = await run_membership_transition(
            factory,
            mutate,
            observe,
            observe,
            commit=True,
        )

        before_target, before_other = before
        after_target, after_other = after

        assert before_target is not None

        assert_membership_context(before_target, target)

        assert after_target is None

        assert snapshot_context(before_other) == snapshot_context(after_other)

        await assert_membership_absent(
            factory,
            target.user_id,
            target.organization_id,
        )

    @pytest.mark.parametrize(
        ("target_name", "admin_context_name"),
        [
            ("membership_c_a", "context_a"),
            ("membership_e_b", "context_b"),
        ],
    )
    async def test_deleted_membership_disappears_from_repository(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        target_name,
        admin_context_name,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        target = getattr(data, target_name)
        admin_context = getattr(data, admin_context_name)

        async def mutate(session):
            await remove_membership(
                session,
                target.id,
                target.user_id,
                target.organization_id,
            )

        async def observe():
            async with factory() as session:
                repository = MembershipRepository(
                    session=session,
                    context=admin_context,
                )

                by_id = await repository.get_by_id(target.id)

                by_user = await repository.get_by_user_id(target.user_id)

                rows = await repository.list_memberships()

                return (
                    by_id is not None,
                    by_user is not None,
                    {row.id for row in rows},
                )

        before, after = await run_membership_transition(
            factory,
            mutate,
            observe,
            observe,
            commit=True,
        )

        assert before[0] is True
        assert before[1] is True
        assert target.id in before[2]

        assert after[0] is False
        assert after[1] is False
        assert target.id not in after[2]

        assert after[2] == before[2] - {target.id}


class TestConcurrentMembershipCreation:
    @pytest.mark.parametrize(
        ("user_name", "organization_name", "role"),
        [
            ("user_d", "organization_a_id", Role.VIEWER),
            ("user_d", "organization_b_id", Role.ENGINEER),
            ("user_f", "organization_a_id", Role.MANAGER),
            ("user_f", "organization_b_id", Role.ADMIN),
            ("user_a", "organization_b_id", Role.VIEWER),
            ("user_b", "organization_a_id", Role.ENGINEER),
        ],
    )
    async def test_membership_granted_only_after_commit(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        user_name,
        organization_name,
        role,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        identity = getattr(data, user_name)
        organization_id = getattr(data, organization_name)
        membership_id = uuid4()

        other_organization_id = (
            data.organization_b_id
            if organization_id == data.organization_a_id
            else data.organization_a_id
        )

        other_before = await resolve_optional_context(
            factory,
            identity.user_id,
            other_organization_id,
        )

        await assert_membership_absent(
            factory,
            identity.user_id,
            organization_id,
        )

        async def mutate(session):
            await create_membership(
                session,
                membership_id,
                identity.user_id,
                organization_id,
                role,
            )

        async def observe():
            return await resolve_optional_context(
                factory,
                identity.user_id,
                organization_id,
            )

        before, after = await run_membership_transition(
            factory,
            mutate,
            observe,
            observe,
            commit=True,
        )

        assert before is None

        assert after is not None
        assert after.user_id == identity.user_id
        assert after.organization_id == organization_id
        assert after.membership_id == membership_id
        assert after.role is role

        other_after = await resolve_optional_context(
            factory,
            identity.user_id,
            other_organization_id,
        )

        assert other_before == other_after


class TestMembershipChangeRollback:
    @pytest.mark.parametrize(
        ("target_name", "new_role"),
        [
            ("membership_c_a", Role.ADMIN),
            ("membership_e_b", Role.VIEWER),
        ],
    )
    async def test_role_change_rollback_preserves_permissions(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        target_name,
        new_role,
    ):
        factory = concurrency_session_factory

        target = getattr(
            concurrent_tenant_data,
            target_name,
        )

        change = MembershipChange(
            membership_id=target.id,
            user_id=target.user_id,
            organization_id=target.organization_id,
            new_role=new_role,
        )

        async def mutate(session):
            await change_membership_role(session, change)

            writer_context = await resolve_context_in_session(
                session,
                target.user_id,
                target.organization_id,
            )

            assert writer_context.role is new_role

        async def observe():
            return await resolve_context(
                factory,
                target.user_id,
                target.organization_id,
            )

        before, after = await run_membership_transition(
            factory,
            mutate,
            observe,
            observe,
            commit=False,
        )

        assert_membership_context(before, target)
        assert_membership_context(after, target)

        assert snapshot_context(before) == snapshot_context(after)

    @pytest.mark.parametrize(
        "target_name",
        [
            "membership_c_a",
            "membership_e_b",
        ],
    )
    async def test_membership_deletion_rollback_preserves_access(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        target_name,
    ):
        factory = concurrency_session_factory

        target = getattr(
            concurrent_tenant_data,
            target_name,
        )

        async def mutate(session):
            await remove_membership(
                session,
                target.id,
                target.user_id,
                target.organization_id,
            )

            with pytest.raises(AuthorizationError):
                await resolve_context_in_session(
                    session,
                    target.user_id,
                    target.organization_id,
                )

        async def observe():
            return await resolve_context(
                factory,
                target.user_id,
                target.organization_id,
            )

        before, after = await run_membership_transition(
            factory,
            mutate,
            observe,
            observe,
            commit=False,
        )

        assert_membership_context(before, target)
        assert_membership_context(after, target)

        assert snapshot_context(before) == snapshot_context(after)

    @pytest.mark.parametrize(
        ("user_name", "organization_name"),
        [
            ("user_d", "organization_a_id"),
            ("user_f", "organization_b_id"),
        ],
    )
    async def test_membership_creation_rollback_denies_access(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        user_name,
        organization_name,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data

        identity = getattr(data, user_name)
        organization_id = getattr(data, organization_name)
        membership_id = uuid4()

        async def mutate(session):
            await create_membership(
                session,
                membership_id,
                identity.user_id,
                organization_id,
                Role.ADMIN,
            )

            writer_context = await resolve_context_in_session(
                session,
                identity.user_id,
                organization_id,
            )

            assert writer_context.membership_id == membership_id
            assert writer_context.role is Role.ADMIN

        async def observe():
            return await resolve_optional_context(
                factory,
                identity.user_id,
                organization_id,
            )

        before, after = await run_membership_transition(
            factory,
            mutate,
            observe,
            observe,
            commit=False,
        )

        assert before is None
        assert after is None

        await assert_membership_absent(
            factory,
            identity.user_id,
            organization_id,
        )


class TestAuthorizationSnapshotBehavior:
    @pytest.mark.parametrize(
        ("target_name", "new_role"),
        [
            ("membership_c_a", Role.VIEWER),
            ("membership_c_b", Role.ADMIN),
            ("membership_e_a", Role.MANAGER),
            ("membership_e_b", Role.VIEWER),
        ],
    )
    async def test_existing_context_remains_an_immutable_snapshot(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        target_name,
        new_role,
    ):
        factory = concurrency_session_factory

        target = getattr(
            concurrent_tenant_data,
            target_name,
        )

        context_resolved = asyncio.Event()
        change_committed = asyncio.Event()

        async def existing_request():
            async with factory() as session:
                context = await resolve_context_in_session(
                    session,
                    target.user_id,
                    target.organization_id,
                )

                original_snapshot = snapshot_context(context)

                context_resolved.set()

                await wait_for_event(change_committed)

                assert snapshot_context(context) == original_snapshot

                refreshed_context = await resolve_context_in_session(
                    session,
                    target.user_id,
                    target.organization_id,
                )

                assert context is not refreshed_context

                return context, refreshed_context

        async def administrator():
            await wait_for_event(context_resolved)

            async with factory.begin() as session:
                await change_membership_role(
                    session,
                    MembershipChange(
                        membership_id=target.id,
                        user_id=target.user_id,
                        organization_id=target.organization_id,
                        new_role=new_role,
                    ),
                )

            change_committed.set()

        request_result, _ = await run_concurrently(
            existing_request,
            administrator,
        )

        original_context, refreshed_context = request_result

        assert_membership_context(original_context, target)

        assert_membership_context(
            refreshed_context,
            target,
            new_role,
        )

        assert original_context.permissions != refreshed_context.permissions

        fresh_context = await resolve_context(
            factory,
            target.user_id,
            target.organization_id,
        )

        assert refreshed_context == fresh_context

    @pytest.mark.parametrize(
        "target_name",
        [
            "membership_c_a",
            "membership_e_b",
        ],
    )
    async def test_deleted_membership_does_not_mutate_old_context(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        target_name,
    ):
        factory = concurrency_session_factory

        target = getattr(
            concurrent_tenant_data,
            target_name,
        )

        context_resolved = asyncio.Event()
        deletion_committed = asyncio.Event()

        async def existing_request():
            async with factory() as session:
                context = await resolve_context_in_session(
                    session,
                    target.user_id,
                    target.organization_id,
                )

                original_snapshot = snapshot_context(context)

                context_resolved.set()

                await wait_for_event(deletion_committed)

                assert snapshot_context(context) == original_snapshot

                with pytest.raises(AuthorizationError):
                    await resolve_context_in_session(
                        session,
                        target.user_id,
                        target.organization_id,
                    )

                return context

        async def administrator():
            await wait_for_event(context_resolved)

            async with factory.begin() as session:
                await remove_membership(
                    session,
                    target.id,
                    target.user_id,
                    target.organization_id,
                )

            deletion_committed.set()

        old_context, _ = await run_concurrently(
            existing_request,
            administrator,
        )

        assert_membership_context(old_context, target)

        assert (
            await resolve_optional_context(
                factory,
                target.user_id,
                target.organization_id,
            )
            is None
        )


class TestMembershipLifecycleAPIVisibility:
    @pytest.mark.parametrize(
        ("target_name", "other_name", "identity_name"),
        [
            ("membership_c_a", "membership_c_b", "user_c"),
            ("membership_e_b", "membership_e_a", "user_e"),
        ],
    )
    async def test_api_denies_access_after_membership_deletion(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        concurrent_security_client,
        target_name,
        other_name,
        identity_name,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data
        client = concurrent_security_client

        target, other = get_membership_pair(
            data,
            target_name,
            other_name,
        )

        identity = getattr(data, identity_name)

        headers = identity.authorization_headers()

        async def mutate(session):
            await remove_membership(
                session,
                target.id,
                target.user_id,
                target.organization_id,
            )

        async def observe():
            return await run_concurrently(
                lambda: client.get(
                    organization_url(target.organization_id),
                    headers=headers,
                ),
                lambda: client.get(
                    organization_url(other.organization_id),
                    headers=headers,
                ),
            )

        before, after = await run_membership_transition(
            factory,
            mutate,
            observe,
            observe,
            commit=True,
        )

        assert [response.status_code for response in before] == [
            200,
            200,
        ]

        assert [response.status_code for response in after] == [
            403,
            200,
        ]

        assert before[0].json()["id"] == str(target.organization_id)

        assert after[1].json()["id"] == str(other.organization_id)

        assert after[0].json() == {
            "detail": {
                "code": "INSUFFICIENT_PERMISSIONS",
                "message": ("You do not have permission to perform this action"),
            },
        }

        assert after[0].headers["cache-control"] == "no-store"

        assert before[1].json() == after[1].json()

    @pytest.mark.parametrize(
        ("identity_name", "organization_name"),
        [
            ("user_d", "organization_a_id"),
            ("user_f", "organization_b_id"),
        ],
    )
    async def test_api_grants_access_after_membership_creation(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        concurrent_security_client,
        identity_name,
        organization_name,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data
        client = concurrent_security_client

        identity = getattr(data, identity_name)
        organization_id = getattr(data, organization_name)

        membership_id = uuid4()

        other_organization_id = (
            data.organization_b_id
            if organization_id == data.organization_a_id
            else data.organization_a_id
        )

        headers = identity.authorization_headers()

        async def mutate(session):
            await create_membership(
                session,
                membership_id,
                identity.user_id,
                organization_id,
                Role.VIEWER,
            )

        async def observe():
            return await run_concurrently(
                lambda: client.get(
                    organization_url(organization_id),
                    headers=headers,
                ),
                lambda: client.get(
                    organization_url(other_organization_id),
                    headers=headers,
                ),
            )

        before, after = await run_membership_transition(
            factory,
            mutate,
            observe,
            observe,
            commit=True,
        )

        assert [response.status_code for response in before] == [
            403,
            403,
        ]

        assert [response.status_code for response in after] == [
            200,
            403,
        ]

        assert after[0].json()["id"] == str(organization_id)

        assert before[1].json() == after[1].json()

    @pytest.mark.parametrize(
        ("target_name", "identity_name"),
        [
            ("membership_c_a", "user_c"),
            ("membership_e_b", "user_e"),
        ],
    )
    async def test_api_access_survives_membership_deletion_rollback(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        concurrent_security_client,
        target_name,
        identity_name,
    ):
        factory = concurrency_session_factory
        data = concurrent_tenant_data
        client = concurrent_security_client

        target = getattr(data, target_name)
        identity = getattr(data, identity_name)

        headers = identity.authorization_headers()

        async def mutate(session):
            await remove_membership(
                session,
                target.id,
                target.user_id,
                target.organization_id,
            )

        async def observe():
            return await client.get(
                organization_url(target.organization_id),
                headers=headers,
            )

        before, after = await run_membership_transition(
            factory,
            mutate,
            observe,
            observe,
            commit=False,
        )

        assert before.status_code == 200
        assert after.status_code == 200

        assert before.json() == after.json()

        assert after.json()["id"] == str(target.organization_id)


class TestRepeatedMembershipLifecycleIsolation:
    @pytest.mark.parametrize(
        ("target_name", "other_name"),
        [
            ("membership_c_a", "membership_c_b"),
            ("membership_c_b", "membership_c_a"),
            ("membership_e_a", "membership_e_b"),
            ("membership_e_b", "membership_e_a"),
        ],
    )
    async def test_repeated_role_transitions_do_not_leak(
        self,
        concurrency_session_factory,
        concurrent_tenant_data,
        target_name,
        other_name,
    ):
        factory = concurrency_session_factory

        target, other = get_membership_pair(
            concurrent_tenant_data,
            target_name,
            other_name,
        )

        other_original = await resolve_context(
            factory,
            other.user_id,
            other.organization_id,
        )

        previous_role = target.role

        for new_role in (
            Role.ADMIN,
            Role.VIEWER,
            Role.MANAGER,
            Role.ENGINEER,
            target.role,
        ):
            change = MembershipChange(
                membership_id=target.id,
                user_id=target.user_id,
                organization_id=target.organization_id,
                new_role=new_role,
            )

            async def mutate(session):
                await change_membership_role(session, change)

            async def observe():
                return await run_concurrently(
                    lambda: resolve_context(
                        factory,
                        target.user_id,
                        target.organization_id,
                    ),
                    lambda: resolve_context(
                        factory,
                        other.user_id,
                        other.organization_id,
                    ),
                )

            before, after = await run_membership_transition(
                factory,
                mutate,
                observe,
                observe,
                commit=True,
            )

            assert_membership_context(
                before[0],
                target,
                previous_role,
            )

            assert_membership_context(
                after[0],
                target,
                new_role,
            )

            assert before[1] == other_original
            assert after[1] == other_original

            previous_role = new_role

        final_context = await resolve_context(
            factory,
            target.user_id,
            target.organization_id,
        )

        assert_membership_context(final_context, target)
