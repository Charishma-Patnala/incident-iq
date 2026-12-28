from dataclasses import dataclass
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from app.database.session import create_session_factory
from app.models.membership import OrganizationMembership
from app.models.organization import Organization
from app.models.user import User
from app.repositories.membership import MembershipRepository
from app.repositories.organization import OrganizationRepository
from app.security.authorization import AuthorizationContext
from app.security.roles import Role
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


class SimulatedApplicationError(Exception):
    """Controlled exception used to verify transaction rollback."""


CONTEXT_NAMES = [
    "context_a",
    "context_b",
    "context_c_a",
    "context_c_b",
    "context_e_a",
    "context_e_b",
]


@dataclass(frozen=True, slots=True)
class LifecycleData:
    factory: async_sessionmaker[AsyncSession]
    organization_id: UUID
    user_id: UUID
    membership_id: UUID
    context: AuthorizationContext


@pytest.fixture
async def lifecycle_data(
    test_engine: AsyncEngine,
):
    """
    Provide isolated identifiers for tests requiring real commits.

    Cleanup removes only records created using these identifiers.
    """
    factory = create_session_factory(test_engine)

    organization_id = uuid4()
    user_id = uuid4()
    membership_id = uuid4()

    async with factory() as session:
        database, role = (
            await session.execute(text("SELECT current_database(), current_user"))
        ).one()

        if (database, role) != (
            "incidentiq_test",
            "incident_test",
        ):
            raise RuntimeError("Unexpected transaction test database")

    data = LifecycleData(
        factory=factory,
        organization_id=organization_id,
        user_id=user_id,
        membership_id=membership_id,
        context=AuthorizationContext(
            user_id=user_id,
            organization_id=organization_id,
            membership_id=membership_id,
            role=Role.ADMIN,
        ),
    )

    try:
        yield data

    finally:
        async with factory.begin() as session:
            await session.execute(
                delete(OrganizationMembership).where(
                    OrganizationMembership.id == membership_id
                )
            )

            await session.execute(
                delete(Organization).where(Organization.id == organization_id)
            )

            await session.execute(delete(User).where(User.id == user_id))


async def seed_lifecycle_records(
    session: AsyncSession,
    data: LifecycleData,
) -> None:
    """Insert records without committing the caller's transaction."""

    organization = Organization(
        id=data.organization_id,
        name="Transaction Lifecycle Organization",
        slug=f"transaction20-{data.organization_id.hex}",
    )

    user = User(
        id=data.user_id,
        email=f"transaction20-{data.user_id.hex}@example.com",
        full_name="Transaction Lifecycle User",
        password_hash="synthetic-transaction-test-hash",
    )

    session.add_all([organization, user])

    await session.flush()

    membership = OrganizationMembership(
        id=data.membership_id,
        user_id=data.user_id,
        organization_id=data.organization_id,
        role=Role.ADMIN.value,
    )

    session.add(membership)

    await session.flush()


async def assert_records_visible(
    session: AsyncSession,
    data: LifecycleData,
) -> None:
    organizations = OrganizationRepository(
        session=session,
        context=data.context,
    )

    memberships = MembershipRepository(
        session=session,
        context=data.context,
    )

    organization = await organizations.get_current()

    membership = await memberships.get_by_id(data.membership_id)

    assert organization is not None
    assert organization.id == data.organization_id

    assert membership is not None
    assert membership.id == data.membership_id
    assert membership.user_id == data.user_id
    assert membership.organization_id == data.organization_id

    user = await session.get(User, data.user_id)

    assert user is not None


async def assert_records_absent(
    session: AsyncSession,
    data: LifecycleData,
) -> None:
    organizations = OrganizationRepository(
        session=session,
        context=data.context,
    )

    memberships = MembershipRepository(
        session=session,
        context=data.context,
    )

    assert await organizations.get_current() is None

    assert await memberships.get_by_id(data.membership_id) is None

    assert await memberships.get_by_user_id(data.user_id) is None

    assert await memberships.list_memberships() == []

    assert await session.get(User, data.user_id) is None


class TestCallerOwnedTransactions:
    @pytest.mark.parametrize(
        "context_name",
        CONTEXT_NAMES,
    )
    async def test_organization_preserves_transaction(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        transaction = db_session.get_transaction()

        assert transaction is not None
        assert transaction.is_active

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        with (
            patch.object(
                db_session,
                "commit",
                wraps=db_session.commit,
            ) as commit,
            patch.object(
                db_session,
                "rollback",
                wraps=db_session.rollback,
            ) as rollback,
            patch.object(
                db_session,
                "close",
                wraps=db_session.close,
            ) as close,
        ):
            organization = await repository.get_current()

            assert organization is not None
            assert organization.id == context.organization_id

            commit.assert_not_called()
            rollback.assert_not_called()
            close.assert_not_called()

        assert db_session.get_transaction() is transaction
        assert transaction.is_active

    @pytest.mark.parametrize(
        "context_name",
        CONTEXT_NAMES,
    )
    @pytest.mark.parametrize(
        "method",
        [
            "get_by_id",
            "get_by_user_id",
            "list_memberships",
        ],
    )
    async def test_membership_preserves_transaction(
        self,
        db_session,
        tenant_data,
        context_name,
        method,
    ):
        context = getattr(tenant_data, context_name)

        transaction = db_session.get_transaction()

        assert transaction is not None
        assert transaction.is_active

        repository = MembershipRepository(
            session=db_session,
            context=context,
        )

        with (
            patch.object(
                db_session,
                "commit",
                wraps=db_session.commit,
            ) as commit,
            patch.object(
                db_session,
                "rollback",
                wraps=db_session.rollback,
            ) as rollback,
            patch.object(
                db_session,
                "close",
                wraps=db_session.close,
            ) as close,
        ):
            if method == "get_by_id":
                result = await repository.get_by_id(context.membership_id)

                assert result is not None
                assert result.id == context.membership_id

            elif method == "get_by_user_id":
                result = await repository.get_by_user_id(context.user_id)

                assert result is not None
                assert result.id == context.membership_id

            else:
                results = await repository.list_memberships()

                assert len(results) == 3

                assert all(
                    item.organization_id == context.organization_id for item in results
                )

            commit.assert_not_called()
            rollback.assert_not_called()
            close.assert_not_called()

        assert db_session.get_transaction() is transaction
        assert transaction.is_active


class TestNestedTransactionRollback:
    @pytest.mark.parametrize(
        "context_name",
        CONTEXT_NAMES,
    )
    async def test_organization_update_rollback(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        original = await repository.get_current()

        assert original is not None

        original_name = original.name
        organization_id = original.id

        savepoint = await db_session.begin_nested()

        await db_session.execute(
            update(Organization)
            .where(Organization.id == organization_id)
            .values(name="Temporary Transaction Name")
        )

        changed = await repository.get_current()

        assert changed is not None
        assert changed.name == "Temporary Transaction Name"

        await savepoint.rollback()

        restored = await repository.get_current()

        assert restored is not None
        assert restored.id == organization_id
        assert restored.name == original_name
        assert db_session.in_transaction()

    @pytest.mark.parametrize(
        "context_name",
        CONTEXT_NAMES,
    )
    async def test_membership_role_rollback(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = MembershipRepository(
            session=db_session,
            context=context,
        )

        original = await repository.get_by_id(context.membership_id)

        assert original is not None

        original_role = original.role

        temporary_role = (
            Role.ADMIN if original_role != Role.ADMIN.value else Role.VIEWER
        )

        savepoint = await db_session.begin_nested()

        await db_session.execute(
            update(OrganizationMembership)
            .where(OrganizationMembership.id == context.membership_id)
            .values(role=temporary_role.value)
        )

        changed = await repository.get_by_id(context.membership_id)

        assert changed is not None
        assert changed.role == temporary_role.value

        await savepoint.rollback()

        restored = await repository.get_by_id(context.membership_id)

        assert restored is not None
        assert restored.role == original_role
        assert db_session.in_transaction()

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_nested_insert_is_rolled_back(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = MembershipRepository(
            session=db_session,
            context=context,
        )

        user_id = tenant_data.user_d.id
        membership_id = uuid4()

        assert await repository.get_by_user_id(user_id) is None

        savepoint = await db_session.begin_nested()

        db_session.add(
            OrganizationMembership(
                id=membership_id,
                user_id=user_id,
                organization_id=context.organization_id,
                role=Role.VIEWER.value,
            )
        )

        await db_session.flush()

        inserted = await repository.get_by_id(membership_id)

        assert inserted is not None

        await savepoint.rollback()

        assert await repository.get_by_id(membership_id) is None

        assert await repository.get_by_user_id(user_id) is None

        assert len(await repository.list_memberships()) == 3

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_nested_delete_is_rolled_back(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = MembershipRepository(
            session=db_session,
            context=context,
        )

        savepoint = await db_session.begin_nested()

        await db_session.execute(
            delete(OrganizationMembership)
            .where(OrganizationMembership.id == context.membership_id)
            .execution_options(synchronize_session=False)
        )

        assert await repository.get_by_id(context.membership_id) is None

        await savepoint.rollback()

        restored = await repository.get_by_id(context.membership_id)

        assert restored is not None
        assert restored.id == context.membership_id


class TestSavepointRelease:
    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_released_savepoint_preserves_changes(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        outer_transaction = db_session.get_transaction()

        async with db_session.begin_nested():
            await db_session.execute(
                update(Organization)
                .where(Organization.id == context.organization_id)
                .values(name="Released Savepoint Name")
            )

        result = await repository.get_current()

        assert result is not None
        assert result.name == "Released Savepoint Name"

        assert db_session.get_transaction() is outer_transaction
        assert outer_transaction.is_active

    async def test_inner_release_outer_rollback(
        self,
        db_session,
        tenant_data,
    ):
        context = tenant_data.context_a

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        original = await repository.get_current()

        assert original is not None

        original_name = original.name

        outer_savepoint = await db_session.begin_nested()

        async with db_session.begin_nested():
            await db_session.execute(
                update(Organization)
                .where(Organization.id == context.organization_id)
                .values(name="Inner Savepoint Name")
            )

        changed = await repository.get_current()

        assert changed is not None
        assert changed.name == "Inner Savepoint Name"

        await outer_savepoint.rollback()

        restored = await repository.get_current()

        assert restored is not None
        assert restored.name == original_name


class TestConstraintFailureRecovery:
    @pytest.mark.parametrize(
        "context_name",
        CONTEXT_NAMES,
    )
    async def test_duplicate_membership_savepoint_recovery(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = MembershipRepository(
            session=db_session,
            context=context,
        )

        with pytest.raises(IntegrityError):
            async with db_session.begin_nested():
                db_session.add(
                    OrganizationMembership(
                        id=uuid4(),
                        user_id=context.user_id,
                        organization_id=context.organization_id,
                        role=Role.VIEWER.value,
                    )
                )

                await db_session.flush()

        assert db_session.is_active

        original = await repository.get_by_id(context.membership_id)

        assert original is not None
        assert original.id == context.membership_id
        assert len(await repository.list_memberships()) == 3

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_foreign_key_failure_recovery(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = MembershipRepository(
            session=db_session,
            context=context,
        )

        missing_user_id = uuid4()

        with pytest.raises(IntegrityError):
            async with db_session.begin_nested():
                db_session.add(
                    OrganizationMembership(
                        id=uuid4(),
                        user_id=missing_user_id,
                        organization_id=context.organization_id,
                        role=Role.VIEWER.value,
                    )
                )

                await db_session.flush()

        assert db_session.is_active

        assert await repository.get_by_user_id(missing_user_id) is None

        assert len(await repository.list_memberships()) == 3

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_duplicate_organization_slug_recovery(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        original = await repository.get_current()

        assert original is not None

        original_slug = original.slug

        with pytest.raises(IntegrityError):
            async with db_session.begin_nested():
                db_session.add(
                    Organization(
                        id=uuid4(),
                        name="Duplicate Slug Organization",
                        slug=original_slug,
                    )
                )

                await db_session.flush()

        assert db_session.is_active

        restored = await repository.get_current()

        assert restored is not None
        assert restored.slug == original_slug

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_database_role_constraint_recovery(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = MembershipRepository(
            session=db_session,
            context=context,
        )

        with pytest.raises(IntegrityError):
            async with db_session.begin_nested():
                await db_session.execute(
                    update(OrganizationMembership)
                    .where(OrganizationMembership.id == context.membership_id)
                    .values(role="invalid-role")
                )

        assert db_session.is_active

        restored = await repository.get_by_id(context.membership_id)

        assert restored is not None
        assert restored.role == context.role.value


class TestApplicationExceptionRecovery:
    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_exception_rolls_back_nested_update(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        original = await repository.get_current()

        assert original is not None

        original_name = original.name

        with pytest.raises(SimulatedApplicationError):
            async with db_session.begin_nested():
                await db_session.execute(
                    update(Organization)
                    .where(Organization.id == context.organization_id)
                    .values(name="Exception Temporary Name")
                )

                raise SimulatedApplicationError("Simulated business operation failure")

        restored = await repository.get_current()

        assert restored is not None
        assert restored.name == original_name
        assert db_session.is_active

    async def test_repositories_remain_usable_after_exception(
        self,
        db_session,
        tenant_data,
    ):
        organizations = OrganizationRepository(
            session=db_session,
            context=tenant_data.context_a,
        )

        memberships = MembershipRepository(
            session=db_session,
            context=tenant_data.context_a,
        )

        with pytest.raises(SimulatedApplicationError):
            async with db_session.begin_nested():
                await organizations.get_current()

                await memberships.list_memberships()

                raise SimulatedApplicationError()

        assert await organizations.get_current() is not None

        assert len(await memberships.list_memberships()) == 3


class TestTenantIsolationAcrossSavepoints:
    @pytest.mark.parametrize(
        ("current_name", "foreign_name"),
        [
            ("context_a", "context_b"),
            ("context_b", "context_a"),
            ("context_c_a", "context_c_b"),
            ("context_c_b", "context_c_a"),
            ("context_e_a", "context_e_b"),
            ("context_e_b", "context_e_a"),
        ],
    )
    async def test_foreign_membership_remains_excluded(
        self,
        db_session,
        tenant_data,
        current_name,
        foreign_name,
    ):
        current = getattr(tenant_data, current_name)
        foreign = getattr(tenant_data, foreign_name)

        repository = MembershipRepository(
            session=db_session,
            context=current,
        )

        assert await repository.get_by_id(foreign.membership_id) is None

        savepoint = await db_session.begin_nested()

        await db_session.execute(
            update(OrganizationMembership)
            .where(OrganizationMembership.id == foreign.membership_id)
            .values(role=Role.ADMIN.value)
        )

        assert await repository.get_by_id(foreign.membership_id) is None

        await savepoint.rollback()

        assert await repository.get_by_id(foreign.membership_id) is None

        own = await repository.get_by_id(current.membership_id)

        assert own is not None
        assert own.organization_id == current.organization_id

    async def test_rollback_does_not_change_repository_scope(
        self,
        db_session,
        tenant_data,
    ):
        context_a = tenant_data.context_a
        context_b = tenant_data.context_b

        repository_a = MembershipRepository(
            session=db_session,
            context=context_a,
        )

        repository_b = MembershipRepository(
            session=db_session,
            context=context_b,
        )

        savepoint = await db_session.begin_nested()

        await db_session.execute(
            update(OrganizationMembership)
            .where(OrganizationMembership.id == context_a.membership_id)
            .values(role=Role.VIEWER.value)
        )

        await savepoint.rollback()

        results_a = await repository_a.list_memberships()
        results_b = await repository_b.list_memberships()

        assert len(results_a) == 3
        assert len(results_b) == 3

        assert all(
            item.organization_id == context_a.organization_id for item in results_a
        )

        assert all(
            item.organization_id == context_b.organization_id for item in results_b
        )

        assert {item.id for item in results_a}.isdisjoint(item.id for item in results_b)


class TestIndependentTransactionVisibility:
    async def test_uncommitted_records_are_not_visible(
        self,
        lifecycle_data,
    ):
        data = lifecycle_data

        async with data.factory() as writer:
            async with writer.begin():
                await seed_lifecycle_records(writer, data)

                await assert_records_visible(writer, data)

                async with data.factory() as reader:
                    await assert_records_absent(reader, data)

    async def test_committed_records_are_visible(
        self,
        lifecycle_data,
    ):
        data = lifecycle_data

        async with data.factory.begin() as writer:
            await seed_lifecycle_records(writer, data)

        async with data.factory() as reader:
            await assert_records_visible(reader, data)

    async def test_rolled_back_records_are_not_visible(
        self,
        lifecycle_data,
    ):
        data = lifecycle_data

        async with data.factory() as writer:
            await seed_lifecycle_records(writer, data)

            await assert_records_visible(writer, data)

            await writer.rollback()

        async with data.factory() as reader:
            await assert_records_absent(reader, data)

    async def test_exception_rolls_back_real_transaction(
        self,
        lifecycle_data,
    ):
        data = lifecycle_data

        with pytest.raises(SimulatedApplicationError):
            async with data.factory.begin() as writer:
                await seed_lifecycle_records(writer, data)

                raise SimulatedApplicationError()

        async with data.factory() as reader:
            await assert_records_absent(reader, data)

    async def test_released_savepoint_is_not_real_commit(
        self,
        lifecycle_data,
    ):
        data = lifecycle_data

        async with data.factory() as writer:
            async with writer.begin():
                async with writer.begin_nested():
                    await seed_lifecycle_records(writer, data)

                await assert_records_visible(writer, data)

                async with data.factory() as reader:
                    await assert_records_absent(reader, data)

        async with data.factory() as reader:
            await assert_records_visible(reader, data)

    async def test_uncommitted_role_update_is_not_visible(
        self,
        lifecycle_data,
    ):
        data = lifecycle_data

        async with data.factory.begin() as writer:
            await seed_lifecycle_records(writer, data)

        async with data.factory.begin() as writer:
            await writer.execute(
                update(OrganizationMembership)
                .where(OrganizationMembership.id == data.membership_id)
                .values(role=Role.VIEWER.value)
            )

            writer_repository = MembershipRepository(
                session=writer,
                context=data.context,
            )

            updated = await writer_repository.get_by_id(data.membership_id)

            assert updated is not None
            assert updated.role == Role.VIEWER.value

            async with data.factory() as reader:
                reader_repository = MembershipRepository(
                    session=reader,
                    context=data.context,
                )

                visible = await reader_repository.get_by_id(data.membership_id)

                assert visible is not None
                assert visible.role == Role.ADMIN.value

        async with data.factory() as reader:
            repository = MembershipRepository(
                session=reader,
                context=data.context,
            )

            committed = await repository.get_by_id(data.membership_id)

            assert committed is not None
            assert committed.role == Role.VIEWER.value

    async def test_rolled_back_role_update_is_not_persisted(
        self,
        lifecycle_data,
    ):
        data = lifecycle_data

        async with data.factory.begin() as writer:
            await seed_lifecycle_records(writer, data)

        async with data.factory() as writer:
            await writer.execute(
                update(OrganizationMembership)
                .where(OrganizationMembership.id == data.membership_id)
                .values(role=Role.VIEWER.value)
            )

            await writer.rollback()

        async with data.factory() as reader:
            repository = MembershipRepository(
                session=reader,
                context=data.context,
            )

            membership = await repository.get_by_id(data.membership_id)

            assert membership is not None
            assert membership.role == Role.ADMIN.value

    async def test_independent_sessions_use_distinct_connections(
        self,
        lifecycle_data,
    ):
        data = lifecycle_data

        async with data.factory() as first:
            async with data.factory() as second:
                first_pid = (
                    await first.execute(text("SELECT pg_backend_pid()"))
                ).scalar_one()

                second_pid = (
                    await second.execute(text("SELECT pg_backend_pid()"))
                ).scalar_one()

                assert first_pid != second_pid


class TestSessionLifecycle:
    async def test_session_close_rolls_back_uncommitted_records(
        self,
        lifecycle_data,
    ):
        data = lifecycle_data

        async with data.factory() as writer:
            await seed_lifecycle_records(writer, data)

            await assert_records_visible(writer, data)

        assert not writer.in_transaction()

        async with data.factory() as reader:
            await assert_records_absent(reader, data)

    async def test_session_close_preserves_committed_records(
        self,
        lifecycle_data,
    ):
        data = lifecycle_data

        async with data.factory() as writer:
            await seed_lifecycle_records(writer, data)

            await writer.commit()

        assert not writer.in_transaction()

        async with data.factory() as reader:
            await assert_records_visible(reader, data)

    async def test_session_remains_usable_after_rollback(
        self,
        lifecycle_data,
    ):
        data = lifecycle_data

        async with data.factory() as session:
            await seed_lifecycle_records(session, data)

            await session.rollback()

            assert not session.in_transaction()

            await assert_records_absent(session, data)

            await seed_lifecycle_records(session, data)

            await session.commit()

        async with data.factory() as reader:
            await assert_records_visible(reader, data)

    async def test_repositories_share_caller_session(
        self,
        lifecycle_data,
    ):
        data = lifecycle_data

        async with data.factory.begin() as session:
            await seed_lifecycle_records(session, data)

            organizations = OrganizationRepository(
                session=session,
                context=data.context,
            )

            memberships = MembershipRepository(
                session=session,
                context=data.context,
            )

            organization = await organizations.get_current()

            membership = await memberships.get_by_id(data.membership_id)

            assert organization is not None
            assert membership is not None

            assert organization.id == membership.organization_id

            assert session.in_transaction()

            result = await session.execute(
                select(User.id).where(User.id == data.user_id)
            )

            assert result.scalar_one() == data.user_id

    async def test_failed_transaction_can_be_reused_after_rollback(
        self,
        lifecycle_data,
    ):
        data = lifecycle_data

        async with data.factory() as session:
            await seed_lifecycle_records(session, data)

            session.add(
                OrganizationMembership(
                    id=uuid4(),
                    user_id=data.user_id,
                    organization_id=data.organization_id,
                    role=Role.VIEWER.value,
                )
            )

            with pytest.raises(IntegrityError):
                await session.flush()

            assert not session.is_active

            await session.rollback()

            assert session.is_active

            await assert_records_absent(session, data)

            await seed_lifecycle_records(session, data)

            await session.commit()

        async with data.factory() as reader:
            await assert_records_visible(reader, data)
