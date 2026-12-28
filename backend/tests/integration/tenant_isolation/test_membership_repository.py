"""PostgreSQL integration tests for tenant-scoped membership queries."""

from dataclasses import replace
from datetime import UTC, datetime
from unittest.mock import patch
from uuid import uuid4

import pytest
from app.models.membership import OrganizationMembership
from app.models.user import User
from app.repositories.membership import MembershipRepository
from app.security.exceptions import TenantIsolationError
from app.security.roles import Role
from sqlalchemy import delete, event, select, update

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

CONTEXT_NAMES = [
    "context_a",
    "context_b",
    "context_c_a",
    "context_c_b",
    "context_e_a",
    "context_e_b",
]

FOREIGN_CONTEXT_CASES = [
    ("context_a", "context_b"),
    ("context_b", "context_a"),
    ("context_c_a", "context_c_b"),
    ("context_c_b", "context_c_a"),
    ("context_e_a", "context_e_b"),
    ("context_e_b", "context_e_a"),
]

SHARED_USER_CASES = [
    ("context_c_a", "context_c_b"),
    ("context_e_a", "context_e_b"),
]

INVALID_IDENTIFIERS = [
    None,
    "",
    "invalid-uuid",
    123,
    True,
    {},
    [],
]


def make_repository(db_session, context):
    """Construct a repository bound to one authorization context."""

    return MembershipRepository(
        session=db_session,
        context=context,
    )


async def persisted_memberships(db_session, organization_id):
    """Read expected membership records directly from PostgreSQL."""

    result = await db_session.execute(
        select(OrganizationMembership)
        .where(OrganizationMembership.organization_id == organization_id)
        .order_by(
            OrganizationMembership.created_at.asc(),
            OrganizationMembership.id.asc(),
        )
        .execution_options(populate_existing=True)
    )

    return list(result.scalars().all())


async def persisted_membership(db_session, membership_id):
    """Retrieve a known membership independently of the repository."""

    result = await db_session.execute(
        select(OrganizationMembership).where(OrganizationMembership.id == membership_id)
    )

    return result.scalar_one()


def empty_organization_context(tenant_data):
    """Build a synthetic context for an organization without members."""

    return replace(
        tenant_data.context_a,
        organization_id=tenant_data.organization_c.id,
    )


class TestMembershipRetrievalByID:
    """Verify membership ID lookups remain tenant scoped."""

    @pytest.mark.parametrize("context_name", CONTEXT_NAMES)
    async def test_retrieves_own_membership(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = make_repository(db_session, context)

        membership = await repository.get_by_id(context.membership_id)

        assert isinstance(membership, OrganizationMembership)
        assert membership.id == context.membership_id
        assert membership.user_id == context.user_id
        assert membership.organization_id == context.organization_id
        assert membership.role == context.role.value
        assert membership.created_at.utcoffset() is not None

    @pytest.mark.parametrize(
        ("context_name", "foreign_context_name"),
        FOREIGN_CONTEXT_CASES,
    )
    async def test_foreign_membership_returns_none(
        self,
        db_session,
        tenant_data,
        context_name,
        foreign_context_name,
    ):
        context = getattr(tenant_data, context_name)
        foreign_context = getattr(
            tenant_data,
            foreign_context_name,
        )

        foreign = await persisted_membership(
            db_session,
            foreign_context.membership_id,
        )

        assert foreign.organization_id != context.organization_id

        repository = make_repository(db_session, context)

        assert await repository.get_by_id(foreign.id) is None

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_unknown_membership_returns_none(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = make_repository(db_session, context)

        assert await repository.get_by_id(uuid4()) is None


class TestMembershipRetrievalByUserID:
    """Verify global user identities do not bypass tenant scope."""

    @pytest.mark.parametrize("context_name", CONTEXT_NAMES)
    async def test_retrieves_expected_user_membership(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = make_repository(db_session, context)

        membership = await repository.get_by_user_id(context.user_id)

        assert membership is not None
        assert membership.id == context.membership_id
        assert membership.user_id == context.user_id
        assert membership.organization_id == context.organization_id
        assert membership.role == context.role.value

    @pytest.mark.parametrize(
        ("context_name", "foreign_context_name"),
        [
            ("context_a", "context_b"),
            ("context_b", "context_a"),
            ("context_c_a", "context_b"),
            ("context_c_b", "context_a"),
        ],
    )
    async def test_foreign_only_user_returns_none(
        self,
        db_session,
        tenant_data,
        context_name,
        foreign_context_name,
    ):
        context = getattr(tenant_data, context_name)
        foreign_context = getattr(
            tenant_data,
            foreign_context_name,
        )

        foreign = await persisted_membership(
            db_session,
            foreign_context.membership_id,
        )

        repository = make_repository(db_session, context)

        assert await repository.get_by_user_id(foreign.user_id) is None

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_unknown_user_returns_none(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = make_repository(db_session, context)

        assert await repository.get_by_user_id(uuid4()) is None

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_existing_users_without_memberships_return_none(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        result = await db_session.execute(
            select(User.id).where(
                ~select(OrganizationMembership.id)
                .where(OrganizationMembership.user_id == User.id)
                .exists()
            )
        )

        user_ids = list(result.scalars().all())

        assert len(user_ids) >= 2

        repository = make_repository(db_session, context)

        for user_id in user_ids:
            assert await repository.get_by_user_id(user_id) is None


class TestMembershipListing:
    """Verify complete tenant-scoped membership collections."""

    @pytest.mark.parametrize("context_name", CONTEXT_NAMES)
    async def test_lists_only_current_tenant_memberships(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        expected = await persisted_memberships(
            db_session,
            context.organization_id,
        )

        repository = make_repository(db_session, context)

        memberships = await repository.list_memberships()

        assert isinstance(memberships, list)
        assert len(memberships) == len(expected) == 3

        assert [item.id for item in memberships] == [item.id for item in expected]

        assert all(
            item.organization_id == context.organization_id for item in memberships
        )

    async def test_empty_organization_returns_empty_list(
        self,
        db_session,
        tenant_data,
    ):
        context = empty_organization_context(tenant_data)

        repository = make_repository(db_session, context)

        assert await repository.list_memberships() == []

    async def test_organization_membership_lists_are_disjoint(
        self,
        db_session,
        tenant_data,
    ):
        repository_a = make_repository(
            db_session,
            tenant_data.context_a,
        )

        repository_b = make_repository(
            db_session,
            tenant_data.context_b,
        )

        memberships_a = await repository_a.list_memberships()
        memberships_b = await repository_b.list_memberships()

        ids_a = {item.id for item in memberships_a}
        ids_b = {item.id for item in memberships_b}

        assert len(ids_a) == 3
        assert len(ids_b) == 3
        assert ids_a.isdisjoint(ids_b)

        users_a = {item.user_id for item in memberships_a}
        users_b = {item.user_id for item in memberships_b}

        assert len(users_a & users_b) == 2

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_ordering_uses_uuid_for_timestamp_ties(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        fixed_timestamp = datetime(
            2026,
            1,
            1,
            tzinfo=UTC,
        )

        await db_session.execute(
            update(OrganizationMembership)
            .where(OrganizationMembership.organization_id == context.organization_id)
            .values(created_at=fixed_timestamp)
            .execution_options(synchronize_session=False)
        )

        repository = make_repository(db_session, context)

        memberships = await repository.list_memberships()

        assert len(memberships) == 3

        assert all(item.created_at == fixed_timestamp for item in memberships)

        ids = [item.id for item in memberships]

        assert ids == sorted(ids)

    async def test_creation_time_precedes_uuid_ordering(
        self,
        db_session,
        tenant_data,
    ):
        context = tenant_data.context_a

        memberships = await persisted_memberships(
            db_session,
            context.organization_id,
        )

        ordered_ids = sorted(item.id for item in memberships)

        assert len(ordered_ids) == 3

        expected_ids = list(reversed(ordered_ids))

        for day, membership_id in enumerate(
            expected_ids,
            start=1,
        ):
            await db_session.execute(
                update(OrganizationMembership)
                .where(OrganizationMembership.id == membership_id)
                .values(
                    created_at=datetime(
                        2026,
                        1,
                        day,
                        tzinfo=UTC,
                    )
                )
                .execution_options(synchronize_session=False)
            )

        repository = make_repository(db_session, context)

        result = await repository.list_memberships()

        assert [item.id for item in result] == expected_ids


class TestSharedUserMembershipIsolation:
    """Verify separate memberships for the same global user."""

    @pytest.mark.parametrize(
        ("context_a_name", "context_b_name"),
        SHARED_USER_CASES,
    )
    async def test_shared_user_has_distinct_memberships(
        self,
        db_session,
        tenant_data,
        context_a_name,
        context_b_name,
    ):
        context_a = getattr(tenant_data, context_a_name)
        context_b = getattr(tenant_data, context_b_name)

        assert context_a.user_id == context_b.user_id

        repository_a = make_repository(db_session, context_a)
        repository_b = make_repository(db_session, context_b)

        membership_a = await repository_a.get_by_user_id(context_a.user_id)

        membership_b = await repository_b.get_by_user_id(context_b.user_id)

        assert membership_a is not None
        assert membership_b is not None

        assert membership_a.id != membership_b.id
        assert membership_a.user_id == membership_b.user_id

        assert membership_a.organization_id == (context_a.organization_id)

        assert membership_b.organization_id == (context_b.organization_id)

    @pytest.mark.parametrize(
        ("context_a_name", "context_b_name"),
        SHARED_USER_CASES,
    )
    async def test_shared_user_roles_remain_organization_specific(
        self,
        db_session,
        tenant_data,
        context_a_name,
        context_b_name,
    ):
        context_a = getattr(tenant_data, context_a_name)
        context_b = getattr(tenant_data, context_b_name)

        repository_a = make_repository(db_session, context_a)
        repository_b = make_repository(db_session, context_b)

        membership_a = await repository_a.get_by_user_id(context_a.user_id)

        membership_b = await repository_b.get_by_user_id(context_b.user_id)

        assert membership_a is not None
        assert membership_b is not None

        assert membership_a.role == context_a.role.value
        assert membership_b.role == context_b.role.value

        assert membership_a.role != membership_b.role

    @pytest.mark.parametrize(
        ("context_a_name", "context_b_name"),
        SHARED_USER_CASES,
    )
    async def test_shared_user_foreign_membership_id_is_rejected(
        self,
        db_session,
        tenant_data,
        context_a_name,
        context_b_name,
    ):
        context_a = getattr(tenant_data, context_a_name)
        context_b = getattr(tenant_data, context_b_name)

        repository_a = make_repository(db_session, context_a)
        repository_b = make_repository(db_session, context_b)

        assert await repository_a.get_by_id(context_b.membership_id) is None

        assert await repository_b.get_by_id(context_a.membership_id) is None


class TestMembershipInputValidation:
    """Verify invalid inputs fail before SQL execution."""

    @pytest.mark.parametrize(
        "identifier",
        INVALID_IDENTIFIERS,
    )
    @pytest.mark.parametrize(
        "method_name",
        ["get_by_id", "get_by_user_id"],
    )
    async def test_invalid_identifier_is_rejected(
        self,
        db_session,
        tenant_data,
        identifier,
        method_name,
    ):
        repository = make_repository(
            db_session,
            tenant_data.context_a,
        )

        method = getattr(repository, method_name)

        with patch.object(
            db_session,
            "execute",
            wraps=db_session.execute,
        ) as execute:
            with pytest.raises(TypeError):
                await method(identifier)

            execute.assert_not_called()

    @pytest.mark.parametrize(
        "invalid_context",
        [
            None,
            {},
            [],
            "invalid-context",
            123,
        ],
    )
    async def test_invalid_context_is_rejected(
        self,
        db_session,
        invalid_context,
    ):
        with patch.object(
            db_session,
            "execute",
            wraps=db_session.execute,
        ) as execute:
            with pytest.raises(TenantIsolationError):
                make_repository(
                    db_session,
                    invalid_context,
                )

            execute.assert_not_called()

    async def test_corrupted_context_is_rejected(
        self,
        db_session,
        tenant_data,
    ):
        context = replace(tenant_data.context_a)

        object.__setattr__(
            context,
            "organization_id",
            str(context.organization_id),
        )

        with patch.object(
            db_session,
            "execute",
            wraps=db_session.execute,
        ) as execute:
            with pytest.raises(TenantIsolationError):
                make_repository(db_session, context)

            execute.assert_not_called()


class TestMembershipSQLExecution:
    """Inspect actual SQL and parameters sent to PostgreSQL."""

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    @pytest.mark.parametrize(
        "method_name",
        [
            "get_by_id",
            "get_by_user_id",
            "list_memberships",
        ],
    )
    async def test_sql_contains_required_tenant_predicate(
        self,
        db_session,
        tenant_data,
        context_name,
        method_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = make_repository(db_session, context)

        statements = []

        connection = await db_session.connection()
        sync_connection = connection.sync_connection

        def capture_sql(
            conn,
            cursor,
            statement,
            parameters,
            execution_context,
            executemany,
        ):
            if statement.lstrip().upper().startswith("SELECT"):
                statements.append(statement)

        event.listen(
            sync_connection,
            "before_cursor_execute",
            capture_sql,
        )

        try:
            if method_name == "get_by_id":
                result = await repository.get_by_id(context.membership_id)

            elif method_name == "get_by_user_id":
                result = await repository.get_by_user_id(context.user_id)

            else:
                result = await repository.list_memberships()

        finally:
            event.remove(
                sync_connection,
                "before_cursor_execute",
                capture_sql,
            )

        assert result
        assert len(statements) == 1

        sql = " ".join(statements[0].lower().split())

        assert "from organization_memberships" in sql

        where_clause = sql.split(" where ", 1)[1]

        assert "organization_memberships.organization_id =" in where_clause

        assert str(context.organization_id) not in sql

        if method_name == "get_by_id":
            assert "organization_memberships.id =" in where_clause

        elif method_name == "get_by_user_id":
            assert "organization_memberships.user_id =" in where_clause

        else:
            assert "order by" in sql

            order_clause = sql.split("order by", 1)[1]

            assert "organization_memberships.created_at asc" in order_clause

            assert "organization_memberships.id asc" in order_clause

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    @pytest.mark.parametrize(
        "method_name",
        [
            "get_by_id",
            "get_by_user_id",
            "list_memberships",
        ],
    )
    async def test_sql_binds_expected_identifiers(
        self,
        db_session,
        tenant_data,
        context_name,
        method_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = make_repository(db_session, context)

        captured_parameters = []

        connection = await db_session.connection()
        sync_connection = connection.sync_connection

        def capture_parameters(
            conn,
            cursor,
            statement,
            parameters,
            execution_context,
            executemany,
        ):
            if statement.lstrip().upper().startswith("SELECT"):
                captured_parameters.append(parameters)

        event.listen(
            sync_connection,
            "before_cursor_execute",
            capture_parameters,
        )

        try:
            if method_name == "get_by_id":
                result = await repository.get_by_id(context.membership_id)

                expected = [
                    context.membership_id,
                    context.organization_id,
                ]

            elif method_name == "get_by_user_id":
                result = await repository.get_by_user_id(context.user_id)

                expected = [
                    context.user_id,
                    context.organization_id,
                ]

            else:
                result = await repository.list_memberships()

                expected = [
                    context.organization_id,
                ]

        finally:
            event.remove(
                sync_connection,
                "before_cursor_execute",
                capture_parameters,
            )

        assert result
        assert len(captured_parameters) == 1

        parameters = captured_parameters[0]

        if isinstance(parameters, dict):
            values = tuple(parameters.values())
        else:
            values = tuple(parameters)

        assert len(values) == len(expected)

        assert sorted(map(str, values)) == sorted(map(str, expected))


class TestMembershipOwnershipEnforcement:
    """Verify secondary ownership checks against real SQL results."""

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    @pytest.mark.parametrize(
        "method_name",
        [
            "get_by_id",
            "get_by_user_id",
            "list_memberships",
        ],
    )
    async def test_foreign_query_result_fails_closed(
        self,
        db_session,
        tenant_data,
        context_name,
        method_name,
    ):
        context = getattr(tenant_data, context_name)

        foreign_context = (
            tenant_data.context_b
            if context_name == "context_a"
            else tenant_data.context_a
        )

        repository = make_repository(db_session, context)

        foreign_predicate = (
            OrganizationMembership.organization_id == foreign_context.organization_id
        )

        with patch.object(
            repository,
            "_tenant_predicate",
            return_value=foreign_predicate,
        ):
            with pytest.raises(TenantIsolationError):
                if method_name == "get_by_id":
                    await repository.get_by_id(foreign_context.membership_id)

                elif method_name == "get_by_user_id":
                    await repository.get_by_user_id(foreign_context.user_id)

                else:
                    await repository.list_memberships()

        own_membership = await repository.get_by_id(context.membership_id)

        assert own_membership is not None
        assert own_membership.organization_id == (context.organization_id)

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_mixed_tenant_list_fails_without_partial_result(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        foreign_context = (
            tenant_data.context_b
            if context_name == "context_a"
            else tenant_data.context_a
        )

        repository = make_repository(db_session, context)

        mixed_predicate = OrganizationMembership.organization_id.in_(
            [
                context.organization_id,
                foreign_context.organization_id,
            ]
        )

        with patch.object(
            repository,
            "_tenant_predicate",
            return_value=mixed_predicate,
        ):
            with pytest.raises(TenantIsolationError):
                await repository.list_memberships()

        memberships = await repository.list_memberships()

        assert len(memberships) == 3

        assert all(
            item.organization_id == context.organization_id for item in memberships
        )


class TestMembershipRepositoryLifecycle:
    """Verify repository reads and caller-owned transactions."""

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_deleted_membership_is_not_returned(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = make_repository(db_session, context)

        before = await repository.get_by_id(context.membership_id)

        assert before is not None

        await db_session.execute(
            delete(OrganizationMembership)
            .where(OrganizationMembership.id == context.membership_id)
            .execution_options(synchronize_session=False)
        )

        assert await repository.get_by_id(context.membership_id) is None

        assert await repository.get_by_user_id(context.user_id) is None

        remaining = await repository.list_memberships()

        assert len(remaining) == 2

        assert context.membership_id not in {item.id for item in remaining}

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_repository_refreshes_updated_membership_role(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = make_repository(db_session, context)

        original = await repository.get_by_id(context.membership_id)

        assert original is not None
        assert original.role == Role.ADMIN.value

        await db_session.execute(
            update(OrganizationMembership)
            .where(OrganizationMembership.id == context.membership_id)
            .values(role=Role.VIEWER.value)
            .execution_options(synchronize_session=False)
        )

        assert original.role == Role.ADMIN.value

        refreshed = await repository.get_by_id(context.membership_id)

        assert refreshed is original
        assert refreshed.role == Role.VIEWER.value

        by_user = await repository.get_by_user_id(context.user_id)

        assert by_user is refreshed
        assert by_user.role == Role.VIEWER.value

        listed = await repository.list_memberships()

        assert refreshed in listed

        assert context.role is Role.ADMIN

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_repeated_queries_preserve_tenant_scope(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = make_repository(db_session, context)

        for _ in range(3):
            by_id = await repository.get_by_id(context.membership_id)

            by_user = await repository.get_by_user_id(context.user_id)

            memberships = await repository.list_memberships()

            assert by_id is not None
            assert by_user is not None

            assert by_id.id == by_user.id
            assert by_id.organization_id == context.organization_id

            assert len(memberships) == 3

            assert all(
                item.organization_id == context.organization_id for item in memberships
            )

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b"],
    )
    async def test_repository_preserves_caller_transaction(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        repository = make_repository(db_session, context)

        transaction_before = db_session.get_transaction()

        assert transaction_before is not None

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
            assert await repository.get_by_id(context.membership_id) is not None

            assert await repository.get_by_user_id(context.user_id) is not None

            assert len(await repository.list_memberships()) == 3

            commit.assert_not_called()
            rollback.assert_not_called()
            close.assert_not_called()

        assert db_session.in_transaction()

        assert db_session.get_transaction() is transaction_before
