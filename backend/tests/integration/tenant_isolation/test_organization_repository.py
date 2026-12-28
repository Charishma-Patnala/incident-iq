"""PostgreSQL integration tests for tenant-scoped organization retrieval."""

from dataclasses import replace
from unittest.mock import patch
from uuid import uuid4

import pytest
from app.models.organization import Organization
from app.repositories.organization import OrganizationRepository
from app.security.exceptions import TenantIsolationError
from app.security.roles import Role
from sqlalchemy import delete, event, select, update

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

CONTEXT_CASES = [
    ("context_a", "organization_a"),
    ("context_b", "organization_b"),
    ("context_c_a", "organization_a"),
    ("context_c_b", "organization_b"),
    ("context_e_a", "organization_a"),
    ("context_e_b", "organization_b"),
]

ISOLATION_CASES = [
    ("context_a", "organization_b"),
    ("context_a", "organization_c"),
    ("context_b", "organization_a"),
    ("context_b", "organization_c"),
    ("context_c_a", "organization_b"),
    ("context_c_a", "organization_c"),
    ("context_c_b", "organization_a"),
    ("context_c_b", "organization_c"),
    ("context_e_a", "organization_b"),
    ("context_e_a", "organization_c"),
    ("context_e_b", "organization_a"),
    ("context_e_b", "organization_c"),
]


class TestOrganizationRetrieval:
    """Verify real organization retrieval for every tenant context."""

    @pytest.mark.parametrize(
        ("context_name", "organization_name"),
        CONTEXT_CASES,
    )
    async def test_retrieves_expected_organization(
        self,
        db_session,
        tenant_data,
        context_name,
        organization_name,
    ):
        context = getattr(tenant_data, context_name)
        expected = getattr(tenant_data, organization_name)

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        organization = await repository.get_current()

        assert isinstance(organization, Organization)
        assert organization.id == expected.id
        assert organization.id == context.organization_id
        assert organization.name == expected.name
        assert organization.slug == expected.slug

    @pytest.mark.parametrize(
        ("context_name", "organization_name"),
        CONTEXT_CASES,
    )
    async def test_retrieves_persisted_organization_fields(
        self,
        db_session,
        tenant_data,
        context_name,
        organization_name,
    ):
        context = getattr(tenant_data, context_name)
        expected = getattr(tenant_data, organization_name)

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        organization = await repository.get_current()

        assert organization is not None
        assert organization.id == expected.id
        assert organization.created_at is not None
        assert organization.updated_at is not None
        assert organization.created_at.utcoffset() is not None
        assert organization.updated_at.utcoffset() is not None


class TestOrganizationTenantIsolation:
    """Verify foreign organizations cannot be returned by scoped queries."""

    @pytest.mark.parametrize(
        ("context_name", "foreign_organization_name"),
        ISOLATION_CASES,
    )
    async def test_excludes_existing_foreign_organization(
        self,
        db_session,
        tenant_data,
        context_name,
        foreign_organization_name,
    ):
        context = getattr(tenant_data, context_name)

        foreign = getattr(
            tenant_data,
            foreign_organization_name,
        )

        foreign_result = await db_session.execute(
            select(Organization).where(Organization.id == foreign.id)
        )

        persisted_foreign = foreign_result.scalar_one()

        assert persisted_foreign.id == foreign.id
        assert foreign.id != context.organization_id

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        organization = await repository.get_current()

        assert organization is not None
        assert organization.id == context.organization_id
        assert organization.id != persisted_foreign.id
        assert organization.slug != persisted_foreign.slug

    async def test_admin_contexts_remain_isolated(
        self,
        db_session,
        tenant_data,
    ):
        repository_a = OrganizationRepository(
            session=db_session,
            context=tenant_data.context_a,
        )

        repository_b = OrganizationRepository(
            session=db_session,
            context=tenant_data.context_b,
        )

        organization_a = await repository_a.get_current()
        organization_b = await repository_b.get_current()

        assert tenant_data.context_a.role is Role.ADMIN
        assert tenant_data.context_b.role is Role.ADMIN

        assert organization_a is not None
        assert organization_b is not None

        assert organization_a.id == tenant_data.organization_a.id
        assert organization_b.id == tenant_data.organization_b.id

        assert organization_a.id != organization_b.id

    async def test_unrelated_organization_is_never_returned(
        self,
        db_session,
        tenant_data,
    ):
        unrelated_id = tenant_data.organization_c.id

        for context_name, _ in CONTEXT_CASES:
            context = getattr(tenant_data, context_name)

            repository = OrganizationRepository(
                session=db_session,
                context=context,
            )

            organization = await repository.get_current()

            assert organization is not None
            assert organization.id == context.organization_id
            assert organization.id != unrelated_id


class TestSharedUserOrganizationIsolation:
    """Verify organization isolation for users with multiple memberships."""

    @pytest.mark.parametrize("label", ["c", "e"])
    async def test_same_user_retrieves_different_organizations(
        self,
        db_session,
        tenant_data,
        label,
    ):
        context_a = getattr(tenant_data, f"context_{label}_a")
        context_b = getattr(tenant_data, f"context_{label}_b")

        assert context_a.user_id == context_b.user_id

        repository_a = OrganizationRepository(
            session=db_session,
            context=context_a,
        )

        repository_b = OrganizationRepository(
            session=db_session,
            context=context_b,
        )

        organization_a = await repository_a.get_current()
        organization_b = await repository_b.get_current()

        assert organization_a is not None
        assert organization_b is not None

        assert organization_a.id == tenant_data.organization_a.id
        assert organization_b.id == tenant_data.organization_b.id

        assert organization_a.id != organization_b.id

    @pytest.mark.parametrize("label", ["c", "e"])
    async def test_switching_context_does_not_change_repository_scope(
        self,
        db_session,
        tenant_data,
        label,
    ):
        context_a = getattr(tenant_data, f"context_{label}_a")
        context_b = getattr(tenant_data, f"context_{label}_b")

        repository_a = OrganizationRepository(
            session=db_session,
            context=context_a,
        )

        repository_b = OrganizationRepository(
            session=db_session,
            context=context_b,
        )

        for repository, expected_id in (
            (repository_a, context_a.organization_id),
            (repository_b, context_b.organization_id),
            (repository_a, context_a.organization_id),
            (repository_b, context_b.organization_id),
        ):
            organization = await repository.get_current()

            assert organization is not None
            assert organization.id == expected_id
            assert repository.organization_id == expected_id

    @pytest.mark.parametrize("label", ["c", "e"])
    async def test_different_roles_preserve_tenant_scope(
        self,
        db_session,
        tenant_data,
        label,
    ):
        context_a = getattr(tenant_data, f"context_{label}_a")
        context_b = getattr(tenant_data, f"context_{label}_b")

        assert context_a.role != context_b.role

        for context in (context_a, context_b):
            repository = OrganizationRepository(
                session=db_session,
                context=context,
            )

            organization = await repository.get_current()

            assert organization is not None
            assert organization.id == context.organization_id


class TestMissingOrganizations:
    """Verify missing resources never trigger foreign-tenant fallback."""

    @pytest.mark.parametrize(
        "context_name",
        ["context_a", "context_b", "context_c_a", "context_e_b"],
    )
    async def test_unknown_organization_returns_none(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        original = getattr(tenant_data, context_name)
        missing_id = uuid4()

        existing = await db_session.execute(
            select(Organization).where(Organization.id == missing_id)
        )

        assert existing.scalar_one_or_none() is None

        context = replace(
            original,
            organization_id=missing_id,
        )

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        assert await repository.get_current() is None

    @pytest.mark.parametrize("label", ["a", "b"])
    async def test_deleted_organization_returns_none(
        self,
        db_session,
        tenant_data,
        label,
    ):
        context = getattr(tenant_data, f"context_{label}")
        organization_id = context.organization_id

        foreign_label = "b" if label == "a" else "a"

        foreign_id = getattr(
            tenant_data,
            f"organization_{foreign_label}",
        ).id

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        before = await repository.get_current()

        assert before is not None
        assert before.id == organization_id

        await db_session.execute(
            delete(Organization)
            .where(Organization.id == organization_id)
            .execution_options(synchronize_session=False)
        )

        await db_session.flush()

        assert await repository.get_current() is None

        foreign_result = await db_session.execute(
            select(Organization).where(Organization.id == foreign_id)
        )

        assert foreign_result.scalar_one().id == foreign_id


class TestOrganizationSQLExecution:
    """Inspect SQL statements executed against real PostgreSQL."""

    @pytest.mark.parametrize(
        ("context_name", "organization_name"),
        CONTEXT_CASES,
    )
    async def test_executes_tenant_scoped_select(
        self,
        db_session,
        tenant_data,
        context_name,
        organization_name,
    ):
        context = getattr(tenant_data, context_name)
        expected = getattr(tenant_data, organization_name)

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
            statements.append(statement)

        event.listen(
            sync_connection,
            "before_cursor_execute",
            capture_sql,
        )

        try:
            repository = OrganizationRepository(
                session=db_session,
                context=context,
            )

            organization = await repository.get_current()

        finally:
            event.remove(
                sync_connection,
                "before_cursor_execute",
                capture_sql,
            )

        assert organization is not None
        assert organization.id == expected.id

        selects = [
            statement
            for statement in statements
            if statement.lstrip().upper().startswith("SELECT")
        ]

        assert len(selects) == 1

        normalized_sql = " ".join(selects[0].lower().split())

        assert "from organizations" in normalized_sql
        assert "where organizations.id =" in normalized_sql

        assert str(context.organization_id) not in normalized_sql

    @pytest.mark.parametrize(
        ("context_name", "organization_name"),
        CONTEXT_CASES,
    )
    async def test_binds_correct_tenant_identifier(
        self,
        db_session,
        tenant_data,
        context_name,
        organization_name,
    ):
        context = getattr(tenant_data, context_name)
        expected = getattr(tenant_data, organization_name)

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
            repository = OrganizationRepository(
                session=db_session,
                context=context,
            )

            organization = await repository.get_current()

        finally:
            event.remove(
                sync_connection,
                "before_cursor_execute",
                capture_parameters,
            )

        assert organization is not None
        assert organization.id == expected.id

        assert len(captured_parameters) == 1

        parameters = captured_parameters[0]

        if isinstance(parameters, dict):
            values = tuple(parameters.values())
        else:
            values = tuple(parameters)

        assert len(values) == 1

        assert str(values[0]) == str(context.organization_id)


class TestOrganizationTenantContextValidation:
    """Verify invalid contexts fail before repository queries."""

    @pytest.mark.parametrize(
        "invalid_context",
        [
            None,
            {},
            [],
            "",
            "organization-a",
            123,
            True,
        ],
    )
    async def test_invalid_context_is_rejected(
        self,
        db_session,
        tenant_data,
        invalid_context,
    ):
        with patch.object(
            db_session,
            "execute",
            wraps=db_session.execute,
        ) as execute:
            with pytest.raises(TenantIsolationError):
                OrganizationRepository(
                    session=db_session,
                    context=invalid_context,
                )

            execute.assert_not_called()

    async def test_corrupted_tenant_identifier_is_rejected(
        self,
        db_session,
        tenant_data,
    ):
        context = tenant_data.context_a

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
                OrganizationRepository(
                    session=db_session,
                    context=context,
                )

            execute.assert_not_called()


class TestOrganizationOwnershipEnforcement:
    """Verify ownership validation after real database retrieval."""

    @pytest.mark.parametrize("label", ["a", "b"])
    async def test_returned_organization_ownership_is_validated(
        self,
        db_session,
        tenant_data,
        label,
    ):
        context = getattr(tenant_data, f"context_{label}")

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        with patch.object(
            repository,
            "_require_ownership",
            wraps=repository._require_ownership,
        ) as require_ownership:
            organization = await repository.get_current()

        assert organization is not None

        require_ownership.assert_called_once_with(context.organization_id)

    @pytest.mark.parametrize("label", ["a", "b"])
    async def test_foreign_query_result_fails_closed(
        self,
        db_session,
        tenant_data,
        label,
    ):
        context = getattr(tenant_data, f"context_{label}")

        foreign_label = "b" if label == "a" else "a"

        foreign = getattr(
            tenant_data,
            f"organization_{foreign_label}",
        )

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        with patch.object(
            repository,
            "_tenant_predicate",
            return_value=Organization.id == foreign.id,
        ):
            with pytest.raises(
                TenantIsolationError,
                match="Tenant isolation validation failed",
            ):
                await repository.get_current()

        organization = await repository.get_current()

        assert organization is not None
        assert organization.id == context.organization_id


class TestOrganizationRepositoryLifecycle:
    """Verify repeated reads and caller-owned transaction behavior."""

    @pytest.mark.parametrize("label", ["a", "b"])
    async def test_repeated_reads_remain_tenant_scoped(
        self,
        db_session,
        tenant_data,
        label,
    ):
        context = getattr(tenant_data, f"context_{label}")

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        for _ in range(3):
            organization = await repository.get_current()

            assert organization is not None
            assert organization.id == context.organization_id

    @pytest.mark.parametrize("label", ["a", "b"])
    async def test_repository_refreshes_database_values(
        self,
        db_session,
        tenant_data,
        label,
    ):
        context = getattr(tenant_data, f"context_{label}")

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        original = await repository.get_current()

        assert original is not None

        original_name = original.name
        updated_name = f"Updated Tenant Organization {label}"

        await db_session.execute(
            update(Organization)
            .where(Organization.id == context.organization_id)
            .values(name=updated_name)
            .execution_options(synchronize_session=False)
        )

        assert original.name == original_name

        refreshed = await repository.get_current()

        assert refreshed is not None
        assert refreshed.id == context.organization_id
        assert refreshed.name == updated_name
        assert refreshed is original

    @pytest.mark.parametrize("label", ["a", "b"])
    async def test_repository_preserves_caller_transaction(
        self,
        db_session,
        tenant_data,
        label,
    ):
        context = getattr(tenant_data, f"context_{label}")

        transaction_before = db_session.get_transaction()

        assert transaction_before is not None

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

            commit.assert_not_called()
            rollback.assert_not_called()
            close.assert_not_called()

        assert db_session.in_transaction()

        assert db_session.get_transaction() is transaction_before
