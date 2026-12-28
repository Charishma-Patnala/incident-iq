"""Unit tests for the reusable tenant-scoped repository foundation."""

from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import pytest
from app.models.membership import OrganizationMembership
from app.models.organization import Organization
from app.repositories.tenant import TenantScopedRepository
from app.security.authorization import AuthorizationContext
from app.security.exceptions import TenantIsolationError
from app.security.roles import Role
from sqlalchemy import select
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql import operators

pytestmark = pytest.mark.unit


@pytest.fixture
def session() -> AsyncMock:
    """Return an isolated mocked asynchronous database session."""
    return AsyncMock(spec=AsyncSession)


@pytest.fixture
def context() -> AuthorizationContext:
    """Return a valid organization-scoped authorization context."""
    return AuthorizationContext(
        user_id=uuid4(),
        organization_id=uuid4(),
        membership_id=uuid4(),
        role=Role.ADMIN,
    )


@pytest.fixture
def repository(session, context) -> TenantScopedRepository:
    """Return a repository bound to one authorized organization."""
    return TenantScopedRepository(
        session=session,
        context=context,
    )


# ============================================================
# GROUP 1: Repository initialization
# ============================================================


class TestRepositoryInitialization:
    """Verify repository construction and tenant binding."""

    def test_creates_repository(self, repository):
        assert isinstance(
            repository,
            TenantScopedRepository,
        )

    def test_preserves_organization_id(
        self,
        repository,
        context,
    ):
        assert repository.organization_id == context.organization_id

    def test_organization_id_is_uuid(self, repository):
        assert isinstance(repository.organization_id, UUID)

    def test_retains_original_context(
        self,
        repository,
        context,
    ):
        assert repository._context is context

    def test_retains_original_session(
        self,
        repository,
        session,
    ):
        assert repository._session is session

    def test_does_not_use_user_id_as_tenant_id(
        self,
        repository,
        context,
    ):
        assert repository.organization_id != context.user_id

    def test_does_not_use_membership_id_as_tenant_id(
        self,
        repository,
        context,
    ):
        assert repository.organization_id != context.membership_id

    def test_organization_id_property_is_read_only(
        self,
        repository,
    ):
        with pytest.raises(AttributeError):
            repository.organization_id = uuid4()

    def test_failed_property_assignment_preserves_scope(
        self,
        repository,
        context,
    ):
        with pytest.raises(AttributeError):
            repository.organization_id = uuid4()

        assert repository.organization_id == context.organization_id

    @pytest.mark.parametrize("role", list(Role))
    def test_accepts_all_supported_roles(
        self,
        session,
        role,
    ):
        role_context = AuthorizationContext(
            user_id=uuid4(),
            organization_id=uuid4(),
            membership_id=uuid4(),
            role=role,
        )

        repository = TenantScopedRepository(
            session=session,
            context=role_context,
        )

        assert repository.organization_id == role_context.organization_id

    def test_context_is_required(self, session):
        with pytest.raises(TypeError):
            TenantScopedRepository(session=session)

    def test_context_must_be_keyword_argument(
        self,
        session,
        context,
    ):
        with pytest.raises(TypeError):
            TenantScopedRepository(session, context)

    def test_session_is_required(self, context):
        with pytest.raises(TypeError):
            TenantScopedRepository(context=context)

    def test_initialization_does_not_access_database(
        self,
        repository,
        session,
    ):
        assert repository._session is session
        assert session.mock_calls == []


# ============================================================
# GROUP 2: Invalid context rejection
# ============================================================


class TestInvalidRepositoryContext:
    """Verify fail-closed behavior for invalid tenant contexts."""

    @pytest.mark.parametrize(
        "invalid_context",
        [
            None,
            "",
            "invalid-context",
            0,
            123,
            1.5,
            True,
            False,
            [],
            {},
            (),
            set(),
            b"context",
            uuid4(),
            object(),
        ],
    )
    def test_rejects_invalid_context_types(
        self,
        session,
        invalid_context,
    ):
        with pytest.raises(TenantIsolationError):
            TenantScopedRepository(
                session=session,
                context=invalid_context,
            )

        assert session.mock_calls == []

    def test_rejects_dictionary_with_valid_identifiers(
        self,
        session,
        context,
    ):
        fake_context = {
            "user_id": context.user_id,
            "organization_id": context.organization_id,
            "membership_id": context.membership_id,
            "role": context.role,
        }

        with pytest.raises(TenantIsolationError):
            TenantScopedRepository(
                session=session,
                context=fake_context,
            )

        assert session.mock_calls == []

    def test_rejects_context_like_object(
        self,
        session,
        context,
    ):
        class FakeContext:
            organization_id = context.organization_id

        with pytest.raises(TenantIsolationError):
            TenantScopedRepository(
                session=session,
                context=FakeContext(),
            )

        assert session.mock_calls == []

    @pytest.mark.parametrize(
        "invalid_organization_id",
        [
            None,
            "",
            "invalid-uuid",
            123,
            True,
            [],
            {},
        ],
    )
    def test_rejects_corrupted_context(
        self,
        session,
        context,
        invalid_organization_id,
    ):
        object.__setattr__(
            context,
            "organization_id",
            invalid_organization_id,
        )

        with pytest.raises(TenantIsolationError):
            TenantScopedRepository(
                session=session,
                context=context,
            )

        assert session.mock_calls == []

    def test_rejects_string_representation_of_uuid(
        self,
        session,
        context,
    ):
        organization_id = str(context.organization_id)

        object.__setattr__(
            context,
            "organization_id",
            organization_id,
        )

        with pytest.raises(TenantIsolationError):
            TenantScopedRepository(
                session=session,
                context=context,
            )

        assert session.mock_calls == []

    def test_invalid_context_error_is_generic(
        self,
        session,
    ):
        with pytest.raises(TenantIsolationError) as exc_info:
            TenantScopedRepository(
                session=session,
                context=None,
            )

        assert str(exc_info.value) == "Tenant isolation validation failed"

        assert session.mock_calls == []


# ============================================================
# GROUP 3: SQL tenant predicate generation
# ============================================================


class TestTenantPredicate:
    """Verify tenant-scoped SQL expression construction."""

    @pytest.mark.parametrize(
        "ownership_column",
        [
            Organization.id,
            OrganizationMembership.organization_id,
        ],
    )
    def test_predicate_uses_correct_column(
        self,
        repository,
        ownership_column,
    ):
        predicate = repository._tenant_predicate(
            ownership_column,
        )

        assert predicate.left.compare(
            ownership_column.__clause_element__(),
        )

    @pytest.mark.parametrize(
        "ownership_column",
        [
            Organization.id,
            OrganizationMembership.organization_id,
        ],
    )
    def test_predicate_uses_equality_operator(
        self,
        repository,
        ownership_column,
    ):
        predicate = repository._tenant_predicate(
            ownership_column,
        )

        assert predicate.operator is operators.eq

    @pytest.mark.parametrize(
        "ownership_column",
        [
            Organization.id,
            OrganizationMembership.organization_id,
        ],
    )
    def test_predicate_binds_authorized_organization(
        self,
        repository,
        context,
        ownership_column,
    ):
        predicate = repository._tenant_predicate(
            ownership_column,
        )

        assert predicate.right.value == context.organization_id

    def test_organization_query_has_tenant_filter(
        self,
        repository,
    ):
        statement = select(Organization).where(
            repository._tenant_predicate(
                Organization.id,
            ),
        )

        compiled = statement.compile(
            dialect=postgresql.dialect(),
        )

        sql = str(compiled)

        assert "WHERE organizations.id =" in sql

    def test_membership_query_has_tenant_filter(
        self,
        repository,
    ):
        statement = select(OrganizationMembership).where(
            repository._tenant_predicate(
                OrganizationMembership.organization_id,
            ),
        )

        compiled = statement.compile(
            dialect=postgresql.dialect(),
        )

        sql = str(compiled)

        assert "WHERE organization_memberships.organization_id =" in sql

    @pytest.mark.parametrize(
        ("model", "ownership_column"),
        [
            (Organization, Organization.id),
            (
                OrganizationMembership,
                OrganizationMembership.organization_id,
            ),
        ],
    )
    def test_compiled_query_binds_tenant_uuid(
        self,
        repository,
        context,
        model,
        ownership_column,
    ):
        statement = select(model).where(
            repository._tenant_predicate(
                ownership_column,
            ),
        )

        compiled = statement.compile(
            dialect=postgresql.dialect(),
        )

        assert list(compiled.params.values()) == [
            context.organization_id,
        ]

    @pytest.mark.parametrize(
        ("model", "ownership_column"),
        [
            (Organization, Organization.id),
            (
                OrganizationMembership,
                OrganizationMembership.organization_id,
            ),
        ],
    )
    def test_tenant_uuid_is_not_interpolated_into_sql(
        self,
        repository,
        context,
        model,
        ownership_column,
    ):
        statement = select(model).where(
            repository._tenant_predicate(
                ownership_column,
            ),
        )

        compiled = statement.compile(
            dialect=postgresql.dialect(),
        )

        assert str(context.organization_id) not in str(compiled)

        assert context.organization_id in compiled.params.values()

    def test_predicate_does_not_bind_user_id(
        self,
        repository,
        context,
    ):
        predicate = repository._tenant_predicate(
            Organization.id,
        )

        assert predicate.right.value != context.user_id

    def test_predicate_does_not_bind_membership_id(
        self,
        repository,
        context,
    ):
        predicate = repository._tenant_predicate(
            Organization.id,
        )

        assert predicate.right.value != context.membership_id

    def test_predicate_can_combine_with_resource_identifier(
        self,
        repository,
        context,
    ):
        membership_id = uuid4()

        statement = select(OrganizationMembership).where(
            OrganizationMembership.id == membership_id,
            repository._tenant_predicate(
                OrganizationMembership.organization_id,
            ),
        )

        compiled = statement.compile(
            dialect=postgresql.dialect(),
        )

        sql = str(compiled)

        assert "organization_memberships.id =" in sql
        assert "AND organization_memberships.organization_id =" in sql

        assert set(compiled.params.values()) == {
            membership_id,
            context.organization_id,
        }

    def test_predicate_generation_does_not_execute_sql(
        self,
        repository,
        session,
    ):
        repository._tenant_predicate(Organization.id)

        assert session.mock_calls == []


# ============================================================
# GROUP 4: Resource ownership enforcement
# ============================================================


class TestRepositoryOwnership:
    """Verify mandatory tenant ownership validation."""

    def test_accepts_matching_organization(
        self,
        repository,
        context,
    ):
        result = repository._require_ownership(
            context.organization_id,
        )

        assert result is None

    def test_accepts_equivalent_uuid(
        self,
        repository,
        context,
    ):
        equivalent_uuid = UUID(
            str(context.organization_id),
        )

        assert repository._require_ownership(equivalent_uuid) is None

    def test_rejects_foreign_organization(
        self,
        repository,
    ):
        with pytest.raises(TenantIsolationError):
            repository._require_ownership(uuid4())

    def test_rejects_user_id(
        self,
        repository,
        context,
    ):
        with pytest.raises(TenantIsolationError):
            repository._require_ownership(context.user_id)

    def test_rejects_membership_id(
        self,
        repository,
        context,
    ):
        with pytest.raises(TenantIsolationError):
            repository._require_ownership(context.membership_id)

    @pytest.mark.parametrize(
        "invalid_resource_id",
        [
            None,
            "",
            "invalid-uuid",
            0,
            123,
            1.5,
            True,
            False,
            [],
            {},
            (),
            b"uuid",
            object(),
        ],
    )
    def test_rejects_invalid_resource_identifiers(
        self,
        repository,
        invalid_resource_id,
    ):
        with pytest.raises(TenantIsolationError):
            repository._require_ownership(
                invalid_resource_id,
            )

    def test_rejects_matching_uuid_as_string(
        self,
        repository,
        context,
    ):
        with pytest.raises(TenantIsolationError):
            repository._require_ownership(
                str(context.organization_id),
            )

    def test_ownership_error_does_not_expose_identifiers(
        self,
        repository,
        context,
    ):
        foreign_id = uuid4()

        with pytest.raises(TenantIsolationError) as exc_info:
            repository._require_ownership(foreign_id)

        message = str(exc_info.value)

        assert message == "Tenant isolation validation failed"
        assert str(context.organization_id) not in message
        assert str(foreign_id) not in message

    @pytest.mark.parametrize("role", list(Role))
    def test_all_roles_accept_own_organization(
        self,
        session,
        role,
    ):
        role_context = AuthorizationContext(
            user_id=uuid4(),
            organization_id=uuid4(),
            membership_id=uuid4(),
            role=role,
        )

        repository = TenantScopedRepository(
            session=session,
            context=role_context,
        )

        assert (
            repository._require_ownership(
                role_context.organization_id,
            )
            is None
        )

    @pytest.mark.parametrize("role", list(Role))
    def test_no_role_bypasses_ownership(
        self,
        session,
        role,
    ):
        role_context = AuthorizationContext(
            user_id=uuid4(),
            organization_id=uuid4(),
            membership_id=uuid4(),
            role=role,
        )

        repository = TenantScopedRepository(
            session=session,
            context=role_context,
        )

        with pytest.raises(TenantIsolationError):
            repository._require_ownership(uuid4())

    def test_successful_ownership_check_does_not_access_database(
        self,
        repository,
        context,
        session,
    ):
        repository._require_ownership(
            context.organization_id,
        )

        assert session.mock_calls == []

    def test_failed_ownership_check_does_not_access_database(
        self,
        repository,
        session,
    ):
        with pytest.raises(TenantIsolationError):
            repository._require_ownership(uuid4())

        assert session.mock_calls == []


# ============================================================
# GROUP 5: Independent repository scopes
# ============================================================


class TestIndependentRepositoryScopes:
    """Verify isolation between repository instances."""

    @pytest.fixture
    def scoped_repositories(self):
        user_id = uuid4()

        context_a = AuthorizationContext(
            user_id=user_id,
            organization_id=uuid4(),
            membership_id=uuid4(),
            role=Role.ADMIN,
        )

        context_b = AuthorizationContext(
            user_id=user_id,
            organization_id=uuid4(),
            membership_id=uuid4(),
            role=Role.VIEWER,
        )

        session_a = AsyncMock(spec=AsyncSession)
        session_b = AsyncMock(spec=AsyncSession)

        repository_a = TenantScopedRepository(
            session=session_a,
            context=context_a,
        )

        repository_b = TenantScopedRepository(
            session=session_b,
            context=context_b,
        )

        return repository_a, repository_b

    def test_same_user_has_independent_repository_scopes(
        self,
        scoped_repositories,
    ):
        repository_a, repository_b = scoped_repositories

        assert repository_a._context.user_id == repository_b._context.user_id

        assert repository_a.organization_id != repository_b.organization_id

    def test_repositories_preserve_independent_sessions(
        self,
        scoped_repositories,
    ):
        repository_a, repository_b = scoped_repositories

        assert repository_a._session is not repository_b._session

    def test_repository_a_binds_own_tenant(
        self,
        scoped_repositories,
    ):
        repository_a, _ = scoped_repositories

        predicate = repository_a._tenant_predicate(
            Organization.id,
        )

        assert predicate.right.value == repository_a.organization_id

    def test_repository_b_binds_own_tenant(
        self,
        scoped_repositories,
    ):
        _, repository_b = scoped_repositories

        predicate = repository_b._tenant_predicate(
            Organization.id,
        )

        assert predicate.right.value == repository_b.organization_id

    def test_repository_a_rejects_repository_b_tenant(
        self,
        scoped_repositories,
    ):
        repository_a, repository_b = scoped_repositories

        with pytest.raises(TenantIsolationError):
            repository_a._require_ownership(
                repository_b.organization_id,
            )

    def test_repository_b_rejects_repository_a_tenant(
        self,
        scoped_repositories,
    ):
        repository_a, repository_b = scoped_repositories

        with pytest.raises(TenantIsolationError):
            repository_b._require_ownership(
                repository_a.organization_id,
            )

    def test_alternating_predicates_preserve_scope(
        self,
        scoped_repositories,
    ):
        repository_a, repository_b = scoped_repositories

        first_a = repository_a._tenant_predicate(
            Organization.id,
        )

        predicate_b = repository_b._tenant_predicate(
            Organization.id,
        )

        second_a = repository_a._tenant_predicate(
            Organization.id,
        )

        assert first_a.right.value == second_a.right.value

        assert first_a.right.value != predicate_b.right.value

    def test_failed_ownership_check_preserves_repository_scope(
        self,
        scoped_repositories,
    ):
        repository_a, repository_b = scoped_repositories

        original_id = repository_a.organization_id

        with pytest.raises(TenantIsolationError):
            repository_a._require_ownership(
                repository_b.organization_id,
            )

        assert repository_a.organization_id == original_id

        assert repository_a._require_ownership(original_id) is None

    def test_shared_session_does_not_change_predicate_scope(
        self,
        session,
        context,
    ):
        other_context = AuthorizationContext(
            user_id=context.user_id,
            organization_id=uuid4(),
            membership_id=uuid4(),
            role=Role.VIEWER,
        )

        repository_a = TenantScopedRepository(
            session=session,
            context=context,
        )

        repository_b = TenantScopedRepository(
            session=session,
            context=other_context,
        )

        predicate_a = repository_a._tenant_predicate(
            Organization.id,
        )

        predicate_b = repository_b._tenant_predicate(
            Organization.id,
        )

        assert predicate_a.right.value == context.organization_id

        assert predicate_b.right.value == other_context.organization_id

        assert predicate_a.right.value != predicate_b.right.value

        assert session.mock_calls == []


# ============================================================
# GROUP 6: Database session lifecycle
# ============================================================


class TestRepositorySessionLifecycle:
    """Verify that the base repository does not manage transactions."""

    @pytest.mark.parametrize(
        "method_name",
        [
            "execute",
            "commit",
            "rollback",
            "flush",
            "close",
            "begin",
            "begin_nested",
            "add",
            "delete",
            "refresh",
            "get",
        ],
    )
    def test_repository_helpers_do_not_manage_session(
        self,
        repository,
        context,
        session,
        method_name,
    ):
        repository._tenant_predicate(
            Organization.id,
        )

        repository._require_ownership(
            context.organization_id,
        )

        method = getattr(session, method_name)

        method.assert_not_called()

    def test_invalid_ownership_does_not_commit(
        self,
        repository,
        session,
    ):
        with pytest.raises(TenantIsolationError):
            repository._require_ownership(uuid4())

        session.commit.assert_not_called()

    def test_invalid_ownership_does_not_rollback(
        self,
        repository,
        session,
    ):
        with pytest.raises(TenantIsolationError):
            repository._require_ownership(uuid4())

        session.rollback.assert_not_called()

    def test_invalid_ownership_does_not_close_session(
        self,
        repository,
        session,
    ):
        with pytest.raises(TenantIsolationError):
            repository._require_ownership(uuid4())

        session.close.assert_not_called()

    def test_invalid_context_does_not_manage_session(
        self,
        session,
    ):
        with pytest.raises(TenantIsolationError):
            TenantScopedRepository(
                session=session,
                context=None,
            )

        assert session.mock_calls == []
