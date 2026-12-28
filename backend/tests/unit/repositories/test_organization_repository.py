"""Unit tests for tenant-scoped organization repository operations."""

from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import pytest
from app.models.organization import Organization
from app.repositories.organization import OrganizationRepository
from app.repositories.tenant import TenantScopedRepository
from app.security.authorization import AuthorizationContext
from app.security.exceptions import TenantIsolationError
from app.security.roles import Role
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import (
    MultipleResultsFound,
    SQLAlchemyError,
)
from sqlalchemy.ext.asyncio import AsyncSession

pytestmark = pytest.mark.unit


def make_context(
    *,
    organization_id: UUID | None = None,
    user_id: UUID | None = None,
    role: Role = Role.ADMIN,
) -> AuthorizationContext:
    """Create an isolated authorization context."""
    return AuthorizationContext(
        user_id=user_id or uuid4(),
        organization_id=organization_id or uuid4(),
        membership_id=uuid4(),
        role=role,
    )


def make_organization(
    organization_id: UUID,
) -> Organization:
    """Create an organization without accessing PostgreSQL."""
    return Organization(
        id=organization_id,
        name="Unit Test Organization",
        slug=f"unit-{organization_id.hex}",
    )


@pytest.fixture
def context() -> AuthorizationContext:
    return make_context()


@pytest.fixture
def organization(context) -> Organization:
    return make_organization(context.organization_id)


@pytest.fixture
def result(organization) -> MagicMock:
    """Mock the synchronous result returned by session.execute."""
    mocked_result = MagicMock()

    mocked_result.scalar_one_or_none.return_value = organization

    return mocked_result


@pytest.fixture
def session(result) -> AsyncMock:
    """Mock the asynchronous SQLAlchemy session."""
    mocked_session = AsyncMock(spec=AsyncSession)

    mocked_session.execute.return_value = result

    return mocked_session


@pytest.fixture
def repository(session, context) -> OrganizationRepository:
    return OrganizationRepository(
        session=session,
        context=context,
    )


def executed_statement(session):
    """Extract the SQL statement from the awaited execute call."""
    session.execute.assert_awaited_once()

    return session.execute.await_args.args[0]


def compile_statement(session):
    """Compile the executed statement using PostgreSQL syntax."""
    statement = executed_statement(session)

    return statement.compile(
        dialect=postgresql.dialect(),
    )


# ============================================================
# GROUP 1: Repository initialization
# ============================================================


class TestOrganizationRepositoryInitialization:
    def test_inherits_tenant_repository(self, repository):
        assert isinstance(
            repository,
            TenantScopedRepository,
        )

    def test_preserves_tenant_identifier(
        self,
        repository,
        context,
    ):
        assert repository.organization_id == context.organization_id

    def test_preserves_session(
        self,
        repository,
        session,
    ):
        assert repository._session is session

    def test_preserves_context(
        self,
        repository,
        context,
    ):
        assert repository._context is context

    def test_initialization_does_not_execute_sql(
        self,
        repository,
        session,
    ):
        assert repository is not None
        assert session.mock_calls == []

    @pytest.mark.parametrize("role", list(Role))
    def test_accepts_all_supported_roles(
        self,
        session,
        role,
    ):
        context = make_context(role=role)

        repository = OrganizationRepository(
            session=session,
            context=context,
        )

        assert repository.organization_id == context.organization_id

    @pytest.mark.parametrize(
        "invalid_context",
        [
            None,
            "",
            "invalid",
            {},
            [],
            True,
            123,
            uuid4(),
        ],
    )
    def test_rejects_invalid_context(
        self,
        session,
        invalid_context,
    ):
        with pytest.raises(TenantIsolationError):
            OrganizationRepository(
                session=session,
                context=invalid_context,
            )

        assert session.mock_calls == []

    def test_requires_context(self, session):
        with pytest.raises(TypeError):
            OrganizationRepository(session=session)

        assert session.mock_calls == []

    def test_requires_session(self, context):
        with pytest.raises(TypeError):
            OrganizationRepository(context=context)


# ============================================================
# GROUP 2: Successful organization retrieval
# ============================================================


class TestSuccessfulOrganizationRetrieval:
    async def test_returns_authorized_organization(
        self,
        repository,
        organization,
    ):
        retrieved = await repository.get_current()

        assert retrieved is organization

    async def test_returns_organization_model(
        self,
        repository,
    ):
        retrieved = await repository.get_current()

        assert isinstance(retrieved, Organization)

    async def test_returns_correct_organization_id(
        self,
        repository,
        context,
    ):
        retrieved = await repository.get_current()

        assert retrieved.id == context.organization_id

    async def test_preserves_organization_name(
        self,
        repository,
        organization,
    ):
        retrieved = await repository.get_current()

        assert retrieved.name == organization.name

    async def test_preserves_organization_slug(
        self,
        repository,
        organization,
    ):
        retrieved = await repository.get_current()

        assert retrieved.slug == organization.slug

    async def test_executes_exactly_one_query(
        self,
        repository,
        session,
    ):
        await repository.get_current()

        session.execute.assert_awaited_once()

    async def test_extracts_single_result(
        self,
        repository,
        result,
    ):
        await repository.get_current()

        result.scalar_one_or_none.assert_called_once_with()

    @pytest.mark.parametrize("role", list(Role))
    async def test_all_roles_can_retrieve_own_organization(
        self,
        session,
        result,
        role,
    ):
        context = make_context(role=role)

        organization = make_organization(
            context.organization_id,
        )

        result.scalar_one_or_none.return_value = organization

        repository = OrganizationRepository(
            session=session,
            context=context,
        )

        assert await repository.get_current() is organization

    async def test_repeated_retrieval_executes_fresh_query(
        self,
        repository,
        session,
        organization,
    ):
        first = await repository.get_current()
        second = await repository.get_current()

        assert first is organization
        assert second is organization

        assert session.execute.await_count == 2


# ============================================================
# GROUP 3: Missing organization handling
# ============================================================


class TestMissingOrganization:
    async def test_returns_none_for_missing_organization(
        self,
        repository,
        result,
    ):
        result.scalar_one_or_none.return_value = None

        assert await repository.get_current() is None

    async def test_missing_organization_executes_one_query(
        self,
        repository,
        session,
        result,
    ):
        result.scalar_one_or_none.return_value = None

        await repository.get_current()

        session.execute.assert_awaited_once()

    async def test_missing_organization_extracts_result_once(
        self,
        repository,
        result,
    ):
        result.scalar_one_or_none.return_value = None

        await repository.get_current()

        result.scalar_one_or_none.assert_called_once_with()

    async def test_missing_organization_preserves_scope(
        self,
        repository,
        context,
        result,
    ):
        result.scalar_one_or_none.return_value = None

        await repository.get_current()

        assert repository.organization_id == context.organization_id

    async def test_missing_result_does_not_trigger_fallback(
        self,
        repository,
        session,
        result,
    ):
        result.scalar_one_or_none.return_value = None

        assert await repository.get_current() is None

        session.execute.assert_awaited_once()
        session.get.assert_not_called()

    @pytest.mark.parametrize("role", list(Role))
    async def test_missing_organization_for_every_role(
        self,
        session,
        result,
        role,
    ):
        result.scalar_one_or_none.return_value = None

        repository = OrganizationRepository(
            session=session,
            context=make_context(role=role),
        )

        assert await repository.get_current() is None


# ============================================================
# GROUP 4: Tenant-scoped SQL execution
# ============================================================


class TestOrganizationSQL:
    async def test_selects_organization_table(
        self,
        repository,
        session,
    ):
        await repository.get_current()

        compiled = compile_statement(session)

        assert "FROM organizations" in str(compiled)

    async def test_query_selects_organization_entity(
        self,
        repository,
        session,
    ):
        await repository.get_current()

        statement = executed_statement(session)

        assert statement.column_descriptions[0]["entity"] is Organization

    async def test_query_contains_tenant_predicate(
        self,
        repository,
        session,
    ):
        await repository.get_current()

        compiled = compile_statement(session)

        assert "WHERE organizations.id =" in str(compiled)

    async def test_query_binds_authorized_tenant_uuid(
        self,
        repository,
        session,
        context,
    ):
        await repository.get_current()

        compiled = compile_statement(session)

        assert list(compiled.params.values()) == [
            context.organization_id,
        ]

    async def test_query_does_not_bind_user_id(
        self,
        repository,
        session,
        context,
    ):
        await repository.get_current()

        compiled = compile_statement(session)

        assert context.user_id not in compiled.params.values()

    async def test_query_does_not_bind_membership_id(
        self,
        repository,
        session,
        context,
    ):
        await repository.get_current()

        compiled = compile_statement(session)

        assert context.membership_id not in compiled.params.values()

    async def test_uuid_is_not_interpolated_into_sql(
        self,
        repository,
        session,
        context,
    ):
        await repository.get_current()

        compiled = compile_statement(session)

        assert str(context.organization_id) not in str(compiled)

        assert context.organization_id in compiled.params.values()

    async def test_query_has_one_bound_parameter(
        self,
        repository,
        session,
    ):
        await repository.get_current()

        compiled = compile_statement(session)

        assert len(compiled.params) == 1

    async def test_query_enables_populate_existing(
        self,
        repository,
        session,
    ):
        await repository.get_current()

        statement = executed_statement(session)

        assert statement.get_execution_options()["populate_existing"] is True

    async def test_query_uses_correct_ownership_column(
        self,
        repository,
        session,
    ):
        await repository.get_current()

        statement = executed_statement(session)

        predicate = statement.whereclause

        assert predicate is not None

        assert predicate.left.compare(
            Organization.id.__clause_element__(),
        )

    async def test_query_uses_correct_predicate_value(
        self,
        repository,
        session,
        context,
    ):
        await repository.get_current()

        statement = executed_statement(session)

        assert statement.whereclause.right.value == context.organization_id

    async def test_cannot_supply_arbitrary_organization_id(
        self,
        repository,
        session,
    ):
        with pytest.raises(TypeError):
            await repository.get_current(uuid4())

        session.execute.assert_not_called()

    async def test_cannot_override_tenant_using_keyword(
        self,
        repository,
        session,
    ):
        with pytest.raises(TypeError):
            await repository.get_current(
                organization_id=uuid4(),
            )

        session.execute.assert_not_called()

    @pytest.mark.parametrize("role", list(Role))
    async def test_every_role_uses_tenant_predicate(
        self,
        session,
        result,
        role,
    ):
        context = make_context(role=role)

        result.scalar_one_or_none.return_value = make_organization(
            context.organization_id,
        )

        repository = OrganizationRepository(
            session=session,
            context=context,
        )

        await repository.get_current()

        compiled = compile_statement(session)

        assert "WHERE organizations.id =" in str(compiled)

        assert list(compiled.params.values()) == [
            context.organization_id,
        ]


# ============================================================
# GROUP 5: Returned resource ownership validation
# ============================================================


class TestOrganizationOwnership:
    async def test_rejects_foreign_organization(
        self,
        repository,
        result,
    ):
        result.scalar_one_or_none.return_value = make_organization(
            uuid4(),
        )

        with pytest.raises(TenantIsolationError):
            await repository.get_current()

    async def test_accepts_equivalent_uuid(
        self,
        repository,
        context,
        result,
    ):
        equivalent_id = UUID(
            str(context.organization_id),
        )

        organization = make_organization(equivalent_id)

        result.scalar_one_or_none.return_value = organization

        assert await repository.get_current() is organization

    async def test_rejects_user_id_as_organization_id(
        self,
        repository,
        context,
        result,
    ):
        result.scalar_one_or_none.return_value = make_organization(
            context.user_id,
        )

        with pytest.raises(TenantIsolationError):
            await repository.get_current()

    async def test_rejects_membership_id_as_organization_id(
        self,
        repository,
        context,
        result,
    ):
        result.scalar_one_or_none.return_value = make_organization(
            context.membership_id,
        )

        with pytest.raises(TenantIsolationError):
            await repository.get_current()

    @pytest.mark.parametrize(
        "invalid_id",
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
    async def test_rejects_invalid_returned_organization_id(
        self,
        repository,
        result,
        invalid_id,
    ):
        organization = MagicMock(spec=Organization)

        organization.id = invalid_id

        result.scalar_one_or_none.return_value = organization

        with pytest.raises(TenantIsolationError):
            await repository.get_current()

    async def test_rejects_matching_uuid_as_string(
        self,
        repository,
        context,
        result,
    ):
        organization = MagicMock(spec=Organization)

        organization.id = str(context.organization_id)

        result.scalar_one_or_none.return_value = organization

        with pytest.raises(TenantIsolationError):
            await repository.get_current()

    @pytest.mark.parametrize("role", list(Role))
    async def test_no_role_can_bypass_ownership(
        self,
        session,
        result,
        role,
    ):
        context = make_context(role=role)

        result.scalar_one_or_none.return_value = make_organization(
            uuid4(),
        )

        repository = OrganizationRepository(
            session=session,
            context=context,
        )

        with pytest.raises(TenantIsolationError):
            await repository.get_current()

    async def test_ownership_error_is_generic(
        self,
        repository,
        context,
        result,
    ):
        foreign_id = uuid4()

        result.scalar_one_or_none.return_value = make_organization(
            foreign_id,
        )

        with pytest.raises(TenantIsolationError) as exc_info:
            await repository.get_current()

        message = str(exc_info.value)

        assert message == "Tenant isolation validation failed"
        assert str(context.organization_id) not in message
        assert str(foreign_id) not in message

    async def test_foreign_result_does_not_trigger_second_query(
        self,
        repository,
        session,
        result,
    ):
        result.scalar_one_or_none.return_value = make_organization(
            uuid4(),
        )

        with pytest.raises(TenantIsolationError):
            await repository.get_current()

        session.execute.assert_awaited_once()

    async def test_foreign_result_does_not_change_scope(
        self,
        repository,
        context,
        result,
    ):
        result.scalar_one_or_none.return_value = make_organization(
            uuid4(),
        )

        with pytest.raises(TenantIsolationError):
            await repository.get_current()

        assert repository.organization_id == context.organization_id


# ============================================================
# GROUP 6: Database exception propagation
# ============================================================


class TestOrganizationDatabaseErrors:
    @pytest.mark.parametrize(
        "error_type",
        [
            SQLAlchemyError,
            RuntimeError,
            TimeoutError,
            ConnectionError,
        ],
    )
    async def test_propagates_execution_error(
        self,
        repository,
        session,
        error_type,
    ):
        error = error_type("Simulated database failure")

        session.execute.side_effect = error

        with pytest.raises(error_type) as exc_info:
            await repository.get_current()

        assert exc_info.value is error

    async def test_execution_failure_does_not_extract_result(
        self,
        repository,
        session,
        result,
    ):
        session.execute.side_effect = SQLAlchemyError(
            "Execution failed",
        )

        with pytest.raises(SQLAlchemyError):
            await repository.get_current()

        result.scalar_one_or_none.assert_not_called()

    async def test_execution_failure_is_not_retried(
        self,
        repository,
        session,
    ):
        session.execute.side_effect = SQLAlchemyError(
            "Execution failed",
        )

        with pytest.raises(SQLAlchemyError):
            await repository.get_current()

        session.execute.assert_awaited_once()

    async def test_propagates_multiple_results_error(
        self,
        repository,
        result,
    ):
        error = MultipleResultsFound(
            "Unexpected duplicate organizations",
        )

        result.scalar_one_or_none.side_effect = error

        with pytest.raises(MultipleResultsFound) as exc_info:
            await repository.get_current()

        assert exc_info.value is error

    async def test_propagates_result_processing_error(
        self,
        repository,
        result,
    ):
        error = RuntimeError("Result processing failed")

        result.scalar_one_or_none.side_effect = error

        with pytest.raises(RuntimeError) as exc_info:
            await repository.get_current()

        assert exc_info.value is error

    async def test_database_failure_preserves_tenant_scope(
        self,
        repository,
        session,
        context,
    ):
        session.execute.side_effect = SQLAlchemyError(
            "Execution failed",
        )

        with pytest.raises(SQLAlchemyError):
            await repository.get_current()

        assert repository.organization_id == context.organization_id


# ============================================================
# GROUP 7: Independent organization repository scopes
# ============================================================


class TestIndependentOrganizationScopes:
    @pytest.fixture
    def scoped_repositories(self):
        user_id = uuid4()

        context_a = make_context(
            user_id=user_id,
            role=Role.ADMIN,
        )

        context_b = make_context(
            user_id=user_id,
            role=Role.VIEWER,
        )

        organization_a = make_organization(
            context_a.organization_id,
        )

        organization_b = make_organization(
            context_b.organization_id,
        )

        session_a = AsyncMock(spec=AsyncSession)
        session_b = AsyncMock(spec=AsyncSession)

        result_a = MagicMock()
        result_b = MagicMock()

        result_a.scalar_one_or_none.return_value = organization_a
        result_b.scalar_one_or_none.return_value = organization_b

        session_a.execute.return_value = result_a
        session_b.execute.return_value = result_b

        repository_a = OrganizationRepository(
            session=session_a,
            context=context_a,
        )

        repository_b = OrganizationRepository(
            session=session_b,
            context=context_b,
        )

        return repository_a, repository_b

    async def test_each_repository_returns_own_organization(
        self,
        scoped_repositories,
    ):
        repository_a, repository_b = scoped_repositories

        organization_a = await repository_a.get_current()
        organization_b = await repository_b.get_current()

        assert organization_a.id == repository_a.organization_id
        assert organization_b.id == repository_b.organization_id

        assert organization_a.id != organization_b.id

    async def test_each_repository_binds_own_tenant(
        self,
        scoped_repositories,
    ):
        repository_a, repository_b = scoped_repositories

        await repository_a.get_current()
        await repository_b.get_current()

        compiled_a = compile_statement(repository_a._session)
        compiled_b = compile_statement(repository_b._session)

        assert list(compiled_a.params.values()) == [
            repository_a.organization_id,
        ]

        assert list(compiled_b.params.values()) == [
            repository_b.organization_id,
        ]

    async def test_alternating_queries_preserve_scope(
        self,
        scoped_repositories,
    ):
        repository_a, repository_b = scoped_repositories

        first_a = await repository_a.get_current()
        organization_b = await repository_b.get_current()
        second_a = await repository_a.get_current()

        assert first_a.id == second_a.id
        assert first_a.id != organization_b.id

        assert repository_a._session.execute.await_count == 2
        assert repository_b._session.execute.await_count == 1

    async def test_repository_a_rejects_repository_b_resource(
        self,
        scoped_repositories,
    ):
        repository_a, repository_b = scoped_repositories

        foreign = await repository_b.get_current()

        result_a = repository_a._session.execute.return_value

        result_a.scalar_one_or_none.return_value = foreign

        with pytest.raises(TenantIsolationError):
            await repository_a.get_current()

    async def test_repository_b_rejects_repository_a_resource(
        self,
        scoped_repositories,
    ):
        repository_a, repository_b = scoped_repositories

        foreign = await repository_a.get_current()

        result_b = repository_b._session.execute.return_value

        result_b.scalar_one_or_none.return_value = foreign

        with pytest.raises(TenantIsolationError):
            await repository_b.get_current()

    async def test_failure_in_one_repository_does_not_affect_other(
        self,
        scoped_repositories,
    ):
        repository_a, repository_b = scoped_repositories

        repository_a._session.execute.side_effect = SQLAlchemyError(
            "Tenant A query failed",
        )

        with pytest.raises(SQLAlchemyError):
            await repository_a.get_current()

        organization_b = await repository_b.get_current()

        assert organization_b.id == repository_b.organization_id

    async def test_missing_result_does_not_affect_other_repository(
        self,
        scoped_repositories,
    ):
        repository_a, repository_b = scoped_repositories

        result_a = repository_a._session.execute.return_value

        result_a.scalar_one_or_none.return_value = None

        assert await repository_a.get_current() is None

        organization_b = await repository_b.get_current()

        assert organization_b.id == repository_b.organization_id

    async def test_sequential_queries_with_shared_mock_session(
        self,
        session,
        context,
    ):
        other_context = make_context(
            user_id=context.user_id,
            role=Role.VIEWER,
        )

        repository_a = OrganizationRepository(
            session=session,
            context=context,
        )

        repository_b = OrganizationRepository(
            session=session,
            context=other_context,
        )

        result_a = MagicMock()
        result_b = MagicMock()

        result_a.scalar_one_or_none.return_value = make_organization(
            context.organization_id,
        )

        result_b.scalar_one_or_none.return_value = make_organization(
            other_context.organization_id,
        )

        session.execute.side_effect = [
            result_a,
            result_b,
        ]

        organization_a = await repository_a.get_current()
        organization_b = await repository_b.get_current()

        assert organization_a.id == context.organization_id
        assert organization_b.id == other_context.organization_id

        calls = session.execute.await_args_list

        assert len(calls) == 2

        compiled_a = (
            calls[0]
            .args[0]
            .compile(
                dialect=postgresql.dialect(),
            )
        )

        compiled_b = (
            calls[1]
            .args[0]
            .compile(
                dialect=postgresql.dialect(),
            )
        )

        assert list(compiled_a.params.values()) == [
            context.organization_id,
        ]

        assert list(compiled_b.params.values()) == [
            other_context.organization_id,
        ]


# ============================================================
# GROUP 8: Database session lifecycle
# ============================================================


class TestOrganizationSessionLifecycle:
    @pytest.mark.parametrize(
        "method_name",
        [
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
    async def test_successful_query_does_not_manage_session(
        self,
        repository,
        session,
        method_name,
    ):
        await repository.get_current()

        getattr(session, method_name).assert_not_called()

    @pytest.mark.parametrize(
        "method_name",
        [
            "commit",
            "rollback",
            "flush",
            "close",
        ],
    )
    async def test_missing_result_does_not_manage_session(
        self,
        repository,
        session,
        result,
        method_name,
    ):
        result.scalar_one_or_none.return_value = None

        await repository.get_current()

        getattr(session, method_name).assert_not_called()

    @pytest.mark.parametrize(
        "method_name",
        [
            "commit",
            "rollback",
            "flush",
            "close",
        ],
    )
    async def test_ownership_failure_does_not_manage_session(
        self,
        repository,
        session,
        result,
        method_name,
    ):
        result.scalar_one_or_none.return_value = make_organization(
            uuid4(),
        )

        with pytest.raises(TenantIsolationError):
            await repository.get_current()

        getattr(session, method_name).assert_not_called()

    @pytest.mark.parametrize(
        "method_name",
        [
            "commit",
            "rollback",
            "flush",
            "close",
        ],
    )
    async def test_database_failure_does_not_manage_session(
        self,
        repository,
        session,
        method_name,
    ):
        session.execute.side_effect = SQLAlchemyError(
            "Execution failed",
        )

        with pytest.raises(SQLAlchemyError):
            await repository.get_current()

        getattr(session, method_name).assert_not_called()
