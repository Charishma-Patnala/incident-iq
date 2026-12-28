"""Unit tests for tenant-scoped membership repository operations."""

from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import pytest
from app.models.membership import OrganizationMembership
from app.repositories.membership import MembershipRepository
from app.repositories.tenant import TenantScopedRepository
from app.security.authorization import AuthorizationContext
from app.security.exceptions import TenantIsolationError
from app.security.roles import Role
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import MultipleResultsFound, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

pytestmark = pytest.mark.unit

SINGLE_METHODS = (
    "get_by_id",
    "get_by_user_id",
)

ALL_METHODS = (
    "get_by_id",
    "get_by_user_id",
    "list_memberships",
)

INVALID_IDENTIFIERS = (
    None,
    "",
    "invalid-uuid",
    str(uuid4()),
    123,
    True,
    [],
    {},
)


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


def make_membership(
    organization_id: UUID,
    *,
    membership_id: UUID | None = None,
    user_id: UUID | None = None,
    role: Role = Role.VIEWER,
) -> OrganizationMembership:
    """Create an in-memory membership model."""
    return OrganizationMembership(
        id=membership_id or uuid4(),
        organization_id=organization_id,
        user_id=user_id or uuid4(),
        role=role.value,
        created_at=datetime.now(UTC),
    )


@pytest.fixture
def context():
    return make_context()


@pytest.fixture
def membership(context):
    return make_membership(context.organization_id)


@pytest.fixture
def result(membership):
    """Mock the buffered SQLAlchemy result."""
    mocked_result = MagicMock()

    mocked_result.scalar_one_or_none.return_value = membership

    mocked_result.scalars.return_value.all.return_value = [
        membership,
    ]

    return mocked_result


@pytest.fixture
def session(result):
    """Mock the asynchronous database session."""
    mocked_session = AsyncMock(spec=AsyncSession)

    mocked_session.execute.return_value = result

    return mocked_session


@pytest.fixture
def repository(session, context):
    return MembershipRepository(
        session=session,
        context=context,
    )


async def invoke(
    repository,
    method_name,
    membership,
):
    """Execute a repository method using appropriate arguments."""
    if method_name == "get_by_id":
        return await repository.get_by_id(membership.id)

    if method_name == "get_by_user_id":
        return await repository.get_by_user_id(
            membership.user_id,
        )

    if method_name == "list_memberships":
        return await repository.list_memberships()

    raise AssertionError("Unsupported test method")


def executed_statement(session):
    """Extract the statement passed to session.execute."""
    session.execute.assert_awaited_once()

    return session.execute.await_args.args[0]


def compile_statement(session):
    """Compile the query using PostgreSQL syntax."""
    return executed_statement(session).compile(
        dialect=postgresql.dialect(),
    )


# ============================================================
# GROUP 1: Repository initialization
# ============================================================


class TestMembershipRepositoryInitialization:
    def test_inherits_tenant_repository(self, repository):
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

    def test_preserves_session(self, repository, session):
        assert repository._session is session

    def test_preserves_context(self, repository, context):
        assert repository._context is context

    def test_initialization_does_not_execute_sql(
        self,
        repository,
        session,
    ):
        assert repository is not None
        assert session.mock_calls == []

    @pytest.mark.parametrize("role", list(Role))
    def test_accepts_supported_roles(self, session, role):
        context = make_context(role=role)

        repository = MembershipRepository(
            session=session,
            context=context,
        )

        assert repository.organization_id == context.organization_id

    @pytest.mark.parametrize(
        "invalid_context",
        [None, "", {}, [], True, 123, uuid4()],
    )
    def test_rejects_invalid_context(
        self,
        session,
        invalid_context,
    ):
        with pytest.raises(TenantIsolationError):
            MembershipRepository(
                session=session,
                context=invalid_context,
            )

        assert session.mock_calls == []


# ============================================================
# GROUP 2: Single membership retrieval
# ============================================================


class TestSingleMembershipRetrieval:
    @pytest.mark.parametrize("method_name", SINGLE_METHODS)
    async def test_returns_authorized_membership(
        self,
        repository,
        membership,
        method_name,
    ):
        retrieved = await invoke(
            repository,
            method_name,
            membership,
        )

        assert retrieved is membership

    @pytest.mark.parametrize("method_name", SINGLE_METHODS)
    async def test_preserves_membership_fields(
        self,
        repository,
        membership,
        method_name,
    ):
        retrieved = await invoke(
            repository,
            method_name,
            membership,
        )

        assert isinstance(
            retrieved,
            OrganizationMembership,
        )

        assert retrieved.id == membership.id
        assert retrieved.user_id == membership.user_id
        assert retrieved.organization_id == membership.organization_id
        assert retrieved.role == membership.role
        assert retrieved.created_at == membership.created_at

    @pytest.mark.parametrize("method_name", SINGLE_METHODS)
    async def test_executes_one_query(
        self,
        repository,
        membership,
        session,
        method_name,
    ):
        await invoke(repository, method_name, membership)

        session.execute.assert_awaited_once()

    @pytest.mark.parametrize("method_name", SINGLE_METHODS)
    async def test_extracts_single_result(
        self,
        repository,
        membership,
        result,
        method_name,
    ):
        await invoke(repository, method_name, membership)

        result.scalar_one_or_none.assert_called_once_with()

        result.scalars.assert_not_called()

    @pytest.mark.parametrize("method_name", SINGLE_METHODS)
    async def test_returns_none_for_missing_membership(
        self,
        repository,
        membership,
        result,
        session,
        method_name,
    ):
        result.scalar_one_or_none.return_value = None

        retrieved = await invoke(
            repository,
            method_name,
            membership,
        )

        assert retrieved is None

        session.execute.assert_awaited_once()
        session.get.assert_not_called()

    @pytest.mark.parametrize("method_name", SINGLE_METHODS)
    async def test_repeated_lookup_executes_fresh_query(
        self,
        repository,
        membership,
        session,
        method_name,
    ):
        first = await invoke(
            repository,
            method_name,
            membership,
        )

        second = await invoke(
            repository,
            method_name,
            membership,
        )

        assert first is membership
        assert second is membership

        assert session.execute.await_count == 2


# ============================================================
# GROUP 3: Identifier validation
# ============================================================


class TestMembershipIdentifierValidation:
    @pytest.mark.parametrize("method_name", SINGLE_METHODS)
    @pytest.mark.parametrize(
        "invalid_identifier",
        INVALID_IDENTIFIERS,
    )
    async def test_rejects_invalid_identifier(
        self,
        repository,
        session,
        method_name,
        invalid_identifier,
    ):
        method = getattr(repository, method_name)

        with pytest.raises(TypeError):
            await method(invalid_identifier)

        assert session.mock_calls == []

    async def test_membership_identifier_error_message(
        self,
        repository,
    ):
        with pytest.raises(
            TypeError,
            match="Membership identifier must be a UUID",
        ):
            await repository.get_by_id("invalid")

    async def test_user_identifier_error_message(
        self,
        repository,
    ):
        with pytest.raises(
            TypeError,
            match="User identifier must be a UUID",
        ):
            await repository.get_by_user_id("invalid")

    @pytest.mark.parametrize("method_name", SINGLE_METHODS)
    async def test_accepts_equivalent_uuid(
        self,
        repository,
        membership,
        method_name,
    ):
        identifier = membership.id if method_name == "get_by_id" else membership.user_id

        equivalent = UUID(str(identifier))

        method = getattr(repository, method_name)

        assert await method(equivalent) is membership

    @pytest.mark.parametrize("method_name", SINGLE_METHODS)
    async def test_requires_identifier(
        self,
        repository,
        session,
        method_name,
    ):
        method = getattr(repository, method_name)

        with pytest.raises(TypeError):
            await method()

        assert session.mock_calls == []


# ============================================================
# GROUP 4: Tenant-scoped SQL
# ============================================================


class TestMembershipSQL:
    @pytest.mark.parametrize("method_name", ALL_METHODS)
    async def test_selects_membership_entity(
        self,
        repository,
        membership,
        session,
        method_name,
    ):
        await invoke(repository, method_name, membership)

        statement = executed_statement(session)

        assert statement.column_descriptions[0]["entity"] is OrganizationMembership

    @pytest.mark.parametrize("method_name", ALL_METHODS)
    async def test_contains_tenant_predicate(
        self,
        repository,
        membership,
        session,
        method_name,
    ):
        await invoke(repository, method_name, membership)

        compiled = compile_statement(session)

        assert "FROM organization_memberships" in str(compiled)

        assert "organization_memberships.organization_id =" in str(compiled)

    @pytest.mark.parametrize("method_name", SINGLE_METHODS)
    async def test_contains_requested_identifier_predicate(
        self,
        repository,
        membership,
        session,
        method_name,
    ):
        await invoke(repository, method_name, membership)

        compiled = compile_statement(session)

        column = "id" if method_name == "get_by_id" else "user_id"

        assert f"organization_memberships.{column} =" in str(compiled)

    @pytest.mark.parametrize("method_name", SINGLE_METHODS)
    async def test_binds_resource_and_tenant_identifiers(
        self,
        repository,
        membership,
        context,
        session,
        method_name,
    ):
        await invoke(repository, method_name, membership)

        compiled = compile_statement(session)

        identifier = membership.id if method_name == "get_by_id" else membership.user_id

        assert len(compiled.params) == 2

        assert set(compiled.params.values()) == {
            identifier,
            context.organization_id,
        }

    async def test_list_binds_only_tenant_identifier(
        self,
        repository,
        context,
        session,
    ):
        await repository.list_memberships()

        compiled = compile_statement(session)

        assert list(compiled.params.values()) == [
            context.organization_id,
        ]

    @pytest.mark.parametrize("method_name", ALL_METHODS)
    async def test_uses_parameterized_uuid_values(
        self,
        repository,
        membership,
        context,
        session,
        method_name,
    ):
        await invoke(repository, method_name, membership)

        compiled = compile_statement(session)

        sql = str(compiled)

        assert str(context.organization_id) not in sql
        assert str(membership.id) not in sql
        assert str(membership.user_id) not in sql

        assert context.organization_id in compiled.params.values()

    @pytest.mark.parametrize("method_name", ALL_METHODS)
    async def test_enables_populate_existing(
        self,
        repository,
        membership,
        session,
        method_name,
    ):
        await invoke(repository, method_name, membership)

        statement = executed_statement(session)

        assert statement.get_execution_options()["populate_existing"] is True

    async def test_list_has_deterministic_ordering(
        self,
        repository,
        session,
    ):
        await repository.list_memberships()

        compiled = compile_statement(session)

        sql = " ".join(str(compiled).split())

        assert (
            "ORDER BY organization_memberships.created_at ASC, "
            "organization_memberships.id ASC"
        ) in sql

    @pytest.mark.parametrize("method_name", ALL_METHODS)
    async def test_cannot_override_tenant_using_keyword(
        self,
        repository,
        membership,
        session,
        method_name,
    ):
        method = getattr(repository, method_name)

        args = ()

        if method_name == "get_by_id":
            args = (membership.id,)

        elif method_name == "get_by_user_id":
            args = (membership.user_id,)

        with pytest.raises(TypeError):
            await method(
                *args,
                organization_id=uuid4(),
            )

        assert session.mock_calls == []

    @pytest.mark.parametrize("method_name", ALL_METHODS)
    @pytest.mark.parametrize("role", list(Role))
    async def test_every_role_uses_tenant_predicate(
        self,
        session,
        result,
        role,
        method_name,
    ):
        context = make_context(role=role)

        membership = make_membership(
            context.organization_id,
        )

        result.scalar_one_or_none.return_value = membership

        result.scalars.return_value.all.return_value = [
            membership,
        ]

        repository = MembershipRepository(
            session=session,
            context=context,
        )

        await invoke(repository, method_name, membership)

        compiled = compile_statement(session)

        assert "organization_memberships.organization_id =" in str(compiled)

        assert context.organization_id in compiled.params.values()


# ============================================================
# GROUP 5: Membership collection retrieval
# ============================================================


class TestMembershipCollection:
    async def test_returns_list(self, repository):
        memberships = await repository.list_memberships()

        assert isinstance(memberships, list)

    async def test_returns_single_membership(
        self,
        repository,
        membership,
    ):
        assert await repository.list_memberships() == [
            membership,
        ]

    async def test_returns_multiple_memberships(
        self,
        repository,
        context,
        result,
    ):
        expected = [make_membership(context.organization_id) for _ in range(5)]

        result.scalars.return_value.all.return_value = expected

        retrieved = await repository.list_memberships()

        assert retrieved == expected

    async def test_returns_empty_list(
        self,
        repository,
        result,
    ):
        result.scalars.return_value.all.return_value = []

        assert await repository.list_memberships() == []

    async def test_returns_new_list_instance(
        self,
        repository,
        membership,
        result,
    ):
        source = [membership]

        result.scalars.return_value.all.return_value = source

        retrieved = await repository.list_memberships()

        assert retrieved == source
        assert retrieved is not source

    async def test_preserves_database_result_order(
        self,
        repository,
        context,
        result,
    ):
        expected = [make_membership(context.organization_id) for _ in range(3)]

        result.scalars.return_value.all.return_value = expected

        retrieved = await repository.list_memberships()

        assert retrieved == expected

    async def test_extracts_scalar_collection(
        self,
        repository,
        result,
    ):
        await repository.list_memberships()

        result.scalars.assert_called_once_with()

        result.scalars.return_value.all.assert_called_once_with()

        result.scalar_one_or_none.assert_not_called()

    async def test_executes_one_query(
        self,
        repository,
        session,
    ):
        await repository.list_memberships()

        session.execute.assert_awaited_once()

    async def test_repeated_list_executes_fresh_query(
        self,
        repository,
        session,
    ):
        await repository.list_memberships()

        await repository.list_memberships()

        assert session.execute.await_count == 2

    async def test_empty_collection_has_no_fallback_query(
        self,
        repository,
        session,
        result,
    ):
        result.scalars.return_value.all.return_value = []

        assert await repository.list_memberships() == []

        session.execute.assert_awaited_once()

        session.get.assert_not_called()

    async def test_rejects_arbitrary_organization_argument(
        self,
        repository,
        session,
    ):
        with pytest.raises(TypeError):
            await repository.list_memberships(uuid4())

        assert session.mock_calls == []


# ============================================================
# GROUP 6: Ownership validation
# ============================================================


class TestMembershipOwnership:
    @pytest.mark.parametrize("method_name", ALL_METHODS)
    async def test_rejects_foreign_membership(
        self,
        repository,
        membership,
        result,
        method_name,
    ):
        foreign = make_membership(
            uuid4(),
            membership_id=membership.id,
            user_id=membership.user_id,
        )

        result.scalar_one_or_none.return_value = foreign

        result.scalars.return_value.all.return_value = [
            foreign,
        ]

        with pytest.raises(TenantIsolationError):
            await invoke(repository, method_name, membership)

    @pytest.mark.parametrize("method_name", ALL_METHODS)
    @pytest.mark.parametrize(
        "invalid_organization_id",
        INVALID_IDENTIFIERS,
    )
    async def test_rejects_invalid_returned_ownership(
        self,
        repository,
        membership,
        result,
        method_name,
        invalid_organization_id,
    ):
        malformed = MagicMock(spec=OrganizationMembership)

        malformed.organization_id = invalid_organization_id

        result.scalar_one_or_none.return_value = malformed

        result.scalars.return_value.all.return_value = [
            malformed,
        ]

        with pytest.raises(TenantIsolationError):
            await invoke(repository, method_name, membership)

    @pytest.mark.parametrize("method_name", ALL_METHODS)
    async def test_rejects_matching_tenant_as_string(
        self,
        repository,
        context,
        membership,
        result,
        method_name,
    ):
        malformed = MagicMock(spec=OrganizationMembership)

        malformed.organization_id = str(
            context.organization_id,
        )

        result.scalar_one_or_none.return_value = malformed

        result.scalars.return_value.all.return_value = [
            malformed,
        ]

        with pytest.raises(TenantIsolationError):
            await invoke(repository, method_name, membership)

    @pytest.mark.parametrize("method_name", ALL_METHODS)
    @pytest.mark.parametrize("role", list(Role))
    async def test_no_role_can_bypass_ownership(
        self,
        session,
        result,
        role,
        method_name,
    ):
        context = make_context(role=role)

        own = make_membership(context.organization_id)

        foreign = make_membership(uuid4())

        result.scalar_one_or_none.return_value = foreign

        result.scalars.return_value.all.return_value = [
            foreign,
        ]

        repository = MembershipRepository(
            session=session,
            context=context,
        )

        with pytest.raises(TenantIsolationError):
            await invoke(repository, method_name, own)

    @pytest.mark.parametrize("position", [0, 1, 2])
    async def test_rejects_mixed_tenant_collection(
        self,
        repository,
        context,
        result,
        position,
    ):
        memberships = [make_membership(context.organization_id) for _ in range(3)]

        memberships[position] = make_membership(uuid4())

        result.scalars.return_value.all.return_value = memberships

        with pytest.raises(TenantIsolationError):
            await repository.list_memberships()

    @pytest.mark.parametrize("method_name", ALL_METHODS)
    async def test_ownership_error_is_generic(
        self,
        repository,
        membership,
        context,
        result,
        method_name,
    ):
        foreign = make_membership(uuid4())

        result.scalar_one_or_none.return_value = foreign

        result.scalars.return_value.all.return_value = [
            foreign,
        ]

        with pytest.raises(TenantIsolationError) as exc_info:
            await invoke(repository, method_name, membership)

        message = str(exc_info.value)

        assert message == "Tenant isolation validation failed"

        assert str(context.organization_id) not in message

        assert str(foreign.organization_id) not in message

        assert str(foreign.id) not in message

        assert str(foreign.user_id) not in message

    @pytest.mark.parametrize("method_name", ALL_METHODS)
    async def test_ownership_failure_has_no_fallback(
        self,
        repository,
        membership,
        session,
        result,
        method_name,
    ):
        foreign = make_membership(uuid4())

        result.scalar_one_or_none.return_value = foreign

        result.scalars.return_value.all.return_value = [
            foreign,
        ]

        with pytest.raises(TenantIsolationError):
            await invoke(repository, method_name, membership)

        session.execute.assert_awaited_once()

        session.get.assert_not_called()


# ============================================================
# GROUP 7: Database exception propagation
# ============================================================


class TestMembershipDatabaseErrors:
    @pytest.mark.parametrize("method_name", ALL_METHODS)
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
        membership,
        session,
        result,
        method_name,
        error_type,
    ):
        error = error_type("Simulated database failure")

        session.execute.side_effect = error

        with pytest.raises(error_type) as exc_info:
            await invoke(repository, method_name, membership)

        assert exc_info.value is error

        session.execute.assert_awaited_once()

        result.scalar_one_or_none.assert_not_called()

        result.scalars.assert_not_called()

    @pytest.mark.parametrize("method_name", SINGLE_METHODS)
    async def test_propagates_multiple_results_error(
        self,
        repository,
        membership,
        result,
        method_name,
    ):
        error = MultipleResultsFound(
            "Unexpected duplicate memberships",
        )

        result.scalar_one_or_none.side_effect = error

        with pytest.raises(MultipleResultsFound) as exc_info:
            await invoke(repository, method_name, membership)

        assert exc_info.value is error

    @pytest.mark.parametrize("method_name", SINGLE_METHODS)
    async def test_propagates_single_result_processing_error(
        self,
        repository,
        membership,
        result,
        method_name,
    ):
        error = RuntimeError("Result processing failed")

        result.scalar_one_or_none.side_effect = error

        with pytest.raises(RuntimeError) as exc_info:
            await invoke(repository, method_name, membership)

        assert exc_info.value is error

    async def test_propagates_scalars_error(
        self,
        repository,
        result,
    ):
        error = RuntimeError("Scalar extraction failed")

        result.scalars.side_effect = error

        with pytest.raises(RuntimeError) as exc_info:
            await repository.list_memberships()

        assert exc_info.value is error

    async def test_propagates_collection_processing_error(
        self,
        repository,
        result,
    ):
        error = RuntimeError("Collection processing failed")

        result.scalars.return_value.all.side_effect = error

        with pytest.raises(RuntimeError) as exc_info:
            await repository.list_memberships()

        assert exc_info.value is error


# ============================================================
# GROUP 8: Independent tenant scopes
# ============================================================


class TestIndependentMembershipScopes:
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

        membership_a = make_membership(
            context_a.organization_id,
            user_id=user_id,
            role=Role.ADMIN,
        )

        membership_b = make_membership(
            context_b.organization_id,
            user_id=user_id,
            role=Role.VIEWER,
        )

        session_a = AsyncMock(spec=AsyncSession)
        session_b = AsyncMock(spec=AsyncSession)

        result_a = MagicMock()
        result_b = MagicMock()

        result_a.scalar_one_or_none.return_value = membership_a
        result_b.scalar_one_or_none.return_value = membership_b

        result_a.scalars.return_value.all.return_value = [
            membership_a,
        ]

        result_b.scalars.return_value.all.return_value = [
            membership_b,
        ]

        session_a.execute.return_value = result_a
        session_b.execute.return_value = result_b

        repository_a = MembershipRepository(
            session=session_a,
            context=context_a,
        )

        repository_b = MembershipRepository(
            session=session_b,
            context=context_b,
        )

        return (
            repository_a,
            repository_b,
            membership_a,
            membership_b,
        )

    @pytest.mark.parametrize("method_name", ALL_METHODS)
    async def test_independent_tenant_results(
        self,
        scoped_repositories,
        method_name,
    ):
        repo_a, repo_b, member_a, member_b = scoped_repositories

        first = await invoke(repo_a, method_name, member_a)

        second = await invoke(repo_b, method_name, member_b)

        if method_name == "list_memberships":
            assert first == [member_a]
            assert second == [member_b]

        else:
            assert first is member_a
            assert second is member_b

        assert member_a.user_id == member_b.user_id

        assert member_a.organization_id != member_b.organization_id

        assert member_a.role != member_b.role

    async def test_same_user_lookup_binds_different_tenants(
        self,
        scoped_repositories,
    ):
        repo_a, repo_b, member_a, member_b = scoped_repositories

        await repo_a.get_by_user_id(member_a.user_id)

        await repo_b.get_by_user_id(member_b.user_id)

        compiled_a = compile_statement(repo_a._session)

        compiled_b = compile_statement(repo_b._session)

        assert set(compiled_a.params.values()) == {
            member_a.user_id,
            repo_a.organization_id,
        }

        assert set(compiled_b.params.values()) == {
            member_b.user_id,
            repo_b.organization_id,
        }

    @pytest.mark.parametrize("method_name", ALL_METHODS)
    async def test_alternating_queries_preserve_scope(
        self,
        scoped_repositories,
        method_name,
    ):
        repo_a, repo_b, member_a, member_b = scoped_repositories

        first = await invoke(repo_a, method_name, member_a)

        await invoke(repo_b, method_name, member_b)

        second = await invoke(repo_a, method_name, member_a)

        assert first == second

        assert repo_a._session.execute.await_count == 2

        assert repo_b._session.execute.await_count == 1

    @pytest.mark.parametrize("method_name", ALL_METHODS)
    async def test_rejects_other_repository_result(
        self,
        scoped_repositories,
        method_name,
    ):
        repo_a, _, member_a, member_b = scoped_repositories

        result_a = repo_a._session.execute.return_value

        result_a.scalar_one_or_none.return_value = member_b

        result_a.scalars.return_value.all.return_value = [
            member_b,
        ]

        with pytest.raises(TenantIsolationError):
            await invoke(repo_a, method_name, member_a)

    @pytest.mark.parametrize("method_name", ALL_METHODS)
    async def test_failure_does_not_affect_other_repository(
        self,
        scoped_repositories,
        method_name,
    ):
        repo_a, repo_b, member_a, member_b = scoped_repositories

        repo_a._session.execute.side_effect = SQLAlchemyError(
            "Tenant A query failed",
        )

        with pytest.raises(SQLAlchemyError):
            await invoke(repo_a, method_name, member_a)

        retrieved = await invoke(
            repo_b,
            method_name,
            member_b,
        )

        if method_name == "list_memberships":
            assert retrieved == [member_b]

        else:
            assert retrieved is member_b

    async def test_sequential_queries_with_shared_mock_session(
        self,
        session,
        context,
    ):
        other_context = make_context(
            user_id=context.user_id,
        )

        repo_a = MembershipRepository(
            session=session,
            context=context,
        )

        repo_b = MembershipRepository(
            session=session,
            context=other_context,
        )

        member_a = make_membership(
            context.organization_id,
            user_id=context.user_id,
        )

        member_b = make_membership(
            other_context.organization_id,
            user_id=context.user_id,
        )

        result_a = MagicMock()
        result_b = MagicMock()

        result_a.scalar_one_or_none.return_value = member_a
        result_b.scalar_one_or_none.return_value = member_b

        session.execute.side_effect = [
            result_a,
            result_b,
        ]

        first = await repo_a.get_by_user_id(context.user_id)

        second = await repo_b.get_by_user_id(context.user_id)

        assert first is member_a
        assert second is member_b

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

        assert set(compiled_a.params.values()) == {
            context.user_id,
            context.organization_id,
        }

        assert set(compiled_b.params.values()) == {
            context.user_id,
            other_context.organization_id,
        }


# ============================================================
# GROUP 9: Session lifecycle
# ============================================================


class TestMembershipSessionLifecycle:
    @pytest.mark.parametrize("method_name", ALL_METHODS)
    @pytest.mark.parametrize(
        "scenario",
        [
            "success",
            "missing",
            "foreign",
            "database_error",
        ],
    )
    async def test_repository_does_not_manage_session(
        self,
        repository,
        membership,
        session,
        result,
        method_name,
        scenario,
    ):
        if scenario == "missing":
            result.scalar_one_or_none.return_value = None

            result.scalars.return_value.all.return_value = []

        elif scenario == "foreign":
            foreign = make_membership(uuid4())

            result.scalar_one_or_none.return_value = foreign

            result.scalars.return_value.all.return_value = [
                foreign,
            ]

        elif scenario == "database_error":
            session.execute.side_effect = SQLAlchemyError(
                "Execution failed",
            )

        if scenario == "foreign":
            with pytest.raises(TenantIsolationError):
                await invoke(
                    repository,
                    method_name,
                    membership,
                )

        elif scenario == "database_error":
            with pytest.raises(SQLAlchemyError):
                await invoke(
                    repository,
                    method_name,
                    membership,
                )

        else:
            await invoke(
                repository,
                method_name,
                membership,
            )

        for method in (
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
        ):
            getattr(session, method).assert_not_called()

        session.execute.assert_awaited_once()
