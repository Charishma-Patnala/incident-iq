"""Unit tests for organization-scoped RBAC enforcement dependencies."""

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from app.api.dependencies import authorization as dependency
from app.core.exception_handlers import AuthorizationError
from app.schemas.user import UserResponse
from app.security.authorization import AuthorizationContext
from app.security.permissions import Permission
from app.security.roles import Role
from sqlalchemy.ext.asyncio import AsyncSession

pytestmark = pytest.mark.unit


def make_context(
    role: Role = Role.VIEWER,
) -> AuthorizationContext:
    return AuthorizationContext(
        user_id=uuid4(),
        organization_id=uuid4(),
        membership_id=uuid4(),
        role=role,
    )


@pytest.fixture
def current_user() -> UserResponse:
    now = datetime.now(UTC)

    return UserResponse(
        id=uuid4(),
        email="rbac-unit@example.com",
        full_name="RBAC Unit Test",
        is_active=True,
        created_at=now,
        updated_at=now,
    )


@pytest.fixture
def organization_id():
    return uuid4()


@pytest.fixture
def database_session():
    return MagicMock(spec=AsyncSession)


@pytest.fixture
def membership(current_user, organization_id):
    return SimpleNamespace(
        id=uuid4(),
        user_id=current_user.id,
        organization_id=organization_id,
        role=Role.VIEWER.value,
    )


@pytest.fixture
def repository(monkeypatch, membership):
    repository_class = MagicMock()

    repository_class.return_value.get_membership = AsyncMock(
        return_value=membership,
    )

    monkeypatch.setattr(
        dependency,
        "UserRepository",
        repository_class,
    )

    return repository_class


@pytest.mark.parametrize("role", list(Role))
async def test_valid_membership_returns_authorization_context(
    role,
    current_user,
    organization_id,
    database_session,
    membership,
    repository,
):
    membership.role = role.value

    context = await dependency.get_organization_context(
        organization_id,
        current_user,
        database_session,
    )

    assert isinstance(context, AuthorizationContext)
    assert context.user_id == current_user.id
    assert context.organization_id == organization_id
    assert context.membership_id == membership.id
    assert context.role is role

    repository.assert_called_once_with(database_session)

    repository.return_value.get_membership.assert_awaited_once_with(
        user_id=current_user.id,
        organization_id=organization_id,
    )


async def test_missing_membership_is_denied(
    current_user,
    organization_id,
    database_session,
    repository,
):
    repository.return_value.get_membership.return_value = None

    with pytest.raises(AuthorizationError):
        await dependency.get_organization_context(
            organization_id,
            current_user,
            database_session,
        )


@pytest.mark.parametrize(
    "field_name",
    ["user_id", "organization_id"],
)
async def test_mismatched_membership_identity_is_denied(
    field_name,
    current_user,
    organization_id,
    database_session,
    membership,
    repository,
):
    setattr(membership, field_name, uuid4())

    with pytest.raises(AuthorizationError):
        await dependency.get_organization_context(
            organization_id,
            current_user,
            database_session,
        )


async def test_membership_with_both_identifiers_mismatched_is_denied(
    current_user,
    organization_id,
    database_session,
    membership,
    repository,
):
    membership.user_id = uuid4()
    membership.organization_id = uuid4()

    with pytest.raises(AuthorizationError):
        await dependency.get_organization_context(
            organization_id,
            current_user,
            database_session,
        )


@pytest.mark.parametrize(
    "invalid_role",
    [
        "",
        "superuser",
        "unknown",
        "ADMIN",
        " admin ",
        None,
        123,
        [],
        {},
    ],
)
async def test_invalid_membership_role_is_denied(
    invalid_role,
    current_user,
    organization_id,
    database_session,
    membership,
    repository,
):
    membership.role = invalid_role

    with pytest.raises(AuthorizationError) as captured:
        await dependency.get_organization_context(
            organization_id,
            current_user,
            database_session,
        )

    assert captured.value.__suppress_context__ is True


async def test_membership_role_type_error_is_sanitized(
    current_user,
    organization_id,
    database_session,
    repository,
    monkeypatch,
):
    role_constructor = MagicMock(
        side_effect=TypeError("Invalid role representation"),
    )

    monkeypatch.setattr(
        dependency,
        "Role",
        role_constructor,
    )

    with pytest.raises(AuthorizationError) as captured:
        await dependency.get_organization_context(
            organization_id,
            current_user,
            database_session,
        )

    assert captured.value.__suppress_context__ is True


async def test_repository_failure_propagates(
    current_user,
    organization_id,
    database_session,
    repository,
):
    error = RuntimeError("Unexpected database failure")

    repository.return_value.get_membership.side_effect = error

    with pytest.raises(RuntimeError) as captured:
        await dependency.get_organization_context(
            organization_id,
            current_user,
            database_session,
        )

    assert captured.value is error


async def test_invalid_membership_identifier_fails_closed(
    current_user,
    organization_id,
    database_session,
    membership,
    repository,
):
    membership.id = None

    with pytest.raises(
        TypeError,
        match="Authorization identifiers must be UUID instances",
    ):
        await dependency.get_organization_context(
            organization_id,
            current_user,
            database_session,
        )


async def test_membership_resolution_does_not_cache_role(
    current_user,
    organization_id,
    database_session,
    membership,
    repository,
):
    membership.role = Role.ADMIN.value

    first_context = await dependency.get_organization_context(
        organization_id,
        current_user,
        database_session,
    )

    membership.role = Role.VIEWER.value

    second_context = await dependency.get_organization_context(
        organization_id,
        current_user,
        database_session,
    )

    assert first_context.role is Role.ADMIN
    assert second_context.role is Role.VIEWER

    assert first_context.has_permission(Permission.MEMBER_MANAGE)

    assert not second_context.has_permission(
        Permission.MEMBER_MANAGE,
    )

    assert repository.return_value.get_membership.await_count == 2


async def test_membership_removal_is_observed(
    current_user,
    organization_id,
    database_session,
    repository,
):
    await dependency.get_organization_context(
        organization_id,
        current_user,
        database_session,
    )

    repository.return_value.get_membership.return_value = None

    with pytest.raises(AuthorizationError):
        await dependency.get_organization_context(
            organization_id,
            current_user,
            database_session,
        )

    assert repository.return_value.get_membership.await_count == 2


async def test_membership_resolution_does_not_mutate_database(
    current_user,
    organization_id,
    database_session,
    repository,
):
    await dependency.get_organization_context(
        organization_id,
        current_user,
        database_session,
    )

    assert database_session.mock_calls == []


@pytest.mark.parametrize("actual_role", list(Role))
@pytest.mark.parametrize("required_role", list(Role))
async def test_exact_role_enforcement_matrix(
    actual_role,
    required_role,
):
    context = make_context(actual_role)

    enforce = dependency.require_roles(required_role)

    if actual_role is required_role:
        assert await enforce(context) is context
    else:
        with pytest.raises(AuthorizationError):
            await enforce(context)


@pytest.mark.parametrize(
    ("role", "allowed"),
    [
        (Role.ADMIN, True),
        (Role.MANAGER, True),
        (Role.ENGINEER, False),
        (Role.VIEWER, False),
    ],
)
async def test_multiple_allowed_roles(role, allowed):
    context = make_context(role)

    enforce = dependency.require_roles(
        Role.ADMIN,
        Role.MANAGER,
    )

    if allowed:
        assert await enforce(context) is context
    else:
        with pytest.raises(AuthorizationError):
            await enforce(context)


async def test_duplicate_roles_are_supported():
    context = make_context(Role.ADMIN)

    enforce = dependency.require_roles(
        Role.ADMIN,
        Role.ADMIN,
    )

    assert await enforce(context) is context


def test_empty_role_requirements_are_rejected():
    with pytest.raises(ValueError):
        dependency.require_roles()


@pytest.mark.parametrize(
    "invalid_role",
    ["admin", "", None, 123, True],
)
def test_invalid_role_requirements_are_rejected(invalid_role):
    with pytest.raises(TypeError):
        dependency.require_roles(invalid_role)


def test_mixed_valid_and_invalid_roles_are_rejected():
    with pytest.raises(TypeError):
        dependency.require_roles(Role.ADMIN, "viewer")


@pytest.mark.parametrize("role", list(Role))
async def test_organization_read_is_granted_to_every_role(role):
    context = make_context(role)

    enforce = dependency.require_permission(
        Permission.ORGANIZATION_READ,
    )

    assert await enforce(context) is context


@pytest.mark.parametrize(
    ("role", "allowed"),
    [
        (Role.ADMIN, True),
        (Role.MANAGER, False),
        (Role.ENGINEER, False),
        (Role.VIEWER, False),
    ],
)
async def test_member_management_permission(role, allowed):
    context = make_context(role)

    enforce = dependency.require_permission(
        Permission.MEMBER_MANAGE,
    )

    if allowed:
        assert await enforce(context) is context
    else:
        with pytest.raises(AuthorizationError):
            await enforce(context)


@pytest.mark.parametrize(
    "invalid_permission",
    ["organization:read", "", None, 123, True],
)
def test_invalid_single_permission_is_rejected(
    invalid_permission,
):
    with pytest.raises(TypeError):
        dependency.require_permission(invalid_permission)


@pytest.mark.parametrize(
    ("role", "allowed"),
    [
        (Role.ADMIN, True),
        (Role.MANAGER, True),
        (Role.ENGINEER, False),
        (Role.VIEWER, False),
    ],
)
async def test_all_permissions_enforcement(role, allowed):
    context = make_context(role)

    enforce = dependency.require_all_permissions(
        Permission.INCIDENT_CREATE,
        Permission.INCIDENT_ASSIGN,
    )

    if allowed:
        assert await enforce(context) is context
    else:
        with pytest.raises(AuthorizationError):
            await enforce(context)


@pytest.mark.parametrize(
    ("role", "allowed"),
    [
        (Role.ADMIN, True),
        (Role.MANAGER, True),
        (Role.ENGINEER, True),
        (Role.VIEWER, False),
    ],
)
async def test_any_permission_enforcement(role, allowed):
    context = make_context(role)

    enforce = dependency.require_any_permission(
        Permission.MEMBER_MANAGE,
        Permission.INCIDENT_CREATE,
    )

    if allowed:
        assert await enforce(context) is context
    else:
        with pytest.raises(AuthorizationError):
            await enforce(context)


@pytest.mark.parametrize(
    "factory",
    [
        dependency.require_all_permissions,
        dependency.require_any_permission,
    ],
)
def test_empty_permission_requirements_are_rejected(factory):
    with pytest.raises(ValueError):
        factory()


@pytest.mark.parametrize(
    "factory",
    [
        dependency.require_all_permissions,
        dependency.require_any_permission,
    ],
)
@pytest.mark.parametrize(
    "invalid_permission",
    ["organization:read", "", None, 123, True],
)
def test_invalid_multiple_permission_requirements_are_rejected(
    factory,
    invalid_permission,
):
    with pytest.raises(TypeError):
        factory(invalid_permission)


@pytest.mark.parametrize(
    "factory",
    [
        dependency.require_all_permissions,
        dependency.require_any_permission,
    ],
)
def test_mixed_valid_and_invalid_permissions_are_rejected(
    factory,
):
    with pytest.raises(TypeError):
        factory(
            Permission.ORGANIZATION_READ,
            "members:manage",
        )


@pytest.mark.parametrize(
    "factory",
    [
        dependency.require_all_permissions,
        dependency.require_any_permission,
    ],
)
async def test_duplicate_permissions_are_supported(factory):
    context = make_context(Role.VIEWER)

    enforce = factory(
        Permission.ORGANIZATION_READ,
        Permission.ORGANIZATION_READ,
    )

    assert await enforce(context) is context


async def test_all_permission_factory_deduplicates_requirements():
    context = MagicMock(spec=AuthorizationContext)
    context.has_all_permissions.return_value = True

    enforce = dependency.require_all_permissions(
        Permission.ORGANIZATION_READ,
        Permission.INCIDENT_READ,
        Permission.ORGANIZATION_READ,
    )

    assert await enforce(context) is context

    context.has_all_permissions.assert_called_once_with(
        Permission.ORGANIZATION_READ,
        Permission.INCIDENT_READ,
    )


async def test_any_permission_factory_deduplicates_requirements():
    context = MagicMock(spec=AuthorizationContext)
    context.has_any_permission.return_value = True

    enforce = dependency.require_any_permission(
        Permission.INCIDENT_READ,
        Permission.ORGANIZATION_READ,
        Permission.INCIDENT_READ,
    )

    assert await enforce(context) is context

    context.has_any_permission.assert_called_once_with(
        Permission.INCIDENT_READ,
        Permission.ORGANIZATION_READ,
    )


@pytest.mark.parametrize(
    "enforce",
    [
        dependency.require_roles(Role.ADMIN),
        dependency.require_permission(
            Permission.MEMBER_MANAGE,
        ),
        dependency.require_all_permissions(
            Permission.MEMBER_MANAGE,
            Permission.MEMBER_ASSIGN_ROLE,
        ),
        dependency.require_any_permission(
            Permission.MEMBER_MANAGE,
            Permission.MEMBER_ASSIGN_ROLE,
        ),
    ],
)
async def test_reused_dependency_does_not_leak_authorization(enforce):
    admin_context = make_context(Role.ADMIN)
    viewer_context = make_context(Role.VIEWER)

    assert await enforce(admin_context) is admin_context

    with pytest.raises(AuthorizationError):
        await enforce(viewer_context)

    assert await enforce(admin_context) is admin_context


async def test_independent_dependency_factories_do_not_share_policy():
    context = make_context(Role.VIEWER)

    read_dependency = dependency.require_permission(
        Permission.ORGANIZATION_READ,
    )

    manage_dependency = dependency.require_permission(
        Permission.MEMBER_MANAGE,
    )

    assert await read_dependency(context) is context

    with pytest.raises(AuthorizationError):
        await manage_dependency(context)

    assert await read_dependency(context) is context
