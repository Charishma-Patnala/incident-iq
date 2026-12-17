"""Unit tests for immutable organization-scoped authorization contexts."""

from dataclasses import FrozenInstanceError, replace
from uuid import uuid4

import pytest
from app.security import authorization
from app.security.authorization import AuthorizationContext
from app.security.permissions import Permission
from app.security.roles import Role

pytestmark = pytest.mark.unit


EXPECTED_PERMISSIONS = {
    Role.ADMIN: {
        Permission.ORGANIZATION_READ,
        Permission.ORGANIZATION_MANAGE_SETTINGS,
        Permission.INCIDENT_READ,
        Permission.INCIDENT_CREATE,
        Permission.INCIDENT_RESOLVE,
        Permission.INCIDENT_ASSIGN,
        Permission.MEMBER_READ,
        Permission.MEMBER_MANAGE,
        Permission.MEMBER_ASSIGN_ROLE,
    },
    Role.MANAGER: {
        Permission.ORGANIZATION_READ,
        Permission.INCIDENT_READ,
        Permission.INCIDENT_CREATE,
        Permission.INCIDENT_RESOLVE,
        Permission.INCIDENT_ASSIGN,
        Permission.MEMBER_READ,
    },
    Role.ENGINEER: {
        Permission.ORGANIZATION_READ,
        Permission.INCIDENT_READ,
        Permission.INCIDENT_CREATE,
        Permission.INCIDENT_RESOLVE,
    },
    Role.VIEWER: {
        Permission.ORGANIZATION_READ,
        Permission.INCIDENT_READ,
    },
}


def make_context(
    role: Role = Role.VIEWER,
) -> AuthorizationContext:
    """Construct an isolated authorization context."""

    return AuthorizationContext(
        user_id=uuid4(),
        organization_id=uuid4(),
        membership_id=uuid4(),
        role=role,
    )


@pytest.fixture
def context() -> AuthorizationContext:
    return make_context()


def test_context_preserves_verified_identifiers():
    user_id = uuid4()
    organization_id = uuid4()
    membership_id = uuid4()

    context = AuthorizationContext(
        user_id=user_id,
        organization_id=organization_id,
        membership_id=membership_id,
        role=Role.ADMIN,
    )

    assert context.user_id == user_id
    assert context.organization_id == organization_id
    assert context.membership_id == membership_id
    assert context.role is Role.ADMIN


@pytest.mark.parametrize("role", list(Role))
def test_context_derives_exact_permission_set(role):
    context = make_context(role)

    assert context.permissions == EXPECTED_PERMISSIONS[role]
    assert isinstance(context.permissions, frozenset)


@pytest.mark.parametrize(
    ("role", "expected_count"),
    [
        (Role.ADMIN, 9),
        (Role.MANAGER, 6),
        (Role.ENGINEER, 4),
        (Role.VIEWER, 2),
    ],
)
def test_context_permission_count(role, expected_count):
    assert len(make_context(role).permissions) == expected_count


@pytest.mark.parametrize("role", list(Role))
@pytest.mark.parametrize("permission", list(Permission))
def test_complete_context_permission_matrix(role, permission):
    context = make_context(role)

    expected = permission in EXPECTED_PERMISSIONS[role]

    assert context.has_permission(permission) is expected


@pytest.mark.parametrize("actual_role", list(Role))
@pytest.mark.parametrize("required_role", list(Role))
def test_exact_role_matrix(actual_role, required_role):
    context = make_context(actual_role)

    assert context.has_role(required_role) is (actual_role is required_role)


@pytest.mark.parametrize(
    "field_name",
    ["user_id", "organization_id", "membership_id"],
)
@pytest.mark.parametrize(
    "invalid_value",
    [None, "", "not-a-uuid", 123, True, b"invalid"],
)
def test_invalid_identifiers_are_rejected(
    context,
    field_name,
    invalid_value,
):
    with pytest.raises(
        TypeError,
        match="Authorization identifiers must be UUID instances",
    ):
        replace(context, **{field_name: invalid_value})


@pytest.mark.parametrize(
    "invalid_role",
    ["admin", "viewer", "unknown", "", None, 123, True],
)
def test_invalid_context_role_is_rejected(context, invalid_role):
    with pytest.raises(
        TypeError,
        match="Authorization role must be a Role instance",
    ):
        replace(context, role=invalid_role)


def test_role_without_configured_permissions_is_rejected(monkeypatch):
    monkeypatch.setattr(
        authorization,
        "get_role_permissions",
        lambda role: frozenset(),
    )

    with pytest.raises(
        ValueError,
        match="Authorization role has no configured permissions",
    ):
        make_context(Role.ADMIN)


@pytest.mark.parametrize(
    "field_name",
    [
        "user_id",
        "organization_id",
        "membership_id",
        "role",
        "permissions",
    ],
)
def test_context_fields_are_immutable(context, field_name):
    with pytest.raises(FrozenInstanceError):
        setattr(context, field_name, None)


def test_permission_collection_is_immutable(context):
    with pytest.raises(AttributeError):
        context.permissions.add(Permission.MEMBER_MANAGE)


def test_context_does_not_accept_injected_permissions():
    with pytest.raises(TypeError):
        AuthorizationContext(
            user_id=uuid4(),
            organization_id=uuid4(),
            membership_id=uuid4(),
            role=Role.VIEWER,
            permissions=frozenset(Permission),
        )


def test_context_has_no_instance_dictionary(context):
    assert not hasattr(context, "__dict__")


@pytest.mark.parametrize(
    "invalid_role",
    ["viewer", "admin", "", None, 123, True],
)
def test_has_role_rejects_non_enum_values(context, invalid_role):
    assert context.has_role(invalid_role) is False


@pytest.mark.parametrize(
    "invalid_permission",
    [
        "organization:read",
        "incidents:read",
        "members:manage",
        "",
        None,
        123,
        True,
    ],
)
def test_has_permission_rejects_non_enum_values(
    context,
    invalid_permission,
):
    assert context.has_permission(invalid_permission) is False


def test_all_permissions_granted(context):
    assert context.has_all_permissions(
        Permission.ORGANIZATION_READ,
        Permission.INCIDENT_READ,
    )


def test_all_permissions_denied_when_one_is_missing(context):
    assert not context.has_all_permissions(
        Permission.ORGANIZATION_READ,
        Permission.MEMBER_MANAGE,
    )


def test_all_permissions_denied_when_all_are_missing(context):
    assert not context.has_all_permissions(
        Permission.MEMBER_MANAGE,
        Permission.MEMBER_ASSIGN_ROLE,
    )


def test_all_permissions_rejects_empty_requirements(context):
    assert not context.has_all_permissions()


def test_all_permissions_rejects_invalid_requirement(context):
    assert not context.has_all_permissions(
        Permission.ORGANIZATION_READ,
        "incidents:read",
    )


def test_all_permissions_accepts_duplicate_requirements(context):
    assert context.has_all_permissions(
        Permission.ORGANIZATION_READ,
        Permission.ORGANIZATION_READ,
    )


def test_any_permission_granted(context):
    assert context.has_any_permission(
        Permission.MEMBER_MANAGE,
        Permission.ORGANIZATION_READ,
    )


def test_any_permission_denied(context):
    assert not context.has_any_permission(
        Permission.MEMBER_MANAGE,
        Permission.MEMBER_ASSIGN_ROLE,
    )


def test_any_permission_rejects_empty_requirements(context):
    assert not context.has_any_permission()


@pytest.mark.parametrize(
    "invalid_permission",
    ["incidents:read", "", None, 123, True],
)
def test_any_permission_rejects_mixed_invalid_requirements(
    context,
    invalid_permission,
):
    assert not context.has_any_permission(
        Permission.ORGANIZATION_READ,
        invalid_permission,
    )

    assert not context.has_any_permission(
        invalid_permission,
        Permission.ORGANIZATION_READ,
    )


def test_any_permission_accepts_duplicate_requirements(context):
    assert context.has_any_permission(
        Permission.ORGANIZATION_READ,
        Permission.ORGANIZATION_READ,
    )


def test_contexts_are_independent_across_organizations():
    admin_context = make_context(Role.ADMIN)

    viewer_context = AuthorizationContext(
        user_id=admin_context.user_id,
        organization_id=uuid4(),
        membership_id=uuid4(),
        role=Role.VIEWER,
    )

    assert admin_context.user_id == viewer_context.user_id

    assert admin_context.organization_id != viewer_context.organization_id

    assert admin_context.has_permission(Permission.MEMBER_MANAGE)
    assert not viewer_context.has_permission(Permission.MEMBER_MANAGE)


def test_replacing_role_recalculates_permissions(context):
    admin_context = replace(context, role=Role.ADMIN)

    assert context.role is Role.VIEWER
    assert admin_context.role is Role.ADMIN

    assert not context.has_permission(Permission.MEMBER_MANAGE)
    assert admin_context.has_permission(Permission.MEMBER_MANAGE)


def test_context_is_hashable(context):
    equivalent_context = replace(context)

    assert equivalent_context == context
    assert hash(equivalent_context) == hash(context)

    assert len({context, equivalent_context}) == 1


def test_existing_context_preserves_permission_snapshot(monkeypatch):
    original_context = make_context(Role.VIEWER)

    monkeypatch.setattr(
        authorization,
        "get_role_permissions",
        lambda role: frozenset({Permission.INCIDENT_READ}),
    )

    new_context = make_context(Role.VIEWER)

    assert original_context.has_permission(
        Permission.ORGANIZATION_READ,
    )

    assert not new_context.has_permission(
        Permission.ORGANIZATION_READ,
    )
