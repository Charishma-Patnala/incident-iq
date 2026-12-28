import pytest
from app.security.permissions import Permission
from app.security.rbac import (
    ROLE_PERMISSIONS,
    get_role_permissions,
    has_all_permissions,
    has_any_permission,
    has_permission,
)
from app.security.roles import Role

pytestmark = pytest.mark.unit


EXPECTED_PERMISSIONS = {
    Role.ADMIN: {
        "organization:read",
        "organization:manage_settings",
        "incidents:read",
        "incidents:create",
        "incidents:resolve",
        "incidents:assign",
        "members:read",
        "members:manage",
        "members:assign_role",
    },
    Role.MANAGER: {
        "organization:read",
        "incidents:read",
        "incidents:create",
        "incidents:resolve",
        "incidents:assign",
        "members:read",
    },
    Role.ENGINEER: {
        "organization:read",
        "incidents:read",
        "incidents:create",
        "incidents:resolve",
    },
    Role.VIEWER: {
        "organization:read",
        "incidents:read",
    },
}


@pytest.mark.parametrize("role", list(Role))
@pytest.mark.parametrize("permission", list(Permission))
def test_complete_permission_matrix(role, permission):
    expected = permission.value in EXPECTED_PERMISSIONS[role]

    assert has_permission(role, permission) is expected


@pytest.mark.parametrize(
    ("role", "expected_count"),
    [
        (Role.ADMIN, 9),
        (Role.MANAGER, 6),
        (Role.ENGINEER, 4),
        (Role.VIEWER, 2),
    ],
)
def test_role_permission_count(role, expected_count):
    assert len(get_role_permissions(role)) == expected_count


def test_every_role_has_policy():
    assert set(ROLE_PERMISSIONS) == set(Role)


def test_every_permission_is_assigned():
    assigned_permissions = set().union(*ROLE_PERMISSIONS.values())

    assert assigned_permissions == set(Permission)


def test_role_permission_hierarchy():
    viewer = get_role_permissions(Role.VIEWER)
    engineer = get_role_permissions(Role.ENGINEER)
    manager = get_role_permissions(Role.MANAGER)
    admin = get_role_permissions(Role.ADMIN)

    assert viewer < engineer < manager < admin


def test_role_permission_mapping_is_immutable():
    with pytest.raises(TypeError):
        ROLE_PERMISSIONS[Role.VIEWER] = frozenset({Permission.MEMBER_MANAGE})


def test_permission_collection_is_immutable():
    permissions = get_role_permissions(Role.VIEWER)

    assert isinstance(permissions, frozenset)

    with pytest.raises(AttributeError):
        permissions.add(Permission.MEMBER_MANAGE)


@pytest.mark.parametrize(
    "role",
    [
        "",
        "unknown",
        "superuser",
        None,
        123,
    ],
)
def test_unknown_role_has_no_permissions(role):
    assert get_role_permissions(role) == frozenset()

    assert not has_permission(
        role,
        Permission.INCIDENT_READ,
    )


@pytest.mark.parametrize(
    "permission",
    [
        "",
        "unknown:action",
        "INCIDENTS:READ",
        " incidents:read ",
        None,
        123,
    ],
)
def test_unknown_permission_is_denied(permission):
    assert not has_permission(
        Role.ADMIN,
        permission,
    )


def test_string_role_and_permission():
    assert has_permission(
        "engineer",
        "incidents:create",
    )


def test_role_normalization_in_policy():
    assert has_permission(
        " ADMIN ",
        Permission.MEMBER_MANAGE,
    )


def test_has_all_permissions_granted():
    assert has_all_permissions(
        Role.MANAGER,
        [
            Permission.INCIDENT_CREATE,
            Permission.INCIDENT_ASSIGN,
        ],
    )


def test_has_all_permissions_denied():
    assert not has_all_permissions(
        Role.ENGINEER,
        [
            Permission.INCIDENT_CREATE,
            Permission.INCIDENT_ASSIGN,
        ],
    )


def test_has_all_permissions_empty():
    assert not has_all_permissions(
        Role.ADMIN,
        [],
    )


def test_has_all_permissions_unknown():
    assert not has_all_permissions(
        Role.ADMIN,
        [
            Permission.INCIDENT_READ,
            "unknown:action",
        ],
    )


def test_has_all_permissions_rejects_single_string():
    assert not has_all_permissions(
        Role.ADMIN,
        "incidents:read",
    )


def test_has_all_permissions_accepts_generator():
    permissions = (
        permission
        for permission in [
            Permission.INCIDENT_READ,
            Permission.INCIDENT_CREATE,
        ]
    )

    assert has_all_permissions(
        Role.ENGINEER,
        permissions,
    )


def test_has_any_permission_granted():
    assert has_any_permission(
        Role.ENGINEER,
        [
            Permission.INCIDENT_CREATE,
            Permission.INCIDENT_ASSIGN,
        ],
    )


def test_has_any_permission_denied():
    assert not has_any_permission(
        Role.VIEWER,
        [
            Permission.MEMBER_MANAGE,
            Permission.MEMBER_ASSIGN_ROLE,
        ],
    )


def test_has_any_permission_empty():
    assert not has_any_permission(
        Role.ADMIN,
        [],
    )


def test_has_any_permission_unknown():
    assert not has_any_permission(
        Role.ADMIN,
        [
            "unknown:action",
            "unknown:other_action",
        ],
    )


def test_has_any_permission_with_valid_alternative():
    assert has_any_permission(
        Role.ENGINEER,
        [
            "unknown:action",
            Permission.INCIDENT_READ,
        ],
    )


def test_has_any_permission_rejects_single_string():
    assert not has_any_permission(
        Role.ADMIN,
        "incidents:read",
    )


def test_has_any_permission_accepts_generator():
    permissions = (
        permission
        for permission in [
            Permission.MEMBER_MANAGE,
            Permission.INCIDENT_READ,
        ]
    )

    assert has_any_permission(
        Role.VIEWER,
        permissions,
    )


def test_unknown_role_denied_for_multiple_permissions():
    permissions = [
        Permission.INCIDENT_READ,
        Permission.INCIDENT_CREATE,
    ]

    assert not has_all_permissions(
        "unknown",
        permissions,
    )

    assert not has_any_permission(
        "unknown",
        permissions,
    )
