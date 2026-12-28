from collections.abc import Iterable, Mapping
from types import MappingProxyType

from app.security.permissions import Permission
from app.security.roles import Role, normalize_role

_VIEWER_PERMISSIONS = frozenset(
    {
        Permission.ORGANIZATION_READ,
        Permission.INCIDENT_READ,
    }
)

_ENGINEER_PERMISSIONS = _VIEWER_PERMISSIONS | frozenset(
    {
        Permission.INCIDENT_CREATE,
        Permission.INCIDENT_RESOLVE,
    }
)

_MANAGER_PERMISSIONS = _ENGINEER_PERMISSIONS | frozenset(
    {
        Permission.INCIDENT_ASSIGN,
        Permission.MEMBER_READ,
    }
)

_ADMIN_PERMISSIONS = _MANAGER_PERMISSIONS | frozenset(
    {
        Permission.ORGANIZATION_MANAGE_SETTINGS,
        Permission.MEMBER_MANAGE,
        Permission.MEMBER_ASSIGN_ROLE,
    }
)


ROLE_PERMISSIONS: Mapping[
    Role,
    frozenset[Permission],
] = MappingProxyType(
    {
        Role.VIEWER: _VIEWER_PERMISSIONS,
        Role.ENGINEER: _ENGINEER_PERMISSIONS,
        Role.MANAGER: _MANAGER_PERMISSIONS,
        Role.ADMIN: _ADMIN_PERMISSIONS,
    }
)


def get_role_permissions(
    role: Role | str,
) -> frozenset[Permission]:
    """Return permissions granted to a role."""

    try:
        normalized_role = normalize_role(role)
    except ValueError:
        return frozenset()

    return ROLE_PERMISSIONS.get(
        normalized_role,
        frozenset(),
    )


def has_permission(
    role: Role | str,
    permission: Permission | str,
) -> bool:
    """Check whether a role grants one permission."""

    if not isinstance(permission, str):
        return False

    try:
        required_permission = Permission(permission)
    except ValueError:
        return False

    return required_permission in get_role_permissions(role)


def has_all_permissions(
    role: Role | str,
    permissions: Iterable[Permission | str],
) -> bool:
    """Require every requested permission."""

    if isinstance(permissions, (str, bytes)):
        return False

    required_permissions = tuple(permissions)

    if not required_permissions:
        return False

    return all(has_permission(role, permission) for permission in required_permissions)


def has_any_permission(
    role: Role | str,
    permissions: Iterable[Permission | str],
) -> bool:
    """Require at least one requested permission."""

    if isinstance(permissions, (str, bytes)):
        return False

    return any(has_permission(role, permission) for permission in permissions)
