"""Immutable organization-scoped authorization context."""

from dataclasses import dataclass, field
from uuid import UUID

from app.security.permissions import Permission
from app.security.rbac import get_role_permissions
from app.security.roles import Role


@dataclass(frozen=True, slots=True)
class AuthorizationContext:
    """Represent verified authorization for one organization.

    The context must be constructed from an authenticated user
    and a trusted organization membership.

    Permissions are derived exclusively from the existing
    RBAC policy associated with the membership role.
    """

    user_id: UUID
    organization_id: UUID
    membership_id: UUID
    role: Role

    permissions: frozenset[Permission] = field(init=False)

    def __post_init__(self) -> None:
        """Validate identifiers and derive immutable permissions."""

        for identifier in (
            self.user_id,
            self.organization_id,
            self.membership_id,
        ):
            if not isinstance(identifier, UUID):
                raise TypeError("Authorization identifiers must be UUID instances")

        if not isinstance(self.role, Role):
            raise TypeError("Authorization role must be a Role instance")

        permissions = get_role_permissions(self.role)

        if not permissions:
            raise ValueError("Authorization role has no configured permissions")

        object.__setattr__(
            self,
            "permissions",
            permissions,
        )

    def has_role(self, role: Role) -> bool:
        """Check an exact organization role."""

        return isinstance(role, Role) and self.role == role

    def has_permission(self, permission: Permission) -> bool:
        """Check whether the context grants a permission."""

        return isinstance(permission, Permission) and permission in self.permissions

    def has_all_permissions(
        self,
        *permissions: Permission,
    ) -> bool:
        """Require every supplied permission."""

        if not permissions:
            return False

        return all(self.has_permission(permission) for permission in permissions)

    def has_any_permission(
        self,
        *permissions: Permission,
    ) -> bool:
        """Require at least one supplied permission."""

        if not permissions:
            return False

        if not all(isinstance(permission, Permission) for permission in permissions):
            return False

        return any(self.has_permission(permission) for permission in permissions)
