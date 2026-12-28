"""Organization-scoped RBAC enforcement dependencies."""

from collections.abc import Awaitable, Callable
from typing import Annotated
from uuid import UUID

from app.api.dependencies.current_user import (
    CurrentUserDatabaseDependency,
    CurrentUserDependency,
)
from app.core.exception_handlers import AuthorizationError
from app.repositories.user import UserRepository
from app.security.authorization import AuthorizationContext
from app.security.permissions import Permission
from app.security.roles import Role
from fastapi import Depends, Path

OrganizationIDDependency = Annotated[
    UUID,
    Path(description="Unique organization identifier"),
]


async def get_organization_context(
    organization_id: OrganizationIDDependency,
    current_user: CurrentUserDependency,
    session: CurrentUserDatabaseDependency,
) -> AuthorizationContext:
    """Resolve authorization for the requested organization."""

    repository = UserRepository(session)

    membership = await repository.get_membership(
        user_id=current_user.id,
        organization_id=organization_id,
    )

    if membership is None:
        raise AuthorizationError()

    if (
        membership.user_id != current_user.id
        or membership.organization_id != organization_id
    ):
        raise AuthorizationError()

    try:
        role = Role(membership.role)

    except (TypeError, ValueError):
        raise AuthorizationError() from None

    return AuthorizationContext(
        user_id=current_user.id,
        organization_id=organization_id,
        membership_id=membership.id,
        role=role,
    )


OrganizationContextDependency = Annotated[
    AuthorizationContext,
    Depends(get_organization_context),
]


AuthorizationDependency = Callable[
    [AuthorizationContext],
    Awaitable[AuthorizationContext],
]


def require_roles(
    *roles: Role,
) -> AuthorizationDependency:
    """Require one of the explicitly allowed organization roles."""

    if not roles:
        raise ValueError("At least one required role must be supplied")

    if not all(isinstance(role, Role) for role in roles):
        raise TypeError("Required roles must be Role instances")

    allowed_roles = frozenset(roles)

    async def enforce_roles(
        context: OrganizationContextDependency,
    ) -> AuthorizationContext:
        """Enforce exact role membership."""

        if context.role not in allowed_roles:
            raise AuthorizationError()

        return context

    return enforce_roles


def require_permission(
    permission: Permission,
) -> AuthorizationDependency:
    """Require one organization-scoped permission."""

    if not isinstance(permission, Permission):
        raise TypeError("Required permission must be a Permission instance")

    async def enforce_permission(
        context: OrganizationContextDependency,
    ) -> AuthorizationContext:
        """Enforce the configured permission."""

        if not context.has_permission(permission):
            raise AuthorizationError()

        return context

    return enforce_permission


def require_all_permissions(
    *permissions: Permission,
) -> AuthorizationDependency:
    """Require every supplied organization permission."""

    if not permissions:
        raise ValueError("At least one required permission must be supplied")

    if not all(isinstance(permission, Permission) for permission in permissions):
        raise TypeError("Required permissions must be Permission instances")

    required_permissions = tuple(dict.fromkeys(permissions))

    async def enforce_all_permissions(
        context: OrganizationContextDependency,
    ) -> AuthorizationContext:
        """Enforce all configured permissions."""

        if not context.has_all_permissions(*required_permissions):
            raise AuthorizationError()

        return context

    return enforce_all_permissions


def require_any_permission(
    *permissions: Permission,
) -> AuthorizationDependency:
    """Require at least one supplied organization permission."""

    if not permissions:
        raise ValueError("At least one required permission must be supplied")

    if not all(isinstance(permission, Permission) for permission in permissions):
        raise TypeError("Required permissions must be Permission instances")

    required_permissions = tuple(dict.fromkeys(permissions))

    async def enforce_any_permission(
        context: OrganizationContextDependency,
    ) -> AuthorizationContext:
        """Enforce at least one configured permission."""

        if not context.has_any_permission(*required_permissions):
            raise AuthorizationError()

        return context

    return enforce_any_permission
