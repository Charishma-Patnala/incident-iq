"""Reusable tenant isolation security primitives."""

from uuid import UUID

from app.security.authorization import AuthorizationContext
from app.security.exceptions import TenantIsolationError


def validate_tenant_context(
    context: object,
) -> AuthorizationContext:
    """Validate the structural requirements of a tenant context.

    The context must originate from a trusted authorization flow.
    This function does not independently authenticate the user
    or verify organization membership in the database.

    Raises:
        TenantIsolationError: If the context is invalid.
    """
    if not isinstance(context, AuthorizationContext):
        raise TenantIsolationError()

    if not isinstance(context.organization_id, UUID):
        raise TenantIsolationError()

    return context


def get_tenant_id(
    context: AuthorizationContext,
) -> UUID:
    """Return the organization identifier from a valid context.

    Raises:
        TenantIsolationError: If the context is invalid.
    """
    validated_context = validate_tenant_context(context)

    return validated_context.organization_id


def belongs_to_tenant(
    context: AuthorizationContext,
    resource_organization_id: UUID,
) -> bool:
    """Determine whether a resource belongs to the current tenant.

    Invalid resource identifiers never satisfy ownership.

    Raises:
        TenantIsolationError: If the context is invalid.
    """
    tenant_id = get_tenant_id(context)

    if not isinstance(resource_organization_id, UUID):
        return False

    return resource_organization_id == tenant_id


def require_tenant_ownership(
    context: AuthorizationContext,
    resource_organization_id: UUID,
) -> None:
    """Require a resource to belong to the current tenant.

    Raises:
        TenantIsolationError: If the context is invalid or
            resource ownership does not match the tenant.
    """
    if not belongs_to_tenant(
        context,
        resource_organization_id,
    ):
        raise TenantIsolationError()
