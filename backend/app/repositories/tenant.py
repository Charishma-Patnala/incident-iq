"""Shared foundation for tenant-scoped repositories."""

from uuid import UUID

from app.security.authorization import AuthorizationContext
from app.security.tenant import (
    get_tenant_id,
    require_tenant_ownership,
)
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute
from sqlalchemy.sql.elements import ColumnElement


class TenantScopedRepository:
    """Bind repository operations to one authorized organization.

    The authorization context must originate from a trusted
    authentication and membership verification flow.

    Concrete repositories must apply the tenant predicate to
    every tenant-owned resource query and validate returned
    resource ownership.

    Transaction ownership remains with the caller.
    """

    def __init__(
        self,
        session: AsyncSession,
        *,
        context: AuthorizationContext,
    ) -> None:
        """Initialize a repository with a mandatory tenant scope."""
        self._organization_id = get_tenant_id(context)
        self._context = context
        self._session = session

    @property
    def organization_id(self) -> UUID:
        """Return the organization identifier bound to the repository."""
        return self._organization_id

    def _tenant_predicate(
        self,
        ownership_column: InstrumentedAttribute[UUID],
    ) -> ColumnElement[bool]:
        """Build an ownership predicate for a mapped UUID column.

        The supplied column must represent the tenant ownership
        boundary of the resource being queried.
        """
        return ownership_column == self._organization_id

    def _require_ownership(
        self,
        resource_organization_id: UUID,
    ) -> None:
        """Reject a returned resource outside the authorized tenant.

        This supplementary validation does not replace tenant-scoped
        SQL queries or operation-specific authorization.
        """
        require_tenant_ownership(
            self._context,
            resource_organization_id,
        )
