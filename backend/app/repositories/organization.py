"""Tenant-scoped organization persistence operations."""

from app.models.organization import Organization
from app.repositories.tenant import TenantScopedRepository
from sqlalchemy import select


class OrganizationRepository(TenantScopedRepository):
    """Provide persistence operations for the authorized organization.

    The organization identifier is derived from the authorization
    context supplied during repository construction.

    Transaction ownership remains with the caller.
    """

    async def get_current(self) -> Organization | None:
        """Retrieve the organization bound to this repository.

        Returns:
            The authorized organization if it exists, otherwise None.

        Unexpected ownership mismatches and database exceptions
        propagate to the caller.
        """
        statement = (
            select(Organization)
            .where(self._tenant_predicate(Organization.id))
            .execution_options(populate_existing=True)
        )

        result = await self._session.execute(statement)

        organization = result.scalar_one_or_none()

        if organization is not None:
            self._require_ownership(organization.id)

        return organization
