"""Tenant-scoped membership persistence operations."""

from uuid import UUID

from app.models.membership import OrganizationMembership
from app.repositories.tenant import TenantScopedRepository
from sqlalchemy import select


class MembershipRepository(TenantScopedRepository):
    """Provide membership operations within one authorized organization.

    Every membership query includes the organization ownership
    predicate derived from the trusted authorization context.

    Returned memberships are additionally checked for tenant
    ownership before being returned to the caller.

    Transaction ownership remains with the caller.
    """

    async def get_by_id(
        self,
        membership_id: UUID,
    ) -> OrganizationMembership | None:
        """Retrieve a membership within the authorized organization.

        Missing and foreign-tenant memberships both return None
        when the scoped query finds no matching record.

        Invalid identifier types are rejected before database access.
        Unexpected ownership mismatches raise TenantIsolationError.
        """
        if not isinstance(membership_id, UUID):
            raise TypeError("Membership identifier must be a UUID")

        statement = (
            select(OrganizationMembership)
            .where(
                OrganizationMembership.id == membership_id,
                self._tenant_predicate(OrganizationMembership.organization_id),
            )
            .execution_options(populate_existing=True)
        )

        result = await self._session.execute(statement)

        membership = result.scalar_one_or_none()

        if membership is not None:
            self._require_ownership(membership.organization_id)

        return membership

    async def get_by_user_id(
        self,
        user_id: UUID,
    ) -> OrganizationMembership | None:
        """Retrieve a user's membership within the authorized organization.

        A user may belong to multiple organizations, but only the
        membership belonging to this repository's tenant is eligible.

        Unexpected ownership mismatches raise TenantIsolationError.
        """
        if not isinstance(user_id, UUID):
            raise TypeError("User identifier must be a UUID")

        statement = (
            select(OrganizationMembership)
            .where(
                OrganizationMembership.user_id == user_id,
                self._tenant_predicate(OrganizationMembership.organization_id),
            )
            .execution_options(populate_existing=True)
        )

        result = await self._session.execute(statement)

        membership = result.scalar_one_or_none()

        if membership is not None:
            self._require_ownership(membership.organization_id)

        return membership

    async def list_memberships(
        self,
    ) -> list[OrganizationMembership]:
        """Retrieve memberships belonging to the authorized organization.

        Results are ordered by creation time and membership identifier.
        An organization with no matching memberships returns an empty list.

        Every returned membership must belong to the authorized tenant.
        An ownership mismatch rejects the entire collection.
        """
        statement = (
            select(OrganizationMembership)
            .where(
                self._tenant_predicate(OrganizationMembership.organization_id),
            )
            .order_by(
                OrganizationMembership.created_at.asc(),
                OrganizationMembership.id.asc(),
            )
            .execution_options(populate_existing=True)
        )

        result = await self._session.execute(statement)

        memberships = list(result.scalars().all())

        for membership in memberships:
            self._require_ownership(membership.organization_id)

        return memberships
