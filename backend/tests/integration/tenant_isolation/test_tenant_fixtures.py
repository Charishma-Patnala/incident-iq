"""Verify PostgreSQL tenant isolation fixture infrastructure."""

import pytest
from app.models.membership import OrganizationMembership
from app.models.organization import Organization
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.security.permissions import Permission
from app.security.roles import Role
from sqlalchemy import func, select, text

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


class TestTenantDatabaseIdentity:
    """Verify the dedicated PostgreSQL testing environment."""

    async def test_database_name(self, db_session):
        result = await db_session.execute(text("SELECT current_database()"))

        assert result.scalar_one() == "incidentiq_test"

    async def test_database_role(self, db_session):
        result = await db_session.execute(text("SELECT current_user"))

        assert result.scalar_one() == "incident_test"

    async def test_postgresql_dialect(self, db_session):
        assert db_session.get_bind().dialect.name == "postgresql"

    async def test_database_transaction_is_active(
        self,
        db_session,
        tenant_data,
    ):
        assert db_session.in_transaction()


class TestTenantOrganizationFixtures:
    """Verify organization fixture persistence."""

    async def test_three_organizations_created(self, tenant_data):
        assert len(tenant_data.organizations) == 3

    async def test_organization_ids_are_unique(self, tenant_data):
        ids = {organization.id for organization in tenant_data.organizations}

        assert len(ids) == 3

    async def test_organization_slugs_are_unique(self, tenant_data):
        slugs = {organization.slug for organization in tenant_data.organizations}

        assert len(slugs) == 3

    @pytest.mark.parametrize("label", ["a", "b", "c"])
    async def test_organization_is_persisted(
        self,
        db_session,
        tenant_data,
        label,
    ):
        organization = getattr(
            tenant_data,
            f"organization_{label}",
        )

        result = await db_session.execute(
            select(Organization).where(Organization.id == organization.id)
        )

        persisted = result.scalar_one()

        assert persisted.id == organization.id
        assert persisted.name == organization.name
        assert persisted.slug == organization.slug

    async def test_organization_count_in_database(
        self,
        db_session,
        tenant_data,
    ):
        ids = [organization.id for organization in tenant_data.organizations]

        result = await db_session.execute(
            select(func.count())
            .select_from(Organization)
            .where(Organization.id.in_(ids))
        )

        assert result.scalar_one() == 3


class TestTenantUserFixtures:
    """Verify user fixture persistence."""

    async def test_six_users_created(self, tenant_data):
        assert len(tenant_data.users) == 6

    async def test_user_ids_are_unique(self, tenant_data):
        assert len({user.id for user in tenant_data.users}) == 6

    async def test_user_emails_are_unique(self, tenant_data):
        assert len({user.email for user in tenant_data.users}) == 6

    async def test_all_users_are_active(self, tenant_data):
        assert all(user.is_active for user in tenant_data.users)

    @pytest.mark.parametrize("label", ["a", "b", "c", "d", "e", "f"])
    async def test_user_is_persisted(
        self,
        db_session,
        tenant_data,
        label,
    ):
        user = getattr(tenant_data, f"user_{label}")

        result = await db_session.execute(select(User).where(User.id == user.id))

        persisted = result.scalar_one()

        assert persisted.id == user.id
        assert persisted.email == user.email
        assert persisted.is_active is True

    async def test_user_count_in_database(
        self,
        db_session,
        tenant_data,
    ):
        ids = [user.id for user in tenant_data.users]

        result = await db_session.execute(
            select(func.count()).select_from(User).where(User.id.in_(ids))
        )

        assert result.scalar_one() == 6

    async def test_no_refresh_tokens_created(
        self,
        db_session,
        tenant_data,
    ):
        ids = [user.id for user in tenant_data.users]

        result = await db_session.execute(
            select(func.count())
            .select_from(RefreshToken)
            .where(RefreshToken.user_id.in_(ids))
        )

        assert result.scalar_one() == 0


class TestTenantMembershipFixtures:
    """Verify membership fixture relationships."""

    async def test_six_memberships_created(self, tenant_data):
        assert len(tenant_data.memberships) == 6

    async def test_membership_ids_are_unique(self, tenant_data):
        ids = {membership.id for membership in tenant_data.memberships}

        assert len(ids) == 6

    async def test_membership_pairs_are_unique(self, tenant_data):
        pairs = {
            (
                membership.user_id,
                membership.organization_id,
            )
            for membership in tenant_data.memberships
        }

        assert len(pairs) == 6

    @pytest.mark.parametrize(
        ("membership_name", "user_name", "organization_name", "role"),
        [
            ("membership_a_a", "user_a", "organization_a", Role.ADMIN),
            ("membership_b_b", "user_b", "organization_b", Role.ADMIN),
            (
                "membership_c_a",
                "user_c",
                "organization_a",
                Role.ENGINEER,
            ),
            ("membership_c_b", "user_c", "organization_b", Role.VIEWER),
            ("membership_e_a", "user_e", "organization_a", Role.VIEWER),
            ("membership_e_b", "user_e", "organization_b", Role.MANAGER),
        ],
    )
    async def test_membership_is_persisted(
        self,
        db_session,
        tenant_data,
        membership_name,
        user_name,
        organization_name,
        role,
    ):
        membership = getattr(tenant_data, membership_name)
        user = getattr(tenant_data, user_name)
        organization = getattr(tenant_data, organization_name)

        result = await db_session.execute(
            select(OrganizationMembership).where(
                OrganizationMembership.id == membership.id
            )
        )

        persisted = result.scalar_one()

        assert persisted.user_id == user.id
        assert persisted.organization_id == organization.id
        assert persisted.role == role.value

    @pytest.mark.parametrize(
        ("label", "expected_count"),
        [
            ("a", 3),
            ("b", 3),
            ("c", 0),
        ],
    )
    async def test_membership_count_per_organization(
        self,
        db_session,
        tenant_data,
        label,
        expected_count,
    ):
        organization = getattr(
            tenant_data,
            f"organization_{label}",
        )

        result = await db_session.execute(
            select(func.count())
            .select_from(OrganizationMembership)
            .where(OrganizationMembership.organization_id == organization.id)
        )

        assert result.scalar_one() == expected_count

    @pytest.mark.parametrize(
        ("label", "expected_count"),
        [
            ("a", 1),
            ("b", 1),
            ("c", 2),
            ("d", 0),
            ("e", 2),
            ("f", 0),
        ],
    )
    async def test_membership_count_per_user(
        self,
        db_session,
        tenant_data,
        label,
        expected_count,
    ):
        user = getattr(tenant_data, f"user_{label}")

        result = await db_session.execute(
            select(func.count())
            .select_from(OrganizationMembership)
            .where(OrganizationMembership.user_id == user.id)
        )

        assert result.scalar_one() == expected_count

    async def test_all_four_roles_are_represented(self, tenant_data):
        roles = {Role(membership.role) for membership in tenant_data.memberships}

        assert roles == set(Role)

    async def test_membership_count_in_database(
        self,
        db_session,
        tenant_data,
    ):
        ids = [membership.id for membership in tenant_data.memberships]

        result = await db_session.execute(
            select(func.count())
            .select_from(OrganizationMembership)
            .where(OrganizationMembership.id.in_(ids))
        )

        assert result.scalar_one() == 6


class TestTenantAuthorizationContextFixtures:
    """Verify authorization contexts derived from test memberships."""

    @pytest.mark.parametrize(
        ("context_name", "membership_name"),
        [
            ("context_a", "membership_a_a"),
            ("context_b", "membership_b_b"),
            ("context_c_a", "membership_c_a"),
            ("context_c_b", "membership_c_b"),
            ("context_e_a", "membership_e_a"),
            ("context_e_b", "membership_e_b"),
        ],
    )
    async def test_context_matches_membership(
        self,
        tenant_data,
        context_name,
        membership_name,
    ):
        context = getattr(tenant_data, context_name)
        membership = getattr(tenant_data, membership_name)

        assert context.user_id == membership.user_id
        assert context.organization_id == membership.organization_id
        assert context.membership_id == membership.id
        assert context.role == Role(membership.role)

    async def test_admin_contexts_have_different_tenants(
        self,
        tenant_data,
    ):
        assert (
            tenant_data.context_a.organization_id
            != tenant_data.context_b.organization_id
        )

        assert tenant_data.context_a.role is Role.ADMIN
        assert tenant_data.context_b.role is Role.ADMIN

    @pytest.mark.parametrize("label", ["c", "e"])
    async def test_shared_user_contexts_preserve_identity(
        self,
        tenant_data,
        label,
    ):
        context_a = getattr(tenant_data, f"context_{label}_a")
        context_b = getattr(tenant_data, f"context_{label}_b")

        assert context_a.user_id == context_b.user_id
        assert context_a.organization_id != context_b.organization_id
        assert context_a.membership_id != context_b.membership_id
        assert context_a.role != context_b.role

    async def test_shared_user_engineer_permissions(
        self,
        tenant_data,
    ):
        assert tenant_data.context_c_a.has_permission(Permission.INCIDENT_CREATE)

        assert not tenant_data.context_c_b.has_permission(Permission.INCIDENT_CREATE)

    async def test_shared_user_manager_permissions(
        self,
        tenant_data,
    ):
        assert tenant_data.context_e_b.has_permission(Permission.INCIDENT_ASSIGN)

        assert not tenant_data.context_e_a.has_permission(Permission.INCIDENT_ASSIGN)

    @pytest.mark.parametrize(
        "context_name",
        [
            "context_a",
            "context_b",
            "context_c_a",
            "context_c_b",
            "context_e_a",
            "context_e_b",
        ],
    )
    async def test_all_contexts_have_organization_read_permission(
        self,
        tenant_data,
        context_name,
    ):
        context = getattr(tenant_data, context_name)

        assert context.has_permission(Permission.ORGANIZATION_READ)

    async def test_context_construction_is_independent(
        self,
        tenant_data,
    ):
        first = tenant_data.context_a
        second = tenant_data.context_a

        assert first == second
        assert first is not second
