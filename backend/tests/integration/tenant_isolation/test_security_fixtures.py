"""Verify the adversarial tenant security testing infrastructure."""

from dataclasses import FrozenInstanceError
from uuid import UUID, uuid4

import pytest
from app.models.membership import OrganizationMembership
from app.models.organization import Organization
from app.models.user import User
from app.security.jwt import get_jwt_service
from security_fixtures import organization_url
from sqlalchemy import select, text

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


class TestSecurityDatabaseIdentity:
    """Ensure security tests use the dedicated test database."""

    async def test_database_name(self, db_session):
        result = await db_session.execute(text("SELECT current_database()"))
        assert result.scalar_one() == "incidentiq_test"

    async def test_database_role(self, db_session):
        result = await db_session.execute(text("SELECT current_user"))
        assert result.scalar_one() == "incident_test"


class TestSecurityIdentityFixtures:
    """Verify synthetic identities and their signed access tokens."""

    def test_six_security_identities(self, adversarial_data):
        assert len(adversarial_data.identities) == 6

    def test_unique_user_identifiers(self, adversarial_data):
        identifiers = {identity.user_id for identity in adversarial_data.identities}
        assert len(identifiers) == 6

    def test_unique_access_tokens(self, adversarial_data):
        tokens = {identity.access_token for identity in adversarial_data.identities}
        assert len(tokens) == 6

    @pytest.mark.parametrize("label", ["a", "b", "c", "d", "e", "f"])
    def test_token_matches_identity(self, adversarial_data, label):
        identity = getattr(adversarial_data, f"user_{label}")

        claims = get_jwt_service().decode_access_token(identity.access_token)

        assert claims.user_id == identity.user_id
        assert claims.token_type == "access"

    @pytest.mark.parametrize("label", ["a", "b", "c", "d", "e", "f"])
    async def test_identity_exists_in_database(
        self,
        db_session,
        adversarial_data,
        label,
    ):
        identity = getattr(adversarial_data, f"user_{label}")

        result = await db_session.execute(
            select(User).where(User.id == identity.user_id)
        )
        user = result.scalar_one()

        assert user.id == identity.user_id
        assert user.is_active is True

    def test_identity_is_frozen(self, adversarial_data):
        with pytest.raises(FrozenInstanceError):
            adversarial_data.user_a.user_id = uuid4()

    def test_token_excluded_from_representation(
        self,
        adversarial_data,
    ):
        identity = adversarial_data.user_a

        assert identity.access_token not in repr(identity)
        assert identity.access_token not in repr(adversarial_data)


class TestSecurityOrganizationFixtures:
    """Verify organization identifiers and membership topology."""

    def test_three_persisted_organization_ids(self, adversarial_data):
        assert len(adversarial_data.organization_ids) == 3

    def test_unique_organization_ids(self, adversarial_data):
        assert len(set(adversarial_data.organization_ids)) == 3

    def test_unknown_identifier_is_uuid(self, adversarial_data):
        assert isinstance(
            adversarial_data.unknown_organization_id,
            UUID,
        )

    async def test_unknown_organization_does_not_exist(
        self,
        db_session,
        adversarial_data,
    ):
        result = await db_session.execute(
            select(Organization).where(
                Organization.id == adversarial_data.unknown_organization_id
            )
        )

        assert result.scalar_one_or_none() is None

    @pytest.mark.parametrize("label", ["a", "b", "c"])
    async def test_organization_exists(
        self,
        db_session,
        adversarial_data,
        label,
    ):
        organization_id = getattr(
            adversarial_data,
            f"organization_{label}_id",
        )

        result = await db_session.execute(
            select(Organization).where(Organization.id == organization_id)
        )

        assert result.scalar_one().id == organization_id

    @pytest.mark.parametrize(
        ("user_label", "organization_label", "expected_role"),
        [
            ("a", "a", "admin"),
            ("b", "b", "admin"),
            ("c", "a", "engineer"),
            ("c", "b", "viewer"),
            ("e", "a", "viewer"),
            ("e", "b", "manager"),
        ],
    )
    async def test_expected_membership_role(
        self,
        db_session,
        adversarial_data,
        user_label,
        organization_label,
        expected_role,
    ):
        identity = getattr(
            adversarial_data,
            f"user_{user_label}",
        )

        organization_id = getattr(
            adversarial_data,
            f"organization_{organization_label}_id",
        )

        result = await db_session.execute(
            select(OrganizationMembership).where(
                OrganizationMembership.user_id == identity.user_id,
                OrganizationMembership.organization_id == organization_id,
            )
        )

        assert result.scalar_one().role == expected_role

    @pytest.mark.parametrize("label", ["d", "f"])
    async def test_users_without_memberships(
        self,
        db_session,
        adversarial_data,
        label,
    ):
        identity = getattr(adversarial_data, f"user_{label}")

        result = await db_session.execute(
            select(OrganizationMembership).where(
                OrganizationMembership.user_id == identity.user_id
            )
        )

        assert result.scalars().all() == []

    async def test_empty_organization(
        self,
        db_session,
        adversarial_data,
    ):
        result = await db_session.execute(
            select(OrganizationMembership).where(
                OrganizationMembership.organization_id
                == adversarial_data.organization_c_id
            )
        )

        assert result.scalars().all() == []


class TestSecurityRequestHelpers:
    """Verify independent request headers and endpoint construction."""

    def test_authorization_header(self, adversarial_data):
        identity = adversarial_data.user_a

        assert identity.authorization_headers() == {
            "Authorization": f"Bearer {identity.access_token}"
        }

    def test_headers_are_independent(self, adversarial_data):
        identity = adversarial_data.user_a

        first = identity.authorization_headers()
        second = identity.authorization_headers()

        assert first is not second

        first["Authorization"] = "Bearer invalid"

        assert second == identity.authorization_headers()

    def test_headers_do_not_modify_identity(self, adversarial_data):
        identity = adversarial_data.user_a
        original_token = identity.access_token

        headers = identity.authorization_headers()
        headers.clear()

        assert identity.access_token == original_token

    def test_organization_url_with_uuid(self, adversarial_data):
        organization_id = adversarial_data.organization_a_id

        assert organization_url(organization_id) == (
            f"/api/v1/organizations/{organization_id}"
        )

    def test_organization_url_with_string(self):
        assert organization_url("invalid-identifier") == (
            "/api/v1/organizations/invalid-identifier"
        )


class TestSecurityClientSmoke:
    """Verify the real application security request pipeline."""

    async def test_authorized_request(
        self,
        security_client,
        adversarial_data,
    ):
        response = await security_client.get(
            organization_url(adversarial_data.organization_a_id),
            headers=adversarial_data.user_a.authorization_headers(),
        )

        assert response.status_code == 200
        assert response.json()["id"] == str(adversarial_data.organization_a_id)

    async def test_cross_tenant_request(
        self,
        security_client,
        adversarial_data,
    ):
        response = await security_client.get(
            organization_url(adversarial_data.organization_b_id),
            headers=adversarial_data.user_a.authorization_headers(),
        )

        assert response.status_code == 403
        assert response.json()["detail"]["code"] == ("INSUFFICIENT_PERMISSIONS")

    async def test_unauthenticated_request(
        self,
        security_client,
        adversarial_data,
    ):
        response = await security_client.get(
            organization_url(adversarial_data.organization_a_id)
        )

        assert response.status_code == 401
        assert response.headers["WWW-Authenticate"] == "Bearer"

    async def test_unknown_organization_request(
        self,
        security_client,
        adversarial_data,
    ):
        response = await security_client.get(
            organization_url(adversarial_data.unknown_organization_id),
            headers=adversarial_data.user_a.authorization_headers(),
        )

        assert response.status_code == 403

    async def test_invalid_access_token(
        self,
        security_client,
        adversarial_data,
    ):
        response = await security_client.get(
            organization_url(adversarial_data.organization_a_id),
            headers={"Authorization": "Bearer invalid-token"},
        )

        assert response.status_code == 401

    async def test_user_without_membership(
        self,
        security_client,
        adversarial_data,
    ):
        response = await security_client.get(
            organization_url(adversarial_data.organization_a_id),
            headers=adversarial_data.user_d.authorization_headers(),
        )

        assert response.status_code == 403

    async def test_denial_does_not_poison_next_request(
        self,
        security_client,
        adversarial_data,
    ):
        headers = adversarial_data.user_a.authorization_headers()

        denied = await security_client.get(
            organization_url(adversarial_data.organization_b_id),
            headers=headers,
        )

        allowed = await security_client.get(
            organization_url(adversarial_data.organization_a_id),
            headers=headers,
        )

        assert denied.status_code == 403
        assert allowed.status_code == 200
        assert allowed.json()["id"] == str(adversarial_data.organization_a_id)

    async def test_request_preserves_transaction(
        self,
        db_session,
        security_client,
        adversarial_data,
    ):
        response = await security_client.get(
            organization_url(adversarial_data.organization_a_id),
            headers=adversarial_data.user_a.authorization_headers(),
        )

        assert response.status_code == 200
        assert db_session.in_transaction()
        assert db_session.is_active
