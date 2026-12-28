"""Adversarial organization access and BOLA integration tests."""

import pytest
from app.security.roles import Role
from security_fixtures import organization_url

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

FORBIDDEN_RESPONSE = {
    "detail": {
        "code": "INSUFFICIENT_PERMISSIONS",
        "message": ("You do not have permission to perform this action"),
    }
}

UNAUTHENTICATED_RESPONSE = {
    "detail": {
        "code": "INVALID_ACCESS_TOKEN",
        "message": "Invalid or missing access token",
    }
}

ORGANIZATION_RESPONSE_FIELDS = {
    "id",
    "name",
    "slug",
    "created_at",
    "updated_at",
}

ACCESS_MATRIX = [
    ("a", "a", 200),
    ("a", "b", 403),
    ("a", "c", 403),
    ("a", "unknown", 403),
    ("b", "a", 403),
    ("b", "b", 200),
    ("b", "c", 403),
    ("b", "unknown", 403),
    ("c", "a", 200),
    ("c", "b", 200),
    ("c", "c", 403),
    ("c", "unknown", 403),
    ("d", "a", 403),
    ("d", "b", 403),
    ("d", "c", 403),
    ("d", "unknown", 403),
    ("e", "a", 200),
    ("e", "b", 200),
    ("e", "c", 403),
    ("e", "unknown", 403),
    ("f", "a", 403),
    ("f", "b", 403),
    ("f", "c", 403),
    ("f", "unknown", 403),
]

AUTHORIZED_COMBINATIONS = [
    ("a", "a"),
    ("b", "b"),
    ("c", "a"),
    ("c", "b"),
    ("e", "a"),
    ("e", "b"),
]


def get_identity(adversarial_data, user_label):
    """Resolve a synthetic authenticated identity."""
    return getattr(adversarial_data, f"user_{user_label}")


def get_organization_id(adversarial_data, organization_label):
    """Resolve a persisted or deliberately unknown organization ID."""
    if organization_label == "unknown":
        return adversarial_data.unknown_organization_id

    return getattr(
        adversarial_data,
        f"organization_{organization_label}_id",
    )


async def request_organization(
    security_client,
    adversarial_data,
    user_label,
    organization_label,
):
    """Send a request through the production authorization pipeline."""
    identity = get_identity(adversarial_data, user_label)

    organization_id = get_organization_id(
        adversarial_data,
        organization_label,
    )

    return await security_client.get(
        organization_url(organization_id),
        headers=identity.authorization_headers(),
    )


def assert_no_store(response):
    """Ensure sensitive responses are not cacheable."""
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Pragma"] == "no-cache"


def assert_forbidden(response):
    """Verify the complete forbidden response contract."""
    assert response.status_code == 403
    assert response.json() == FORBIDDEN_RESPONSE
    assert_no_store(response)


def assert_unauthenticated(response):
    """Verify the complete authentication failure contract."""
    assert response.status_code == 401
    assert response.json() == UNAUTHENTICATED_RESPONSE
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert_no_store(response)


def assert_authorized(response, organization_id):
    """Verify successful access and exact resource ownership."""
    assert response.status_code == 200
    assert response.json()["id"] == str(organization_id)
    assert_no_store(response)


class TestOrganizationAccessMatrix:
    """Verify every identity and organization combination."""

    @pytest.mark.parametrize(
        ("user_label", "organization_label", "expected_status"),
        ACCESS_MATRIX,
    )
    async def test_complete_access_matrix(
        self,
        security_client,
        adversarial_data,
        user_label,
        organization_label,
        expected_status,
    ):
        response = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            organization_label,
        )

        if expected_status == 200:
            organization_id = get_organization_id(
                adversarial_data,
                organization_label,
            )
            assert_authorized(response, organization_id)
        else:
            assert_forbidden(response)


class TestHorizontalPrivilegeEscalation:
    """Prevent access to resources outside a user's memberships."""

    @pytest.mark.parametrize(
        ("user_label", "foreign_organization"),
        [
            ("a", "b"),
            ("b", "a"),
            ("a", "c"),
            ("b", "c"),
            ("c", "c"),
            ("e", "c"),
            ("d", "a"),
            ("f", "b"),
        ],
    )
    async def test_foreign_resource_identifier_is_denied(
        self,
        security_client,
        adversarial_data,
        tenant_data,
        user_label,
        foreign_organization,
    ):
        organization = getattr(
            tenant_data,
            f"organization_{foreign_organization}",
        )

        identity = get_identity(
            adversarial_data,
            user_label,
        )

        response = await security_client.get(
            organization_url(organization.id),
            headers=identity.authorization_headers(),
        )

        assert_forbidden(response)

        assert str(organization.id) not in response.text
        assert organization.name not in response.text
        assert organization.slug not in response.text


class TestAdministratorTenantBoundaries:
    """Verify that administrator privileges remain tenant-scoped."""

    @pytest.mark.parametrize(
        ("user_label", "organization_label", "expected_status"),
        [
            ("a", "a", 200),
            ("a", "b", 403),
            ("a", "c", 403),
            ("b", "b", 200),
            ("b", "a", 403),
            ("b", "c", 403),
        ],
    )
    async def test_administrator_is_not_global_administrator(
        self,
        security_client,
        adversarial_data,
        tenant_data,
        user_label,
        organization_label,
        expected_status,
    ):
        membership = getattr(
            tenant_data,
            f"membership_{user_label}_{user_label}",
        )

        assert membership.role == Role.ADMIN.value

        response = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            organization_label,
        )

        if expected_status == 200:
            organization_id = get_organization_id(
                adversarial_data,
                organization_label,
            )
            assert_authorized(response, organization_id)
        else:
            assert_forbidden(response)


class TestMultiOrganizationMembership:
    """Verify legitimate access to multiple organizations."""

    @pytest.mark.parametrize(
        ("user_label", "organization_label", "expected_role"),
        [
            ("c", "a", Role.ENGINEER),
            ("c", "b", Role.VIEWER),
            ("e", "a", Role.VIEWER),
            ("e", "b", Role.MANAGER),
        ],
    )
    async def test_membership_role_allows_organization_read(
        self,
        security_client,
        adversarial_data,
        tenant_data,
        user_label,
        organization_label,
        expected_role,
    ):
        membership = getattr(
            tenant_data,
            f"membership_{user_label}_{organization_label}",
        )

        assert membership.role == expected_role.value

        response = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            organization_label,
        )

        organization_id = get_organization_id(
            adversarial_data,
            organization_label,
        )

        assert_authorized(response, organization_id)

    @pytest.mark.parametrize(
        ("user_label", "organization_label"),
        [
            ("c", "c"),
            ("c", "unknown"),
            ("e", "c"),
            ("e", "unknown"),
        ],
    )
    async def test_multiple_memberships_do_not_grant_global_access(
        self,
        security_client,
        adversarial_data,
        user_label,
        organization_label,
    ):
        response = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            organization_label,
        )

        assert_forbidden(response)


class TestUsersWithoutMemberships:
    """Verify authentication does not imply organization access."""

    @pytest.mark.parametrize("user_label", ["d", "f"])
    @pytest.mark.parametrize(
        "organization_label",
        ["a", "b", "c", "unknown"],
    )
    async def test_authenticated_nonmember_is_forbidden(
        self,
        security_client,
        adversarial_data,
        user_label,
        organization_label,
    ):
        identity = get_identity(
            adversarial_data,
            user_label,
        )

        profile_response = await security_client.get(
            "/api/v1/auth/me",
            headers=identity.authorization_headers(),
        )

        assert profile_response.status_code == 200
        assert profile_response.json()["id"] == str(identity.user_id)

        response = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            organization_label,
        )

        assert_forbidden(response)


class TestEmptyAndUnknownOrganizations:
    """Prevent organization existence disclosure through access errors."""

    @pytest.mark.parametrize(
        "user_label",
        ["a", "b", "c", "d", "e", "f"],
    )
    async def test_empty_organization_is_forbidden(
        self,
        security_client,
        adversarial_data,
        user_label,
    ):
        response = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            "c",
        )

        assert_forbidden(response)

    @pytest.mark.parametrize(
        "user_label",
        ["a", "b", "c", "d", "e", "f"],
    )
    async def test_unknown_organization_is_forbidden(
        self,
        security_client,
        adversarial_data,
        user_label,
    ):
        response = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            "unknown",
        )

        assert_forbidden(response)


class TestSequentialRequestIsolation:
    """Ensure one request cannot authorize a later foreign request."""

    @pytest.mark.parametrize(
        ("user_label", "allowed_label", "denied_label"),
        [
            ("a", "a", "b"),
            ("b", "b", "a"),
        ],
    )
    async def test_allowed_denied_allowed_sequence(
        self,
        security_client,
        adversarial_data,
        user_label,
        allowed_label,
        denied_label,
    ):
        allowed_id = get_organization_id(
            adversarial_data,
            allowed_label,
        )

        first = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            allowed_label,
        )

        denied = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            denied_label,
        )

        second = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            allowed_label,
        )

        assert_authorized(first, allowed_id)
        assert_forbidden(denied)
        assert_authorized(second, allowed_id)

        assert first.json() == second.json()

    @pytest.mark.parametrize(
        ("first_user", "second_user", "organization_label"),
        [
            ("a", "b", "a"),
            ("b", "a", "b"),
        ],
    )
    async def test_switching_users_does_not_reuse_authorization(
        self,
        security_client,
        adversarial_data,
        first_user,
        second_user,
        organization_label,
    ):
        organization_id = get_organization_id(
            adversarial_data,
            organization_label,
        )

        allowed = await request_organization(
            security_client,
            adversarial_data,
            first_user,
            organization_label,
        )

        denied = await request_organization(
            security_client,
            adversarial_data,
            second_user,
            organization_label,
        )

        assert_authorized(allowed, organization_id)
        assert_forbidden(denied)

    @pytest.mark.parametrize("user_label", ["c", "e"])
    async def test_switching_organizations_preserves_resource_scope(
        self,
        security_client,
        adversarial_data,
        user_label,
    ):
        first = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            "a",
        )

        second = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            "b",
        )

        third = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            "a",
        )

        assert_authorized(
            first,
            adversarial_data.organization_a_id,
        )

        assert_authorized(
            second,
            adversarial_data.organization_b_id,
        )

        assert_authorized(
            third,
            adversarial_data.organization_a_id,
        )

        assert first.json() == third.json()
        assert first.json()["id"] != second.json()["id"]


class TestOrganizationResponseOwnership:
    """Verify successful responses contain only the requested resource."""

    @pytest.mark.parametrize(
        ("user_label", "organization_label"),
        AUTHORIZED_COMBINATIONS,
    )
    async def test_response_matches_persisted_organization(
        self,
        security_client,
        adversarial_data,
        tenant_data,
        user_label,
        organization_label,
    ):
        expected = getattr(
            tenant_data,
            f"organization_{organization_label}",
        )

        response = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            organization_label,
        )

        assert_authorized(response, expected.id)

        payload = response.json()

        assert set(payload) == ORGANIZATION_RESPONSE_FIELDS
        assert payload["id"] == str(expected.id)
        assert payload["name"] == expected.name
        assert payload["slug"] == expected.slug

        for other in tenant_data.organizations:
            if other.id == expected.id:
                continue

            assert str(other.id) not in response.text
            assert other.name not in response.text
            assert other.slug not in response.text


class TestOrganizationDenialConfidentiality:
    """Verify denial responses reveal no protected organization data."""

    @pytest.mark.parametrize(
        ("user_label", "organization_label"),
        [
            ("a", "b"),
            ("b", "a"),
            ("c", "c"),
            ("e", "c"),
            ("d", "a"),
            ("f", "b"),
        ],
    )
    async def test_denied_response_contains_no_resource_metadata(
        self,
        security_client,
        adversarial_data,
        tenant_data,
        user_label,
        organization_label,
    ):
        response = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            organization_label,
        )

        assert_forbidden(response)

        for organization in tenant_data.organizations:
            assert str(organization.id) not in response.text
            assert organization.name not in response.text
            assert organization.slug not in response.text

        identity = get_identity(
            adversarial_data,
            user_label,
        )

        assert identity.access_token not in response.text
        assert str(identity.user_id) not in response.text

    @pytest.mark.parametrize(
        ("user_label", "foreign_label"),
        [
            ("a", "b"),
            ("b", "a"),
        ],
    )
    async def test_foreign_and_unknown_denials_are_equivalent(
        self,
        security_client,
        adversarial_data,
        user_label,
        foreign_label,
    ):
        foreign = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            foreign_label,
        )

        unknown = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            "unknown",
        )

        assert_forbidden(foreign)
        assert_forbidden(unknown)

        assert foreign.content == unknown.content
        assert foreign.headers["Content-Type"] == unknown.headers["Content-Type"]
        assert foreign.headers["Content-Length"] == unknown.headers["Content-Length"]


class TestOrganizationMembershipChanges:
    """Verify authorization reflects current persisted memberships."""

    @pytest.mark.parametrize(
        ("user_label", "organization_label"),
        [
            ("a", "a"),
            ("b", "b"),
        ],
    )
    async def test_removed_membership_revokes_organization_access(
        self,
        security_client,
        adversarial_data,
        tenant_data,
        db_session,
        user_label,
        organization_label,
    ):
        organization_id = get_organization_id(
            adversarial_data,
            organization_label,
        )

        before = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            organization_label,
        )

        assert_authorized(before, organization_id)

        membership = getattr(
            tenant_data,
            f"membership_{user_label}_{organization_label}",
        )

        await db_session.delete(membership)
        await db_session.flush()

        after = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            organization_label,
        )

        assert_forbidden(after)

    @pytest.mark.parametrize("user_label", ["c", "e"])
    async def test_removing_one_membership_preserves_other_access(
        self,
        security_client,
        adversarial_data,
        tenant_data,
        db_session,
        user_label,
    ):
        before_a = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            "a",
        )

        before_b = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            "b",
        )

        assert_authorized(
            before_a,
            adversarial_data.organization_a_id,
        )

        assert_authorized(
            before_b,
            adversarial_data.organization_b_id,
        )

        membership = getattr(
            tenant_data,
            f"membership_{user_label}_a",
        )

        await db_session.delete(membership)
        await db_session.flush()

        denied = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            "a",
        )

        allowed = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            "b",
        )

        assert_forbidden(denied)

        assert_authorized(
            allowed,
            adversarial_data.organization_b_id,
        )

    @pytest.mark.parametrize(
        ("user_label", "own_label", "foreign_label"),
        [
            ("a", "a", "b"),
            ("b", "b", "a"),
        ],
    )
    async def test_role_downgrade_preserves_only_authorized_read(
        self,
        security_client,
        adversarial_data,
        tenant_data,
        db_session,
        user_label,
        own_label,
        foreign_label,
    ):
        membership = getattr(
            tenant_data,
            f"membership_{user_label}_{own_label}",
        )

        assert membership.role == Role.ADMIN.value

        membership.role = Role.VIEWER.value
        await db_session.flush()

        allowed = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            own_label,
        )

        denied = await request_organization(
            security_client,
            adversarial_data,
            user_label,
            foreign_label,
        )

        assert_authorized(
            allowed,
            get_organization_id(
                adversarial_data,
                own_label,
            ),
        )

        assert_forbidden(denied)


class TestOrganizationAuthenticationBoundary:
    """Require valid authentication for every organization lookup."""

    @pytest.mark.parametrize(
        "organization_label",
        ["a", "b", "c", "unknown"],
    )
    async def test_missing_authentication_is_rejected(
        self,
        security_client,
        adversarial_data,
        organization_label,
    ):
        organization_id = get_organization_id(
            adversarial_data,
            organization_label,
        )

        response = await security_client.get(organization_url(organization_id))

        assert_unauthenticated(response)

    @pytest.mark.parametrize(
        "organization_label",
        ["a", "b", "c", "unknown"],
    )
    async def test_invalid_authentication_is_rejected(
        self,
        security_client,
        adversarial_data,
        organization_label,
    ):
        organization_id = get_organization_id(
            adversarial_data,
            organization_label,
        )

        response = await security_client.get(
            organization_url(organization_id),
            headers={
                "Authorization": "Bearer invalid-token",
            },
        )

        assert_unauthenticated(response)
