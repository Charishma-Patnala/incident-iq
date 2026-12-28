"""Adversarial tests for untrusted tenant identifier manipulation."""

import pytest
from security_fixtures import organization_url

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


FORBIDDEN_RESPONSE = {
    "detail": {
        "code": "INSUFFICIENT_PERMISSIONS",
        "message": ("You do not have permission to perform this action"),
    },
}


VALIDATION_RESPONSE = {
    "detail": {
        "code": "VALIDATION_ERROR",
        "message": "Request validation failed",
    },
}


def assert_forbidden(response):
    """Verify a sanitized authorization denial."""

    assert response.status_code == 403
    assert response.json() == FORBIDDEN_RESPONSE
    assert response.headers["cache-control"] == "no-store"


def assert_authorized(response, organization_id):
    """Verify that the authorized resource is returned."""

    assert response.status_code == 200
    assert response.json()["id"] == str(organization_id)
    assert response.headers["cache-control"] == "no-store"


def get_identity(data, label):
    """Resolve a synthetic authenticated identity."""

    return getattr(data, f"user_{label}")


def get_organization_id(data, label):
    """Resolve a synthetic organization identifier."""

    return getattr(data, f"organization_{label}_id")


def represent_uuid(organization_id, representation):
    """Produce equivalent textual UUID representations."""

    if representation == "canonical":
        return str(organization_id)

    if representation == "uppercase":
        return str(organization_id).upper()

    if representation == "hex":
        return organization_id.hex

    if representation == "braced":
        return f"{{{organization_id}}}"

    if representation == "urn":
        return organization_id.urn

    if representation == "uppercase_hex":
        return organization_id.hex.upper()

    raise ValueError("Unsupported UUID representation")


class TestMalformedOrganizationIdentifiers:
    """Malformed identifiers must fail request validation."""

    @pytest.mark.parametrize(
        "identifier",
        [
            "not-a-uuid",
            "123",
            "null",
            "undefined",
            "none",
            "organization-a",
            "12345678-1234-1234-1234",
            "12345678-1234-1234-1234-12345678901",
            "12345678-1234-1234-1234-1234567890123",
            "gggggggg-gggg-gggg-gggg-gggggggggggg",
            "a" * 33,
            "00000000-0000-0000-0000-00000000000z",
        ],
    )
    async def test_malformed_identifier_is_rejected(
        self,
        security_client,
        adversarial_data,
        identifier,
    ):
        response = await security_client.get(
            organization_url(identifier),
            headers=(adversarial_data.user_a.authorization_headers()),
        )

        assert response.status_code == 422
        assert response.json() == VALIDATION_RESPONSE
        assert response.headers["cache-control"] == "no-store"
        assert identifier not in response.text


class TestAlternateUUIDRepresentations:
    """Equivalent UUID strings must preserve tenant authorization."""

    @pytest.mark.parametrize(
        "representation",
        [
            "canonical",
            "uppercase",
            "hex",
            "braced",
            "urn",
            "uppercase_hex",
        ],
    )
    @pytest.mark.parametrize(
        "organization_label,expected_status",
        [
            ("a", 200),
            ("b", 403),
        ],
    )
    async def test_uuid_representation_preserves_authorization(
        self,
        security_client,
        adversarial_data,
        representation,
        organization_label,
        expected_status,
    ):
        organization_id = get_organization_id(
            adversarial_data,
            organization_label,
        )

        identifier = represent_uuid(
            organization_id,
            representation,
        )

        response = await security_client.get(
            organization_url(identifier),
            headers=(adversarial_data.user_a.authorization_headers()),
        )

        if expected_status == 200:
            assert_authorized(response, organization_id)
        else:
            assert_forbidden(response)


class TestQueryParameterManipulation:
    """Query parameters cannot override the organization path."""

    @pytest.mark.parametrize(
        "parameter",
        [
            "organization_id",
            "tenant_id",
            "org_id",
            "organizationId",
            "tenantId",
            "organization",
        ],
    )
    @pytest.mark.parametrize(
        "path_label,query_label,expected_status",
        [
            ("a", "b", 200),
            ("b", "a", 403),
        ],
    )
    async def test_query_parameter_cannot_override_path(
        self,
        security_client,
        adversarial_data,
        parameter,
        path_label,
        query_label,
        expected_status,
    ):
        path_id = get_organization_id(
            adversarial_data,
            path_label,
        )

        query_id = get_organization_id(
            adversarial_data,
            query_label,
        )

        response = await security_client.get(
            organization_url(path_id),
            params={parameter: str(query_id)},
            headers=(adversarial_data.user_a.authorization_headers()),
        )

        if expected_status == 200:
            assert_authorized(response, path_id)
        else:
            assert_forbidden(response)


class TestTenantHeaderManipulation:
    """Custom headers cannot establish tenant authorization."""

    @pytest.mark.parametrize(
        "header_name",
        [
            "X-Organization-ID",
            "X-Tenant-ID",
            "X-Org-ID",
            "Organization-ID",
            "Tenant-ID",
            "X-Forwarded-Organization-ID",
        ],
    )
    @pytest.mark.parametrize(
        "path_label,header_label,expected_status",
        [
            ("a", "b", 200),
            ("b", "a", 403),
        ],
    )
    async def test_header_cannot_override_path(
        self,
        security_client,
        adversarial_data,
        header_name,
        path_label,
        header_label,
        expected_status,
    ):
        path_id = get_organization_id(
            adversarial_data,
            path_label,
        )

        header_id = get_organization_id(
            adversarial_data,
            header_label,
        )

        headers = adversarial_data.user_a.authorization_headers()
        headers[header_name] = str(header_id)

        response = await security_client.get(
            organization_url(path_id),
            headers=headers,
        )

        if expected_status == 200:
            assert_authorized(response, path_id)
        else:
            assert_forbidden(response)


class TestConflictingTenantSelectors:
    """Multiple conflicting selectors cannot change tenant scope."""

    @pytest.mark.parametrize(
        "path_label,query_label,header_label,expected_status",
        [
            ("a", "b", "b", 200),
            ("a", "b", "c", 200),
            ("a", "c", "b", 200),
            ("a", "c", "c", 200),
            ("b", "a", "a", 403),
            ("b", "a", "c", 403),
            ("c", "a", "a", 403),
            ("c", "b", "a", 403),
        ],
    )
    async def test_conflicting_selectors_preserve_path_scope(
        self,
        security_client,
        adversarial_data,
        path_label,
        query_label,
        header_label,
        expected_status,
    ):
        path_id = get_organization_id(
            adversarial_data,
            path_label,
        )

        query_id = get_organization_id(
            adversarial_data,
            query_label,
        )

        header_id = get_organization_id(
            adversarial_data,
            header_label,
        )

        headers = adversarial_data.user_a.authorization_headers()

        headers["X-Tenant-ID"] = str(header_id)
        headers["X-Organization-ID"] = str(header_id)

        response = await security_client.get(
            organization_url(path_id),
            params=[
                ("organization_id", str(query_id)),
                ("tenant_id", str(query_id)),
                ("organization_id", str(header_id)),
            ],
            headers=headers,
        )

        if expected_status == 200:
            assert_authorized(response, path_id)
        else:
            assert_forbidden(response)


class TestIdentityAndRoleHeaderManipulation:
    """Client-supplied identity and role headers are not trusted."""

    @pytest.mark.parametrize(
        "header_name,value_type",
        [
            ("X-User-ID", "user"),
            ("X-Authenticated-User", "user"),
            ("X-Forwarded-User", "user"),
            ("X-Role", "role"),
            ("X-User-Role", "role"),
            ("X-Organization-Role", "role"),
            ("X-Is-Admin", "boolean"),
            ("X-Permissions", "permissions"),
        ],
    )
    async def test_identity_or_role_header_cannot_grant_access(
        self,
        security_client,
        adversarial_data,
        header_name,
        value_type,
    ):
        values = {
            "user": str(adversarial_data.user_a.user_id),
            "role": "admin",
            "boolean": "true",
            "permissions": "organization:read,members:manage",
        }

        headers = adversarial_data.user_d.authorization_headers()

        headers[header_name] = values[value_type]

        response = await security_client.get(
            organization_url(adversarial_data.organization_a_id),
            headers=headers,
        )

        assert_forbidden(response)
