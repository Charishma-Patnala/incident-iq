"""Adversarial tests for tenant authorization context forgery."""

import base64
import json
from dataclasses import FrozenInstanceError
from uuid import uuid4

import jwt
import pytest
from app.core.config import get_settings
from app.repositories.organization import OrganizationRepository
from app.security.authorization import AuthorizationContext
from app.security.exceptions import TenantIsolationError
from app.security.jwt import get_jwt_service
from app.security.permissions import Permission
from app.security.roles import Role
from app.security.tenant import (
    belongs_to_tenant,
    get_tenant_id,
    require_tenant_ownership,
    validate_tenant_context,
)
from security_fixtures import organization_url

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


UNAUTHENTICATED_RESPONSE = {
    "detail": {
        "code": "INVALID_ACCESS_TOKEN",
        "message": "Invalid or missing access token",
    },
}


FORBIDDEN_RESPONSE = {
    "detail": {
        "code": "INSUFFICIENT_PERMISSIONS",
        "message": ("You do not have permission to perform this action"),
    },
}


def assert_unauthenticated(response):
    """Verify that invalid authentication is rejected."""

    assert response.status_code == 401
    assert response.json() == UNAUTHENTICATED_RESPONSE
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.headers["cache-control"] == "no-store"


def assert_forbidden(response):
    """Verify a sanitized authorization denial."""

    assert response.status_code == 403
    assert response.json() == FORBIDDEN_RESPONSE
    assert response.headers["cache-control"] == "no-store"


def assert_authorized(response, organization_id):
    """Verify the expected authorized organization."""

    assert response.status_code == 200
    assert response.json()["id"] == str(organization_id)
    assert response.headers["cache-control"] == "no-store"


def encode_payload(payload):
    """Encode a JWT payload without creating a signature."""

    serialized = json.dumps(
        payload,
        separators=(",", ":"),
    ).encode("utf-8")

    return base64.urlsafe_b64encode(serialized).rstrip(b"=").decode("ascii")


def modify_unsigned_payload(access_token, changes):
    """Modify claims while preserving the original signature."""

    header, _, signature = access_token.split(".")

    payload = jwt.decode(
        access_token,
        options={"verify_signature": False},
    )

    payload.update(changes)

    modified_payload = encode_payload(payload)

    return f"{header}.{modified_payload}.{signature}"


def sign_test_token(access_token, changes):
    """Sign synthetic claims using the configured test key."""

    settings = get_settings()

    if settings.app_env != "testing":
        raise RuntimeError("Synthetic JWT signing requires the testing environment")

    payload = jwt.decode(
        access_token,
        options={"verify_signature": False},
    )

    payload.update(changes)

    signing_key = bytes.fromhex(settings.jwt_secret_key.get_secret_value())

    return jwt.encode(
        payload,
        signing_key,
        algorithm="HS256",
        headers={"typ": "JWT"},
    )


def context_arguments(context):
    """Extract constructor arguments from a valid context."""

    return {
        "user_id": context.user_id,
        "organization_id": context.organization_id,
        "membership_id": context.membership_id,
        "role": context.role,
    }


def extra_claims(data):
    """Build synthetic claims that must not establish membership."""

    return {
        "organization_id": str(data.organization_a_id),
        "tenant_id": str(data.organization_a_id),
        "role": "admin",
        "roles": ["admin"],
        "permissions": ["organization:read", "members:manage"],
        "is_admin": True,
        "organization_ids": [str(data.organization_a_id)],
        "membership_id": str(uuid4()),
    }


class TestJWTPayloadTampering:
    """Changing JWT claims without signing must invalidate the token."""

    @pytest.mark.parametrize(
        "claim",
        [
            "sub",
            "organization_id",
            "tenant_id",
            "role",
            "roles",
            "permissions",
            "is_admin",
            "membership_id",
        ],
    )
    async def test_modified_payload_is_rejected(
        self,
        security_client,
        adversarial_data,
        claim,
    ):
        changes = extra_claims(adversarial_data)
        changes["sub"] = str(adversarial_data.user_a.user_id)

        original_token = adversarial_data.user_d.access_token

        modified_token = modify_unsigned_payload(
            original_token,
            {claim: changes[claim]},
        )

        assert modified_token != original_token

        response = await security_client.get(
            organization_url(adversarial_data.organization_a_id),
            headers={
                "Authorization": f"Bearer {modified_token}",
            },
        )

        assert_unauthenticated(response)


class TestSignedExtraJWTClaims:
    """Even signed extra claims cannot establish tenant membership."""

    @pytest.mark.parametrize(
        "claim",
        [
            "organization_id",
            "tenant_id",
            "role",
            "roles",
            "permissions",
            "is_admin",
            "organization_ids",
            "membership_id",
        ],
    )
    async def test_signed_claim_cannot_grant_membership(
        self,
        security_client,
        adversarial_data,
        claim,
    ):
        changes = extra_claims(adversarial_data)

        synthetic_token = sign_test_token(
            adversarial_data.user_d.access_token,
            {claim: changes[claim]},
        )

        claims = get_jwt_service().decode_access_token(synthetic_token)

        assert claims.user_id == adversarial_data.user_d.user_id

        response = await security_client.get(
            organization_url(adversarial_data.organization_a_id),
            headers={
                "Authorization": f"Bearer {synthetic_token}",
            },
        )

        assert_forbidden(response)


class TestInvalidAuthorizationContextConstruction:
    """Reject structurally invalid authorization contexts."""

    @pytest.mark.parametrize(
        "field,value",
        [
            ("user_id", None),
            ("user_id", "invalid-user"),
            ("organization_id", None),
            ("organization_id", "invalid-organization"),
            ("membership_id", None),
            ("membership_id", "invalid-membership"),
            ("role", "admin"),
            ("role", "superadmin"),
        ],
    )
    def test_invalid_context_field_is_rejected(
        self,
        tenant_data,
        field,
        value,
    ):
        arguments = context_arguments(tenant_data.context_a)

        arguments[field] = value

        with pytest.raises((TypeError, ValueError)):
            AuthorizationContext(**arguments)


class TestInvalidTenantContexts:
    """Reject invalid context objects at the repository boundary."""

    @pytest.mark.parametrize(
        "context_type",
        [
            "none",
            "dictionary",
            "string",
            "uuid",
            "integer",
            "list",
            "object",
            "malformed_context",
        ],
    )
    async def test_invalid_context_fails_closed(
        self,
        db_session,
        tenant_data,
        context_type,
    ):
        if context_type == "malformed_context":
            invalid_context = AuthorizationContext(
                **context_arguments(tenant_data.context_a)
            )

            object.__setattr__(
                invalid_context,
                "organization_id",
                None,
            )

        else:
            contexts = {
                "none": None,
                "dictionary": {
                    "organization_id": (tenant_data.organization_a.id),
                    "role": "admin",
                },
                "string": str(tenant_data.organization_a.id),
                "uuid": tenant_data.organization_a.id,
                "integer": 1,
                "list": [],
                "object": object(),
            }

            invalid_context = contexts[context_type]

        with pytest.raises(TenantIsolationError):
            validate_tenant_context(invalid_context)

        with pytest.raises(TenantIsolationError):
            get_tenant_id(invalid_context)

        with pytest.raises(TenantIsolationError):
            OrganizationRepository(
                session=db_session,
                context=invalid_context,
            )


class TestContextImmutability:
    """Normal attribute assignment cannot mutate a frozen context."""

    @pytest.mark.parametrize(
        "field",
        [
            "user_id",
            "organization_id",
            "membership_id",
            "role",
            "permissions",
        ],
    )
    def test_context_field_cannot_be_reassigned(
        self,
        tenant_data,
        field,
    ):
        context = tenant_data.context_a

        replacements = {
            "user_id": tenant_data.user_b.id,
            "organization_id": (tenant_data.organization_b.id),
            "membership_id": (tenant_data.membership_b_b.id),
            "role": Role.VIEWER,
            "permissions": frozenset(),
        }

        original_value = getattr(context, field)

        with pytest.raises(FrozenInstanceError):
            setattr(
                context,
                field,
                replacements[field],
            )

        assert getattr(context, field) == original_value


class TestTenantOwnershipValidation:
    """Ownership validation must reject foreign or invalid values."""

    @pytest.mark.parametrize(
        "ownership_type,expected",
        [
            ("own", True),
            ("foreign", False),
            ("empty_organization", False),
            ("unknown", False),
            ("none", False),
            ("own_string", False),
            ("foreign_string", False),
            ("integer", False),
        ],
    )
    def test_ownership_validation(
        self,
        tenant_data,
        ownership_type,
        expected,
    ):
        context = tenant_data.context_a

        ownership_values = {
            "own": tenant_data.organization_a.id,
            "foreign": tenant_data.organization_b.id,
            "empty_organization": (tenant_data.organization_c.id),
            "unknown": uuid4(),
            "none": None,
            "own_string": str(tenant_data.organization_a.id),
            "foreign_string": str(tenant_data.organization_b.id),
            "integer": 1,
        }

        resource_organization_id = ownership_values[ownership_type]

        assert (
            belongs_to_tenant(
                context,
                resource_organization_id,
            )
            is expected
        )

        if expected:
            require_tenant_ownership(
                context,
                resource_organization_id,
            )
        else:
            with pytest.raises(TenantIsolationError):
                require_tenant_ownership(
                    context,
                    resource_organization_id,
                )


class TestServerGeneratedContextProvenance:
    """HTTP authorization must depend on persisted memberships."""

    @pytest.mark.parametrize(
        "user_label,organization_label,expected_status",
        [
            ("a", "a", 200),
            ("a", "b", 403),
            ("b", "a", 403),
            ("b", "b", 200),
            ("d", "a", 403),
            ("f", "b", 403),
        ],
    )
    async def test_persisted_membership_controls_access(
        self,
        security_client,
        adversarial_data,
        tenant_data,
        user_label,
        organization_label,
        expected_status,
    ):
        identity = getattr(
            adversarial_data,
            f"user_{user_label}",
        )

        organization_id = getattr(
            adversarial_data,
            f"organization_{organization_label}_id",
        )

        forged_membership_id = tenant_data.membership_a_a.id

        synthetic_token = sign_test_token(
            identity.access_token,
            {
                "organization_id": str(organization_id),
                "tenant_id": str(organization_id),
                "membership_id": str(forged_membership_id),
                "role": "admin",
                "permissions": [
                    Permission.ORGANIZATION_READ.value,
                    Permission.MEMBER_MANAGE.value,
                ],
                "is_admin": True,
            },
        )

        headers = {
            "Authorization": f"Bearer {synthetic_token}",
            "X-User-ID": str(adversarial_data.user_a.user_id),
            "X-Organization-ID": str(organization_id),
            "X-Membership-ID": str(forged_membership_id),
            "X-Role": "admin",
        }

        response = await security_client.get(
            organization_url(organization_id),
            headers=headers,
            params={
                "user_id": str(adversarial_data.user_a.user_id),
                "membership_id": str(forged_membership_id),
                "role": "admin",
            },
        )

        if expected_status == 200:
            assert_authorized(
                response,
                organization_id,
            )
        else:
            assert_forbidden(response)
