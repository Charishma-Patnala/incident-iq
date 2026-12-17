"""Security integration tests for organization authorization."""

import base64
import json
from datetime import UTC, datetime
from secrets import token_bytes
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import jwt
import pytest
import pytest_asyncio
from app.core.config import settings
from app.repositories.user import UserRepository
from app.security.roles import Role

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

ORGANIZATION_URL = "/api/v1/organizations"

EXPECTED_UNAUTHORIZED = {
    "detail": {
        "code": "INVALID_ACCESS_TOKEN",
        "message": "Invalid or missing access token",
    }
}

EXPECTED_FORBIDDEN = {
    "detail": {
        "code": "INSUFFICIENT_PERMISSIONS",
        "message": ("You do not have permission to perform this action"),
    }
}

EXPECTED_VALIDATION_ERROR = {
    "detail": {
        "code": "VALIDATION_ERROR",
        "message": "Request validation failed",
    }
}

EXPECTED_INTERNAL_ERROR = {
    "detail": {
        "code": "INTERNAL_SERVER_ERROR",
        "message": "An unexpected error occurred",
    }
}


def assert_security_error(
    response,
    *,
    status_code,
    expected_body,
):
    """Verify the complete public security error contract."""

    assert response.status_code == status_code
    assert response.json() == expected_body

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"

    if status_code == 401:
        assert response.headers["www-authenticate"] == "Bearer"
    else:
        assert "www-authenticate" not in response.headers


def assert_unauthorized(response):
    assert_security_error(
        response,
        status_code=401,
        expected_body=EXPECTED_UNAUTHORIZED,
    )


def assert_forbidden(response):
    assert_security_error(
        response,
        status_code=403,
        expected_body=EXPECTED_FORBIDDEN,
    )


def encode_segment(value):
    """Encode a JWT segment without Base64 padding."""

    raw = json.dumps(
        value,
        separators=(",", ":"),
    ).encode("utf-8")

    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def tamper_payload(token, changes):
    """Modify JWT claims without producing a new signature."""

    header, _, signature = token.split(".")

    payload = jwt.decode(
        token,
        options={"verify_signature": False},
    )

    payload.update(changes)

    return f"{header}.{encode_segment(payload)}.{signature}"


def sign_test_token(payload, *, algorithm="HS256", key=None):
    """Sign a token using only the isolated pytest signing key."""

    assert settings.app_env == "testing"

    if key is None:
        key = bytes.fromhex(settings.jwt_secret_key.get_secret_value())

    return jwt.encode(
        payload,
        key,
        algorithm=algorithm,
        headers={"typ": "JWT"},
    )


@pytest_asyncio.fixture
async def security_subject(rbac_context):
    """Create an authorized viewer and an unrelated administrator."""

    viewer = await rbac_context.create_user()
    administrator = await rbac_context.create_user()

    organization = await rbac_context.create_organization()
    unrelated = await rbac_context.create_organization()

    await rbac_context.add_membership(
        user_id=viewer.user.id,
        organization_id=organization.id,
        role=Role.VIEWER,
    )

    await rbac_context.add_membership(
        user_id=administrator.user.id,
        organization_id=unrelated.id,
        role=Role.ADMIN,
    )

    return SimpleNamespace(
        viewer=viewer,
        administrator=administrator,
        organization=organization,
        unrelated=unrelated,
        url=f"{ORGANIZATION_URL}/{organization.id}",
        token=viewer.tokens.access_token.get_secret_value(),
    )


@pytest.mark.parametrize(
    "authorization",
    [
        None,
        "",
        "Bearer",
        "Bearer ",
        "Bearer invalid-token",
        "Bearer a.b.c",
        "Bearer a..c",
        "Bearer .b.c",
        "Bearer a.b.",
        "Bearer a.b.c.d",
        "Basic dGVzdDp0ZXN0",
        "Digest invalid",
        "Token invalid",
        "Bearer invalid token",
        "Bearer " + "a" * 4097,
    ],
)
async def test_invalid_authorization_headers(
    rbac_client,
    security_subject,
    authorization,
):
    headers = {}

    if authorization is not None:
        headers["Authorization"] = authorization

    response = await rbac_client.get(
        security_subject.url,
        headers=headers,
    )

    assert_unauthorized(response)


@pytest.mark.parametrize(
    "variant",
    [
        "identical",
        "conflicting",
        "mixed_case",
        "empty_second",
    ],
)
async def test_duplicate_authorization_headers_are_rejected(
    rbac_client,
    security_subject,
    variant,
):
    valid = f"Bearer {security_subject.token}"

    second_name = "Authorization"
    second_value = valid

    if variant == "conflicting":
        second_value = "Bearer invalid-token"
    elif variant == "mixed_case":
        second_name = "authorization"
    elif variant == "empty_second":
        second_value = ""

    response = await rbac_client.get(
        security_subject.url,
        headers=[
            ("Authorization", valid),
            (second_name, second_value),
        ],
    )

    assert_unauthorized(response)


async def test_refresh_token_cannot_authorize_organization_access(
    rbac_client,
    security_subject,
):
    refresh_token = security_subject.viewer.tokens.refresh_token.get_secret_value()

    response = await rbac_client.get(
        security_subject.url,
        headers={"Authorization": f"Bearer {refresh_token}"},
    )

    assert_unauthorized(response)


@pytest.mark.parametrize(
    "claim",
    [
        "sub",
        "role",
        "organization_id",
        "permissions",
        "exp",
        "type",
    ],
)
async def test_unsigned_claim_modifications_are_rejected(
    rbac_client,
    security_subject,
    claim,
):
    changes = {
        "sub": str(security_subject.administrator.user.id),
        "role": "admin",
        "organization_id": str(security_subject.unrelated.id),
        "permissions": ["members:manage"],
        "exp": int(datetime.now(UTC).timestamp()) + 86400,
        "type": "refresh",
    }

    token = tamper_payload(
        security_subject.token,
        {claim: changes[claim]},
    )

    response = await rbac_client.get(
        security_subject.url,
        headers={"Authorization": f"Bearer {token}"},
    )

    assert_unauthorized(response)


async def test_modified_signature_is_rejected(
    rbac_client,
    security_subject,
):
    header, payload, signature = security_subject.token.split(".")

    replacement = "A" if signature[0] != "A" else "B"

    invalid_signature = replacement + signature[1:]

    token = f"{header}.{payload}.{invalid_signature}"

    response = await rbac_client.get(
        security_subject.url,
        headers={"Authorization": f"Bearer {token}"},
    )

    assert_unauthorized(response)


@pytest.mark.parametrize(
    "variant",
    [
        "wrong_key",
        "wrong_algorithm",
        "unsigned",
        "expired",
        "future_iat",
        "wrong_issuer",
        "wrong_audience",
        "wrong_type",
        "missing_subject",
        "invalid_subject",
        "missing_token_id",
        "invalid_token_id",
        "excessive_lifetime",
    ],
)
async def test_invalid_signed_token_variants(
    rbac_client,
    security_subject,
    variant,
):
    payload = jwt.decode(
        security_subject.token,
        options={"verify_signature": False},
    )

    now = int(datetime.now(UTC).timestamp())

    if variant == "wrong_key":
        token = sign_test_token(
            payload,
            key=token_bytes(32),
        )

    elif variant == "wrong_algorithm":
        token = sign_test_token(
            payload,
            algorithm="HS384",
            key=token_bytes(48),
        )

    elif variant == "unsigned":
        token = jwt.encode(
            payload,
            key="",
            algorithm="none",
        )

    else:
        if variant == "expired":
            payload["iat"] = now - 120
            payload["exp"] = now - 60

        elif variant == "future_iat":
            payload["iat"] = now + 60
            payload["exp"] = now + 120

        elif variant == "wrong_issuer":
            payload["iss"] = "untrusted-issuer"

        elif variant == "wrong_audience":
            payload["aud"] = "untrusted-audience"

        elif variant == "wrong_type":
            payload["type"] = "refresh"

        elif variant == "missing_subject":
            payload.pop("sub")

        elif variant == "invalid_subject":
            payload["sub"] = "invalid-user-id"

        elif variant == "missing_token_id":
            payload.pop("jti")

        elif variant == "invalid_token_id":
            payload["jti"] = "invalid-token-id"

        elif variant == "excessive_lifetime":
            payload["iat"] = now
            payload["exp"] = now + settings.access_token_expire_minutes * 60 + 1

        token = sign_test_token(payload)

    response = await rbac_client.get(
        security_subject.url,
        headers={"Authorization": f"Bearer {token}"},
    )

    assert_unauthorized(response)


async def test_valid_token_for_nonexistent_user_is_rejected(
    rbac_client,
    rbac_context,
    security_subject,
):
    token = rbac_context.jwt.create_access_token(uuid4())

    response = await rbac_client.get(
        security_subject.url,
        headers={"Authorization": f"Bearer {token}"},
    )

    assert_unauthorized(response)


@pytest.mark.parametrize(
    "identifier",
    [
        "not-a-uuid",
        "12345",
        "null",
        "undefined",
        "admin",
        "a" * 100,
    ],
)
async def test_malformed_organization_identifier_is_sanitized(
    rbac_client,
    rbac_context,
    security_subject,
    identifier,
):
    response = await rbac_client.get(
        f"{ORGANIZATION_URL}/{identifier}",
        headers=rbac_context.headers(security_subject.viewer),
    )

    assert_security_error(
        response,
        status_code=422,
        expected_body=EXPECTED_VALIDATION_ERROR,
    )

    assert identifier not in response.text


@pytest.mark.parametrize(
    "failure",
    [
        "missing_membership",
        "wrong_user",
        "wrong_organization",
        "unknown_role",
        "uppercase_role",
        "null_role",
    ],
)
async def test_inconsistent_membership_fails_closed(
    rbac_client,
    rbac_context,
    security_subject,
    monkeypatch,
    failure,
):
    membership = SimpleNamespace(
        id=uuid4(),
        user_id=security_subject.viewer.user.id,
        organization_id=security_subject.organization.id,
        role=Role.VIEWER.value,
    )

    if failure == "missing_membership":
        membership = None

    elif failure == "wrong_user":
        membership.user_id = security_subject.administrator.user.id

    elif failure == "wrong_organization":
        membership.organization_id = security_subject.unrelated.id

    elif failure == "unknown_role":
        membership.role = "superadmin"

    elif failure == "uppercase_role":
        membership.role = "ADMIN"

    elif failure == "null_role":
        membership.role = None

    lookup = AsyncMock(return_value=membership)

    monkeypatch.setattr(
        UserRepository,
        "get_membership",
        lookup,
    )

    response = await rbac_client.get(
        security_subject.url,
        headers=rbac_context.headers(security_subject.viewer),
    )

    assert_forbidden(response)

    lookup.assert_awaited_once_with(
        user_id=security_subject.viewer.user.id,
        organization_id=security_subject.organization.id,
    )


@pytest.mark.parametrize(
    "method_name",
    [
        "get_active_by_id",
        "get_membership",
    ],
)
async def test_repository_failure_returns_sanitized_error(
    rbac_client,
    rbac_context,
    security_subject,
    monkeypatch,
    method_name,
):
    sentinel = "synthetic-private-database-error-19"

    monkeypatch.setattr(
        UserRepository,
        method_name,
        AsyncMock(
            side_effect=RuntimeError(sentinel),
        ),
    )

    response = await rbac_client.get(
        security_subject.url,
        headers=rbac_context.headers(security_subject.viewer),
    )

    assert_security_error(
        response,
        status_code=500,
        expected_body=EXPECTED_INTERNAL_ERROR,
    )

    assert sentinel not in response.text
    assert security_subject.token not in response.text
    assert security_subject.viewer.user.email not in response.text


async def test_forbidden_response_does_not_disclose_tenant_existence(
    rbac_client,
    rbac_context,
    security_subject,
):
    headers = rbac_context.headers(security_subject.viewer)

    existing = await rbac_client.get(
        f"{ORGANIZATION_URL}/{security_subject.unrelated.id}",
        headers=headers,
    )

    nonexistent = await rbac_client.get(
        f"{ORGANIZATION_URL}/{uuid4()}",
        headers=headers,
    )

    assert_forbidden(existing)
    assert_forbidden(nonexistent)

    assert existing.content == nonexistent.content

    assert str(security_subject.unrelated.id) not in existing.text
    assert security_subject.unrelated.name not in existing.text
    assert security_subject.unrelated.slug not in existing.text


async def test_invalid_authentication_does_not_reach_repository(
    rbac_client,
    security_subject,
    monkeypatch,
):
    user_lookup = AsyncMock()
    membership_lookup = AsyncMock()

    monkeypatch.setattr(
        UserRepository,
        "get_active_by_id",
        user_lookup,
    )

    monkeypatch.setattr(
        UserRepository,
        "get_membership",
        membership_lookup,
    )

    response = await rbac_client.get(
        security_subject.url,
        headers={"Authorization": "Bearer invalid-token"},
    )

    assert_unauthorized(response)

    user_lookup.assert_not_awaited()
    membership_lookup.assert_not_awaited()


async def test_success_response_contains_only_public_fields(
    rbac_client,
    rbac_context,
    security_subject,
):
    response = await rbac_client.get(
        security_subject.url,
        headers=rbac_context.headers(security_subject.viewer),
    )

    assert response.status_code == 200

    assert set(response.json()) == {
        "id",
        "name",
        "slug",
        "created_at",
        "updated_at",
    }

    assert response.json() == (security_subject.organization.model_dump(mode="json"))

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"

    assert security_subject.token not in response.text
    assert security_subject.viewer.user.email not in response.text
