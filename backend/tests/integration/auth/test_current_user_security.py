"""Security integration tests for the current-user profile API."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import jwt
import pytest
from app.api.dependencies.current_user import get_current_user_db
from app.core.config import settings
from app.main import app
from app.models.user import User
from sqlalchemy import delete, update

PROFILE_URL = "/api/v1/auth/me"

EXPECTED_AUTHENTICATION_ERROR = {
    "detail": {
        "code": "INVALID_ACCESS_TOKEN",
        "message": "Invalid or missing access token",
    }
}


def bearer_headers(token: str) -> dict[str, str]:
    """Build an Authorization header for a test credential."""
    return {"Authorization": f"Bearer {token}"}


def assert_unauthorized(response) -> None:
    """Verify the standardized authentication failure contract."""
    assert response.status_code == 401
    assert response.json() == EXPECTED_AUTHENTICATION_ERROR
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


def build_claims(user_id) -> dict:
    """Create valid JWT claims for security test manipulation."""
    now = datetime.now(UTC)

    return {
        "sub": str(user_id),
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": int(now.timestamp()),
        "exp": int(
            (now + timedelta(minutes=settings.access_token_expire_minutes)).timestamp()
        ),
        "jti": str(uuid4()),
        "type": "access",
    }


def sign_claims(claims: dict, *, key: bytes | None = None) -> str:
    """Sign test claims using the isolated test signing key."""
    if key is None:
        key = bytes.fromhex(settings.jwt_secret_key.get_secret_value())

    return jwt.encode(
        claims,
        key,
        algorithm="HS256",
        headers={"typ": "JWT"},
    )


@pytest.mark.asyncio
async def test_missing_authorization_header(profile_client):
    response = await profile_client.get(PROFILE_URL)

    assert_unauthorized(response)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "authorization",
    [
        "",
        "Bearer",
        "Bearer ",
        "Basic example",
        "Digest example",
        "Token example",
        "invalid.jwt.token",
        "Bearer invalid",
        "Bearer invalid.jwt.token",
        "Bearer a.b",
        "Bearer a.b.c.d",
        "Bearer ..",
        "Bearer a..c",
        "Bearer a.b.",
        "Bearer .b.c",
        "Bearer token with spaces",
        "Bearer " + "a" * 4097,
    ],
)
async def test_invalid_authorization_header(
    profile_client,
    authorization,
):
    response = await profile_client.get(
        PROFILE_URL,
        headers={"Authorization": authorization},
    )

    assert_unauthorized(response)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "second_header",
    [
        "Bearer another-token",
        "Basic example",
        "",
    ],
)
async def test_duplicate_authorization_headers(
    profile_client,
    auth14_context,
    second_header,
):
    account = await auth14_context.service.register(auth14_context.registration())

    token = account.tokens.access_token.get_secret_value()

    response = await profile_client.get(
        PROFILE_URL,
        headers=[
            ("Authorization", f"Bearer {token}"),
            ("Authorization", second_header),
        ],
    )

    assert_unauthorized(response)


@pytest.mark.asyncio
async def test_duplicate_identical_authorization_headers(
    profile_client,
    auth14_context,
):
    account = await auth14_context.service.register(auth14_context.registration())

    token = account.tokens.access_token.get_secret_value()

    response = await profile_client.get(
        PROFILE_URL,
        headers=[
            ("Authorization", f"Bearer {token}"),
            ("Authorization", f"Bearer {token}"),
        ],
    )

    assert_unauthorized(response)


@pytest.mark.asyncio
async def test_refresh_token_cannot_authenticate_profile(
    profile_client,
    auth14_context,
):
    account = await auth14_context.service.register(auth14_context.registration())

    refresh_token = account.tokens.refresh_token.get_secret_value()

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers(refresh_token),
    )

    assert_unauthorized(response)


@pytest.mark.asyncio
async def test_invalid_signature_is_rejected(
    profile_client,
    auth14_context,
):
    account = await auth14_context.service.register(auth14_context.registration())

    token = sign_claims(
        build_claims(account.user.id),
        key=b"incorrect-test-signing-key-1234567890",
    )

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers(token),
    )

    assert_unauthorized(response)


@pytest.mark.asyncio
async def test_expired_access_token_is_rejected(
    profile_client,
    auth14_context,
):
    account = await auth14_context.service.register(auth14_context.registration())

    claims = build_claims(account.user.id)
    now = datetime.now(UTC)

    claims["iat"] = int((now - timedelta(minutes=10)).timestamp())
    claims["exp"] = int((now - timedelta(minutes=1)).timestamp())

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers(sign_claims(claims)),
    )

    assert_unauthorized(response)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("claim", "value"),
    [
        ("iss", "untrusted-issuer"),
        ("aud", "untrusted-audience"),
        ("type", "refresh"),
        ("type", "unknown"),
        ("sub", "not-a-uuid"),
        ("sub", ""),
        ("jti", "invalid-token-id"),
        ("iat", "invalid-timestamp"),
        ("exp", "invalid-timestamp"),
    ],
)
async def test_invalid_jwt_claims_are_rejected(
    profile_client,
    auth14_context,
    claim,
    value,
):
    account = await auth14_context.service.register(auth14_context.registration())

    claims = build_claims(account.user.id)
    claims[claim] = value

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers(sign_claims(claims)),
    )

    assert_unauthorized(response)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "missing_claim",
    [
        "sub",
        "iss",
        "aud",
        "iat",
        "exp",
        "jti",
        "type",
    ],
)
async def test_missing_required_claim_is_rejected(
    profile_client,
    auth14_context,
    missing_claim,
):
    account = await auth14_context.service.register(auth14_context.registration())

    claims = build_claims(account.user.id)
    claims.pop(missing_claim)

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers(sign_claims(claims)),
    )

    assert_unauthorized(response)


@pytest.mark.asyncio
async def test_future_issued_token_is_rejected(
    profile_client,
    auth14_context,
):
    account = await auth14_context.service.register(auth14_context.registration())

    claims = build_claims(account.user.id)
    now = datetime.now(UTC)

    claims["iat"] = int((now + timedelta(minutes=5)).timestamp())
    claims["exp"] = int((now + timedelta(minutes=10)).timestamp())

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers(sign_claims(claims)),
    )

    assert_unauthorized(response)


@pytest.mark.asyncio
async def test_nonexistent_user_is_rejected(
    profile_client,
    auth14_context,
):
    token = auth14_context.jwt.create_access_token(uuid4())

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers(token),
    )

    assert_unauthorized(response)


@pytest.mark.asyncio
async def test_deleted_user_is_rejected(
    profile_client,
    auth14_context,
):
    account = await auth14_context.service.register(auth14_context.registration())

    token = account.tokens.access_token.get_secret_value()

    async with auth14_context.factory.begin() as session:
        await session.execute(delete(User).where(User.id == account.user.id))

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers(token),
    )

    assert_unauthorized(response)


@pytest.mark.asyncio
async def test_inactive_user_is_rejected(
    profile_client,
    auth14_context,
):
    account = await auth14_context.service.register(auth14_context.registration())

    token = account.tokens.access_token.get_secret_value()

    async with auth14_context.factory.begin() as session:
        await session.execute(
            update(User).where(User.id == account.user.id).values(is_active=False)
        )

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers(token),
    )

    assert_unauthorized(response)


@pytest.mark.asyncio
async def test_reactivated_user_can_use_unexpired_token(
    profile_client,
    auth14_context,
):
    account = await auth14_context.service.register(auth14_context.registration())

    token = account.tokens.access_token.get_secret_value()

    async with auth14_context.factory.begin() as session:
        await session.execute(
            update(User).where(User.id == account.user.id).values(is_active=False)
        )

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers(token),
    )

    assert_unauthorized(response)

    async with auth14_context.factory.begin() as session:
        await session.execute(
            update(User).where(User.id == account.user.id).values(is_active=True)
        )

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers(token),
    )

    assert response.status_code == 200
    assert response.json()["id"] == str(account.user.id)


@pytest.mark.asyncio
async def test_invalid_token_does_not_open_database_session(
    profile_client,
    monkeypatch,
):
    database_calls = 0

    async def forbidden_database():
        nonlocal database_calls

        database_calls += 1
        raise RuntimeError("Database must not be accessed")

    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user_db,
        forbidden_database,
    )

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers("invalid.jwt.token"),
    )

    assert_unauthorized(response)
    assert database_calls == 0


@pytest.mark.asyncio
async def test_database_failure_returns_sanitized_error(
    profile_client,
    auth14_context,
    monkeypatch,
):
    account = await auth14_context.service.register(auth14_context.registration())

    token = account.tokens.access_token.get_secret_value()
    private_message = "private-database-error-test-marker"

    async def failing_database():
        raise RuntimeError(private_message)

    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user_db,
        failing_database,
    )

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers(token),
    )

    assert response.status_code == 500
    assert response.json() == {
        "detail": {
            "code": "INTERNAL_SERVER_ERROR",
            "message": "An unexpected error occurred",
        }
    }

    assert private_message not in response.text
    assert token not in response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


@pytest.mark.asyncio
async def test_invalid_credential_is_not_disclosed(
    profile_client,
):
    credential = "private-test-credential-marker"

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers(credential),
    )

    assert_unauthorized(response)
    assert credential not in response.text


@pytest.mark.asyncio
async def test_profile_does_not_disclose_credentials(
    profile_client,
    auth14_context,
):
    registration = auth14_context.registration()

    account = await auth14_context.service.register(registration)

    access_token = account.tokens.access_token.get_secret_value()
    refresh_token = account.tokens.refresh_token.get_secret_value()
    password = registration.password.get_secret_value()

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers(access_token),
    )

    assert response.status_code == 200

    assert set(response.json()) == {
        "id",
        "email",
        "full_name",
        "is_active",
        "created_at",
        "updated_at",
    }

    for secret in (access_token, refresh_token, password):
        assert secret not in response.text


@pytest.mark.asyncio
async def test_logout_does_not_immediately_revoke_access_jwt(
    profile_client,
    auth14_context,
):
    account = await auth14_context.service.register(auth14_context.registration())

    access_token = account.tokens.access_token.get_secret_value()
    refresh_token = account.tokens.refresh_token.get_secret_value()

    logout_response = await profile_client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": refresh_token},
    )

    assert logout_response.status_code == 200

    response = await profile_client.get(
        PROFILE_URL,
        headers=bearer_headers(access_token),
    )

    assert response.status_code == 200
    assert response.json()["id"] == str(account.user.id)
