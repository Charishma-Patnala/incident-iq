"""Database integration tests for the login API."""

from uuid import UUID

import pytest
from app.models.membership import OrganizationMembership
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.security.refresh_token import hash_refresh_token
from sqlalchemy import func, select

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

LOGIN_URL = "/api/v1/auth/login"


@pytest.fixture
async def registered_account(auth14_context):
    request = auth14_context.registration()

    result = await auth14_context.service.register(request)

    return request, result


def login_payload(request):
    return {
        "email": str(request.email),
        "password": request.password.get_secret_value(),
    }


async def test_login_returns_success(
    registration_client,
    registered_account,
):
    request, registered = registered_account

    response = await registration_client.post(
        LOGIN_URL,
        json=login_payload(request),
    )

    assert response.status_code == 200

    data = response.json()

    assert UUID(data["user"]["id"]) == registered.user.id
    assert data["user"]["email"] == request.email
    assert data["user"]["full_name"] == request.full_name
    assert data["user"]["is_active"] is True

    assert data["tokens"]["access_token"]
    assert data["tokens"]["refresh_token"]
    assert data["tokens"]["token_type"] == "bearer"


async def test_login_returns_valid_access_token(
    registration_client,
    registered_account,
    auth14_context,
):
    request, registered = registered_account

    response = await registration_client.post(
        LOGIN_URL,
        json=login_payload(request),
    )

    assert response.status_code == 200

    tokens = response.json()["tokens"]

    claims = auth14_context.jwt.decode_access_token(tokens["access_token"])

    assert claims.user_id == registered.user.id
    assert claims.token_type == "access"

    assert tokens["expires_in"] == (auth14_context.jwt.access_token_expires_in)


async def test_login_persists_refresh_digest(
    registration_client,
    registered_account,
    auth14_context,
):
    request, registered = registered_account

    response = await registration_client.post(
        LOGIN_URL,
        json=login_payload(request),
    )

    assert response.status_code == 200

    raw_token = response.json()["tokens"]["refresh_token"]

    digest = hash_refresh_token(raw_token)

    async with auth14_context.factory() as session:
        token = await session.scalar(
            select(RefreshToken).where(RefreshToken.token_hash == digest)
        )

        assert token is not None
        assert token.user_id == registered.user.id
        assert token.token_hash != raw_token
        assert token.revoked_at is None
        assert token.expires_at > token.created_at


async def test_login_normalizes_email(
    registration_client,
    registered_account,
):
    request, registered = registered_account

    payload = login_payload(request)

    payload["email"] = f"  {request.email.upper()}  "

    response = await registration_client.post(
        LOGIN_URL,
        json=payload,
    )

    assert response.status_code == 200

    assert UUID(response.json()["user"]["id"]) == (registered.user.id)


async def test_login_does_not_create_duplicate_user(
    registration_client,
    registered_account,
    auth14_context,
):
    request, _ = registered_account

    for _ in range(2):
        response = await registration_client.post(
            LOGIN_URL,
            json=login_payload(request),
        )

        assert response.status_code == 200

    async with auth14_context.factory() as session:
        count = await session.scalar(
            select(func.count()).select_from(User).where(User.email == request.email)
        )

    assert count == 1


async def test_logins_create_independent_sessions(
    registration_client,
    registered_account,
    auth14_context,
):
    request, registered = registered_account

    first = await registration_client.post(
        LOGIN_URL,
        json=login_payload(request),
    )

    second = await registration_client.post(
        LOGIN_URL,
        json=login_payload(request),
    )

    assert first.status_code == 200
    assert second.status_code == 200

    first_tokens = first.json()["tokens"]
    second_tokens = second.json()["tokens"]

    assert first_tokens["access_token"] != (second_tokens["access_token"])

    assert first_tokens["refresh_token"] != (second_tokens["refresh_token"])

    async with auth14_context.factory() as session:
        tokens = (
            await session.scalars(
                select(RefreshToken).where(RefreshToken.user_id == registered.user.id)
            )
        ).all()

        assert len(tokens) == 3

        assert len({token.family_id for token in tokens}) == 3

        assert all(token.revoked_at is None for token in tokens)


async def test_login_does_not_assign_memberships(
    registration_client,
    registered_account,
    auth14_context,
):
    request, registered = registered_account

    response = await registration_client.post(
        LOGIN_URL,
        json=login_payload(request),
    )

    assert response.status_code == 200

    async with auth14_context.factory() as session:
        count = await session.scalar(
            select(func.count())
            .select_from(OrganizationMembership)
            .where(OrganizationMembership.user_id == registered.user.id)
        )

    assert count == 0


async def test_login_includes_request_id(
    registration_client,
    registered_account,
):
    request, _ = registered_account

    response = await registration_client.post(
        LOGIN_URL,
        json=login_payload(request),
    )

    assert response.status_code == 200

    request_id = UUID(response.headers["x-request-id"])

    assert request_id.version == 4


async def test_login_response_prevents_caching(
    registration_client,
    registered_account,
):
    request, _ = registered_account

    response = await registration_client.post(
        LOGIN_URL,
        json=login_payload(request),
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


async def test_login_is_documented_in_openapi(
    registration_client,
):
    response = await registration_client.get("/openapi.json")

    assert response.status_code == 200

    operation = response.json()["paths"][LOGIN_URL]["post"]

    assert "Authentication" in operation["tags"]
    assert operation["requestBody"]["required"] is True

    for status_code in ("200", "401", "422", "500"):
        assert status_code in operation["responses"]

    assert "WWW-Authenticate" in (operation["responses"]["401"]["headers"])


async def test_login_rejects_get_method(
    registration_client,
):
    response = await registration_client.get(LOGIN_URL)

    assert response.status_code == 405
