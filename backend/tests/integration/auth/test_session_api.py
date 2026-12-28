"""PostgreSQL integration tests for refresh and logout APIs."""

import secrets
from uuid import UUID

import pytest
from app.models.refresh_token import RefreshToken
from app.schemas.auth import LoginRequest
from app.security.refresh_token import hash_refresh_token
from sqlalchemy import select

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

REFRESH_URL = "/api/v1/auth/refresh"
LOGOUT_URL = "/api/v1/auth/logout"


@pytest.fixture
async def registered_session(auth14_context):
    request = auth14_context.registration()
    result = await auth14_context.service.register(request)

    return request, result


def raw_refresh(result):
    return result.tokens.refresh_token.get_secret_value()


async def get_token_record(context, raw_token):
    digest = hash_refresh_token(raw_token)

    async with context.factory() as session:
        return await session.scalar(
            select(RefreshToken).where(RefreshToken.token_hash == digest)
        )


async def test_refresh_returns_token_pair(
    registration_client,
    registered_session,
):
    _, registered = registered_session

    response = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": raw_refresh(registered)},
    )

    assert response.status_code == 200

    data = response.json()

    assert set(data) == {
        "access_token",
        "refresh_token",
        "token_type",
        "expires_in",
    }

    assert data["access_token"]
    assert data["refresh_token"]
    assert data["token_type"] == "bearer"


async def test_refresh_returns_valid_access_token(
    registration_client,
    registered_session,
    auth14_context,
):
    _, registered = registered_session

    response = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": raw_refresh(registered)},
    )

    assert response.status_code == 200

    data = response.json()

    claims = auth14_context.jwt.decode_access_token(data["access_token"])

    assert claims.user_id == registered.user.id
    assert claims.token_type == "access"
    assert data["expires_in"] == (auth14_context.jwt.access_token_expires_in)


async def test_refresh_issues_new_credentials(
    registration_client,
    registered_session,
):
    _, registered = registered_session

    response = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": raw_refresh(registered)},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["refresh_token"] != raw_refresh(registered)

    assert data["access_token"] != (registered.tokens.access_token.get_secret_value())


async def test_refresh_persists_rotation(
    registration_client,
    registered_session,
    auth14_context,
):
    _, registered = registered_session
    original_raw = raw_refresh(registered)

    response = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": original_raw},
    )

    assert response.status_code == 200

    replacement_raw = response.json()["refresh_token"]

    original = await get_token_record(
        auth14_context,
        original_raw,
    )

    replacement = await get_token_record(
        auth14_context,
        replacement_raw,
    )

    assert original is not None
    assert replacement is not None

    assert original.revoked_at is not None
    assert original.replaced_by_id == replacement.id

    assert replacement.revoked_at is None
    assert replacement.user_id == registered.user.id
    assert replacement.family_id == original.family_id

    assert replacement.token_hash != replacement_raw


async def test_refresh_preserves_absolute_expiration(
    registration_client,
    registered_session,
    auth14_context,
):
    _, registered = registered_session

    original_raw = raw_refresh(registered)

    original = await get_token_record(
        auth14_context,
        original_raw,
    )

    assert original is not None

    current = original_raw

    for _ in range(3):
        response = await registration_client.post(
            REFRESH_URL,
            json={"refresh_token": current},
        )

        assert response.status_code == 200

        current = response.json()["refresh_token"]

        replacement = await get_token_record(
            auth14_context,
            current,
        )

        assert replacement is not None
        assert replacement.expires_at == original.expires_at
        assert replacement.family_id == original.family_id


async def test_refresh_success_headers(
    registration_client,
    registered_session,
):
    _, registered = registered_session

    response = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": raw_refresh(registered)},
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"

    request_id = UUID(response.headers["x-request-id"])
    assert request_id.version == 4


async def test_logout_returns_confirmation(
    registration_client,
    registered_session,
):
    _, registered = registered_session

    response = await registration_client.post(
        LOGOUT_URL,
        json={"refresh_token": raw_refresh(registered)},
    )

    assert response.status_code == 200

    assert response.json() == {"message": "Successfully logged out"}


async def test_logout_persists_revocation(
    registration_client,
    registered_session,
    auth14_context,
):
    _, registered = registered_session
    raw_token = raw_refresh(registered)

    response = await registration_client.post(
        LOGOUT_URL,
        json={"refresh_token": raw_token},
    )

    assert response.status_code == 200

    token = await get_token_record(
        auth14_context,
        raw_token,
    )

    assert token is not None
    assert token.revoked_at is not None


async def test_logout_is_idempotent(
    registration_client,
    registered_session,
    auth14_context,
):
    _, registered = registered_session
    raw_token = raw_refresh(registered)

    first = await registration_client.post(
        LOGOUT_URL,
        json={"refresh_token": raw_token},
    )

    original = await get_token_record(
        auth14_context,
        raw_token,
    )

    second = await registration_client.post(
        LOGOUT_URL,
        json={"refresh_token": raw_token},
    )

    current = await get_token_record(
        auth14_context,
        raw_token,
    )

    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()

    assert original is not None
    assert current is not None
    assert original.revoked_at is not None
    assert original.revoked_at == current.revoked_at


async def test_logout_preserves_independent_session(
    registration_client,
    registered_session,
    auth14_context,
):
    request, registered = registered_session

    independent = await auth14_context.service.login(
        LoginRequest(
            email=request.email,
            password=request.password,
        )
    )

    response = await registration_client.post(
        LOGOUT_URL,
        json={"refresh_token": raw_refresh(registered)},
    )

    assert response.status_code == 200

    refreshed = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": raw_refresh(independent)},
    )

    assert refreshed.status_code == 200


async def test_logout_success_headers(
    registration_client,
):
    response = await registration_client.post(
        LOGOUT_URL,
        json={"refresh_token": secrets.token_urlsafe(32)},
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"

    request_id = UUID(response.headers["x-request-id"])
    assert request_id.version == 4


async def test_session_openapi_contract(registration_client):
    response = await registration_client.get("/openapi.json")

    assert response.status_code == 200

    paths = response.json()["paths"]

    refresh_responses = paths[REFRESH_URL]["post"]["responses"]
    logout_responses = paths[LOGOUT_URL]["post"]["responses"]

    assert {"200", "401", "422", "500"} <= set(refresh_responses)

    assert {"200", "422", "500"} <= set(logout_responses)

    assert "WWW-Authenticate" in (refresh_responses["401"]["headers"])


@pytest.mark.parametrize("endpoint", [REFRESH_URL, LOGOUT_URL])
async def test_session_endpoints_reject_get(
    registration_client,
    endpoint,
):
    response = await registration_client.get(endpoint)

    assert response.status_code == 405
