"""Integration tests for the authenticated current-user API."""

from datetime import datetime
from uuid import UUID

import pytest
import pytest_asyncio
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.schemas.auth import AuthResponse, LoginRequest
from httpx import AsyncClient
from sqlalchemy import func, select

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

PROFILE_URL = "/api/v1/auth/me"
AUTH_URL = "/api/v1/auth"

EXPECTED_PROFILE_FIELDS = {
    "id",
    "email",
    "full_name",
    "is_active",
    "created_at",
    "updated_at",
}


def authorization_headers(
    result: AuthResponse,
) -> dict[str, str]:
    """Build a Bearer authentication header."""

    token = result.tokens.access_token.get_secret_value()

    return {
        "Authorization": f"Bearer {token}",
    }


@pytest_asyncio.fixture
async def registered_profile(auth14_context):
    """Create a committed user in the test database."""

    request = auth14_context.registration()

    result = await auth14_context.service.register(request)

    return request, result


async def test_authenticated_profile_returns_200(
    profile_client: AsyncClient,
    registered_profile,
) -> None:
    _, result = registered_profile

    response = await profile_client.get(
        PROFILE_URL,
        headers=authorization_headers(result),
    )

    assert response.status_code == 200


async def test_profile_matches_registered_user(
    profile_client: AsyncClient,
    registered_profile,
) -> None:
    _, result = registered_profile

    response = await profile_client.get(
        PROFILE_URL,
        headers=authorization_headers(result),
    )

    assert response.status_code == 200
    assert response.json() == result.user.model_dump(mode="json")


async def test_profile_contains_only_public_fields(
    profile_client: AsyncClient,
    registered_profile,
) -> None:
    _, result = registered_profile

    response = await profile_client.get(
        PROFILE_URL,
        headers=authorization_headers(result),
    )

    assert response.status_code == 200

    payload = response.json()

    assert set(payload) == EXPECTED_PROFILE_FIELDS

    assert "password_hash" not in payload
    assert "access_token" not in payload
    assert "refresh_token" not in payload
    assert "memberships" not in payload
    assert "roles" not in payload


async def test_profile_returns_valid_uuid(
    profile_client: AsyncClient,
    registered_profile,
) -> None:
    _, result = registered_profile

    response = await profile_client.get(
        PROFILE_URL,
        headers=authorization_headers(result),
    )

    assert response.status_code == 200

    assert UUID(response.json()["id"]) == result.user.id


async def test_profile_returns_timezone_aware_timestamps(
    profile_client: AsyncClient,
    registered_profile,
) -> None:
    _, result = registered_profile

    response = await profile_client.get(
        PROFILE_URL,
        headers=authorization_headers(result),
    )

    assert response.status_code == 200

    payload = response.json()

    created_at = datetime.fromisoformat(payload["created_at"])
    updated_at = datetime.fromisoformat(payload["updated_at"])

    assert created_at.utcoffset() is not None
    assert updated_at.utcoffset() is not None
    assert updated_at >= created_at


async def test_profile_response_prevents_caching(
    profile_client: AsyncClient,
    registered_profile,
) -> None:
    _, result = registered_profile

    response = await profile_client.get(
        PROFILE_URL,
        headers=authorization_headers(result),
    )

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


async def test_profile_response_contains_request_id(
    profile_client: AsyncClient,
    registered_profile,
) -> None:
    _, result = registered_profile

    response = await profile_client.get(
        PROFILE_URL,
        headers=authorization_headers(result),
    )

    assert response.status_code == 200
    assert response.headers.get("x-request-id")


async def test_login_access_token_retrieves_profile(
    profile_client: AsyncClient,
    registered_profile,
    auth14_context,
) -> None:
    request, registered = registered_profile

    logged_in = await auth14_context.service.login(
        LoginRequest(
            email=request.email,
            password=request.password,
        )
    )

    response = await profile_client.get(
        PROFILE_URL,
        headers=authorization_headers(logged_in),
    )

    assert response.status_code == 200
    assert response.json()["id"] == str(registered.user.id)


async def test_refreshed_access_token_retrieves_profile(
    profile_client: AsyncClient,
    registered_profile,
) -> None:
    _, result = registered_profile

    refresh_response = await profile_client.post(
        f"{AUTH_URL}/refresh",
        json={
            "refresh_token": (result.tokens.refresh_token.get_secret_value()),
        },
    )

    assert refresh_response.status_code == 200

    new_access_token = refresh_response.json()["access_token"]

    response = await profile_client.get(
        PROFILE_URL,
        headers={
            "Authorization": f"Bearer {new_access_token}",
        },
    )

    assert response.status_code == 200
    assert response.json()["id"] == str(result.user.id)


async def test_profile_returns_latest_database_values(
    profile_client: AsyncClient,
    registered_profile,
    auth14_context,
) -> None:
    _, result = registered_profile

    new_name = "Updated Profile Integration User"

    async with auth14_context.factory() as session:
        async with session.begin():
            user = await session.get(User, result.user.id)

            assert user is not None

            user.full_name = new_name

    response = await profile_client.get(
        PROFILE_URL,
        headers=authorization_headers(result),
    )

    assert response.status_code == 200
    assert response.json()["id"] == str(result.user.id)
    assert response.json()["full_name"] == new_name


async def test_profile_lookup_does_not_modify_user(
    profile_client: AsyncClient,
    registered_profile,
    auth14_context,
) -> None:
    _, result = registered_profile

    async def read_user_state():
        async with auth14_context.factory() as session:
            user = await session.get(User, result.user.id)

            assert user is not None

            return (
                user.email,
                user.full_name,
                user.password_hash,
                user.is_active,
                user.created_at,
                user.updated_at,
            )

    before = await read_user_state()

    response = await profile_client.get(
        PROFILE_URL,
        headers=authorization_headers(result),
    )

    after = await read_user_state()

    assert response.status_code == 200
    assert before == after


async def test_profile_lookup_does_not_create_refresh_tokens(
    profile_client: AsyncClient,
    registered_profile,
    auth14_context,
) -> None:
    _, result = registered_profile

    async def count_refresh_tokens() -> int:
        async with auth14_context.factory() as session:
            statement = (
                select(func.count())
                .select_from(RefreshToken)
                .where(RefreshToken.user_id == result.user.id)
            )

            return (await session.scalar(statement)) or 0

    before = await count_refresh_tokens()

    for _ in range(3):
        response = await profile_client.get(
            PROFILE_URL,
            headers=authorization_headers(result),
        )

        assert response.status_code == 200

    after = await count_refresh_tokens()

    assert before == 1
    assert after == before


async def test_profile_identity_cannot_be_changed_by_query_parameters(
    profile_client: AsyncClient,
    registered_profile,
    auth14_context,
) -> None:
    _, first_user = registered_profile

    second_request = auth14_context.registration()

    second_user = await auth14_context.service.register(
        second_request,
    )

    response = await profile_client.get(
        PROFILE_URL,
        headers=authorization_headers(first_user),
        params={
            "user_id": str(second_user.user.id),
            "email": second_user.user.email,
        },
    )

    assert response.status_code == 200
    assert response.json()["id"] == str(first_user.user.id)
    assert response.json()["id"] != str(second_user.user.id)


async def test_profile_openapi_security_contract(
    profile_client: AsyncClient,
) -> None:
    response = await profile_client.get("/openapi.json")

    assert response.status_code == 200

    schema = response.json()

    security = schema["components"]["securitySchemes"]["AccessToken"]

    assert security["type"] == "http"
    assert security["scheme"] == "bearer"
    assert security["bearerFormat"] == "JWT"

    operation = schema["paths"][PROFILE_URL]["get"]

    assert operation["security"] == [{"AccessToken": []}]
    assert "requestBody" not in operation

    assert {"200", "401", "500"} <= set(operation["responses"])

    challenge = operation["responses"]["401"]["headers"]

    assert "WWW-Authenticate" in challenge


@pytest.mark.parametrize(
    "method",
    ["POST", "PUT", "PATCH", "DELETE"],
)
async def test_profile_rejects_unsupported_methods(
    method: str,
    profile_client: AsyncClient,
    registered_profile,
) -> None:
    _, result = registered_profile

    response = await profile_client.request(
        method,
        PROFILE_URL,
        headers=authorization_headers(result),
    )

    assert response.status_code == 405
