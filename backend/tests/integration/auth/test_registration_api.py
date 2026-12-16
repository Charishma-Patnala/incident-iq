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

REGISTER_URL = "/api/v1/auth/register"


def registration_payload(request):
    return {
        "email": str(request.email),
        "full_name": request.full_name,
        "password": request.password.get_secret_value(),
    }


async def test_registration_returns_created(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()

    response = await registration_client.post(
        REGISTER_URL,
        json=registration_payload(request),
    )

    assert response.status_code == 201

    data = response.json()

    assert data["user"]["email"] == request.email
    assert data["user"]["full_name"] == request.full_name
    assert data["user"]["is_active"] is True

    assert UUID(data["user"]["id"])

    assert data["user"]["created_at"]
    assert data["user"]["updated_at"]

    assert data["tokens"]["access_token"]
    assert data["tokens"]["refresh_token"]
    assert data["tokens"]["token_type"] == "bearer"

    assert data["tokens"]["expires_in"] == (auth14_context.jwt.access_token_expires_in)


async def test_registration_persists_user(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()

    response = await registration_client.post(
        REGISTER_URL,
        json=registration_payload(request),
    )

    assert response.status_code == 201

    user_id = UUID(response.json()["user"]["id"])

    async with auth14_context.factory() as session:
        user = await session.get(User, user_id)

        assert user is not None
        assert user.email == request.email

        stored_hash = user.password_hash

    assert stored_hash != request.password.get_secret_value()

    assert await auth14_context.passwords.verify_password_async(
        request.password.get_secret_value(),
        stored_hash,
    )


async def test_registration_returns_valid_jwt(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()

    response = await registration_client.post(
        REGISTER_URL,
        json=registration_payload(request),
    )

    assert response.status_code == 201

    data = response.json()

    claims = auth14_context.jwt.decode_access_token(data["tokens"]["access_token"])

    assert claims.user_id == UUID(data["user"]["id"])
    assert claims.token_type == "access"


async def test_registration_stores_refresh_digest(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()

    response = await registration_client.post(
        REGISTER_URL,
        json=registration_payload(request),
    )

    assert response.status_code == 201

    data = response.json()

    user_id = UUID(data["user"]["id"])
    raw_token = data["tokens"]["refresh_token"]

    async with auth14_context.factory() as session:
        token = await session.scalar(
            select(RefreshToken).where(RefreshToken.user_id == user_id)
        )

    assert token is not None
    assert token.token_hash == hash_refresh_token(raw_token)
    assert token.token_hash != raw_token
    assert token.revoked_at is None


async def test_registration_normalizes_email(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()
    payload = registration_payload(request)

    payload["email"] = f"  {request.email.upper()}  "

    response = await registration_client.post(
        REGISTER_URL,
        json=payload,
    )

    assert response.status_code == 201
    assert response.json()["user"]["email"] == request.email


async def test_registration_normalizes_full_name(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()
    payload = registration_payload(request)

    payload["full_name"] = "  Incident Engineer  "

    response = await registration_client.post(
        REGISTER_URL,
        json=payload,
    )

    assert response.status_code == 201

    assert response.json()["user"]["full_name"] == ("Incident Engineer")


async def test_duplicate_registration_returns_conflict(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()
    payload = registration_payload(request)

    first = await registration_client.post(
        REGISTER_URL,
        json=payload,
    )

    second = await registration_client.post(
        REGISTER_URL,
        json=payload,
    )

    assert first.status_code == 201
    assert second.status_code == 409

    assert second.json()["detail"]["code"] == ("REGISTRATION_CONFLICT")

    async with auth14_context.factory() as session:
        count = await session.scalar(
            select(func.count()).select_from(User).where(User.email == request.email)
        )

    assert count == 1


async def test_case_insensitive_duplicate_registration(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()
    payload = registration_payload(request)

    first = await registration_client.post(
        REGISTER_URL,
        json=payload,
    )

    payload["email"] = request.email.upper()

    second = await registration_client.post(
        REGISTER_URL,
        json=payload,
    )

    assert first.status_code == 201
    assert second.status_code == 409


async def test_registration_does_not_create_membership(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()

    response = await registration_client.post(
        REGISTER_URL,
        json=registration_payload(request),
    )

    assert response.status_code == 201

    user_id = UUID(response.json()["user"]["id"])

    async with auth14_context.factory() as session:
        count = await session.scalar(
            select(func.count())
            .select_from(OrganizationMembership)
            .where(OrganizationMembership.user_id == user_id)
        )

    assert count == 0


async def test_registration_includes_request_id(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()

    response = await registration_client.post(
        REGISTER_URL,
        json=registration_payload(request),
    )

    assert response.status_code == 201

    request_id = UUID(response.headers["x-request-id"])

    assert request_id.version == 4


async def test_registration_response_prevents_caching(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()

    response = await registration_client.post(
        REGISTER_URL,
        json=registration_payload(request),
    )

    assert response.status_code == 201
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


async def test_registration_is_documented_in_openapi(
    registration_client,
):
    response = await registration_client.get("/openapi.json")

    assert response.status_code == 200

    schema = response.json()

    operation = schema["paths"][REGISTER_URL]["post"]

    assert "Authentication" in operation["tags"]

    assert "201" in operation["responses"]
    assert "409" in operation["responses"]
    assert "422" in operation["responses"]
    assert "500" in operation["responses"]

    assert operation["requestBody"]["required"] is True


async def test_registration_rejects_get_method(
    registration_client,
):
    response = await registration_client.get(REGISTER_URL)

    assert response.status_code == 405
