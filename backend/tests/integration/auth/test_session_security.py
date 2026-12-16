"""Security tests for refresh and logout HTTP endpoints."""

import secrets
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.repositories.refresh_token import RefreshTokenRepository
from app.schemas.auth import LoginRequest
from app.security.refresh_token import hash_refresh_token
from sqlalchemy import select, update

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

REFRESH_URL = "/api/v1/auth/refresh"
LOGOUT_URL = "/api/v1/auth/logout"

INVALID_SESSION = {
    "detail": {
        "code": "INVALID_SESSION",
        "message": "Invalid authentication session",
    }
}

VALIDATION_ERROR = {
    "detail": {
        "code": "VALIDATION_ERROR",
        "message": "Request validation failed",
    }
}

INTERNAL_ERROR = {
    "detail": {
        "code": "INTERNAL_SERVER_ERROR",
        "message": "An unexpected error occurred",
    }
}

SENSITIVE_VALUE = "SENSITIVE-INTERNAL-TEST-VALUE"


@pytest.fixture
async def registered_session(auth14_context):
    request = auth14_context.registration()
    result = await auth14_context.service.register(request)

    return request, result


def raw_refresh(result):
    return result.tokens.refresh_token.get_secret_value()


async def user_tokens(context, user_id):
    async with context.factory() as session:
        return (
            await session.scalars(
                select(RefreshToken).where(RefreshToken.user_id == user_id)
            )
        ).all()


async def expire_token(context, raw_token):
    now = datetime.now(UTC)

    async with context.factory.begin() as session:
        await session.execute(
            update(RefreshToken)
            .where(RefreshToken.token_hash == hash_refresh_token(raw_token))
            .values(
                created_at=now - timedelta(days=8),
                expires_at=now - timedelta(days=1),
            )
        )


@pytest.mark.parametrize(
    "endpoint",
    [REFRESH_URL, LOGOUT_URL],
)
@pytest.mark.parametrize(
    "value",
    [
        None,
        123,
        True,
        [],
        {},
        "",
        "short",
        "A" * 513,
        "A" * 42 + "!",
        "A" * 42 + " ",
        "A" * 42 + "\n",
        "A" * 42 + "é",
    ],
)
async def test_invalid_token_inputs(
    registration_client,
    endpoint,
    value,
):
    response = await registration_client.post(
        endpoint,
        json={"refresh_token": value},
    )

    assert response.status_code == 422
    assert response.json() == VALIDATION_ERROR
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    "endpoint",
    [REFRESH_URL, LOGOUT_URL],
)
async def test_missing_token(
    registration_client,
    endpoint,
):
    response = await registration_client.post(
        endpoint,
        json={},
    )

    assert response.status_code == 422
    assert response.json() == VALIDATION_ERROR


@pytest.mark.parametrize(
    "endpoint",
    [REFRESH_URL, LOGOUT_URL],
)
@pytest.mark.parametrize(
    "field",
    ["user_id", "role", "family_id", "is_active", "expires_at"],
)
async def test_mass_assignment_rejected(
    registration_client,
    endpoint,
    field,
):
    response = await registration_client.post(
        endpoint,
        json={
            "refresh_token": secrets.token_urlsafe(32),
            field: SENSITIVE_VALUE,
        },
    )

    assert response.status_code == 422
    assert response.json() == VALIDATION_ERROR
    assert SENSITIVE_VALUE not in response.text


@pytest.mark.parametrize(
    "endpoint",
    [REFRESH_URL, LOGOUT_URL],
)
async def test_malformed_json_is_sanitized(
    registration_client,
    endpoint,
):
    response = await registration_client.post(
        endpoint,
        content='{"refresh_token":',
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 422
    assert response.json() == VALIDATION_ERROR


@pytest.mark.parametrize(
    "endpoint",
    [REFRESH_URL, LOGOUT_URL],
)
async def test_validation_does_not_echo_token(
    registration_client,
    endpoint,
):
    token = secrets.token_urlsafe(32)

    response = await registration_client.post(
        endpoint,
        json={
            "refresh_token": token,
            "unexpected": SENSITIVE_VALUE,
        },
    )

    assert response.status_code == 422
    assert token not in response.text
    assert SENSITIVE_VALUE not in response.text


async def test_unknown_refresh_returns_generic_error(
    registration_client,
):
    token = secrets.token_urlsafe(32)

    response = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": token},
    )

    assert response.status_code == 401
    assert response.json() == INVALID_SESSION
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.headers["cache-control"] == "no-store"
    assert token not in response.text


async def test_schema_valid_wrong_length_refresh(
    registration_client,
):
    response = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": "A" * 32},
    )

    assert response.status_code == 401
    assert response.json() == INVALID_SESSION


async def test_schema_valid_wrong_length_logout(
    registration_client,
):
    response = await registration_client.post(
        LOGOUT_URL,
        json={"refresh_token": "A" * 32},
    )

    assert response.status_code == 200
    assert response.json() == {"message": "Successfully logged out"}


async def test_expired_refresh_is_rejected(
    registration_client,
    registered_session,
    auth14_context,
):
    _, registered = registered_session
    token = raw_refresh(registered)

    await expire_token(auth14_context, token)

    response = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": token},
    )

    assert response.status_code == 401
    assert response.json() == INVALID_SESSION

    records = await user_tokens(
        auth14_context,
        registered.user.id,
    )

    assert len(records) == 1


async def test_expired_logout_is_generic(
    registration_client,
    registered_session,
    auth14_context,
):
    _, registered = registered_session
    token = raw_refresh(registered)

    await expire_token(auth14_context, token)

    response = await registration_client.post(
        LOGOUT_URL,
        json={"refresh_token": token},
    )

    assert response.status_code == 200
    assert response.json() == {"message": "Successfully logged out"}

    records = await user_tokens(
        auth14_context,
        registered.user.id,
    )

    assert len(records) == 1
    assert records[0].revoked_at is None


async def test_refresh_after_logout_is_rejected(
    registration_client,
    registered_session,
):
    _, registered = registered_session
    token = raw_refresh(registered)

    logged_out = await registration_client.post(
        LOGOUT_URL,
        json={"refresh_token": token},
    )

    assert logged_out.status_code == 200

    response = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": token},
    )

    assert response.status_code == 401
    assert response.json() == INVALID_SESSION


async def test_replay_revokes_entire_family(
    registration_client,
    registered_session,
    auth14_context,
):
    _, registered = registered_session
    original = raw_refresh(registered)
    current = original

    for _ in range(3):
        response = await registration_client.post(
            REFRESH_URL,
            json={"refresh_token": current},
        )

        assert response.status_code == 200

        current = response.json()["refresh_token"]

    replay = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": original},
    )

    assert replay.status_code == 401
    assert replay.json() == INVALID_SESSION

    records = await user_tokens(
        auth14_context,
        registered.user.id,
    )

    assert len(records) == 4
    assert all(record.revoked_at is not None for record in records)

    rejected = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": current},
    )

    assert rejected.status_code == 401


async def test_replay_preserves_independent_family(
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

    original = raw_refresh(registered)

    rotated = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": original},
    )

    assert rotated.status_code == 200

    replay = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": original},
    )

    assert replay.status_code == 401

    response = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": raw_refresh(independent)},
    )

    assert response.status_code == 200


async def test_logout_with_rotated_token_revokes_family(
    registration_client,
    registered_session,
):
    _, registered = registered_session
    original = raw_refresh(registered)

    rotated = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": original},
    )

    assert rotated.status_code == 200

    replacement = rotated.json()["refresh_token"]

    logged_out = await registration_client.post(
        LOGOUT_URL,
        json={"refresh_token": original},
    )

    assert logged_out.status_code == 200

    response = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": replacement},
    )

    assert response.status_code == 401


async def test_inactive_user_refresh_revokes_all_sessions(
    registration_client,
    registered_session,
    auth14_context,
):
    request, registered = registered_session

    await auth14_context.service.login(
        LoginRequest(
            email=request.email,
            password=request.password,
        )
    )

    async with auth14_context.factory.begin() as session:
        await session.execute(
            update(User).where(User.id == registered.user.id).values(is_active=False)
        )

    response = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": raw_refresh(registered)},
    )

    assert response.status_code == 401
    assert response.json() == INVALID_SESSION

    records = await user_tokens(
        auth14_context,
        registered.user.id,
    )

    assert len(records) == 2
    assert all(record.revoked_at is not None for record in records)


async def test_refresh_response_excludes_internal_fields(
    registration_client,
    registered_session,
):
    _, registered = registered_session

    response = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": raw_refresh(registered)},
    )

    assert response.status_code == 200

    assert set(response.json()) == {
        "access_token",
        "refresh_token",
        "token_type",
        "expires_in",
    }


@pytest.mark.parametrize(
    ("endpoint", "method"),
    [
        (REFRESH_URL, "refresh"),
        (LOGOUT_URL, "logout"),
    ],
)
async def test_unexpected_errors_are_sanitized(
    registration_client,
    auth14_context,
    monkeypatch,
    endpoint,
    method,
):
    token = secrets.token_urlsafe(32)

    monkeypatch.setattr(
        auth14_context.service,
        method,
        AsyncMock(side_effect=RuntimeError(SENSITIVE_VALUE)),
    )

    response = await registration_client.post(
        endpoint,
        json={"refresh_token": token},
    )

    assert response.status_code == 500
    assert response.json() == INTERNAL_ERROR
    assert response.headers["cache-control"] == "no-store"

    assert token not in response.text
    assert SENSITIVE_VALUE not in response.text


async def test_refresh_rolls_back_when_jwt_creation_fails(
    registration_client,
    registered_session,
    auth14_context,
    monkeypatch,
):
    _, registered = registered_session
    token = raw_refresh(registered)

    def fail_jwt_creation(*args, **kwargs):
        raise RuntimeError(SENSITIVE_VALUE)

    with monkeypatch.context() as patch:
        patch.setattr(
            auth14_context.jwt,
            "create_access_token",
            fail_jwt_creation,
        )

        response = await registration_client.post(
            REFRESH_URL,
            json={"refresh_token": token},
        )

    assert response.status_code == 500
    assert response.json() == INTERNAL_ERROR

    records = await user_tokens(
        auth14_context,
        registered.user.id,
    )

    assert len(records) == 1
    assert records[0].revoked_at is None
    assert records[0].replaced_by_id is None

    retry = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": token},
    )

    assert retry.status_code == 200


async def test_logout_rolls_back_when_revocation_fails(
    registration_client,
    registered_session,
    auth14_context,
    monkeypatch,
):
    _, registered = registered_session
    token = raw_refresh(registered)

    original_revoke = RefreshTokenRepository.revoke_family

    async def fail_after_revocation(self, **kwargs):
        await original_revoke(self, **kwargs)
        raise RuntimeError(SENSITIVE_VALUE)

    with monkeypatch.context() as patch:
        patch.setattr(
            RefreshTokenRepository,
            "revoke_family",
            fail_after_revocation,
        )

        response = await registration_client.post(
            LOGOUT_URL,
            json={"refresh_token": token},
        )

    assert response.status_code == 500
    assert response.json() == INTERNAL_ERROR

    records = await user_tokens(
        auth14_context,
        registered.user.id,
    )

    assert len(records) == 1
    assert records[0].revoked_at is None

    retry = await registration_client.post(
        LOGOUT_URL,
        json={"refresh_token": token},
    )

    assert retry.status_code == 200


async def test_unknown_logout_does_not_revoke_existing_session(
    registration_client,
    registered_session,
):
    _, registered = registered_session

    response = await registration_client.post(
        LOGOUT_URL,
        json={"refresh_token": secrets.token_urlsafe(32)},
    )

    assert response.status_code == 200

    refreshed = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": raw_refresh(registered)},
    )

    assert refreshed.status_code == 200
