"""Security tests for the login API."""

from unittest.mock import AsyncMock

import pytest
from app.models.refresh_token import RefreshToken
from app.repositories.user import UserRepository
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from sqlalchemy import func, select

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

LOGIN_URL = "/api/v1/auth/login"

SENSITIVE_VALUE = "private-login-test-secret-123"

INVALID_CREDENTIALS_BODY = {
    "detail": {
        "code": "INVALID_CREDENTIALS",
        "message": "Invalid email or password",
    }
}

VALIDATION_ERROR_BODY = {
    "detail": {
        "code": "VALIDATION_ERROR",
        "message": "Request validation failed",
    }
}


def make_payload(request):
    return {
        "email": str(request.email),
        "password": request.password.get_secret_value(),
    }


async def session_count(context, user_id):
    async with context.factory() as session:
        return await session.scalar(
            select(func.count())
            .select_from(RefreshToken)
            .where(RefreshToken.user_id == user_id)
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("email", ""),
        ("email", "invalid-email"),
        ("email", None),
        ("email", 123),
        ("password", ""),
        ("password", None),
        ("password", 123),
        ("password", "a" * 129),
    ],
)
async def test_invalid_login_fields(
    registration_client,
    auth14_context,
    field,
    value,
):
    request = auth14_context.registration()

    payload = make_payload(request)
    payload[field] = value

    response = await registration_client.post(
        LOGIN_URL,
        json=payload,
    )

    assert response.status_code == 422
    assert response.json() == VALIDATION_ERROR_BODY
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    "field",
    ["email", "password"],
)
async def test_missing_login_fields(
    registration_client,
    auth14_context,
    field,
):
    payload = make_payload(auth14_context.registration())

    del payload[field]

    response = await registration_client.post(
        LOGIN_URL,
        json=payload,
    )

    assert response.status_code == 422
    assert response.json() == VALIDATION_ERROR_BODY


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("role", "admin"),
        ("is_active", True),
        ("is_superuser", True),
        ("organization_id", "unauthorized-organization"),
        ("password_hash", "attacker-controlled-hash"),
        ("permissions", ["members:manage"]),
        ("full_name", "Unauthorized Update"),
    ],
)
async def test_login_rejects_mass_assignment(
    registration_client,
    auth14_context,
    field,
    value,
):
    request = auth14_context.registration()

    registered = await auth14_context.service.register(request)

    payload = make_payload(request)
    payload[field] = value

    response = await registration_client.post(
        LOGIN_URL,
        json=payload,
    )

    assert response.status_code == 422

    assert (
        await session_count(
            auth14_context,
            registered.user.id,
        )
        == 1
    )


async def test_wrong_password_creates_no_session(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()

    registered = await auth14_context.service.register(request)

    payload = make_payload(request)
    payload["password"] = SENSITIVE_VALUE

    response = await registration_client.post(
        LOGIN_URL,
        json=payload,
    )

    assert response.status_code == 401
    assert response.json() == INVALID_CREDENTIALS_BODY

    assert SENSITIVE_VALUE not in response.text

    assert (
        await session_count(
            auth14_context,
            registered.user.id,
        )
        == 1
    )


async def test_unknown_account_returns_generic_error(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()

    response = await registration_client.post(
        LOGIN_URL,
        json=make_payload(request),
    )

    assert response.status_code == 401
    assert response.json() == INVALID_CREDENTIALS_BODY

    assert str(request.email) not in response.text


async def test_inactive_account_returns_generic_error(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()

    registered = await auth14_context.service.register(request)

    async with auth14_context.factory.begin() as session:
        repository = UserRepository(session)

        await repository.set_active(
            registered.user.id,
            is_active=False,
        )

    response = await registration_client.post(
        LOGIN_URL,
        json=make_payload(request),
    )

    assert response.status_code == 401
    assert response.json() == INVALID_CREDENTIALS_BODY

    assert (
        await session_count(
            auth14_context,
            registered.user.id,
        )
        == 1
    )


async def test_credential_errors_are_indistinguishable(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()

    registered = await auth14_context.service.register(request)

    wrong_payload = make_payload(request)
    wrong_payload["password"] = "incorrect-password"

    wrong = await registration_client.post(
        LOGIN_URL,
        json=wrong_payload,
    )

    unknown = await registration_client.post(
        LOGIN_URL,
        json=make_payload(auth14_context.registration()),
    )

    async with auth14_context.factory.begin() as session:
        repository = UserRepository(session)

        await repository.set_active(
            registered.user.id,
            is_active=False,
        )

    inactive = await registration_client.post(
        LOGIN_URL,
        json=make_payload(request),
    )

    for response in (wrong, unknown, inactive):
        assert response.status_code == 401
        assert response.json() == INVALID_CREDENTIALS_BODY

        assert response.headers["www-authenticate"] == "Bearer"
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["pragma"] == "no-cache"

    assert wrong.content == unknown.content == inactive.content


@pytest.mark.parametrize(
    "body",
    [[], "invalid-body", 123, True],
)
async def test_invalid_login_body_type(
    registration_client,
    body,
):
    response = await registration_client.post(
        LOGIN_URL,
        json=body,
    )

    assert response.status_code == 422


async def test_empty_login_body(
    registration_client,
):
    response = await registration_client.post(LOGIN_URL)

    assert response.status_code == 422


async def test_malformed_json_does_not_echo_secret(
    registration_client,
):
    response = await registration_client.post(
        LOGIN_URL,
        content='{"password": "' + SENSITIVE_VALUE + '"',
        headers={
            "Content-Type": "application/json",
        },
    )

    assert response.status_code == 422
    assert SENSITIVE_VALUE not in response.text


async def test_validation_does_not_echo_password(
    registration_client,
    auth14_context,
):
    payload = make_payload(auth14_context.registration())

    payload["password"] = SENSITIVE_VALUE * 10

    response = await registration_client.post(
        LOGIN_URL,
        json=payload,
    )

    assert response.status_code == 422
    assert SENSITIVE_VALUE not in response.text
    assert response.json() == VALIDATION_ERROR_BODY


async def test_unknown_field_name_is_not_echoed(
    registration_client,
    auth14_context,
):
    payload = make_payload(auth14_context.registration())

    payload[SENSITIVE_VALUE] = "unexpected"

    response = await registration_client.post(
        LOGIN_URL,
        json=payload,
    )

    assert response.status_code == 422
    assert SENSITIVE_VALUE not in response.text


async def test_validation_failure_does_not_call_service(
    registration_client,
    auth14_context,
    monkeypatch,
):
    mocked_login = AsyncMock()

    monkeypatch.setattr(
        auth14_context.service,
        "login",
        mocked_login,
    )

    response = await registration_client.post(
        LOGIN_URL,
        json={
            "email": "invalid-email",
            "password": SENSITIVE_VALUE,
        },
    )

    assert response.status_code == 422

    mocked_login.assert_not_awaited()


async def test_login_response_excludes_private_fields(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()

    await auth14_context.service.register(request)

    response = await registration_client.post(
        LOGIN_URL,
        json=make_payload(request),
    )

    assert response.status_code == 200

    user = response.json()["user"]

    assert set(user) == {
        "id",
        "email",
        "full_name",
        "is_active",
        "created_at",
        "updated_at",
    }

    assert request.password.get_secret_value() not in (response.text)


async def test_unexpected_error_is_sanitized(
    registration_client,
    auth14_context,
    monkeypatch,
):
    monkeypatch.setattr(
        auth14_context.service,
        "login",
        AsyncMock(side_effect=RuntimeError(SENSITIVE_VALUE)),
    )

    response = await registration_client.post(
        LOGIN_URL,
        json=make_payload(auth14_context.registration()),
    )

    assert response.status_code == 500

    assert response.json() == {
        "detail": {
            "code": "INTERNAL_SERVER_ERROR",
            "message": "An unexpected error occurred",
        }
    }

    assert SENSITIVE_VALUE not in response.text
    assert response.headers["cache-control"] == "no-store"


async def test_login_rolls_back_on_token_failure(
    registration_client,
    auth14_context,
    monkeypatch,
):
    request = auth14_context.registration()

    registered = await auth14_context.service.register(request)

    original_issue = auth14_context.refresh.issue_in_transaction

    async def failing_issue(session, user_id):
        await original_issue(session, user_id)

        raise RuntimeError("Simulated login token issuance failure")

    monkeypatch.setattr(
        auth14_context.refresh,
        "issue_in_transaction",
        failing_issue,
    )

    response = await registration_client.post(
        LOGIN_URL,
        json=make_payload(request),
    )

    assert response.status_code == 500

    assert (
        await session_count(
            auth14_context,
            registered.user.id,
        )
        == 1
    )


async def test_login_upgrades_legacy_password_hash(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()

    registered = await auth14_context.service.register(request)

    password = request.password.get_secret_value()

    legacy_hasher = PasswordHash(
        (
            Argon2Hasher(
                memory_cost=512,
                time_cost=1,
                parallelism=1,
            ),
        )
    )

    legacy_hash = legacy_hasher.hash(password)

    async with auth14_context.factory.begin() as session:
        repository = UserRepository(session)

        await repository.update_password_hash(
            registered.user.id,
            password_hash=legacy_hash,
        )

    response = await registration_client.post(
        LOGIN_URL,
        json=make_payload(request),
    )

    assert response.status_code == 200

    async with auth14_context.factory() as session:
        repository = UserRepository(session)

        user = await repository.get_by_id(registered.user.id)

        assert user is not None

        upgraded_hash = user.password_hash

    assert upgraded_hash != legacy_hash

    verification = await auth14_context.passwords.verify_and_update_async(
        password,
        upgraded_hash,
    )

    assert verification.verified is True
    assert verification.updated_hash is None
