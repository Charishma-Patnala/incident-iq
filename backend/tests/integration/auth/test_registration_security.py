from unittest.mock import AsyncMock

import pytest
from app.models.user import User
from app.services.exceptions import InvalidRegistrationError
from sqlalchemy import func, select

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

REGISTER_URL = "/api/v1/auth/register"

SENSITIVE_VALUE = "private-test-credential-123"


def make_payload(context):
    request = context.registration()

    return {
        "email": str(request.email),
        "full_name": request.full_name,
        "password": request.password.get_secret_value(),
    }


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("email", "not-an-email"),
        ("email", ""),
        ("email", None),
        ("email", 123),
        ("full_name", ""),
        ("full_name", "   "),
        ("full_name", "a" * 151),
        ("full_name", None),
        ("full_name", 123),
        ("password", ""),
        ("password", "short"),
        ("password", "a" * 129),
        ("password", " " * 15),
        ("password", None),
        ("password", 123),
    ],
)
async def test_invalid_registration_fields(
    registration_client,
    auth14_context,
    field,
    value,
):
    payload = make_payload(auth14_context)
    payload[field] = value

    response = await registration_client.post(
        REGISTER_URL,
        json=payload,
    )

    assert response.status_code == 422

    assert response.json()["detail"]["code"] == ("VALIDATION_ERROR")

    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize(
    "missing_field",
    [
        "email",
        "full_name",
        "password",
    ],
)
async def test_missing_registration_fields(
    registration_client,
    auth14_context,
    missing_field,
):
    payload = make_payload(auth14_context)

    del payload[missing_field]

    response = await registration_client.post(
        REGISTER_URL,
        json=payload,
    )

    assert response.status_code == 422


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("role", "admin"),
        ("is_active", True),
        ("is_superuser", True),
        ("organization_id", "unauthorized-organization"),
        ("password_hash", "attacker-controlled-hash"),
        ("permissions", ["members:manage"]),
    ],
)
async def test_mass_assignment_is_rejected(
    registration_client,
    auth14_context,
    field,
    value,
):
    payload = make_payload(auth14_context)

    payload[field] = value

    response = await registration_client.post(
        REGISTER_URL,
        json=payload,
    )

    assert response.status_code == 422

    async with auth14_context.factory() as session:
        user = await session.scalar(select(User).where(User.email == payload["email"]))

    assert user is None


async def test_validation_response_does_not_echo_password(
    registration_client,
    auth14_context,
):
    payload = make_payload(auth14_context)

    payload["password"] = SENSITIVE_VALUE * 10

    response = await registration_client.post(
        REGISTER_URL,
        json=payload,
    )

    assert response.status_code == 422

    assert SENSITIVE_VALUE not in response.text
    assert "input" not in response.json()["detail"]


async def test_unknown_field_name_is_not_echoed(
    registration_client,
    auth14_context,
):
    payload = make_payload(auth14_context)

    payload[SENSITIVE_VALUE] = "unexpected"

    response = await registration_client.post(
        REGISTER_URL,
        json=payload,
    )

    assert response.status_code == 422
    assert SENSITIVE_VALUE not in response.text


async def test_malformed_json_does_not_echo_credentials(
    registration_client,
):
    response = await registration_client.post(
        REGISTER_URL,
        content=('{"password": "' + SENSITIVE_VALUE + '"'),
        headers={
            "Content-Type": "application/json",
        },
    )

    assert response.status_code == 422
    assert SENSITIVE_VALUE not in response.text


@pytest.mark.parametrize(
    "body",
    [
        [],
        "invalid-body",
        123,
        True,
    ],
)
async def test_invalid_request_body_type(
    registration_client,
    body,
):
    response = await registration_client.post(
        REGISTER_URL,
        json=body,
    )

    assert response.status_code == 422


async def test_empty_request_body(
    registration_client,
):
    response = await registration_client.post(
        REGISTER_URL,
    )

    assert response.status_code == 422


async def test_validation_failure_does_not_call_service(
    registration_client,
    auth14_context,
    monkeypatch,
):
    register = AsyncMock()

    monkeypatch.setattr(
        auth14_context.service,
        "register",
        register,
    )

    payload = make_payload(auth14_context)
    payload["password"] = "short"

    response = await registration_client.post(
        REGISTER_URL,
        json=payload,
    )

    assert response.status_code == 422

    register.assert_not_awaited()


async def test_registration_response_excludes_password(
    registration_client,
    auth14_context,
):
    payload = make_payload(auth14_context)

    response = await registration_client.post(
        REGISTER_URL,
        json=payload,
    )

    assert response.status_code == 201

    data = response.json()

    assert "password" not in data["user"]
    assert "password_hash" not in data["user"]
    assert "role" not in data["user"]
    assert "permissions" not in data["user"]

    assert payload["password"] not in response.text


async def test_duplicate_error_does_not_echo_credentials(
    registration_client,
    auth14_context,
):
    payload = make_payload(auth14_context)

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

    assert payload["password"] not in second.text
    assert payload["email"] not in second.text

    assert second.headers["cache-control"] == "no-store"


async def test_invalid_registration_domain_error(
    registration_client,
    auth14_context,
    monkeypatch,
):
    monkeypatch.setattr(
        auth14_context.service,
        "register",
        AsyncMock(side_effect=InvalidRegistrationError()),
    )

    response = await registration_client.post(
        REGISTER_URL,
        json=make_payload(auth14_context),
    )

    assert response.status_code == 422

    assert response.json()["detail"]["code"] == ("INVALID_REGISTRATION")


async def test_null_character_in_name_is_rejected(
    registration_client,
    auth14_context,
):
    payload = make_payload(auth14_context)
    payload["full_name"] = "Test\x00User"

    response = await registration_client.post(
        REGISTER_URL,
        json=payload,
    )

    assert response.status_code == 422


async def test_unexpected_error_does_not_expose_details(
    registration_client,
    auth14_context,
    monkeypatch,
):
    monkeypatch.setattr(
        auth14_context.service,
        "register",
        AsyncMock(side_effect=RuntimeError(SENSITIVE_VALUE)),
    )

    response = await registration_client.post(
        REGISTER_URL,
        json=make_payload(auth14_context),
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


async def test_registration_rolls_back_on_token_failure(
    registration_client,
    auth14_context,
    monkeypatch,
):
    payload = make_payload(auth14_context)

    original_issue = auth14_context.refresh.issue_in_transaction

    async def failing_issue(session, user_id):
        await original_issue(session, user_id)

        raise RuntimeError("Simulated token issuance failure")

    monkeypatch.setattr(
        auth14_context.refresh,
        "issue_in_transaction",
        failing_issue,
    )

    response = await registration_client.post(
        REGISTER_URL,
        json=payload,
    )

    assert response.status_code == 500

    async with auth14_context.factory() as session:
        count = await session.scalar(
            select(func.count()).select_from(User).where(User.email == payload["email"])
        )

    assert count == 0
