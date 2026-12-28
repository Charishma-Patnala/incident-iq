import secrets

import pytest
from app.schemas.auth import (
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
)
from pydantic import SecretStr, ValidationError

pytestmark = pytest.mark.unit


@pytest.fixture
def registration_data():
    return {
        "email": "engineer@example.com",
        "full_name": "Incident Engineer",
        "password": "Example-Password-2026!",
    }


@pytest.fixture
def login_data():
    return {
        "email": "engineer@example.com",
        "password": "Example-Password-2026!",
    }


def test_valid_registration(registration_data):
    request = RegisterRequest(**registration_data)

    assert request.email == registration_data["email"]
    assert request.full_name == registration_data["full_name"]
    assert isinstance(request.password, SecretStr)

    assert request.password.get_secret_value() == registration_data["password"]


def test_registration_normalizes_email(registration_data):
    registration_data["email"] = "  ENGINEER@EXAMPLE.COM  "

    request = RegisterRequest(**registration_data)

    assert request.email == "engineer@example.com"


def test_registration_normalizes_full_name(registration_data):
    registration_data["full_name"] = "  Incident Engineer  "

    request = RegisterRequest(**registration_data)

    assert request.full_name == "Incident Engineer"


def test_registration_preserves_password(registration_data):
    registration_data["password"] = "  Example-Password-2026!  "

    request = RegisterRequest(**registration_data)

    assert request.password.get_secret_value() == registration_data["password"]


@pytest.mark.parametrize(
    "email",
    [
        "",
        "not-an-email",
        "user@",
        "@example.com",
        "user example@example.com",
        None,
        123,
    ],
)
def test_registration_rejects_invalid_email(
    registration_data,
    email,
):
    registration_data["email"] = email

    with pytest.raises(ValidationError):
        RegisterRequest(**registration_data)


@pytest.mark.parametrize(
    "full_name",
    [
        "",
        "   ",
        "a" * 151,
        None,
        123,
    ],
)
def test_registration_rejects_invalid_name(
    registration_data,
    full_name,
):
    registration_data["full_name"] = full_name

    with pytest.raises(ValidationError):
        RegisterRequest(**registration_data)


@pytest.mark.parametrize(
    "password",
    [
        "",
        "a" * 14,
        "a" * 129,
        " " * 15,
        None,
        123,
    ],
)
def test_registration_rejects_invalid_password(
    registration_data,
    password,
):
    registration_data["password"] = password

    with pytest.raises(ValidationError):
        RegisterRequest(**registration_data)


@pytest.mark.parametrize(
    "field",
    [
        "email",
        "full_name",
        "password",
    ],
)
def test_registration_requires_all_fields(
    registration_data,
    field,
):
    registration_data.pop(field)

    with pytest.raises(ValidationError):
        RegisterRequest(**registration_data)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("role", "admin"),
        ("is_active", True),
        ("is_superuser", True),
        ("password_hash", "fake-hash"),
        ("organization_id", "fake-organization"),
        ("id", "fake-user-id"),
    ],
)
def test_registration_rejects_unauthorized_fields(
    registration_data,
    field,
    value,
):
    registration_data[field] = value

    with pytest.raises(ValidationError) as exc_info:
        RegisterRequest(**registration_data)

    assert any(error["type"] == "extra_forbidden" for error in exc_info.value.errors())


def test_registration_repr_masks_password(registration_data):
    request = RegisterRequest(**registration_data)

    assert registration_data["password"] not in repr(request)
    assert registration_data["password"] not in str(request)


def test_registration_json_masks_password(registration_data):
    request = RegisterRequest(**registration_data)

    result = request.model_dump(mode="json")

    assert result["password"] == "**********"


def test_registration_error_string_hides_password(
    registration_data,
):
    registration_data["password"] = "short-secret"

    with pytest.raises(ValidationError) as exc_info:
        RegisterRequest(**registration_data)

    assert "short-secret" not in str(exc_info.value)


def test_valid_login(login_data):
    request = LoginRequest(**login_data)

    assert request.email == login_data["email"]
    assert request.password.get_secret_value() == login_data["password"]


def test_login_normalizes_email(login_data):
    login_data["email"] = "  ENGINEER@EXAMPLE.COM  "

    request = LoginRequest(**login_data)

    assert request.email == "engineer@example.com"


def test_login_accepts_legacy_password(login_data):
    login_data["password"] = "legacy"

    request = LoginRequest(**login_data)

    assert request.password.get_secret_value() == "legacy"


def test_login_preserves_password_whitespace(login_data):
    login_data["password"] = " password "

    request = LoginRequest(**login_data)

    assert request.password.get_secret_value() == " password "


@pytest.mark.parametrize(
    "password",
    [
        "",
        "a" * 129,
        None,
        123,
    ],
)
def test_login_rejects_invalid_password(login_data, password):
    login_data["password"] = password

    with pytest.raises(ValidationError):
        LoginRequest(**login_data)


@pytest.mark.parametrize(
    "email",
    [
        "",
        "invalid-email",
        None,
    ],
)
def test_login_rejects_invalid_email(login_data, email):
    login_data["email"] = email

    with pytest.raises(ValidationError):
        LoginRequest(**login_data)


@pytest.mark.parametrize("field", ["email", "password"])
def test_login_requires_all_fields(login_data, field):
    login_data.pop(field)

    with pytest.raises(ValidationError):
        LoginRequest(**login_data)


def test_login_rejects_extra_fields(login_data):
    login_data["role"] = "admin"

    with pytest.raises(ValidationError):
        LoginRequest(**login_data)


def test_login_masks_password(login_data):
    request = LoginRequest(**login_data)

    assert login_data["password"] not in repr(request)
    assert request.model_dump(mode="json")["password"] == "**********"


@pytest.mark.parametrize(
    "schema",
    [
        RefreshRequest,
        LogoutRequest,
    ],
)
def test_valid_refresh_token_request(schema):
    token = secrets.token_urlsafe(32)

    request = schema(refresh_token=token)

    assert isinstance(request.refresh_token, SecretStr)
    assert request.refresh_token.get_secret_value() == token


@pytest.mark.parametrize(
    "schema",
    [
        RefreshRequest,
        LogoutRequest,
    ],
)
@pytest.mark.parametrize(
    "token",
    [
        "",
        "short-token",
        "a" * 513,
        "a" * 32 + " ",
        "a" * 32 + ".",
        None,
        123,
    ],
)
def test_invalid_refresh_token_request(schema, token):
    with pytest.raises(ValidationError):
        schema(refresh_token=token)


@pytest.mark.parametrize(
    "schema",
    [
        RefreshRequest,
        LogoutRequest,
    ],
)
def test_refresh_token_is_required(schema):
    with pytest.raises(ValidationError):
        schema()


@pytest.mark.parametrize(
    "schema",
    [
        RefreshRequest,
        LogoutRequest,
    ],
)
def test_refresh_request_rejects_extra_fields(schema):
    with pytest.raises(ValidationError):
        schema(
            refresh_token=secrets.token_urlsafe(32),
            user_id="unauthorized-user",
        )


@pytest.mark.parametrize(
    "schema",
    [
        RefreshRequest,
        LogoutRequest,
    ],
)
def test_refresh_request_masks_token(schema):
    token = secrets.token_urlsafe(32)

    request = schema(refresh_token=token)

    assert token not in repr(request)

    assert request.model_dump(mode="json")["refresh_token"] == "**********"
