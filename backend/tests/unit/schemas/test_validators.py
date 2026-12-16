import pytest
from app.schemas.validators import (
    normalize_email,
    normalize_full_name,
    validate_login_password,
    validate_refresh_token,
    validate_registration_password,
)
from pydantic import SecretStr

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("USER@example.com", "user@example.com"),
        (" user@example.com ", "user@example.com"),
        ("USER@EXAMPLE.COM", "user@example.com"),
    ],
)
def test_normalize_email(value, expected):
    assert normalize_email(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        None,
        123,
        "a" * 255,
    ],
)
def test_invalid_email_normalization(value):
    with pytest.raises(ValueError):
        normalize_email(value)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (" Incident Engineer ", "Incident Engineer"),
        ("Charishma", "Charishma"),
        ("  Jane  Doe  ", "Jane  Doe"),
        ("José García", "José García"),
    ],
)
def test_normalize_full_name(value, expected):
    assert normalize_full_name(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        None,
        123,
        "a" * 151,
    ],
)
def test_invalid_full_name(value):
    with pytest.raises(ValueError):
        normalize_full_name(value)


@pytest.mark.parametrize(
    "value",
    [
        "a" * 15,
        "a" * 128,
        "Example-Password-2026!",
        "A long password with spaces",
        "日本語の長いパスワードです安全確認",
    ],
)
def test_valid_registration_password(value):
    password = SecretStr(value)

    result = validate_registration_password(password)

    assert result is password
    assert result.get_secret_value() == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "short",
        "a" * 14,
        "a" * 129,
        " " * 15,
    ],
)
def test_invalid_registration_password(value):
    with pytest.raises(ValueError):
        validate_registration_password(SecretStr(value))


def test_registration_password_preserves_whitespace():
    value = "  Example-Password-2026!  "

    result = validate_registration_password(SecretStr(value))

    assert result.get_secret_value() == value


@pytest.mark.parametrize(
    "value",
    [
        "a",
        "legacy-password",
        "a" * 128,
        " password ",
        " ",
    ],
)
def test_valid_login_password(value):
    password = SecretStr(value)

    result = validate_login_password(password)

    assert result is password
    assert result.get_secret_value() == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "a" * 129,
    ],
)
def test_invalid_login_password(value):
    with pytest.raises(ValueError):
        validate_login_password(SecretStr(value))


@pytest.mark.parametrize(
    "value",
    [
        "a" * 32,
        "A" * 43,
        "a" * 512,
        "abcDEF012_-abcDEF012_-abcDEF012_-",
    ],
)
def test_valid_refresh_token(value):
    token = SecretStr(value)

    result = validate_refresh_token(token)

    assert result is token
    assert result.get_secret_value() == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "a" * 31,
        "a" * 513,
        "a" * 32 + " ",
        "a" * 32 + ".",
        "a" * 32 + "/",
        "a" * 32 + "+",
        "a" * 32 + "=",
        "a" * 32 + "\n",
    ],
)
def test_invalid_refresh_token(value):
    with pytest.raises(ValueError):
        validate_refresh_token(SecretStr(value))
