import re

from pydantic import SecretStr

MIN_PASSWORD_LENGTH = 15
MAX_PASSWORD_LENGTH = 128

MAX_EMAIL_LENGTH = 254
MAX_FULL_NAME_LENGTH = 150

MIN_REFRESH_TOKEN_LENGTH = 32
MAX_REFRESH_TOKEN_LENGTH = 512

REFRESH_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]+")


def normalize_email(value: str) -> str:
    """Normalize an email before email-address validation."""
    if not isinstance(value, str):
        raise ValueError("Email must be a string")

    normalized = value.strip().lower()

    if not normalized:
        raise ValueError("Email cannot be blank")

    if len(normalized) > MAX_EMAIL_LENGTH:
        raise ValueError("Email cannot exceed 254 characters")

    return normalized


def normalize_full_name(value: str) -> str:
    """Remove surrounding whitespace from a user's name."""
    if not isinstance(value, str):
        raise ValueError("Full name must be a string")

    normalized = value.strip()

    if not normalized:
        raise ValueError("Full name cannot be blank")

    if len(normalized) > MAX_FULL_NAME_LENGTH:
        raise ValueError("Full name cannot exceed 150 characters")

    return normalized


def validate_registration_password(
    password: SecretStr,
) -> SecretStr:
    """Enforce the password creation policy."""
    raw_password = password.get_secret_value()

    if len(raw_password) < MIN_PASSWORD_LENGTH:
        raise ValueError("Password must contain at least 15 characters")

    if len(raw_password) > MAX_PASSWORD_LENGTH:
        raise ValueError("Password cannot exceed 128 characters")

    if not raw_password.strip():
        raise ValueError("Password cannot contain only whitespace")

    return password


def validate_login_password(
    password: SecretStr,
) -> SecretStr:
    """Validate existing credentials without changing them."""
    raw_password = password.get_secret_value()

    if not raw_password:
        raise ValueError("Password cannot be empty")

    if len(raw_password) > MAX_PASSWORD_LENGTH:
        raise ValueError("Password cannot exceed 128 characters")

    return password


def validate_refresh_token(
    token: SecretStr,
) -> SecretStr:
    """Validate the format of an opaque refresh token."""
    raw_token = token.get_secret_value()

    if not (MIN_REFRESH_TOKEN_LENGTH <= len(raw_token) <= MAX_REFRESH_TOKEN_LENGTH):
        raise ValueError("Invalid refresh token length")

    if REFRESH_TOKEN_PATTERN.fullmatch(raw_token) is None:
        raise ValueError("Invalid refresh token format")

    return token
