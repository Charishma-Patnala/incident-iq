from typing import Literal

from app.schemas.base import RequestSchema, ResponseSchema
from app.schemas.user import UserResponse
from app.schemas.validators import (
    normalize_email,
    normalize_full_name,
    validate_login_password,
    validate_refresh_token,
    validate_registration_password,
)
from pydantic import (
    EmailStr,
    Field,
    SecretStr,
    field_serializer,
    field_validator,
)


class RegisterRequest(RequestSchema):
    """Request body for registering a new user."""

    email: EmailStr

    full_name: str

    password: SecretStr

    @field_validator("email", mode="before")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return normalize_email(value)

    @field_validator("full_name", mode="before")
    @classmethod
    def validate_full_name(cls, value: str) -> str:
        return normalize_full_name(value)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: SecretStr) -> SecretStr:
        return validate_registration_password(value)


class LoginRequest(RequestSchema):
    """Request body for authenticating an existing user."""

    email: EmailStr

    password: SecretStr

    @field_validator("email", mode="before")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return normalize_email(value)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: SecretStr) -> SecretStr:
        return validate_login_password(value)


class RefreshRequest(RequestSchema):
    """Request body for refreshing an authentication session."""

    refresh_token: SecretStr

    @field_validator("refresh_token")
    @classmethod
    def validate_token(cls, value: SecretStr) -> SecretStr:
        return validate_refresh_token(value)


class LogoutRequest(RequestSchema):
    """Request body for revoking an authentication session."""

    refresh_token: SecretStr

    @field_validator("refresh_token")
    @classmethod
    def validate_token(cls, value: SecretStr) -> SecretStr:
        return validate_refresh_token(value)


class TokenResponse(ResponseSchema):
    """Authentication token pair returned to an authorized client."""

    access_token: SecretStr

    refresh_token: SecretStr

    token_type: Literal["bearer"] = "bearer"

    expires_in: int = Field(
        gt=0,
        le=3600,
        strict=True,
    )

    @field_serializer(
        "access_token",
        "refresh_token",
        when_used="json",
    )
    def serialize_token(self, value: SecretStr) -> str:
        return value.get_secret_value()


class AuthResponse(ResponseSchema):
    """Authentication result containing user and token information."""

    user: UserResponse

    tokens: TokenResponse


class LogoutResponse(ResponseSchema):
    """Public confirmation of successful logout."""

    message: Literal["Successfully logged out"] = "Successfully logged out"
