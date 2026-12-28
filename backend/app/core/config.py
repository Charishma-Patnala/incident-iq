from functools import lru_cache
from pathlib import Path
from typing import Literal

from app.core.notification_config import parse_routes, valid_email
from pydantic import (
    Field,
    SecretStr,
    field_validator,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

ROOT_DIR = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    # Application configuration
    app_name: str = "IncidentIQ"
    app_version: str = "1.0.0"
    app_env: str = "development"
    debug: bool = False

    # Logging configuration
    log_level: str = "INFO"

    # Database configuration
    database_url: SecretStr

    test_database_url: SecretStr | None = None

    # JWT configuration
    jwt_secret_key: SecretStr

    jwt_algorithm: Literal["HS256"] = "HS256"

    jwt_issuer: str = Field(
        default="incidentiq",
        min_length=1,
    )

    jwt_audience: str = Field(
        default="incidentiq-api",
        min_length=1,
    )

    # Token expiration
    access_token_expire_minutes: int = Field(
        default=15,
        ge=1,
        le=60,
    )

    refresh_token_expire_days: int = Field(
        default=7,
        ge=1,
        le=30,
    )

    # Optional operator-managed channels; defaults keep all delivery local.
    notification_routes_json: SecretStr = SecretStr("{}")
    notification_smtp_host: str = ""
    notification_smtp_port: int = 587
    notification_smtp_sender: str = ""
    notification_smtp_username: SecretStr = SecretStr("")
    notification_smtp_password: SecretStr = SecretStr("")

    @field_validator("notification_smtp_port")
    @classmethod
    def validate_notification_port(cls, value: int) -> int:
        if value not in (465, 587):
            raise ValueError("SMTP port must be 465 or 587")
        return value

    @model_validator(mode="after")
    def validate_notification_routes(self) -> "Settings":
        routes = parse_routes(self.notification_routes_json.get_secret_value())
        if any(route.email for route in routes.values()):
            if not (
                self.notification_smtp_host
                and valid_email(self.notification_smtp_sender)
                and self.notification_smtp_username.get_secret_value()
                and self.notification_smtp_password.get_secret_value()
            ):
                raise ValueError("Email routes require a TLS SMTP configuration")
        return self

    # Pydantic settings configuration
    model_config = SettingsConfigDict(
        env_file=ROOT_DIR / ".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
        hide_input_in_errors=True,
    )

    # JWT secret key validation
    @field_validator("jwt_secret_key")
    @classmethod
    def validate_jwt_secret_key(
        cls,
        value: SecretStr,
    ) -> SecretStr:
        secret = value.get_secret_value()

        if len(secret) != 64:
            raise ValueError("JWT secret key must contain 64 hexadecimal characters")

        if any(character not in "0123456789abcdefABCDEF" for character in secret):
            raise ValueError("JWT secret key must be hexadecimal")

        if len(set(secret.lower())) < 8:
            raise ValueError("JWT secret key is insufficiently varied")

        return value

    # Normalize empty test database URL
    @field_validator(
        "test_database_url",
        mode="before",
    )
    @classmethod
    def normalize_test_database_url(cls, value):
        if value == "":
            return None

        return value

    # Test database isolation validation
    @model_validator(mode="after")
    def validate_test_database(self) -> "Settings":
        if self.test_database_url is None:
            return self

        try:
            development_url = make_url(self.database_url.get_secret_value())

            test_url = make_url(self.test_database_url.get_secret_value())

        except ArgumentError:
            raise ValueError("Invalid database connection URL") from None

        if test_url.drivername != "postgresql+asyncpg":
            raise ValueError("Test database must use postgresql+asyncpg")

        if test_url.database != "incidentiq_test":
            raise ValueError("Test database must be named incidentiq_test")

        if test_url.username != "incident_test":
            raise ValueError("Test database must use the incident_test role")

        development_target = (
            development_url.host,
            development_url.port or 5432,
            development_url.database,
        )

        test_target = (
            test_url.host,
            test_url.port or 5432,
            test_url.database,
        )

        if development_target == test_target:
            raise ValueError("Development and test databases must be different")

        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
