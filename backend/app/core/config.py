from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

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
    database_url: str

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

    # Token expiration configuration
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

    model_config = SettingsConfigDict(
        env_file=ROOT_DIR / ".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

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


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
