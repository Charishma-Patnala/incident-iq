from secrets import token_hex

import pytest
from app.core.config import Settings, get_settings
from pydantic import ValidationError


@pytest.fixture
def valid_config(monkeypatch):
    environment_variables = (
        "DATABASE_URL",
        "JWT_SECRET_KEY",
        "JWT_ALGORITHM",
        "JWT_ISSUER",
        "JWT_AUDIENCE",
        "ACCESS_TOKEN_EXPIRE_MINUTES",
        "REFRESH_TOKEN_EXPIRE_DAYS",
    )

    for variable in environment_variables:
        monkeypatch.delenv(variable, raising=False)

    return {
        "database_url": ("postgresql+asyncpg://test:test@localhost:5433/test"),
        "jwt_secret_key": token_hex(32),
    }


@pytest.mark.unit
def test_valid_authentication_configuration(valid_config):
    config = Settings(
        _env_file=None,
        **valid_config,
    )

    assert config.jwt_algorithm == "HS256"
    assert config.jwt_issuer == "incidentiq"
    assert config.jwt_audience == "incidentiq-api"
    assert config.access_token_expire_minutes == 15
    assert config.refresh_token_expire_days == 7


@pytest.mark.unit
def test_jwt_secret_is_masked(valid_config):
    config = Settings(
        _env_file=None,
        **valid_config,
    )

    assert str(config.jwt_secret_key) == "**********"

    assert config.jwt_secret_key.get_secret_value() == valid_config["jwt_secret_key"]

    assert valid_config["jwt_secret_key"] not in repr(config.jwt_secret_key)


@pytest.mark.unit
def test_missing_jwt_secret_is_rejected(valid_config):
    valid_config.pop("jwt_secret_key")

    with pytest.raises(
        ValidationError,
        match="jwt_secret_key",
    ):
        Settings(
            _env_file=None,
            **valid_config,
        )


@pytest.mark.unit
@pytest.mark.parametrize(
    "invalid_secret",
    [
        "",
        "short-secret",
        "a" * 64,
        "z" * 64,
        "0123456789abcdef",
    ],
)
def test_invalid_jwt_secret_is_rejected(
    valid_config,
    invalid_secret,
):
    valid_config["jwt_secret_key"] = invalid_secret

    with pytest.raises(
        ValidationError,
        match="jwt_secret_key",
    ):
        Settings(
            _env_file=None,
            **valid_config,
        )


@pytest.mark.unit
@pytest.mark.parametrize(
    "algorithm",
    ["none", "HS512", "RS256"],
)
def test_unsupported_jwt_algorithm_is_rejected(
    valid_config,
    algorithm,
):
    valid_config["jwt_algorithm"] = algorithm

    with pytest.raises(
        ValidationError,
        match="jwt_algorithm",
    ):
        Settings(
            _env_file=None,
            **valid_config,
        )


@pytest.mark.unit
@pytest.mark.parametrize(
    "minutes",
    [-1, 0, 61],
)
def test_invalid_access_token_expiration(
    valid_config,
    minutes,
):
    valid_config["access_token_expire_minutes"] = minutes

    with pytest.raises(
        ValidationError,
        match="access_token_expire_minutes",
    ):
        Settings(
            _env_file=None,
            **valid_config,
        )


@pytest.mark.unit
@pytest.mark.parametrize(
    "days",
    [-1, 0, 31],
)
def test_invalid_refresh_token_expiration(
    valid_config,
    days,
):
    valid_config["refresh_token_expire_days"] = days

    with pytest.raises(
        ValidationError,
        match="refresh_token_expire_days",
    ):
        Settings(
            _env_file=None,
            **valid_config,
        )


@pytest.mark.unit
def test_custom_token_expiration(valid_config):
    valid_config["access_token_expire_minutes"] = 30
    valid_config["refresh_token_expire_days"] = 14

    config = Settings(
        _env_file=None,
        **valid_config,
    )

    assert config.access_token_expire_minutes == 30
    assert config.refresh_token_expire_days == 14


@pytest.mark.unit
def test_settings_are_cached():
    first_settings = get_settings()
    second_settings = get_settings()

    assert first_settings is second_settings
