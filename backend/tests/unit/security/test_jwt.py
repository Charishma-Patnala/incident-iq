"""Unit tests for JWT access token generation and validation."""

from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta
from secrets import token_hex
from uuid import UUID, uuid4

import jwt
import pytest
from app.core.config import Settings
from app.security.exceptions import (
    ExpiredTokenError,
    InvalidTokenError,
    SecurityError,
    TokenError,
)
from app.security.jwt import (
    ACCESS_TOKEN_TYPE,
    JWT_HEADER_TYPE,
    MAX_TOKEN_LENGTH,
    REQUIRED_ACCESS_TOKEN_CLAIMS,
    AccessTokenClaims,
    JWTService,
    get_jwt_service,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def config() -> Settings:
    return Settings(
        _env_file=None,
        database_url=("postgresql+asyncpg://test:test@localhost:5433/test"),
        test_database_url=None,
        jwt_secret_key=token_hex(32),
        jwt_algorithm="HS256",
        jwt_issuer="incidentiq",
        jwt_audience="incidentiq-api",
        access_token_expire_minutes=15,
        refresh_token_expire_days=7,
    )


@pytest.fixture
def service(config: Settings) -> JWTService:
    return JWTService(config)


@pytest.fixture
def user_id() -> UUID:
    return uuid4()


@pytest.fixture
def access_token(
    service: JWTService,
    user_id: UUID,
) -> str:
    return service.create_access_token(user_id)


def test_access_token_type_constant():
    assert ACCESS_TOKEN_TYPE == "access"


def test_header_type_constant():
    assert JWT_HEADER_TYPE == "JWT"


def test_maximum_token_length():
    assert MAX_TOKEN_LENGTH == 4_096


def test_required_claims():
    assert set(REQUIRED_ACCESS_TOKEN_CLAIMS) == {
        "sub",
        "iss",
        "aud",
        "iat",
        "exp",
        "jti",
        "type",
    }


def test_default_token_lifetime(service):
    assert service.access_token_expires_in == 900


@pytest.mark.parametrize(
    "minutes",
    [1, 5, 15, 30, 60],
)
def test_custom_token_lifetime(config, minutes):
    custom_config = config.model_copy(
        update={
            "access_token_expire_minutes": minutes,
        }
    )

    service = JWTService(custom_config)

    assert service.access_token_expires_in == (minutes * 60)

    token = service.create_access_token(uuid4())
    claims = service.decode_access_token(token)

    assert (claims.expires_at - claims.issued_at) == timedelta(minutes=minutes)


def test_create_access_token_returns_string(access_token):
    assert isinstance(access_token, str)
    assert access_token


def test_access_token_has_three_sections(access_token):
    assert len(access_token.split(".")) == 3


def test_access_token_sections_are_not_empty(access_token):
    assert all(access_token.split("."))


def test_access_token_fits_length_limit(access_token):
    assert len(access_token) <= MAX_TOKEN_LENGTH


def test_access_token_uses_hs256(access_token):
    header = jwt.get_unverified_header(access_token)

    assert header["alg"] == "HS256"


def test_access_token_header_type(access_token):
    header = jwt.get_unverified_header(access_token)

    assert header["typ"] == "JWT"


def test_access_token_contains_expected_claims(
    access_token,
    config,
):
    payload = jwt.decode(
        access_token,
        bytes.fromhex(config.jwt_secret_key.get_secret_value()),
        algorithms=["HS256"],
        issuer=config.jwt_issuer,
        audience=config.jwt_audience,
    )

    assert set(payload) == set(REQUIRED_ACCESS_TOKEN_CLAIMS)


def test_decode_returns_typed_claims(
    service,
    access_token,
):
    claims = service.decode_access_token(access_token)

    assert isinstance(claims, AccessTokenClaims)


def test_subject_matches_user_id(
    service,
    access_token,
    user_id,
):
    claims = service.decode_access_token(access_token)

    assert claims.user_id == user_id


def test_subject_is_uuid(service, access_token):
    claims = service.decode_access_token(access_token)

    assert isinstance(claims.user_id, UUID)


def test_token_id_is_uuid4(service, access_token):
    claims = service.decode_access_token(access_token)

    assert isinstance(claims.token_id, UUID)
    assert claims.token_id.version == 4


def test_token_issuer(service, access_token):
    claims = service.decode_access_token(access_token)

    assert claims.issuer == "incidentiq"


def test_token_audience(service, access_token):
    claims = service.decode_access_token(access_token)

    assert claims.audience == "incidentiq-api"


def test_token_type(service, access_token):
    claims = service.decode_access_token(access_token)

    assert claims.token_type == "access"


def test_issued_at_is_timezone_aware(
    service,
    access_token,
):
    claims = service.decode_access_token(access_token)

    assert claims.issued_at.tzinfo is UTC


def test_expires_at_is_timezone_aware(
    service,
    access_token,
):
    claims = service.decode_access_token(access_token)

    assert claims.expires_at.tzinfo is UTC


def test_token_lifetime_is_fifteen_minutes(
    service,
    access_token,
):
    claims = service.decode_access_token(access_token)

    assert (claims.expires_at - claims.issued_at) == timedelta(minutes=15)


def test_token_issued_at_is_not_in_future(
    service,
    access_token,
):
    claims = service.decode_access_token(access_token)

    assert claims.issued_at <= datetime.now(UTC)


def test_token_expiration_is_in_future(
    service,
    access_token,
):
    claims = service.decode_access_token(access_token)

    assert claims.expires_at > datetime.now(UTC)


def test_tokens_for_same_user_are_unique(
    service,
    user_id,
):
    first_token = service.create_access_token(user_id)
    second_token = service.create_access_token(user_id)

    assert first_token != second_token

    first_claims = service.decode_access_token(first_token)

    second_claims = service.decode_access_token(second_token)

    assert first_claims.token_id != second_claims.token_id
    assert first_claims.user_id == second_claims.user_id


def test_tokens_for_different_users(service):
    first_user_id = uuid4()
    second_user_id = uuid4()

    first_token = service.create_access_token(first_user_id)

    second_token = service.create_access_token(second_user_id)

    assert service.decode_access_token(first_token).user_id == first_user_id

    assert service.decode_access_token(second_token).user_id == second_user_id


@pytest.mark.parametrize(
    "invalid_user_id",
    [
        None,
        "",
        "not-a-uuid",
        str(uuid4()),
        123,
        True,
        {},
    ],
)
def test_create_token_rejects_invalid_user_id(
    service,
    invalid_user_id,
):
    with pytest.raises(
        TypeError,
        match="User ID must be a UUID",
    ):
        service.create_access_token(invalid_user_id)


def test_token_claims_are_immutable(
    service,
    access_token,
):
    claims = service.decode_access_token(access_token)

    with pytest.raises(FrozenInstanceError):
        claims.user_id = uuid4()


def test_custom_issuer_and_audience(config):
    custom_config = config.model_copy(
        update={
            "jwt_issuer": "custom-issuer",
            "jwt_audience": "custom-api",
        }
    )

    service = JWTService(custom_config)

    token = service.create_access_token(uuid4())

    claims = service.decode_access_token(token)

    assert claims.issuer == "custom-issuer"
    assert claims.audience == "custom-api"


def test_invalid_algorithm_configuration(config):
    invalid_config = config.model_copy(
        update={
            "jwt_algorithm": "HS512",
        }
    )

    with pytest.raises(
        ValueError,
        match="Unsupported JWT algorithm",
    ):
        JWTService(invalid_config)


def test_invalid_signing_key_length(config):
    from pydantic import SecretStr

    invalid_config = config.model_copy(
        update={
            "jwt_secret_key": SecretStr(token_hex(16)),
        }
    )

    with pytest.raises(
        ValueError,
        match="Invalid JWT signing key length",
    ):
        JWTService(invalid_config)


def test_invalid_token_exception_hierarchy():
    error = InvalidTokenError()

    assert isinstance(error, TokenError)
    assert isinstance(error, SecurityError)
    assert isinstance(error, Exception)


def test_expired_token_exception_hierarchy():
    error = ExpiredTokenError()

    assert isinstance(error, TokenError)
    assert isinstance(error, SecurityError)
    assert isinstance(error, Exception)


def test_invalid_token_exception_message():
    assert str(InvalidTokenError()) == "Invalid access token"


def test_expired_token_exception_message():
    assert str(ExpiredTokenError()) == "Access token has expired"


def test_jwt_service_is_cached():
    get_jwt_service.cache_clear()

    try:
        first_service = get_jwt_service()
        second_service = get_jwt_service()

        assert first_service is second_service
    finally:
        get_jwt_service.cache_clear()
