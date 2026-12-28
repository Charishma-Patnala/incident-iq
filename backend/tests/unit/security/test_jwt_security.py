"""Adversarial security tests for JWT access tokens."""

import base64
import json
from datetime import UTC, datetime
from secrets import token_hex
from uuid import uuid1, uuid4

import jwt
import pytest
from app.core.config import Settings
from app.security.exceptions import (
    ExpiredTokenError,
    InvalidTokenError,
)
from app.security.jwt import (
    MAX_TOKEN_LENGTH,
    REQUIRED_ACCESS_TOKEN_CLAIMS,
    JWTService,
)
from jwt.api_jws import encode as encode_jws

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
def service(config):
    return JWTService(config)


@pytest.fixture
def signing_key(config):
    return bytes.fromhex(config.jwt_secret_key.get_secret_value())


@pytest.fixture
def valid_payload(config):
    now = int(datetime.now(UTC).timestamp())

    return {
        "sub": str(uuid4()),
        "iss": config.jwt_issuer,
        "aud": config.jwt_audience,
        "iat": now,
        "exp": now + 900,
        "jti": str(uuid4()),
        "type": "access",
    }


@pytest.fixture
def valid_token(service):
    return service.create_access_token(uuid4())


def sign_token(
    payload,
    signing_key,
    *,
    algorithm="HS256",
    headers=None,
):
    return jwt.encode(
        payload,
        signing_key,
        algorithm=algorithm,
        headers=headers,
    )


def encode_raw_token(
    payload: dict,
    signing_key: bytes,
) -> str:
    """Create a signed JWT containing intentionally invalid claims."""
    return encode_jws(
        json.dumps(
            payload,
            separators=(",", ":"),
        ).encode("utf-8"),
        signing_key,
        algorithm="HS256",
        headers={"typ": "JWT"},
    )


def encode_segment(data):
    return (
        base64.urlsafe_b64encode(
            json.dumps(
                data,
                separators=(",", ":"),
            ).encode("utf-8")
        )
        .rstrip(b"=")
        .decode("ascii")
    )


def decode_segment(segment):
    padding = "=" * (-len(segment) % 4)

    return json.loads(base64.urlsafe_b64decode(segment + padding))


@pytest.mark.parametrize(
    "token",
    [
        None,
        123,
        True,
        b"token",
        {},
        [],
        "",
        " ",
        "invalid-token",
        "one.two",
        "one.two.three.four",
        ".payload.signature",
        "header..signature",
        "header.payload.",
        "...",
        "header.payload.sign ature",
        "header.payload.signature\n",
        "header.payload.🔐",
        "a" * (MAX_TOKEN_LENGTH + 1),
        "invalid.invalid.invalid",
    ],
)
def test_malformed_token_rejected(service, token):
    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


def test_wrong_signing_key_rejected(
    service,
    valid_payload,
):
    wrong_key = bytes.fromhex(token_hex(32))

    token = sign_token(
        valid_payload,
        wrong_key,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


def test_signature_tampering_rejected(
    service,
    valid_token,
):
    header, payload, signature = valid_token.split(".")

    replacement = "A" if signature[0] != "A" else "B"

    tampered_token = f"{header}.{payload}.{replacement}{signature[1:]}"

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(tampered_token)


def test_payload_tampering_rejected(
    service,
    valid_token,
):
    header, payload, signature = valid_token.split(".")

    decoded_payload = decode_segment(payload)

    decoded_payload["sub"] = str(uuid4())

    tampered_payload = encode_segment(decoded_payload)

    tampered_token = f"{header}.{tampered_payload}.{signature}"

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(tampered_token)


def test_header_tampering_rejected(
    service,
    valid_token,
):
    header, payload, signature = valid_token.split(".")

    decoded_header = decode_segment(header)

    decoded_header["typ"] = "modified"

    tampered_header = encode_segment(decoded_header)

    tampered_token = f"{tampered_header}.{payload}.{signature}"

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(tampered_token)


def test_unsigned_token_rejected(
    service,
    valid_payload,
):
    token = jwt.encode(
        valid_payload,
        key="",
        algorithm="none",
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


@pytest.mark.parametrize(
    "algorithm",
    ["HS384", "HS512"],
)
def test_unsupported_algorithm_rejected(
    service,
    valid_payload,
    algorithm,
):
    key = bytes.fromhex(token_hex(64))

    token = sign_token(
        valid_payload,
        key,
        algorithm=algorithm,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


def test_algorithm_header_confusion_rejected(
    service,
    valid_token,
):
    header, payload, signature = valid_token.split(".")

    decoded_header = decode_segment(header)

    decoded_header["alg"] = "none"

    tampered_header = encode_segment(decoded_header)

    token = f"{tampered_header}.{payload}.{signature}"

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


@pytest.mark.parametrize(
    "claim",
    REQUIRED_ACCESS_TOKEN_CLAIMS,
)
def test_missing_required_claim_rejected(
    service,
    valid_payload,
    signing_key,
    claim,
):
    valid_payload.pop(claim)

    token = sign_token(
        valid_payload,
        signing_key,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


@pytest.mark.parametrize(
    "claim",
    REQUIRED_ACCESS_TOKEN_CLAIMS,
)
def test_null_required_claim_rejected(
    service,
    valid_payload,
    signing_key,
    claim,
):
    valid_payload[claim] = None

    token = encode_raw_token(
        valid_payload,
        signing_key,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


@pytest.mark.parametrize(
    "issuer",
    [
        "",
        "another-service",
        "IncidentIQ",
        "incidentiq ",
        123,
        ["incidentiq"],
    ],
)
def test_invalid_issuer_rejected(
    service,
    valid_payload,
    signing_key,
    issuer,
):
    valid_payload["iss"] = issuer

    token = encode_raw_token(
        valid_payload,
        signing_key,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


@pytest.mark.parametrize(
    "audience",
    [
        "",
        "another-api",
        "IncidentIQ-API",
        "incidentiq-api ",
        ["incidentiq-api"],
        ["incidentiq-api", "another-api"],
        123,
        {},
    ],
)
def test_invalid_audience_rejected(
    service,
    valid_payload,
    signing_key,
    audience,
):
    valid_payload["aud"] = audience

    token = sign_token(
        valid_payload,
        signing_key,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


@pytest.mark.parametrize(
    "token_type",
    [
        "",
        "refresh",
        "password_reset",
        "email_verification",
        "ACCESS",
        "access ",
        123,
        ["access"],
        {},
    ],
)
def test_invalid_token_type_rejected(
    service,
    valid_payload,
    signing_key,
    token_type,
):
    valid_payload["type"] = token_type

    token = sign_token(
        valid_payload,
        signing_key,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


@pytest.mark.parametrize(
    "subject",
    [
        "",
        "not-a-uuid",
        "user@example.com",
        "123",
        123,
        True,
        {},
        [],
        uuid4().hex,
        str(uuid4()).upper(),
        f"{{{uuid4()}}}",
    ],
)
def test_invalid_subject_rejected(
    service,
    valid_payload,
    signing_key,
    subject,
):
    valid_payload["sub"] = subject

    token = sign_token(
        valid_payload,
        signing_key,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


@pytest.mark.parametrize(
    "token_id",
    [
        "",
        "not-a-uuid",
        123,
        True,
        {},
        [],
        uuid4().hex,
        str(uuid4()).upper(),
        str(uuid1()),
    ],
)
def test_invalid_token_id_rejected(
    service,
    valid_payload,
    signing_key,
    token_id,
):
    valid_payload["jti"] = token_id

    token = sign_token(
        valid_payload,
        signing_key,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


def test_expired_token_rejected(
    service,
    valid_payload,
    signing_key,
):
    now = int(datetime.now(UTC).timestamp())

    valid_payload["iat"] = now - 901
    valid_payload["exp"] = now - 1

    token = sign_token(
        valid_payload,
        signing_key,
    )

    with pytest.raises(ExpiredTokenError):
        service.decode_access_token(token)


def test_token_expiring_now_is_rejected(
    service,
    valid_payload,
    signing_key,
):
    now = int(datetime.now(UTC).timestamp())

    valid_payload["iat"] = now - 900
    valid_payload["exp"] = now

    token = sign_token(
        valid_payload,
        signing_key,
    )

    with pytest.raises(ExpiredTokenError):
        service.decode_access_token(token)


def test_future_issued_token_rejected(
    service,
    valid_payload,
    signing_key,
):
    now = int(datetime.now(UTC).timestamp())

    valid_payload["iat"] = now + 60
    valid_payload["exp"] = now + 960

    token = sign_token(
        valid_payload,
        signing_key,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


def test_future_not_before_claim_rejected(
    service,
    valid_payload,
    signing_key,
):
    valid_payload["nbf"] = int(datetime.now(UTC).timestamp()) + 60

    token = sign_token(
        valid_payload,
        signing_key,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


def test_past_not_before_claim_accepted(
    service,
    valid_payload,
    signing_key,
):
    valid_payload["nbf"] = int(datetime.now(UTC).timestamp()) - 60

    token = sign_token(
        valid_payload,
        signing_key,
    )

    claims = service.decode_access_token(token)

    assert str(claims.user_id) == valid_payload["sub"]


@pytest.mark.parametrize(
    "issued_at",
    [
        "1234567890",
        "invalid-timestamp",
        True,
        False,
        1.5,
        {},
        [],
        -1,
    ],
)
def test_invalid_issued_at_rejected(
    service,
    valid_payload,
    signing_key,
    issued_at,
):
    valid_payload["iat"] = issued_at

    token = sign_token(
        valid_payload,
        signing_key,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


@pytest.mark.parametrize(
    "value_type",
    ["string", "float"],
)
def test_non_integer_expiration_rejected(
    service,
    valid_payload,
    signing_key,
    value_type,
):
    expires_at = valid_payload["exp"]

    if value_type == "string":
        valid_payload["exp"] = str(expires_at)
    else:
        valid_payload["exp"] = float(expires_at)

    token = sign_token(
        valid_payload,
        signing_key,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


@pytest.mark.parametrize(
    "expires_at",
    [
        "invalid-timestamp",
        {},
        [],
    ],
)
def test_malformed_expiration_rejected(
    service,
    valid_payload,
    signing_key,
    expires_at,
):
    valid_payload["exp"] = expires_at

    token = sign_token(
        valid_payload,
        signing_key,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


def test_excessive_token_lifetime_rejected(
    service,
    valid_payload,
    signing_key,
):
    valid_payload["exp"] = valid_payload["iat"] + 901

    token = sign_token(
        valid_payload,
        signing_key,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


def test_shorter_token_lifetime_accepted(
    service,
    valid_payload,
    signing_key,
):
    valid_payload["exp"] = valid_payload["iat"] + 60

    token = sign_token(
        valid_payload,
        signing_key,
    )

    claims = service.decode_access_token(token)

    assert (claims.expires_at - claims.issued_at).total_seconds() == 60


@pytest.mark.parametrize(
    "header_type",
    ["access", "jwt", "JWS", "invalid", None],
)
def test_invalid_header_type_rejected(
    service,
    valid_payload,
    signing_key,
    header_type,
):
    token = sign_token(
        valid_payload,
        signing_key,
        headers={
            "typ": header_type,
        },
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


def test_unsupported_critical_header_rejected(
    service,
    valid_payload,
    signing_key,
):
    token = sign_token(
        valid_payload,
        signing_key,
        headers={
            "crit": ["custom-extension"],
            "custom-extension": True,
        },
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


def test_untrusted_additional_claims_not_returned(
    service,
    valid_payload,
    signing_key,
):
    valid_payload["role"] = "admin"
    valid_payload["organization_id"] = str(uuid4())

    token = sign_token(
        valid_payload,
        signing_key,
    )

    claims = service.decode_access_token(token)

    assert not hasattr(claims, "role")
    assert not hasattr(claims, "organization_id")


def test_tokens_from_other_issuer_rejected(
    service,
    config,
):
    other_config = config.model_copy(
        update={
            "jwt_issuer": "other-application",
        }
    )

    other_service = JWTService(other_config)

    token = other_service.create_access_token(uuid4())

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


def test_tokens_for_other_audience_rejected(
    service,
    config,
):
    other_config = config.model_copy(
        update={
            "jwt_audience": "other-api",
        }
    )

    other_service = JWTService(other_config)

    token = other_service.create_access_token(uuid4())

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)


def test_token_rejected_after_key_rotation(
    service,
    config,
    valid_token,
):
    from pydantic import SecretStr

    rotated_config = config.model_copy(
        update={
            "jwt_secret_key": SecretStr(token_hex(32)),
        }
    )

    rotated_service = JWTService(rotated_config)

    with pytest.raises(InvalidTokenError):
        rotated_service.decode_access_token(valid_token)

    assert service.decode_access_token(valid_token)


def test_invalid_token_error_does_not_expose_token(
    service,
):
    sensitive_input = "sensitive.invalid.token"

    with pytest.raises(InvalidTokenError) as error:
        service.decode_access_token(sensitive_input)

    assert sensitive_input not in str(error.value)

    assert str(error.value) == "Invalid access token"


def test_defensive_uuid_validation():
    """Reject non-string UUID values at the parser boundary."""
    from app.security.jwt import get_jwt_service

    service = get_jwt_service()

    with pytest.raises(InvalidTokenError):
        service._parse_uuid(123)


@pytest.mark.parametrize(
    "invalid_value",
    [None, True, [], {}],
)
def test_defensive_uuid_invalid_types(invalid_value):
    """Reject unsupported UUID claim types."""
    from app.security.jwt import get_jwt_service

    service = get_jwt_service()

    with pytest.raises(InvalidTokenError):
        service._parse_uuid(invalid_value)


@pytest.mark.parametrize(
    ("claim", "value"),
    [
        ("iss", "untrusted-issuer"),
        ("aud", "untrusted-audience"),
    ],
)
def test_defensive_claim_validation(claim, value):
    """Validate issuer and audience at the internal parser."""
    from app.security.jwt import get_jwt_service

    service = get_jwt_service()

    payload = {
        "type": "access",
        "iss": service._issuer,
        "aud": service._audience,
    }

    payload[claim] = value

    with pytest.raises(InvalidTokenError):
        service._parse_claims(payload)


def test_out_of_range_datetime_rejected():
    """Reject timestamps outside Python's datetime range."""
    from uuid import uuid4

    from app.security.jwt import get_jwt_service

    service = get_jwt_service()

    timestamp = 10**20

    payload = {
        "sub": str(uuid4()),
        "jti": str(uuid4()),
        "type": "access",
        "iss": service._issuer,
        "aud": service._audience,
        "iat": timestamp,
        "exp": timestamp + 60,
    }

    with pytest.raises(InvalidTokenError):
        service._parse_claims(payload)


def test_defensive_critical_header_rejection(monkeypatch):
    """Reject critical headers after successful library decoding."""
    from uuid import uuid4

    from app.security.jwt import get_jwt_service

    service = get_jwt_service()

    token = service.create_access_token(uuid4())

    def mock_decode_complete(*args, **kwargs):
        return {
            "header": {
                "alg": "HS256",
                "typ": "JWT",
                "crit": ["custom"],
                "custom": True,
            },
            "payload": {},
            "signature": b"mock-signature",
        }

    monkeypatch.setattr(
        "app.security.jwt.jwt.decode_complete",
        mock_decode_complete,
    )

    with pytest.raises(InvalidTokenError):
        service.decode_access_token(token)
