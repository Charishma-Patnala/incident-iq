"""Unit tests for opaque refresh token security."""

import hashlib
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from app.security.exceptions import (
    ExpiredRefreshTokenError,
    InactiveRefreshUserError,
    InvalidRefreshTokenError,
    RefreshTokenError,
    RefreshTokenReuseError,
)
from app.security.refresh_token import (
    REFRESH_TOKEN_BYTES,
    REFRESH_TOKEN_HASH_LENGTH,
    REFRESH_TOKEN_LENGTH,
    GeneratedRefreshToken,
    generate_refresh_token,
    hash_refresh_token,
    is_valid_refresh_token,
)
from app.services.refresh_token import (
    RefreshTokenResult,
    RefreshTokenService,
    utc_now,
)

pytestmark = pytest.mark.unit


def test_refresh_token_entropy_configuration():
    assert REFRESH_TOKEN_BYTES == 32


def test_refresh_token_length_configuration():
    assert REFRESH_TOKEN_LENGTH == 43


def test_refresh_token_hash_length_configuration():
    assert REFRESH_TOKEN_HASH_LENGTH == 64


def test_generate_refresh_token_returns_result():
    result = generate_refresh_token()

    assert isinstance(result, GeneratedRefreshToken)


def test_generated_token_length():
    result = generate_refresh_token()

    assert len(result.raw_token) == 43


def test_generated_hash_length():
    result = generate_refresh_token()

    assert len(result.token_hash) == 64


def test_generated_token_is_valid():
    result = generate_refresh_token()

    assert is_valid_refresh_token(result.raw_token)


def test_generated_hash_is_lowercase_hexadecimal():
    result = generate_refresh_token()

    assert all(character in "0123456789abcdef" for character in result.token_hash)


def test_generated_hash_matches_raw_token():
    result = generate_refresh_token()

    assert hash_refresh_token(result.raw_token) == result.token_hash


def test_hash_matches_standard_sha256():
    token = "a" * 43

    expected = hashlib.sha256(token.encode("ascii")).hexdigest()

    assert hash_refresh_token(token) == expected


def test_hashing_is_deterministic():
    token = generate_refresh_token().raw_token

    assert hash_refresh_token(token) == hash_refresh_token(token)


def test_different_tokens_have_different_hashes():
    first = "a" * 43
    second = "b" * 43

    assert hash_refresh_token(first) != hash_refresh_token(second)


def test_generated_tokens_are_unique():
    tokens = {generate_refresh_token().raw_token for _ in range(1000)}

    assert len(tokens) == 1000


def test_generated_hashes_are_unique():
    hashes = {generate_refresh_token().token_hash for _ in range(1000)}

    assert len(hashes) == 1000


@pytest.mark.parametrize(
    "token",
    [
        "a" * 43,
        "A" * 43,
        "0" * 43,
        "-" * 43,
        "_" * 43,
        "aA0-_" * 8 + "abc",
    ],
)
def test_valid_token_formats(token):
    assert is_valid_refresh_token(token)


@pytest.mark.parametrize(
    "token",
    [
        None,
        True,
        False,
        123,
        b"a" * 43,
        [],
        {},
        "",
        " ",
        "a" * 42,
        "a" * 44,
        "a" * 10000,
        "a" * 42 + " ",
        "a" * 42 + "\n",
        "a" * 42 + ".",
        "a" * 42 + "+",
        "a" * 42 + "/",
        "a" * 42 + "=",
        "a" * 42 + "\x00",
        "a" * 42 + "é",
        "a" * 42 + "🔑",
    ],
)
def test_invalid_token_formats(token):
    assert not is_valid_refresh_token(token)


@pytest.mark.parametrize(
    "token",
    [
        None,
        True,
        123,
        "",
        "short-token",
        "a" * 44,
        "a" * 42 + " ",
        "a" * 42 + ".",
        "a" * 42 + "é",
    ],
)
def test_hash_rejects_invalid_tokens(token):
    with pytest.raises(
        ValueError,
        match="Invalid refresh token format",
    ):
        hash_refresh_token(token)


def test_hashing_preserves_case():
    assert hash_refresh_token("a" * 43) != hash_refresh_token("A" * 43)


def test_generated_result_hides_secrets():
    result = generate_refresh_token()

    representation = repr(result)

    assert result.raw_token not in representation
    assert result.token_hash not in representation


def test_generated_result_is_immutable():
    result = generate_refresh_token()

    with pytest.raises(FrozenInstanceError):
        result.raw_token = "replacement"


def test_service_result_hides_refresh_token():
    result = RefreshTokenResult(
        user_id=uuid4(),
        family_id=uuid4(),
        token_id=uuid4(),
        refresh_token=generate_refresh_token().raw_token,
        expires_at=datetime.now(UTC),
    )

    assert result.refresh_token not in repr(result)


def test_service_result_is_immutable():
    result = RefreshTokenResult(
        user_id=uuid4(),
        family_id=uuid4(),
        token_id=uuid4(),
        refresh_token=generate_refresh_token().raw_token,
        expires_at=datetime.now(UTC),
    )

    with pytest.raises(FrozenInstanceError):
        result.refresh_token = "replacement"


@pytest.mark.parametrize(
    "exception_class",
    [
        InvalidRefreshTokenError,
        ExpiredRefreshTokenError,
        RefreshTokenReuseError,
        InactiveRefreshUserError,
    ],
)
def test_refresh_exception_hierarchy(exception_class):
    assert issubclass(
        exception_class,
        RefreshTokenError,
    )


@pytest.mark.parametrize(
    "exception_class",
    [
        RefreshTokenError,
        InvalidRefreshTokenError,
        ExpiredRefreshTokenError,
        RefreshTokenReuseError,
        InactiveRefreshUserError,
    ],
)
def test_refresh_exception_messages_are_generic(
    exception_class,
):
    assert str(exception_class()) == "Invalid refresh token"


@pytest.mark.parametrize(
    "expire_days",
    [0, -1, 31, True, 1.5, "7", None],
)
def test_invalid_service_expiration(expire_days):
    with pytest.raises(ValueError):
        RefreshTokenService(
            None,
            expire_days=expire_days,
        )


@pytest.mark.parametrize(
    "expire_days",
    [1, 7, 30],
)
def test_valid_service_expiration(expire_days):
    service = RefreshTokenService(
        None,
        expire_days=expire_days,
    )

    assert service is not None


def test_utc_now_is_timezone_aware():
    now = utc_now()

    assert now.tzinfo is UTC


def test_service_rejects_naive_clock():
    service = RefreshTokenService(
        None,
        clock=lambda: datetime(2026, 1, 1),
    )

    with pytest.raises(
        ValueError,
        match="timezone-aware",
    ):
        service._now()
