"""Unit tests for password hashing and verification."""

from dataclasses import FrozenInstanceError

import pytest
from app.security.password import (
    ARGON2_HASH_LENGTH,
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_SALT_LENGTH,
    ARGON2_TIME_COST,
    MAX_CONCURRENT_HASH_OPERATIONS,
    MAX_PASSWORD_BYTES,
    PasswordService,
    PasswordVerificationResult,
    get_password_service,
)
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

pytestmark = pytest.mark.unit

PASSWORD = "IncidentIQ-Test-Password-123!"


@pytest.fixture(scope="module")
def service() -> PasswordService:
    """Use lower-cost Argon2 parameters for fast unit tests."""

    hasher = PasswordHash(
        (
            Argon2Hasher(
                time_cost=2,
                memory_cost=1_024,
                parallelism=1,
                hash_len=32,
                salt_len=16,
            ),
        )
    )

    return PasswordService(password_hasher=hasher)


@pytest.fixture(scope="module")
def encoded_hash(service: PasswordService) -> str:
    return service.hash_password(PASSWORD)


def test_default_argon2_parameters():
    assert ARGON2_MEMORY_COST == 65_536
    assert ARGON2_TIME_COST == 3
    assert ARGON2_PARALLELISM == 4
    assert ARGON2_HASH_LENGTH == 32
    assert ARGON2_SALT_LENGTH == 16


def test_default_security_limits():
    assert MAX_PASSWORD_BYTES == 1_024
    assert MAX_CONCURRENT_HASH_OPERATIONS == 2


def test_production_hash_parameters():
    service = PasswordService()

    encoded = service.hash_password(PASSWORD)

    assert encoded.startswith("$argon2id$v=19$")
    assert "$m=65536,t=3,p=4$" in encoded
    assert len(encoded) <= 255


def test_hash_returns_string(encoded_hash):
    assert isinstance(encoded_hash, str)


def test_hash_uses_argon2id(encoded_hash):
    assert encoded_hash.startswith("$argon2id$")


def test_hash_does_not_store_plaintext(encoded_hash):
    assert PASSWORD not in encoded_hash


def test_hash_fits_database_column(encoded_hash):
    assert len(encoded_hash) <= 255


def test_random_salts_generate_different_hashes(service):
    first_hash = service.hash_password(PASSWORD)
    second_hash = service.hash_password(PASSWORD)

    assert first_hash != second_hash

    assert service.verify_password(
        PASSWORD,
        first_hash,
    )

    assert service.verify_password(
        PASSWORD,
        second_hash,
    )


def test_correct_password_is_verified(service, encoded_hash):
    assert (
        service.verify_password(
            PASSWORD,
            encoded_hash,
        )
        is True
    )


@pytest.mark.parametrize(
    "password",
    [
        "WrongPassword123!",
        "incidentiq-test-password-123!",
        PASSWORD + " ",
        " " + PASSWORD,
        PASSWORD[:-1],
    ],
)
def test_incorrect_password_is_rejected(
    service,
    encoded_hash,
    password,
):
    assert (
        service.verify_password(
            password,
            encoded_hash,
        )
        is False
    )


@pytest.mark.parametrize(
    "password",
    [
        "a",
        " ",
        "  Password123!  ",
        "Password\tWith\nWhitespace",
        "ContraseñaSegura123!",
        "安全なパスワード123!",
        "తెలుగుPassword123!",
        "Password123!🔐",
        "é",
        "e\u0301",
        "a" * MAX_PASSWORD_BYTES,
        "🔐" * (MAX_PASSWORD_BYTES // 4),
    ],
)
def test_password_round_trip(service, password):
    encoded = service.hash_password(password)

    assert (
        service.verify_password(
            password,
            encoded,
        )
        is True
    )


def test_password_whitespace_is_preserved(service):
    encoded = service.hash_password(" Password123! ")

    assert (
        service.verify_password(
            "Password123!",
            encoded,
        )
        is False
    )


def test_password_case_is_preserved(service):
    encoded = service.hash_password("Password123!")

    assert (
        service.verify_password(
            "password123!",
            encoded,
        )
        is False
    )


def test_unicode_is_not_normalized(service):
    encoded = service.hash_password("é")

    assert (
        service.verify_password(
            "e\u0301",
            encoded,
        )
        is False
    )


@pytest.mark.parametrize(
    "password",
    [
        "",
        "a" * (MAX_PASSWORD_BYTES + 1),
        "🔐" * ((MAX_PASSWORD_BYTES // 4) + 1),
        "\ud800",
    ],
)
def test_invalid_password_value(service, password):
    with pytest.raises(ValueError):
        service.hash_password(password)


@pytest.mark.parametrize(
    "password",
    [
        None,
        123,
        True,
        b"Password123!",
        ["Password123!"],
    ],
)
def test_invalid_password_type(service, password):
    with pytest.raises(TypeError):
        service.hash_password(password)


@pytest.mark.parametrize(
    "encoded",
    [
        "",
        "not-a-password-hash",
        "plaintext-password",
        "$unknown$hash",
        "$argon2id$invalid",
        "$argon2id$v=19$m=1024,t=2,p=1$bad$bad",
        None,
        123,
        b"invalid-hash",
    ],
)
def test_invalid_hash_is_rejected(service, encoded):
    assert (
        service.verify_password(
            PASSWORD,
            encoded,
        )
        is False
    )


def test_invalid_password_is_rejected_during_verification(
    service,
    encoded_hash,
):
    with pytest.raises(ValueError):
        service.verify_password("", encoded_hash)


def test_verify_and_update_current_hash(
    service,
    encoded_hash,
):
    result = service.verify_and_update(
        PASSWORD,
        encoded_hash,
    )

    assert result.verified is True
    assert result.updated_hash is None


def test_verify_and_update_wrong_password(
    service,
    encoded_hash,
):
    result = service.verify_and_update(
        "WrongPassword",
        encoded_hash,
    )

    assert result.verified is False
    assert result.updated_hash is None


@pytest.mark.parametrize(
    "encoded",
    [
        "",
        "invalid-hash",
        "$unknown$hash",
        "$argon2id$invalid",
        None,
        123,
    ],
)
def test_verify_and_update_invalid_hash(service, encoded):
    result = service.verify_and_update(
        PASSWORD,
        encoded,
    )

    assert result.verified is False
    assert result.updated_hash is None


def test_verify_and_update_invalid_password(
    service,
    encoded_hash,
):
    with pytest.raises(ValueError):
        service.verify_and_update("", encoded_hash)


def test_verify_and_update_upgrades_old_hash(service):
    old_hasher = PasswordHash(
        (
            Argon2Hasher(
                time_cost=1,
                memory_cost=512,
                parallelism=1,
                hash_len=32,
                salt_len=16,
            ),
        )
    )

    old_hash = old_hasher.hash(PASSWORD)

    result = service.verify_and_update(
        PASSWORD,
        old_hash,
    )

    assert result.verified is True
    assert result.updated_hash is not None
    assert result.updated_hash != old_hash

    assert "$m=1024,t=2,p=1$" in result.updated_hash

    assert service.verify_password(
        PASSWORD,
        result.updated_hash,
    )

    upgraded_result = service.verify_and_update(
        PASSWORD,
        result.updated_hash,
    )

    assert upgraded_result.verified is True
    assert upgraded_result.updated_hash is None


def test_wrong_password_does_not_upgrade_old_hash(service):
    old_hasher = PasswordHash(
        (
            Argon2Hasher(
                time_cost=1,
                memory_cost=512,
                parallelism=1,
            ),
        )
    )

    old_hash = old_hasher.hash(PASSWORD)

    result = service.verify_and_update(
        "WrongPassword",
        old_hash,
    )

    assert result.verified is False
    assert result.updated_hash is None


def test_dummy_verification_returns_none(service):
    assert service.verify_dummy_password(PASSWORD) is None


def test_dummy_hash_is_reused(service):
    original_dummy_hash = service._dummy_hash

    service.verify_dummy_password(PASSWORD)
    service.verify_dummy_password("AnotherPassword123!")

    assert service._dummy_hash == original_dummy_hash


def test_dummy_hash_uses_argon2id(service):
    assert service._dummy_hash.startswith("$argon2id$")


def test_dummy_verification_rejects_invalid_password(service):
    with pytest.raises(ValueError):
        service.verify_dummy_password("")


@pytest.mark.parametrize("limit", [0, -1, -10])
def test_invalid_concurrency_limit(limit):
    with pytest.raises(
        ValueError,
        match="Maximum concurrent operations",
    ):
        PasswordService(max_concurrent_operations=limit)


def test_custom_concurrency_limit():
    hasher = PasswordHash(
        (
            Argon2Hasher(
                memory_cost=512,
                time_cost=1,
                parallelism=1,
            ),
        )
    )

    service = PasswordService(
        password_hasher=hasher,
        max_concurrent_operations=3,
    )

    assert service._limiter.total_tokens == 3


def test_verification_result_defaults():
    result = PasswordVerificationResult(verified=False)

    assert result.verified is False
    assert result.updated_hash is None


def test_verification_result_is_immutable():
    result = PasswordVerificationResult(verified=True)

    with pytest.raises(FrozenInstanceError):
        result.verified = False


def test_password_service_is_cached():
    get_password_service.cache_clear()

    try:
        first_service = get_password_service()
        second_service = get_password_service()

        assert first_service is second_service
    finally:
        get_password_service.cache_clear()
