"""Tests for asynchronous password security operations."""

import asyncio
import threading
import time

import pytest
from app.security.password import PasswordService
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

pytestmark = pytest.mark.unit

PASSWORD = "Async-Test-Password-123!"


@pytest.fixture
def service() -> PasswordService:
    hasher = PasswordHash(
        (
            Argon2Hasher(
                time_cost=2,
                memory_cost=1_024,
                parallelism=1,
            ),
        )
    )

    return PasswordService(
        password_hasher=hasher,
        max_concurrent_operations=2,
    )


async def test_async_hash_password(service):
    encoded = await service.hash_password_async(PASSWORD)

    assert encoded.startswith("$argon2id$")


async def test_async_verify_correct_password(service):
    encoded = await service.hash_password_async(PASSWORD)

    verified = await service.verify_password_async(
        PASSWORD,
        encoded,
    )

    assert verified is True


async def test_async_verify_wrong_password(service):
    encoded = await service.hash_password_async(PASSWORD)

    verified = await service.verify_password_async(
        "WrongPassword",
        encoded,
    )

    assert verified is False


async def test_async_verify_malformed_hash(service):
    verified = await service.verify_password_async(
        PASSWORD,
        "invalid-hash",
    )

    assert verified is False


async def test_async_hash_uses_random_salts(service):
    first_hash, second_hash = await asyncio.gather(
        service.hash_password_async(PASSWORD),
        service.hash_password_async(PASSWORD),
    )

    assert first_hash != second_hash


async def test_async_verify_and_update(service):
    encoded = await service.hash_password_async(PASSWORD)

    result = await service.verify_and_update_async(
        PASSWORD,
        encoded,
    )

    assert result.verified is True
    assert result.updated_hash is None


async def test_async_verify_and_update_wrong_password(service):
    encoded = await service.hash_password_async(PASSWORD)

    result = await service.verify_and_update_async(
        "WrongPassword",
        encoded,
    )

    assert result.verified is False
    assert result.updated_hash is None


async def test_async_verify_and_update_old_hash(service):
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

    result = await service.verify_and_update_async(
        PASSWORD,
        old_hash,
    )

    assert result.verified is True
    assert result.updated_hash is not None

    assert await service.verify_password_async(
        PASSWORD,
        result.updated_hash,
    )


async def test_async_dummy_verification(service):
    result = await service.verify_dummy_password_async(PASSWORD)

    assert result is None


async def test_async_invalid_password(service):
    with pytest.raises(ValueError):
        await service.hash_password_async("")


async def test_async_invalid_password_type(service):
    with pytest.raises(TypeError):
        await service.hash_password_async(None)


async def test_async_invalid_dummy_password(service):
    with pytest.raises(ValueError):
        await service.verify_dummy_password_async("")


async def test_hashing_runs_in_worker_thread(
    service,
    monkeypatch,
):
    event_loop_thread = threading.get_ident()
    worker_threads = []

    original_hash = service.hash_password

    def tracked_hash(password):
        worker_threads.append(threading.get_ident())

        return original_hash(password)

    monkeypatch.setattr(
        service,
        "hash_password",
        tracked_hash,
    )

    await service.hash_password_async(PASSWORD)

    assert len(worker_threads) == 1
    assert worker_threads[0] != event_loop_thread


async def test_concurrent_hashing_is_bounded(
    service,
    monkeypatch,
):
    lock = threading.Lock()

    active_operations = 0
    peak_operations = 0

    original_hash = service.hash_password

    def tracked_hash(password):
        nonlocal active_operations
        nonlocal peak_operations

        with lock:
            active_operations += 1

            peak_operations = max(
                peak_operations,
                active_operations,
            )

        try:
            time.sleep(0.02)

            return original_hash(password)
        finally:
            with lock:
                active_operations -= 1

    monkeypatch.setattr(
        service,
        "hash_password",
        tracked_hash,
    )

    results = await asyncio.gather(
        *(service.hash_password_async(f"{PASSWORD}-{index}") for index in range(8))
    )

    assert len(results) == 8
    assert 1 <= peak_operations <= 2
    assert active_operations == 0


async def test_mixed_operations_share_concurrency_limit(
    service,
    monkeypatch,
):
    encoded = service.hash_password(PASSWORD)

    lock = threading.Lock()

    active_operations = 0
    peak_operations = 0

    def track(operation):
        def wrapper(*args):
            nonlocal active_operations
            nonlocal peak_operations

            with lock:
                active_operations += 1

                peak_operations = max(
                    peak_operations,
                    active_operations,
                )

            try:
                time.sleep(0.02)

                return operation(*args)
            finally:
                with lock:
                    active_operations -= 1

        return wrapper

    for name in (
        "hash_password",
        "verify_password",
        "verify_and_update",
        "verify_dummy_password",
    ):
        monkeypatch.setattr(
            service,
            name,
            track(getattr(service, name)),
        )

    results = await asyncio.gather(
        service.hash_password_async(PASSWORD),
        service.verify_password_async(
            PASSWORD,
            encoded,
        ),
        service.verify_and_update_async(
            PASSWORD,
            encoded,
        ),
        service.verify_dummy_password_async(PASSWORD),
    )

    assert len(results) == 4
    assert results[1] is True
    assert results[2].verified is True
    assert results[3] is None

    assert 1 <= peak_operations <= 2
    assert active_operations == 0


async def test_concurrency_slot_released_after_error(
    service,
):
    with pytest.raises(ValueError):
        await service.hash_password_async("")

    encoded = await asyncio.wait_for(
        service.hash_password_async(PASSWORD),
        timeout=5,
    )

    assert encoded.startswith("$argon2id$")
