"""Concurrent login API tests using real PostgreSQL transactions."""

import asyncio

import pytest
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.repositories.user import UserRepository
from app.security.refresh_token import hash_refresh_token
from sqlalchemy import func, select

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

LOGIN_URL = "/api/v1/auth/login"

CONCURRENCY_TIMEOUT = 20


def make_payload(request):
    return {
        "email": str(request.email),
        "password": request.password.get_secret_value(),
    }


@pytest.mark.parametrize("workers", [2, 5, 10])
async def test_concurrent_valid_logins(
    registration_client,
    auth14_context,
    workers,
):
    request = auth14_context.registration()

    registered = await auth14_context.service.register(request)

    barrier = asyncio.Barrier(workers)

    async def worker():
        await barrier.wait()

        return await registration_client.post(
            LOGIN_URL,
            json=make_payload(request),
        )

    responses = await asyncio.wait_for(
        asyncio.gather(*(worker() for _ in range(workers))),
        timeout=CONCURRENCY_TIMEOUT,
    )

    assert all(response.status_code == 200 for response in responses)

    access_tokens = {
        response.json()["tokens"]["access_token"] for response in responses
    }

    refresh_tokens = {
        response.json()["tokens"]["refresh_token"] for response in responses
    }

    assert len(access_tokens) == workers
    assert len(refresh_tokens) == workers

    async with auth14_context.factory() as session:
        tokens = (
            await session.scalars(
                select(RefreshToken).where(RefreshToken.user_id == registered.user.id)
            )
        ).all()

        assert len(tokens) == workers + 1

        assert len({token.family_id for token in tokens}) == workers + 1

        stored_digests = {token.token_hash for token in tokens}

        assert {hash_refresh_token(token) for token in refresh_tokens}.issubset(
            stored_digests
        )

        assert all(token.revoked_at is None for token in tokens)

        user_count = await session.scalar(
            select(func.count()).select_from(User).where(User.email == request.email)
        )

        assert user_count == 1


@pytest.mark.parametrize("workers", [2, 8])
async def test_concurrent_invalid_logins(
    registration_client,
    auth14_context,
    workers,
):
    request = auth14_context.registration()

    registered = await auth14_context.service.register(request)

    barrier = asyncio.Barrier(workers)

    async def worker():
        payload = make_payload(request)
        payload["password"] = "incorrect-password"

        await barrier.wait()

        return await registration_client.post(
            LOGIN_URL,
            json=payload,
        )

    responses = await asyncio.wait_for(
        asyncio.gather(*(worker() for _ in range(workers))),
        timeout=CONCURRENCY_TIMEOUT,
    )

    assert all(response.status_code == 401 for response in responses)

    async with auth14_context.factory() as session:
        count = await session.scalar(
            select(func.count())
            .select_from(RefreshToken)
            .where(RefreshToken.user_id == registered.user.id)
        )

    assert count == 1


async def test_concurrent_mixed_credentials(
    registration_client,
    auth14_context,
):
    request = auth14_context.registration()

    registered = await auth14_context.service.register(request)

    workers = 8

    barrier = asyncio.Barrier(workers)

    async def worker(index):
        payload = make_payload(request)

        if index % 2:
            payload["password"] = "incorrect-password"

        await barrier.wait()

        return await registration_client.post(
            LOGIN_URL,
            json=payload,
        )

    responses = await asyncio.wait_for(
        asyncio.gather(*(worker(index) for index in range(workers))),
        timeout=CONCURRENCY_TIMEOUT,
    )

    statuses = [response.status_code for response in responses]

    assert statuses.count(200) == 4
    assert statuses.count(401) == 4

    async with auth14_context.factory() as session:
        count = await session.scalar(
            select(func.count())
            .select_from(RefreshToken)
            .where(RefreshToken.user_id == registered.user.id)
        )

    assert count == 5


async def test_deactivation_during_password_verification(
    registration_client,
    auth14_context,
    monkeypatch,
):
    request = auth14_context.registration()

    registered = await auth14_context.service.register(request)

    verification_started = asyncio.Event()
    continue_verification = asyncio.Event()

    original_verify = auth14_context.passwords.verify_and_update_async

    async def paused_verify(password, password_hash):
        result = await original_verify(
            password,
            password_hash,
        )

        verification_started.set()

        await continue_verification.wait()

        return result

    monkeypatch.setattr(
        auth14_context.passwords,
        "verify_and_update_async",
        paused_verify,
    )

    task = asyncio.create_task(
        registration_client.post(
            LOGIN_URL,
            json=make_payload(request),
        )
    )

    try:
        await asyncio.wait_for(
            verification_started.wait(),
            timeout=CONCURRENCY_TIMEOUT,
        )

        async with auth14_context.factory.begin() as session:
            repository = UserRepository(session)

            await repository.set_active(
                registered.user.id,
                is_active=False,
            )

        continue_verification.set()

        response = await asyncio.wait_for(
            task,
            timeout=CONCURRENCY_TIMEOUT,
        )

        assert response.status_code == 401

    finally:
        continue_verification.set()

        if not task.done():
            task.cancel()

        await asyncio.gather(
            task,
            return_exceptions=True,
        )

    async with auth14_context.factory() as session:
        count = await session.scalar(
            select(func.count())
            .select_from(RefreshToken)
            .where(RefreshToken.user_id == registered.user.id)
        )

    assert count == 1
