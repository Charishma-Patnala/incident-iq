"""Concurrent refresh and logout HTTP operations."""

import asyncio

import pytest
from app.models.refresh_token import RefreshToken
from app.schemas.auth import LoginRequest
from sqlalchemy import select

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

REFRESH_URL = "/api/v1/auth/refresh"
LOGOUT_URL = "/api/v1/auth/logout"

TIMEOUT = 20


@pytest.fixture
async def registered_session(auth14_context):
    request = auth14_context.registration()
    result = await auth14_context.service.register(request)

    return request, result


def raw_refresh(result):
    return result.tokens.refresh_token.get_secret_value()


async def user_tokens(context, user_id):
    async with context.factory() as session:
        return (
            await session.scalars(
                select(RefreshToken).where(RefreshToken.user_id == user_id)
            )
        ).all()


@pytest.mark.parametrize("workers", [2, 5, 10])
async def test_concurrent_refresh_detects_reuse(
    registration_client,
    registered_session,
    auth14_context,
    workers,
):
    _, registered = registered_session
    token = raw_refresh(registered)

    barrier = asyncio.Barrier(workers)

    async def worker():
        await barrier.wait()

        return await registration_client.post(
            REFRESH_URL,
            json={"refresh_token": token},
        )

    responses = await asyncio.wait_for(
        asyncio.gather(*(worker() for _ in range(workers))),
        timeout=TIMEOUT,
    )

    statuses = [response.status_code for response in responses]

    assert statuses.count(200) == 1
    assert statuses.count(401) == workers - 1

    records = await user_tokens(
        auth14_context,
        registered.user.id,
    )

    assert len(records) == 2
    assert len({record.family_id for record in records}) == 1

    assert all(record.revoked_at is not None for record in records)

    successful = next(response for response in responses if response.status_code == 200)

    replacement = successful.json()["refresh_token"]

    rejected = await registration_client.post(
        REFRESH_URL,
        json={"refresh_token": replacement},
    )

    assert rejected.status_code == 401


@pytest.mark.parametrize("workers", [2, 8])
async def test_concurrent_logout_is_idempotent(
    registration_client,
    registered_session,
    auth14_context,
    workers,
):
    _, registered = registered_session
    token = raw_refresh(registered)

    barrier = asyncio.Barrier(workers)

    async def worker():
        await barrier.wait()

        return await registration_client.post(
            LOGOUT_URL,
            json={"refresh_token": token},
        )

    responses = await asyncio.wait_for(
        asyncio.gather(*(worker() for _ in range(workers))),
        timeout=TIMEOUT,
    )

    assert all(response.status_code == 200 for response in responses)

    assert all(
        response.json() == {"message": "Successfully logged out"}
        for response in responses
    )

    records = await user_tokens(
        auth14_context,
        registered.user.id,
    )

    assert len(records) == 1
    assert records[0].revoked_at is not None


async def test_concurrent_refresh_and_logout(
    registration_client,
    registered_session,
    auth14_context,
):
    _, registered = registered_session
    token = raw_refresh(registered)

    barrier = asyncio.Barrier(2)

    async def worker(endpoint):
        await barrier.wait()

        return await registration_client.post(
            endpoint,
            json={"refresh_token": token},
        )

    refreshed, logged_out = await asyncio.wait_for(
        asyncio.gather(
            worker(REFRESH_URL),
            worker(LOGOUT_URL),
        ),
        timeout=TIMEOUT,
    )

    assert logged_out.status_code == 200
    assert refreshed.status_code in {200, 401}

    records = await user_tokens(
        auth14_context,
        registered.user.id,
    )

    expected_count = 2 if refreshed.status_code == 200 else 1

    assert len(records) == expected_count

    assert all(record.revoked_at is not None for record in records)

    if refreshed.status_code == 200:
        replacement = refreshed.json()["refresh_token"]

        rejected = await registration_client.post(
            REFRESH_URL,
            json={"refresh_token": replacement},
        )

        assert rejected.status_code == 401


@pytest.mark.parametrize("workers", [2, 5])
async def test_independent_families_refresh_concurrently(
    registration_client,
    registered_session,
    auth14_context,
    workers,
):
    request, registered = registered_session

    credentials = [raw_refresh(registered)]

    for _ in range(workers - 1):
        independent = await auth14_context.service.login(
            LoginRequest(
                email=request.email,
                password=request.password,
            )
        )

        credentials.append(raw_refresh(independent))

    barrier = asyncio.Barrier(workers)

    async def worker(token):
        await barrier.wait()

        return await registration_client.post(
            REFRESH_URL,
            json={"refresh_token": token},
        )

    responses = await asyncio.wait_for(
        asyncio.gather(*(worker(token) for token in credentials)),
        timeout=TIMEOUT,
    )

    assert all(response.status_code == 200 for response in responses)

    replacements = {response.json()["refresh_token"] for response in responses}

    assert len(replacements) == workers

    records = await user_tokens(
        auth14_context,
        registered.user.id,
    )

    assert len(records) == workers * 2

    assert len({record.family_id for record in records}) == workers

    active = [record for record in records if record.revoked_at is None]

    assert len(active) == workers

    assert len({record.family_id for record in active}) == workers
