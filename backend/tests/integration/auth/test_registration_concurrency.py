import asyncio
from uuid import UUID

import pytest
from app.models.refresh_token import RefreshToken
from app.models.user import User
from sqlalchemy import func, select

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

REGISTER_URL = "/api/v1/auth/register"
TIMEOUT = 15


def make_payload(context):
    request = context.registration()

    return {
        "email": str(request.email),
        "full_name": request.full_name,
        "password": request.password.get_secret_value(),
    }


@pytest.mark.parametrize(
    "workers",
    [2, 5, 8],
)
async def test_concurrent_duplicate_registration(
    registration_client,
    auth14_context,
    workers,
):
    payload = make_payload(auth14_context)

    barrier = asyncio.Barrier(workers)

    async def register():
        await barrier.wait()

        return await registration_client.post(
            REGISTER_URL,
            json=payload,
        )

    responses = await asyncio.wait_for(
        asyncio.gather(*(register() for _ in range(workers))),
        timeout=TIMEOUT,
    )

    successful = [response for response in responses if response.status_code == 201]

    conflicts = [response for response in responses if response.status_code == 409]

    assert len(successful) == 1
    assert len(conflicts) == workers - 1

    user_id = UUID(successful[0].json()["user"]["id"])

    async with auth14_context.factory() as session:
        user_count = await session.scalar(
            select(func.count()).select_from(User).where(User.email == payload["email"])
        )

        token_count = await session.scalar(
            select(func.count())
            .select_from(RefreshToken)
            .where(RefreshToken.user_id == user_id)
        )

    assert user_count == 1
    assert token_count == 1


async def test_concurrent_case_insensitive_registration(
    registration_client,
    auth14_context,
):
    first = make_payload(auth14_context)

    second = {
        **first,
        "email": first["email"].upper(),
    }

    barrier = asyncio.Barrier(2)

    async def register(payload):
        await barrier.wait()

        return await registration_client.post(
            REGISTER_URL,
            json=payload,
        )

    responses = await asyncio.wait_for(
        asyncio.gather(
            register(first),
            register(second),
        ),
        timeout=TIMEOUT,
    )

    assert sorted(response.status_code for response in responses) == [201, 409]


async def test_concurrent_distinct_registrations(
    registration_client,
    auth14_context,
):
    workers = 5

    payloads = [make_payload(auth14_context) for _ in range(workers)]

    barrier = asyncio.Barrier(workers)

    async def register(payload):
        await barrier.wait()

        return await registration_client.post(
            REGISTER_URL,
            json=payload,
        )

    responses = await asyncio.wait_for(
        asyncio.gather(*(register(payload) for payload in payloads)),
        timeout=TIMEOUT,
    )

    assert all(response.status_code == 201 for response in responses)

    user_ids = {UUID(response.json()["user"]["id"]) for response in responses}

    assert len(user_ids) == workers

    refresh_tokens = {
        response.json()["tokens"]["refresh_token"] for response in responses
    }

    assert len(refresh_tokens) == workers

    async with auth14_context.factory() as session:
        user_count = await session.scalar(
            select(func.count()).select_from(User).where(User.id.in_(user_ids))
        )

        token_count = await session.scalar(
            select(func.count())
            .select_from(RefreshToken)
            .where(RefreshToken.user_id.in_(user_ids))
        )

    assert user_count == workers
    assert token_count == workers
