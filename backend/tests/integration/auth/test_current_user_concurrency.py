"""Concurrency and request isolation tests for the profile API."""

import asyncio
from uuid import uuid4

import pytest
from app.api.dependencies.current_user import get_current_user_db
from app.main import app
from app.models.refresh_token import RefreshToken
from app.models.user import User
from sqlalchemy import func, select, update

PROFILE_URL = "/api/v1/auth/me"

EXPECTED_AUTHENTICATION_ERROR = {
    "detail": {
        "code": "INVALID_ACCESS_TOKEN",
        "message": "Invalid or missing access token",
    }
}

CONCURRENT_REQUESTS = 20
REQUEST_TIMEOUT_SECONDS = 30


def bearer_headers(token: str) -> dict[str, str]:
    """Build request-specific authentication headers."""
    return {"Authorization": f"Bearer {token}"}


def access_token(account) -> str:
    """Extract an access token from a test authentication response."""
    return account.tokens.access_token.get_secret_value()


def assert_profile(response, account) -> None:
    """Verify that a response belongs to the expected user."""
    assert response.status_code == 200

    profile = response.json()

    assert profile["id"] == str(account.user.id)
    assert profile["email"] == account.user.email
    assert profile["full_name"] == account.user.full_name
    assert profile["is_active"] is True

    assert set(profile) == {
        "id",
        "email",
        "full_name",
        "is_active",
        "created_at",
        "updated_at",
    }

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


def assert_unauthorized(response) -> None:
    """Verify the standardized authentication failure response."""
    assert response.status_code == 401
    assert response.json() == EXPECTED_AUTHENTICATION_ERROR
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


async def run_concurrently(*requests):
    """Execute requests concurrently with a bounded timeout."""
    tasks = [asyncio.create_task(request) for request in requests]

    try:
        return await asyncio.wait_for(
            asyncio.gather(*tasks),
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()

        await asyncio.gather(
            *tasks,
            return_exceptions=True,
        )


@pytest.mark.asyncio
async def test_concurrent_requests_for_same_user(
    profile_client,
    auth14_context,
):
    account = await auth14_context.service.register(auth14_context.registration())

    token = access_token(account)

    responses = await run_concurrently(
        *[
            profile_client.get(
                PROFILE_URL,
                headers=bearer_headers(token),
            )
            for _ in range(CONCURRENT_REQUESTS)
        ]
    )

    assert len(responses) == CONCURRENT_REQUESTS

    for response in responses:
        assert_profile(response, account)

    request_ids = [response.headers["x-request-id"] for response in responses]

    assert len(set(request_ids)) == CONCURRENT_REQUESTS


@pytest.mark.asyncio
async def test_concurrent_requests_for_different_users(
    profile_client,
    auth14_context,
):
    accounts = []

    for _ in range(5):
        account = await auth14_context.service.register(auth14_context.registration())
        accounts.append(account)

    expected_accounts = accounts * 4

    responses = await run_concurrently(
        *[
            profile_client.get(
                PROFILE_URL,
                headers=bearer_headers(access_token(account)),
            )
            for account in expected_accounts
        ]
    )

    assert len(responses) == CONCURRENT_REQUESTS

    for response, account in zip(
        responses,
        expected_accounts,
        strict=True,
    ):
        assert_profile(response, account)

    returned_user_ids = {response.json()["id"] for response in responses}

    expected_user_ids = {str(account.user.id) for account in accounts}

    assert returned_user_ids == expected_user_ids


@pytest.mark.asyncio
async def test_concurrent_valid_and_invalid_credentials(
    profile_client,
    auth14_context,
):
    account = await auth14_context.service.register(auth14_context.registration())

    valid_token = access_token(account)

    tokens = [
        valid_token,
        "invalid.jwt.token",
        valid_token,
        "malformed-token",
    ] * 5

    responses = await run_concurrently(
        *[
            profile_client.get(
                PROFILE_URL,
                headers=bearer_headers(token),
            )
            for token in tokens
        ]
    )

    for response, token in zip(
        responses,
        tokens,
        strict=True,
    ):
        if token == valid_token:
            assert_profile(response, account)
        else:
            assert_unauthorized(response)

    assert sum(response.status_code == 200 for response in responses) == 10

    assert sum(response.status_code == 401 for response in responses) == 10


@pytest.mark.asyncio
async def test_concurrent_active_and_inactive_users(
    profile_client,
    auth14_context,
):
    active_account = await auth14_context.service.register(
        auth14_context.registration()
    )

    inactive_account = await auth14_context.service.register(
        auth14_context.registration()
    )

    async with auth14_context.factory.begin() as session:
        await session.execute(
            update(User)
            .where(User.id == inactive_account.user.id)
            .values(is_active=False)
        )

    expected_accounts = [
        active_account,
        inactive_account,
    ] * 10

    responses = await run_concurrently(
        *[
            profile_client.get(
                PROFILE_URL,
                headers=bearer_headers(access_token(account)),
            )
            for account in expected_accounts
        ]
    )

    for response, account in zip(
        responses,
        expected_accounts,
        strict=True,
    ):
        if account.user.id == active_account.user.id:
            assert_profile(response, active_account)
        else:
            assert_unauthorized(response)


@pytest.mark.asyncio
async def test_concurrent_existing_and_nonexistent_users(
    profile_client,
    auth14_context,
):
    account = await auth14_context.service.register(auth14_context.registration())

    valid_token = access_token(account)

    nonexistent_user_token = auth14_context.jwt.create_access_token(uuid4())

    tokens = [
        valid_token,
        nonexistent_user_token,
    ] * 10

    responses = await run_concurrently(
        *[
            profile_client.get(
                PROFILE_URL,
                headers=bearer_headers(token),
            )
            for token in tokens
        ]
    )

    for response, token in zip(
        responses,
        tokens,
        strict=True,
    ):
        if token == valid_token:
            assert_profile(response, account)
        else:
            assert_unauthorized(response)


@pytest.mark.asyncio
async def test_concurrent_requests_cannot_override_identity(
    profile_client,
    auth14_context,
):
    first_account = await auth14_context.service.register(auth14_context.registration())

    second_account = await auth14_context.service.register(
        auth14_context.registration()
    )

    requests = []

    for _ in range(10):
        requests.append(
            profile_client.get(
                PROFILE_URL,
                headers=bearer_headers(access_token(first_account)),
                params={
                    "user_id": str(second_account.user.id),
                    "email": second_account.user.email,
                },
            )
        )

        requests.append(
            profile_client.get(
                PROFILE_URL,
                headers=bearer_headers(access_token(second_account)),
                params={
                    "user_id": str(first_account.user.id),
                    "email": first_account.user.email,
                },
            )
        )

    responses = await run_concurrently(*requests)

    expected_accounts = [
        first_account,
        second_account,
    ] * 10

    for response, account in zip(
        responses,
        expected_accounts,
        strict=True,
    ):
        assert_profile(response, account)


@pytest.mark.asyncio
async def test_concurrent_requests_use_independent_sessions(
    profile_client,
    auth14_context,
):
    first_account = await auth14_context.service.register(auth14_context.registration())

    second_account = await auth14_context.service.register(
        auth14_context.registration()
    )

    observed_sessions = []
    both_sessions_ready = asyncio.Event()
    closed_sessions = []

    async def tracked_database():
        async with auth14_context.factory() as session:
            observed_sessions.append(session)

            if len(observed_sessions) == 2:
                both_sessions_ready.set()

            try:
                await asyncio.wait_for(
                    both_sessions_ready.wait(),
                    timeout=10,
                )

                yield session
            finally:
                closed_sessions.append(session)

    previous_override = app.dependency_overrides[get_current_user_db]

    app.dependency_overrides[get_current_user_db] = tracked_database

    try:
        first_response, second_response = await run_concurrently(
            profile_client.get(
                PROFILE_URL,
                headers=bearer_headers(access_token(first_account)),
            ),
            profile_client.get(
                PROFILE_URL,
                headers=bearer_headers(access_token(second_account)),
            ),
        )
    finally:
        app.dependency_overrides[get_current_user_db] = previous_override

    assert_profile(first_response, first_account)
    assert_profile(second_response, second_account)

    assert both_sessions_ready.is_set()

    assert len(observed_sessions) == 2
    assert observed_sessions[0] is not observed_sessions[1]

    assert len(closed_sessions) == 2
    assert set(closed_sessions) == set(observed_sessions)

    for session in observed_sessions:
        assert not session.in_transaction()


@pytest.mark.asyncio
async def test_concurrent_profile_reads_do_not_modify_state(
    profile_client,
    auth14_context,
):
    account = await auth14_context.service.register(auth14_context.registration())

    user_id = account.user.id

    async def read_database_state():
        async with auth14_context.factory() as session:
            user_result = await session.execute(
                select(
                    User.id,
                    User.email,
                    User.full_name,
                    User.password_hash,
                    User.is_active,
                    User.created_at,
                    User.updated_at,
                ).where(User.id == user_id)
            )

            user_state = tuple(user_result.one())

            token_result = await session.execute(
                select(func.count())
                .select_from(RefreshToken)
                .where(RefreshToken.user_id == user_id)
            )

            token_count = token_result.scalar_one()

            return user_state, token_count

    before_state = await read_database_state()

    responses = await run_concurrently(
        *[
            profile_client.get(
                PROFILE_URL,
                headers=bearer_headers(access_token(account)),
            )
            for _ in range(CONCURRENT_REQUESTS)
        ]
    )

    for response in responses:
        assert_profile(response, account)

    after_state = await read_database_state()

    assert after_state == before_state
