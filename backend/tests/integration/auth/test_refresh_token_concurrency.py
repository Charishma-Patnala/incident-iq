"""Concurrent PostgreSQL refresh token security tests."""

import asyncio
from uuid import uuid4

import pytest
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.repositories.refresh_token import RefreshTokenRepository
from app.security.exceptions import (
    InvalidRefreshTokenError,
    RefreshTokenReuseError,
)
from app.services.refresh_token import RefreshTokenResult
from sqlalchemy import delete, select

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

CONCURRENCY_TIMEOUT = 15


async def read_tokens(session_factory, user_id):
    async with session_factory() as session:
        result = await session.scalars(
            select(RefreshToken).where(RefreshToken.user_id == user_id)
        )

        return list(result.all())


async def run_concurrently(*operations):
    """Run operations concurrently with a bounded test duration."""
    return await asyncio.wait_for(
        asyncio.gather(
            *operations,
            return_exceptions=True,
        ),
        timeout=CONCURRENCY_TIMEOUT,
    )


async def test_concurrent_rotation_same_token(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    initial = await refresh_service.issue(refresh_user)

    results = await run_concurrently(
        refresh_service.rotate(initial.refresh_token),
        refresh_service.rotate(initial.refresh_token),
    )

    successes = [result for result in results if isinstance(result, RefreshTokenResult)]

    reuse_errors = [
        result for result in results if isinstance(result, RefreshTokenReuseError)
    ]

    assert len(successes) == 1
    assert len(reuse_errors) == 1

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    assert len(tokens) == 2
    assert all(token.revoked_at is not None for token in tokens)


async def test_many_concurrent_rotations_same_token(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    initial = await refresh_service.issue(refresh_user)

    results = await run_concurrently(
        *[refresh_service.rotate(initial.refresh_token) for _ in range(8)]
    )

    successes = [result for result in results if isinstance(result, RefreshTokenResult)]

    reuse_errors = [
        result for result in results if isinstance(result, RefreshTokenReuseError)
    ]

    assert len(successes) == 1
    assert len(reuse_errors) == 7

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    assert len(tokens) == 2
    assert all(token.revoked_at is not None for token in tokens)


async def test_concurrent_independent_families(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    first = await refresh_service.issue(refresh_user)
    second = await refresh_service.issue(refresh_user)

    results = await run_concurrently(
        refresh_service.rotate(first.refresh_token),
        refresh_service.rotate(second.refresh_token),
    )

    assert all(isinstance(result, RefreshTokenResult) for result in results)

    assert {result.family_id for result in results} == {
        first.family_id,
        second.family_id,
    }

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    assert len(tokens) == 4
    assert sum(token.revoked_at is None for token in tokens) == 2


async def test_concurrent_reuse_and_descendant_rotation(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    first = await refresh_service.issue(refresh_user)

    second = await refresh_service.rotate(first.refresh_token)

    results = await run_concurrently(
        refresh_service.rotate(first.refresh_token),
        refresh_service.rotate(second.refresh_token),
    )

    assert isinstance(
        results[0],
        RefreshTokenReuseError,
    )

    assert isinstance(
        results[1],
        (
            RefreshTokenResult,
            InvalidRefreshTokenError,
        ),
    )

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    assert len(tokens) in (2, 3)

    assert all(token.revoked_at is not None for token in tokens)


async def test_concurrent_logout_and_rotation(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    first = await refresh_service.issue(refresh_user)

    results = await run_concurrently(
        refresh_service.revoke(first.refresh_token),
        refresh_service.rotate(first.refresh_token),
    )

    assert results[0] == 1

    assert isinstance(
        results[1],
        (
            RefreshTokenResult,
            InvalidRefreshTokenError,
        ),
    )

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    assert all(token.revoked_at is not None for token in tokens)


async def test_concurrent_revoke_all_and_rotation(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    first = await refresh_service.issue(refresh_user)

    await refresh_service.issue(refresh_user)

    results = await run_concurrently(
        refresh_service.revoke_all(refresh_user),
        refresh_service.rotate(first.refresh_token),
    )

    assert results[0] == 2

    assert isinstance(
        results[1],
        (
            RefreshTokenResult,
            InvalidRefreshTokenError,
        ),
    )

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    assert all(token.revoked_at is not None for token in tokens)


async def test_concurrent_initial_issuance(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    results = await run_concurrently(
        *[refresh_service.issue(refresh_user) for _ in range(5)]
    )

    assert all(isinstance(result, RefreshTokenResult) for result in results)

    assert len({result.family_id for result in results}) == 5

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    assert len(tokens) == 5
    assert all(token.revoked_at is None for token in tokens)


async def test_different_users_rotate_independently(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    other_user_id = uuid4()

    try:
        async with refresh_session_factory.begin() as session:
            session.add(
                User(
                    id=other_user_id,
                    email=f"refresh-{other_user_id}@example.com",
                    full_name="Second Refresh Test User",
                    password_hash="test-only-placeholder",
                    is_active=True,
                )
            )

        first = await refresh_service.issue(refresh_user)

        second = await refresh_service.issue(other_user_id)

        results = await run_concurrently(
            refresh_service.rotate(first.refresh_token),
            refresh_service.rotate(second.refresh_token),
        )

        assert all(isinstance(result, RefreshTokenResult) for result in results)

        assert results[0].user_id == refresh_user
        assert results[1].user_id == other_user_id

        await refresh_service.revoke_all(refresh_user)

        third = await refresh_service.rotate(results[1].refresh_token)

        assert third.user_id == other_user_id

    finally:
        async with refresh_session_factory.begin() as session:
            await session.execute(delete(User).where(User.id == other_user_id))


async def test_rotation_waits_for_user_row_lock(
    refresh_service,
    refresh_user,
    refresh_session_factory,
    monkeypatch,
):
    initial = await refresh_service.issue(refresh_user)

    lock_attempted = asyncio.Event()

    original_lock_user = RefreshTokenRepository.lock_user

    async def observed_lock_user(self, user_id):
        lock_attempted.set()

        return await original_lock_user(
            self,
            user_id,
        )

    task = None

    try:
        async with refresh_session_factory.begin() as session:
            repository = RefreshTokenRepository(session)

            locked_user = await repository.lock_user(refresh_user)

            assert locked_user is not None

            monkeypatch.setattr(
                RefreshTokenRepository,
                "lock_user",
                observed_lock_user,
            )

            task = asyncio.create_task(refresh_service.rotate(initial.refresh_token))

            await asyncio.wait_for(
                lock_attempted.wait(),
                timeout=CONCURRENCY_TIMEOUT,
            )

            done, _ = await asyncio.wait(
                {task},
                timeout=0.1,
            )

            assert not done

        # The blocking transaction has now committed.
        result = await asyncio.wait_for(
            task,
            timeout=CONCURRENCY_TIMEOUT,
        )

        assert isinstance(
            result,
            RefreshTokenResult,
        )

    finally:
        if task is not None:
            if not task.done():
                task.cancel()

            await asyncio.gather(
                task,
                return_exceptions=True,
            )
