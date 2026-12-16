"""PostgreSQL integration tests for refresh token lifecycle."""

from datetime import timedelta
from uuid import uuid4

import pytest
from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.repositories.refresh_token import RefreshTokenRepository
from app.security.exceptions import (
    ExpiredRefreshTokenError,
    InactiveRefreshUserError,
    InvalidRefreshTokenError,
    RefreshTokenReuseError,
)
from app.security.refresh_token import (
    generate_refresh_token,
    hash_refresh_token,
)
from sqlalchemy import select, update

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


async def read_tokens(session_factory, user_id):
    """Read committed token state through an independent session."""
    async with session_factory() as session:
        result = await session.scalars(
            select(RefreshToken).where(RefreshToken.user_id == user_id)
        )

        return list(result.all())


async def test_issue_creates_refresh_token(
    refresh_service,
    refresh_user,
):
    result = await refresh_service.issue(refresh_user)

    assert result.user_id == refresh_user
    assert len(result.refresh_token) == 43


async def test_issue_persists_only_digest(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    result = await refresh_service.issue(refresh_user)

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    assert len(tokens) == 1

    token = tokens[0]

    assert token.id == result.token_id
    assert token.token_hash == hash_refresh_token(result.refresh_token)
    assert token.token_hash != result.refresh_token


async def test_issue_sets_absolute_expiration(
    refresh_service,
    refresh_user,
    refresh_clock,
):
    result = await refresh_service.issue(refresh_user)

    assert result.expires_at == (refresh_clock.current + timedelta(days=7))


async def test_issue_creates_independent_families(
    refresh_service,
    refresh_user,
):
    first = await refresh_service.issue(refresh_user)
    second = await refresh_service.issue(refresh_user)

    assert first.family_id != second.family_id
    assert first.token_id != second.token_id
    assert first.refresh_token != second.refresh_token


async def test_issue_rejects_unknown_user(
    refresh_service,
):
    with pytest.raises(InactiveRefreshUserError):
        await refresh_service.issue(uuid4())


async def test_issue_rejects_inactive_user(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    async with refresh_session_factory.begin() as session:
        await session.execute(
            update(User).where(User.id == refresh_user).values(is_active=False)
        )

    with pytest.raises(InactiveRefreshUserError):
        await refresh_service.issue(refresh_user)


async def test_rotation_returns_new_token(
    refresh_service,
    refresh_user,
):
    first = await refresh_service.issue(refresh_user)

    second = await refresh_service.rotate(first.refresh_token)

    assert first.refresh_token != second.refresh_token
    assert first.token_id != second.token_id
    assert first.user_id == second.user_id


async def test_rotation_preserves_family(
    refresh_service,
    refresh_user,
):
    first = await refresh_service.issue(refresh_user)

    second = await refresh_service.rotate(first.refresh_token)

    assert first.family_id == second.family_id


async def test_rotation_preserves_original_expiration(
    refresh_service,
    refresh_user,
    refresh_clock,
):
    first = await refresh_service.issue(refresh_user)

    refresh_clock.current += timedelta(days=3)

    second = await refresh_service.rotate(first.refresh_token)

    assert first.expires_at == second.expires_at


async def test_rotation_persists_replacement_relationship(
    refresh_service,
    refresh_user,
    refresh_session_factory,
    refresh_clock,
):
    first = await refresh_service.issue(refresh_user)

    refresh_clock.current += timedelta(minutes=5)

    second = await refresh_service.rotate(first.refresh_token)

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    by_id = {token.id: token for token in tokens}

    original = by_id[first.token_id]
    replacement = by_id[second.token_id]

    assert len(tokens) == 2
    assert original.revoked_at == refresh_clock.current
    assert original.replaced_by_id == replacement.id
    assert replacement.revoked_at is None
    assert replacement.replaced_by_id is None
    assert replacement.family_id == original.family_id


async def test_multiple_sequential_rotations(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    initial = await refresh_service.issue(refresh_user)
    current = initial

    for _ in range(5):
        current = await refresh_service.rotate(current.refresh_token)

        assert current.family_id == initial.family_id
        assert current.expires_at == initial.expires_at

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    unrevoked = [token for token in tokens if token.revoked_at is None]

    assert len(tokens) == 6
    assert len(unrevoked) == 1
    assert unrevoked[0].id == current.token_id


@pytest.mark.parametrize(
    "raw_token",
    [None, "", "short", "a" * 44, "a" * 42 + "."],
)
async def test_rotation_rejects_malformed_tokens(
    refresh_service,
    raw_token,
):
    with pytest.raises(InvalidRefreshTokenError):
        await refresh_service.rotate(raw_token)


async def test_rotation_rejects_unknown_token(
    refresh_service,
):
    unknown = generate_refresh_token()

    with pytest.raises(InvalidRefreshTokenError):
        await refresh_service.rotate(unknown.raw_token)


async def test_rotation_rejects_expired_token(
    refresh_service,
    refresh_user,
    refresh_clock,
):
    first = await refresh_service.issue(refresh_user)

    refresh_clock.current += timedelta(days=8)

    with pytest.raises(ExpiredRefreshTokenError):
        await refresh_service.rotate(first.refresh_token)


async def test_rotation_rejects_exact_expiration_boundary(
    refresh_service,
    refresh_user,
    refresh_clock,
):
    first = await refresh_service.issue(refresh_user)

    refresh_clock.current = first.expires_at

    with pytest.raises(ExpiredRefreshTokenError):
        await refresh_service.rotate(first.refresh_token)


async def test_rotation_allowed_before_expiration(
    refresh_service,
    refresh_user,
    refresh_clock,
):
    first = await refresh_service.issue(refresh_user)

    refresh_clock.current = first.expires_at - timedelta(seconds=1)

    second = await refresh_service.rotate(first.refresh_token)

    assert second.expires_at == first.expires_at


async def test_reuse_detection_revokes_family(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    first = await refresh_service.issue(refresh_user)

    second = await refresh_service.rotate(first.refresh_token)

    with pytest.raises(RefreshTokenReuseError):
        await refresh_service.rotate(first.refresh_token)

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    assert len(tokens) == 2
    assert all(token.revoked_at is not None for token in tokens)

    with pytest.raises(InvalidRefreshTokenError):
        await refresh_service.rotate(second.refresh_token)


async def test_reuse_revokes_latest_descendant(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    first = await refresh_service.issue(refresh_user)

    second = await refresh_service.rotate(first.refresh_token)

    third = await refresh_service.rotate(second.refresh_token)

    with pytest.raises(RefreshTokenReuseError):
        await refresh_service.rotate(first.refresh_token)

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    assert len(tokens) == 3
    assert all(token.revoked_at is not None for token in tokens)

    with pytest.raises(InvalidRefreshTokenError):
        await refresh_service.rotate(third.refresh_token)


async def test_reuse_does_not_revoke_other_families(
    refresh_service,
    refresh_user,
):
    first = await refresh_service.issue(refresh_user)
    independent = await refresh_service.issue(refresh_user)

    await refresh_service.rotate(first.refresh_token)

    with pytest.raises(RefreshTokenReuseError):
        await refresh_service.rotate(first.refresh_token)

    replacement = await refresh_service.rotate(independent.refresh_token)

    assert replacement.family_id == independent.family_id


async def test_reuse_after_expiration_is_rejected(
    refresh_service,
    refresh_user,
    refresh_clock,
):
    first = await refresh_service.issue(refresh_user)

    await refresh_service.rotate(first.refresh_token)

    refresh_clock.current = first.expires_at

    with pytest.raises(ExpiredRefreshTokenError):
        await refresh_service.rotate(first.refresh_token)


async def test_inactive_user_rotation_revokes_all_sessions(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    first = await refresh_service.issue(refresh_user)

    await refresh_service.issue(refresh_user)

    async with refresh_session_factory.begin() as session:
        await session.execute(
            update(User).where(User.id == refresh_user).values(is_active=False)
        )

    with pytest.raises(InactiveRefreshUserError):
        await refresh_service.rotate(first.refresh_token)

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    assert len(tokens) == 2
    assert all(token.revoked_at is not None for token in tokens)


async def test_logout_revokes_family(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    first = await refresh_service.issue(refresh_user)

    count = await refresh_service.revoke(first.refresh_token)

    assert count == 1

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    assert tokens[0].revoked_at is not None


async def test_logout_is_idempotent(
    refresh_service,
    refresh_user,
):
    first = await refresh_service.issue(refresh_user)

    assert await refresh_service.revoke(first.refresh_token) == 1

    assert await refresh_service.revoke(first.refresh_token) == 0


async def test_logout_blocks_future_rotation(
    refresh_service,
    refresh_user,
):
    first = await refresh_service.issue(refresh_user)

    await refresh_service.revoke(first.refresh_token)

    with pytest.raises(InvalidRefreshTokenError):
        await refresh_service.rotate(first.refresh_token)


async def test_logout_using_rotated_token_revokes_family(
    refresh_service,
    refresh_user,
):
    first = await refresh_service.issue(refresh_user)

    second = await refresh_service.rotate(first.refresh_token)

    assert await refresh_service.revoke(first.refresh_token) == 1

    with pytest.raises(InvalidRefreshTokenError):
        await refresh_service.rotate(second.refresh_token)


async def test_logout_preserves_independent_family(
    refresh_service,
    refresh_user,
):
    first = await refresh_service.issue(refresh_user)
    second = await refresh_service.issue(refresh_user)

    await refresh_service.revoke(first.refresh_token)

    replacement = await refresh_service.rotate(second.refresh_token)

    assert replacement.family_id == second.family_id


@pytest.mark.parametrize(
    "raw_token",
    [None, "", "invalid", "a" * 44],
)
async def test_logout_with_malformed_token_is_noop(
    refresh_service,
    raw_token,
):
    assert await refresh_service.revoke(raw_token) == 0


async def test_logout_with_unknown_token_is_noop(
    refresh_service,
):
    unknown = generate_refresh_token()

    assert await refresh_service.revoke(unknown.raw_token) == 0


async def test_logout_with_expired_token_is_noop(
    refresh_service,
    refresh_user,
    refresh_clock,
):
    first = await refresh_service.issue(refresh_user)

    refresh_clock.current = first.expires_at

    assert await refresh_service.revoke(first.refresh_token) == 0


async def test_revoke_all_sessions(
    refresh_service,
    refresh_user,
    refresh_session_factory,
):
    for _ in range(3):
        await refresh_service.issue(refresh_user)

    count = await refresh_service.revoke_all(refresh_user)

    assert count == 3

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    assert len(tokens) == 3
    assert all(token.revoked_at is not None for token in tokens)


async def test_revoke_all_is_idempotent(
    refresh_service,
    refresh_user,
):
    await refresh_service.issue(refresh_user)

    assert await refresh_service.revoke_all(refresh_user) == 1

    assert await refresh_service.revoke_all(refresh_user) == 0


async def test_revoke_all_unknown_user(
    refresh_service,
):
    assert await refresh_service.revoke_all(uuid4()) == 0


async def test_rotation_rolls_back_on_failure(
    refresh_service,
    refresh_user,
    refresh_session_factory,
    monkeypatch,
):
    first = await refresh_service.issue(refresh_user)

    original_mark_rotated = RefreshTokenRepository.mark_rotated

    async def failing_mark_rotated(
        self,
        *args,
        **kwargs,
    ):
        await original_mark_rotated(
            self,
            *args,
            **kwargs,
        )

        raise RuntimeError("Simulated transaction failure")

    with monkeypatch.context() as patch:
        patch.setattr(
            RefreshTokenRepository,
            "mark_rotated",
            failing_mark_rotated,
        )

        with pytest.raises(
            RuntimeError,
            match="Simulated transaction failure",
        ):
            await refresh_service.rotate(first.refresh_token)

    tokens = await read_tokens(
        refresh_session_factory,
        refresh_user,
    )

    assert len(tokens) == 1
    assert tokens[0].id == first.token_id
    assert tokens[0].revoked_at is None
    assert tokens[0].replaced_by_id is None

    replacement = await refresh_service.rotate(first.refresh_token)

    assert replacement.token_id != first.token_id
