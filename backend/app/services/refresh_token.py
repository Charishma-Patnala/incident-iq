"""Transactional refresh token lifecycle management."""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TypeVar
from uuid import UUID, uuid4

from app.core.config import settings
from app.database.session import AsyncSessionLocal
from app.repositories.refresh_token import RefreshTokenRepository
from app.security.exceptions import (
    ExpiredRefreshTokenError,
    InactiveRefreshUserError,
    InvalidRefreshTokenError,
    RefreshTokenError,
    RefreshTokenReuseError,
)
from app.security.refresh_token import (
    generate_refresh_token,
    hash_refresh_token,
    is_valid_refresh_token,
)
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
)

RotationResponse = TypeVar("RotationResponse")


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


@dataclass(frozen=True, slots=True)
class RefreshTokenResult:
    """A refresh credential and session metadata.

    The credential must not be exposed until its transaction commits.
    """

    user_id: UUID
    family_id: UUID
    token_id: UUID
    refresh_token: str = field(repr=False)
    expires_at: datetime


class RefreshTokenService:
    """Manage refresh credentials using independent transactions."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        expire_days: int = 7,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        if type(expire_days) is not int or not 1 <= expire_days <= 30:
            raise ValueError("Refresh token lifetime must be between 1 and 30 days")

        self._session_factory = session_factory
        self._lifetime = timedelta(days=expire_days)
        self._clock = clock

    def _now(self) -> datetime:
        """Read and normalize the injected clock."""
        now = self._clock()

        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("Refresh token clock must be timezone-aware")

        return now.astimezone(UTC)

    async def issue(
        self,
        user_id: UUID,
    ) -> RefreshTokenResult:
        """Create and commit an independent refresh token family."""
        async with self._session_factory.begin() as session:
            result = await self.issue_in_transaction(
                session,
                user_id,
            )

        return result

    async def issue_in_transaction(
        self,
        session: AsyncSession,
        user_id: UUID,
    ) -> RefreshTokenResult:
        """Issue a refresh credential in a caller-owned transaction.

        The caller must commit before exposing the credential.
        """
        if not session.in_transaction():
            raise RuntimeError("Refresh token issuance requires an active transaction")

        repository = RefreshTokenRepository(session)

        user = await repository.lock_user(user_id)

        if user is None or not user.is_active:
            raise InactiveRefreshUserError()

        now = self._now()
        generated = generate_refresh_token()

        token = await repository.create(
            user_id=user_id,
            token_hash=generated.token_hash,
            family_id=uuid4(),
            created_at=now,
            expires_at=now + self._lifetime,
        )

        return RefreshTokenResult(
            user_id=user_id,
            family_id=token.family_id,
            token_id=token.id,
            refresh_token=generated.raw_token,
            expires_at=token.expires_at,
        )

    async def rotate(
        self,
        raw_token: str,
    ) -> RefreshTokenResult:
        """Consume one refresh token and issue its replacement."""
        return await self.rotate_with_response(
            raw_token,
            lambda result: result,
        )

    async def rotate_with_response(
        self,
        raw_token: str,
        response_factory: Callable[
            [RefreshTokenResult],
            RotationResponse,
        ],
    ) -> RotationResponse:
        """Rotate a credential and prepare its response before commit."""
        if not is_valid_refresh_token(raw_token):
            raise InvalidRefreshTokenError()

        token_hash = hash_refresh_token(raw_token)

        failure: RefreshTokenError | None = None
        result: RefreshTokenResult | None = None
        response: RotationResponse | None = None

        async with self._session_factory.begin() as session:
            repository = RefreshTokenRepository(session)

            user_id = await repository.find_owner_id(token_hash)

            if user_id is None:
                raise InvalidRefreshTokenError()

            user = await repository.lock_user(user_id)

            if user is None:
                raise InvalidRefreshTokenError()

            token = await repository.find_by_hash(
                token_hash,
                user_id,
            )

            if token is None:
                raise InvalidRefreshTokenError()

            now = self._now()

            if not user.is_active:
                await repository.revoke_all_for_user(
                    user_id=user_id,
                    revoked_at=now,
                )

                failure = InactiveRefreshUserError()

            elif token.expires_at <= now:
                failure = ExpiredRefreshTokenError()

            elif token.revoked_at is not None:
                if token.replaced_by_id is not None:
                    await repository.revoke_family(
                        user_id=user_id,
                        family_id=token.family_id,
                        revoked_at=now,
                    )

                    failure = RefreshTokenReuseError()

                else:
                    failure = InvalidRefreshTokenError()

            else:
                generated = generate_refresh_token()

                replacement = await repository.create(
                    user_id=user_id,
                    token_hash=generated.token_hash,
                    family_id=token.family_id,
                    created_at=now,
                    expires_at=token.expires_at,
                )

                await repository.mark_rotated(
                    token,
                    replacement_id=replacement.id,
                    revoked_at=now,
                )

                result = RefreshTokenResult(
                    user_id=user_id,
                    family_id=replacement.family_id,
                    token_id=replacement.id,
                    refresh_token=generated.raw_token,
                    expires_at=replacement.expires_at,
                )

                response = response_factory(result)

                if response is None:
                    raise RuntimeError("Rotation response must not be None")

        # Deliberately raise AFTER the transaction commits.
        # Otherwise, security revocations could be rolled back.
        if failure is not None:
            raise failure

        if result is None or response is None:
            raise RuntimeError("Refresh token rotation produced no result")

        return response

    async def revoke(
        self,
        raw_token: str,
    ) -> int:
        """Revoke a token family using a presented credential."""
        if not is_valid_refresh_token(raw_token):
            return 0

        token_hash = hash_refresh_token(raw_token)

        async with self._session_factory.begin() as session:
            repository = RefreshTokenRepository(session)

            user_id = await repository.find_owner_id(token_hash)

            if user_id is None:
                return 0

            user = await repository.lock_user(user_id)

            if user is None:
                return 0

            token = await repository.find_by_hash(
                token_hash,
                user_id,
            )

            if token is None:
                return 0

            if token.expires_at <= self._now():
                return 0

            return await repository.revoke_family(
                user_id=user_id,
                family_id=token.family_id,
                revoked_at=self._now(),
            )

    async def revoke_all(
        self,
        user_id: UUID,
    ) -> int:
        """Revoke every refresh token belonging to a user."""
        async with self._session_factory.begin() as session:
            repository = RefreshTokenRepository(session)

            user = await repository.lock_user(user_id)

            if user is None:
                return 0

            return await repository.revoke_all_for_user(
                user_id=user_id,
                revoked_at=self._now(),
            )


def get_refresh_token_service() -> RefreshTokenService:
    """Build the service using the application session factory."""
    return RefreshTokenService(
        AsyncSessionLocal,
        expire_days=settings.refresh_token_expire_days,
    )
