"""Database operations for refresh token session management."""

from datetime import datetime
from uuid import UUID

from app.models.refresh_token import RefreshToken
from app.models.user import User
from app.repositories.exceptions import InvalidTokenReplacementError
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession


class RefreshTokenRepository:
    """Refresh token persistence within a caller-owned transaction."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def lock_user(
        self,
        user_id: UUID,
    ) -> User | None:
        """Lock the user row as the session synchronization point."""
        statement = (
            select(User)
            .where(User.id == user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

        return await self._session.scalar(statement)

    async def find_owner_id(
        self,
        token_hash: str,
    ) -> UUID | None:
        """Find the owner without locking the token row."""
        statement = select(RefreshToken.user_id).where(
            RefreshToken.token_hash == token_hash
        )

        return await self._session.scalar(statement)

    async def find_by_hash(
        self,
        token_hash: str,
        user_id: UUID,
    ) -> RefreshToken | None:
        """Read fresh token state after acquiring the user lock."""
        statement = (
            select(RefreshToken)
            .where(
                RefreshToken.token_hash == token_hash,
                RefreshToken.user_id == user_id,
            )
            .execution_options(populate_existing=True)
        )

        return await self._session.scalar(statement)

    async def create(
        self,
        *,
        user_id: UUID,
        token_hash: str,
        family_id: UUID,
        created_at: datetime,
        expires_at: datetime,
    ) -> RefreshToken:
        """Insert a refresh token without committing."""
        token = RefreshToken(
            user_id=user_id,
            token_hash=token_hash,
            family_id=family_id,
            created_at=created_at,
            expires_at=expires_at,
        )

        self._session.add(token)
        await self._session.flush()

        return token

    async def mark_rotated(
        self,
        token: RefreshToken,
        *,
        replacement_id: UUID,
        revoked_at: datetime,
    ) -> None:
        """Mark the original credential as rotated."""
        if token.id == replacement_id or token.revoked_at is not None:
            raise InvalidTokenReplacementError()

        replacement = await self._session.scalar(
            select(RefreshToken)
            .where(
                RefreshToken.id == replacement_id,
                RefreshToken.user_id == token.user_id,
                RefreshToken.family_id == token.family_id,
                RefreshToken.revoked_at.is_(None),
            )
            .execution_options(populate_existing=True)
        )
        if replacement is None:
            raise InvalidTokenReplacementError()

        token.revoked_at = revoked_at
        token.replaced_by_id = replacement_id

        await self._session.flush()

    async def revoke_family(
        self,
        *,
        user_id: UUID,
        family_id: UUID,
        revoked_at: datetime,
    ) -> int:
        """Revoke all unrevoked tokens in one session family."""
        statement = (
            update(RefreshToken)
            .where(
                RefreshToken.user_id == user_id,
                RefreshToken.family_id == family_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=revoked_at)
            .returning(RefreshToken.id)
        )

        result = await self._session.scalars(statement)

        return len(result.all())

    async def revoke_all_for_user(
        self,
        *,
        user_id: UUID,
        revoked_at: datetime,
    ) -> int:
        """Revoke all unrevoked refresh tokens for a user."""
        statement = (
            update(RefreshToken)
            .where(
                RefreshToken.user_id == user_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=revoked_at)
            .returning(RefreshToken.id)
        )

        result = await self._session.scalars(statement)

        return len(result.all())
