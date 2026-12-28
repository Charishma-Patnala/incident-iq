from datetime import UTC, datetime
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from app.database.base import Base
from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship, validates

if TYPE_CHECKING:
    from app.models.user import User


class RefreshToken(Base):
    """Persistent record of an opaque refresh token."""

    __tablename__ = "refresh_tokens"

    __table_args__ = (
        UniqueConstraint(
            "token_hash",
            name="uq_refresh_tokens_token_hash",
        ),
        UniqueConstraint(
            "replaced_by_id",
            name="uq_refresh_tokens_replaced_by_id",
        ),
        CheckConstraint(
            "token_hash ~ '^[0-9a-f]{64}$'",
            name="ck_refresh_tokens_hash_format",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="ck_refresh_tokens_expiration",
        ),
        CheckConstraint(
            "revoked_at IS NULL OR revoked_at >= created_at",
            name="ck_refresh_tokens_revocation",
        ),
        CheckConstraint(
            "replaced_by_id IS NULL OR revoked_at IS NOT NULL",
            name="ck_refresh_tokens_replacement_requires_revocation",
        ),
        CheckConstraint(
            "replaced_by_id IS NULL OR replaced_by_id <> id",
            name="ck_refresh_tokens_no_self_replacement",
        ),
        Index(
            "ix_refresh_tokens_user_id",
            "user_id",
        ),
        Index(
            "ix_refresh_tokens_family_id",
            "family_id",
        ),
        Index(
            "ix_refresh_tokens_expires_at",
            "expires_at",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )

    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )

    token_hash: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    family_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
        default=uuid4,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    replaced_by_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "refresh_tokens.id",
            ondelete="SET NULL",
        ),
        nullable=True,
    )

    user: Mapped["User"] = relationship(
        back_populates="refresh_tokens",
        lazy="raise",
    )

    @validates("token_hash")
    def validate_token_hash(
        self,
        key: str,
        value: str,
    ) -> str:
        """Accept only lowercase SHA-256 hexadecimal digests."""

        if not isinstance(value, str):
            raise ValueError("Token hash must be a string")

        if len(value) != 64 or any(
            character not in "0123456789abcdef" for character in value
        ):
            raise ValueError(
                "Token hash must contain 64 lowercase hexadecimal characters"
            )

        return value

    @validates("created_at", "expires_at", "revoked_at")
    def validate_timestamp(
        self,
        key: str,
        value: datetime | None,
    ) -> datetime | None:
        """Require timezone-aware timestamps and normalize to UTC."""

        if value is None and key == "revoked_at":
            return None

        if not isinstance(value, datetime):
            raise ValueError(f"{key} must be a datetime")

        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(f"{key} must be timezone-aware")

        return value.astimezone(UTC)

    @property
    def is_revoked(self) -> bool:
        """Return whether this token has been revoked."""

        return self.revoked_at is not None

    def is_expired(
        self,
        now: datetime | None = None,
    ) -> bool:
        """Return whether the token has reached its expiration."""

        if now is None:
            now = datetime.now(UTC)

        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("Current time must be timezone-aware")

        return now >= self.expires_at

    def is_active(
        self,
        now: datetime | None = None,
    ) -> bool:
        """Return whether the token is neither revoked nor expired."""

        return not self.is_revoked and not self.is_expired(now)

    def revoke(
        self,
        revoked_at: datetime | None = None,
    ) -> None:
        """Revoke the token without changing an existing revocation."""

        if self.is_revoked:
            return

        if revoked_at is None:
            revoked_at = datetime.now(UTC)

        self.revoked_at = revoked_at

    def __repr__(self) -> str:
        """Return a representation without credential material."""

        token_id = self.__dict__.get("id")

        return f"<RefreshToken id={token_id!r}>"
