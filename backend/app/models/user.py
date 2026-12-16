from datetime import datetime
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

from app.database.base import Base
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    String,
    UniqueConstraint,
    Uuid,
    func,
    true,
)
from sqlalchemy.orm import (
    Mapped,
    mapped_column,
    relationship,
    validates,
)

if TYPE_CHECKING:
    from app.models.membership import OrganizationMembership
    from app.models.refresh_token import RefreshToken


class User(Base):
    """Represents a global user identity in IncidentIQ."""

    __tablename__ = "users"

    __table_args__ = (
        UniqueConstraint(
            "email",
            name="uq_users_email",
        ),
        CheckConstraint(
            "email = lower(btrim(email)) AND length(email) > 0",
            name="ck_users_email_normalized",
        ),
        CheckConstraint(
            "length(btrim(full_name)) > 0",
            name="ck_users_full_name_not_blank",
        ),
        CheckConstraint(
            "length(btrim(password_hash)) > 0",
            name="ck_users_password_hash_not_blank",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )

    email: Mapped[str] = mapped_column(
        String(254),
        nullable=False,
    )

    full_name: Mapped[str] = mapped_column(
        String(150),
        nullable=False,
    )

    password_hash: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    is_active: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default=true(),
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    # Organization membership relationship
    memberships: Mapped[list["OrganizationMembership"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="raise",
    )

    # Refresh token relationship
    refresh_tokens: Mapped[list["RefreshToken"]] = relationship(
        back_populates="user",
        cascade="save-update, merge, delete, delete-orphan",
        passive_deletes=True,
        lazy="raise",
    )

    @validates("email")
    def normalize_email(
        self,
        key: str,
        value: str,
    ) -> str:
        """Normalize the email used as a login identifier."""

        normalized_email = value.strip().lower()

        if not normalized_email:
            raise ValueError("Email cannot be blank")

        if len(normalized_email) > 254:
            raise ValueError("Email cannot exceed 254 characters")

        return normalized_email

    @validates("full_name")
    def validate_full_name(
        self,
        key: str,
        value: str,
    ) -> str:
        """Normalize and validate the user's display name."""

        normalized_name = value.strip()

        if not normalized_name:
            raise ValueError("Full name cannot be blank")

        if len(normalized_name) > 150:
            raise ValueError("Full name cannot exceed 150 characters")

        return normalized_name

    def __repr__(self) -> str:
        """Return a representation without sensitive credentials."""

        return f"<User id={self.id!r} is_active={self.is_active!r}>"
