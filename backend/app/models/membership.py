from datetime import datetime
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
    text,
)
from sqlalchemy.orm import (
    Mapped,
    mapped_column,
    relationship,
    validates,
)

if TYPE_CHECKING:
    from app.models.organization import Organization
    from app.models.user import User


class OrganizationMembership(Base):
    """Associates a user with an organization and a role."""

    __tablename__ = "organization_memberships"

    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "organization_id",
            name="uq_memberships_user_organization",
        ),
        CheckConstraint(
            "role IN ('admin', 'manager', 'engineer', 'viewer')",
            name="ck_memberships_role",
        ),
        Index(
            "ix_memberships_organization_id",
            "organization_id",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )

    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "users.id",
            name="fk_memberships_user_id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )

    organization_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "organizations.id",
            name="fk_memberships_organization_id",
            ondelete="CASCADE",
        ),
        nullable=False,
    )

    role: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="viewer",
        server_default=text("'viewer'"),
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    user: Mapped["User"] = relationship(
        back_populates="memberships",
        lazy="raise",
    )

    organization: Mapped["Organization"] = relationship(
        back_populates="memberships",
        lazy="raise",
    )

    @validates("role")
    def validate_role(
        self,
        key: str,
        value: str,
    ) -> str:
        """Normalize and validate an organization role."""

        normalized_role = value.strip().lower()

        allowed_roles = {
            "admin",
            "manager",
            "engineer",
            "viewer",
        }

        if normalized_role not in allowed_roles:
            raise ValueError("Invalid organization role")

        return normalized_role

    def __repr__(self) -> str:
        return f"<OrganizationMembership id={self.id!r} role={self.role!r}>"
