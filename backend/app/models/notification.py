"""Per-member inbox receipts and a durable transactional delivery outbox."""

from datetime import datetime
from uuid import UUID, uuid4

from app.database.base import Base
from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column


class NotificationReceipt(Base):
    __tablename__ = "notification_receipts"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "event_id"],
            ["incident_events.organization_id", "incident_events.id"],
            ondelete="CASCADE",
            name="fk_receipt_tenant_event",
        ),
        ForeignKeyConstraint(
            ["user_id", "organization_id"],
            [
                "organization_memberships.user_id",
                "organization_memberships.organization_id",
            ],
            ondelete="CASCADE",
            name="fk_receipt_tenant_member",
        ),
    )

    organization_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    event_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    user_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    read_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class NotificationDelivery(Base):
    __tablename__ = "notification_deliveries"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "event_id"],
            ["incident_events.organization_id", "incident_events.id"],
            ondelete="CASCADE",
            name="fk_delivery_tenant_event",
        ),
        UniqueConstraint("event_id", "channel", name="uq_notification_event_channel"),
        CheckConstraint("channel IN ('slack', 'email')", name="ck_delivery_channel"),
        CheckConstraint(
            "state IN ('pending', 'sent', 'failed', 'skipped')",
            name="ck_delivery_state",
        ),
        CheckConstraint("attempts BETWEEN 0 AND 5", name="ck_delivery_attempts"),
        Index("ix_delivery_due", "state", "next_attempt_at", "id"),
        Index("ix_delivery_tenant", "organization_id", "created_at", "id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    event_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    channel: Mapped[str] = mapped_column(String(10), nullable=False)
    route_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    state: Mapped[str] = mapped_column(String(12), default="pending", nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error_code: Mapped[str | None] = mapped_column(String(32))
