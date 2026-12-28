"""Service-scoped collector credentials and durable alert groups."""

from datetime import datetime
from uuid import UUID, uuid4

from app.database.base import Base
from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Float,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column


class CollectorKey(Base):
    __tablename__ = "collector_keys"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "service_id"],
            ["services.organization_id", "services.id"],
            ondelete="CASCADE",
            name="fk_collector_tenant_service",
        ),
        CheckConstraint("window_count >= 0", name="ck_collector_window_count"),
        Index("ix_collector_tenant_service", "organization_id", "service_id"),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    service_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    secret_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    window_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    window_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class AlertGroup(Base):
    __tablename__ = "alert_groups"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "service_id"],
            ["services.organization_id", "services.id"],
            ondelete="CASCADE",
            name="fk_alert_group_tenant_service",
        ),
        ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            name="fk_alert_group_tenant_incident",
        ),
        UniqueConstraint(
            "organization_id",
            "service_id",
            "metric",
            "window_start",
            name="uq_alert_group_window",
        ),
        CheckConstraint("sample_count > 0", name="ck_alert_group_count"),
        CheckConstraint(
            "metric IN ('latency_ms', 'error_rate_percent', 'cpu_percent')",
            name="ck_alert_group_metric",
        ),
        Index("ix_alert_group_tenant_time", "organization_id", "last_seen"),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    service_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    metric: Mapped[str] = mapped_column(String(30), nullable=False)
    window_start: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False)
    peak_value: Mapped[float] = mapped_column(Float, nullable=False)
    peak_ratio: Mapped[float] = mapped_column(Float, nullable=False)
    incident_id: Mapped[UUID | None] = mapped_column(Uuid)
