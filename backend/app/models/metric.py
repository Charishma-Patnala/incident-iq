"""Recorded monitoring observations and tenant-bound anomaly alerts."""

from datetime import datetime
from uuid import UUID, uuid4

from app.database.base import Base
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Uuid,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column


class MetricSample(Base):
    __tablename__ = "metric_samples"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "service_id"],
            ["services.organization_id", "services.id"],
            name="fk_metric_tenant_service",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["organization_id", "incident_id"],
            ["incidents.organization_id", "incidents.id"],
            name="fk_metric_tenant_incident",
        ),
        CheckConstraint(
            "metric IN ('latency_ms', 'error_rate_percent', 'cpu_percent')",
            name="ck_metric_type",
        ),
        CheckConstraint(
            "value >= 0 AND value <= 100000000 AND "
            "(metric = 'latency_ms' OR value <= 100)",
            name="ck_metric_value_range",
        ),
        Index(
            "ix_metric_tenant_service_time",
            "organization_id",
            "service_id",
            "metric",
            "created_at",
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    service_id: Mapped[UUID] = mapped_column(Uuid, nullable=False)
    metric: Mapped[str] = mapped_column(String(30), nullable=False)
    value: Mapped[float] = mapped_column(Float, nullable=False)
    baseline_count: Mapped[int] = mapped_column(Integer, nullable=False)
    baseline_mean: Mapped[float | None] = mapped_column(Float)
    threshold: Mapped[float | None] = mapped_column(Float)
    is_anomaly: Mapped[bool] = mapped_column(Boolean, nullable=False)
    incident_id: Mapped[UUID | None] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
