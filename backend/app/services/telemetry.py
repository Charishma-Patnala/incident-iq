"""Atomic metric ingestion and fixed five-minute anomaly correlation."""

from dataclasses import asdict
from datetime import datetime
from uuid import UUID

from app.models.incident import Incident, Service
from app.models.metric import MetricSample
from app.models.telemetry import AlertGroup
from app.schemas.metric import MetricCreate
from app.services.anomaly import assess
from app.services.notifications import record_event
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession


class ObservationConflict(Exception):
    """An observation identifier was reused with different content."""


async def lock_service(session: AsyncSession, organization_id: UUID, service_id: UUID):
    return await session.scalar(
        select(Service)
        .where(Service.organization_id == organization_id, Service.id == service_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def window_start(timestamp: datetime, minutes: int) -> datetime:
    return timestamp.replace(
        minute=timestamp.minute // minutes * minutes, second=0, microsecond=0
    )


async def correlate(session: AsyncSession, sample: MetricSample) -> None:
    if not sample.is_anomaly or not sample.threshold:
        return
    statement = insert(AlertGroup).values(
        organization_id=sample.organization_id,
        service_id=sample.service_id,
        metric=sample.metric,
        window_start=window_start(sample.created_at, 5),
        first_seen=sample.created_at,
        last_seen=sample.created_at,
        sample_count=1,
        peak_value=sample.value,
        peak_ratio=sample.value / sample.threshold,
        incident_id=sample.incident_id,
    )
    await session.execute(
        statement.on_conflict_do_update(
            constraint="uq_alert_group_window",
            set_={
                "sample_count": AlertGroup.sample_count + 1,
                "first_seen": func.least(
                    AlertGroup.first_seen, statement.excluded.first_seen
                ),
                "last_seen": func.greatest(
                    AlertGroup.last_seen, statement.excluded.last_seen
                ),
                "peak_value": func.greatest(
                    AlertGroup.peak_value, statement.excluded.peak_value
                ),
                "incident_id": func.coalesce(
                    statement.excluded.incident_id, AlertGroup.incident_id
                ),
                "peak_ratio": func.greatest(
                    AlertGroup.peak_ratio, statement.excluded.peak_ratio
                ),
            },
        )
    )


async def ensure_automated_incident(
    session: AsyncSession, service: Service, sample: MetricSample
) -> None:
    """Only runs under the service lock, with explicit system attribution."""
    if not service.auto_incidents or not sample.is_anomaly or not sample.threshold:
        return
    incident = await session.scalar(
        select(Incident)
        .where(
            Incident.organization_id == service.organization_id,
            Incident.service_id == service.id,
            Incident.automation_metric == sample.metric,
            Incident.status != "resolved",
        )
        .with_for_update()
    )
    if incident is None:
        # Statistical threshold is an alert criterion, not measured user impact.
        # Use high severity by default; an authorized operator may adjust it.
        incident = Incident(
            organization_id=service.organization_id,
            service_id=service.id,
            automation_metric=sample.metric,
            created_by=None,
            title=f"Automated anomaly: {sample.metric.replace('_', ' ')}",
            description=(
                f"Observed {sample.value:g}; "
                f"historical threshold {sample.threshold:g}. "
                "Verify service impact and investigate."
            ),
            severity="high",
            status="open",
        )
        session.add(incident)
        await session.flush()
        await record_event(
            session,
            incident,
            None,
            "created",
            f"Automatically opened from metric observation {sample.id}",
        )
    sample.incident_id = incident.id


async def ingest_locked(
    session: AsyncSession,
    service: Service,
    body: MetricCreate,
    observation_id: UUID | None = None,
) -> MetricSample:
    """Caller holds the tenant service lock until commit; replay never adds a sample."""
    scope = (
        MetricSample.organization_id == service.organization_id,
        MetricSample.service_id == service.id,
    )
    if observation_id is not None:
        existing = await session.scalar(
            select(MetricSample).where(
                *scope, MetricSample.observation_id == observation_id
            )
        )
        if existing is not None:
            if existing.metric != body.metric or existing.value != body.value:
                raise ObservationConflict()
            return existing

    historical = list(
        await session.scalars(
            select(MetricSample.value)
            .where(
                *scope,
                MetricSample.metric == body.metric,
                MetricSample.is_anomaly.is_(False),
            )
            .order_by(MetricSample.created_at.desc(), MetricSample.id.desc())
            .limit(20)
        )
    )
    sample = MetricSample(
        organization_id=service.organization_id,
        service_id=service.id,
        observation_id=observation_id,
        ml_state="pending",
        created_at=func.clock_timestamp(),
        metric=body.metric,
        value=body.value,
        **asdict(assess(body.metric, body.value, historical)),
    )
    session.add(sample)
    await session.flush()
    await session.refresh(sample)
    await ensure_automated_incident(session, service, sample)
    await correlate(session, sample)
    return sample
