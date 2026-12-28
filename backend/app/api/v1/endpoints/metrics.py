"""Authenticated metric ingestion, anomaly alerts and incident promotion."""

from dataclasses import asdict
from uuid import UUID

from app.api.dependencies.current_user import CurrentUserDatabaseDependency
from app.api.v1.endpoints.incidents import (
    Create,
    Limit,
    Offset,
    Read,
    missing,
    no_store,
)
from app.core.exception_handlers import NO_STORE_HEADERS
from app.models.incident import Incident, Service
from app.models.metric import MetricSample
from app.repositories.incident import IncidentRepository
from app.schemas.incident import IncidentResponse
from app.schemas.metric import MetricCreate, MetricResponse, MetricType
from app.services.anomaly import assess
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select

router = APIRouter(tags=["Monitoring"], dependencies=[Depends(no_store)])


@router.get(
    "/{organization_id}/services/{service_id}/metrics",
    response_model=list[MetricResponse],
)
async def list_metrics(
    service_id: UUID,
    context: Read,
    session: CurrentUserDatabaseDependency,
    metric: MetricType | None = None,
    anomalies_only: bool = False,
    limit: Limit = 100,
    offset: Offset = 0,
):
    repo = IncidentRepository(session, context=context)
    if await repo.service(service_id) is None:
        raise missing()
    statement = select(MetricSample).where(
        MetricSample.organization_id == context.organization_id,
        MetricSample.service_id == service_id,
    )
    if metric is not None:
        statement = statement.where(MetricSample.metric == metric)
    if anomalies_only:
        statement = statement.where(MetricSample.is_anomaly.is_(True))
    return list(
        await session.scalars(
            statement.order_by(MetricSample.created_at.desc(), MetricSample.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )


@router.post(
    "/{organization_id}/services/{service_id}/metrics",
    response_model=MetricResponse,
    status_code=201,
)
async def record_metric(
    service_id: UUID,
    body: MetricCreate,
    context: Create,
    session: CurrentUserDatabaseDependency,
):
    # Serialize ingestion for each service so the historical baseline excludes
    # the current sample and reflects previously committed observations.
    service = await session.scalar(
        select(Service)
        .where(
            Service.organization_id == context.organization_id, Service.id == service_id
        )
        .with_for_update()
    )
    if service is None:
        raise missing()
    historical = list(
        await session.scalars(
            select(MetricSample.value)
            .where(
                MetricSample.organization_id == context.organization_id,
                MetricSample.service_id == service_id,
                MetricSample.metric == body.metric,
                MetricSample.is_anomaly.is_(False),
            )
            .order_by(MetricSample.created_at.desc(), MetricSample.id.desc())
            .limit(20)
        )
    )
    sample = MetricSample(
        organization_id=context.organization_id,
        service_id=service_id,
        **body.model_dump(),
        **asdict(assess(body.metric, body.value, historical)),
    )
    session.add(sample)
    await session.flush()
    await session.refresh(sample)
    response = MetricResponse.model_validate(sample)
    await session.commit()
    return response


@router.post(
    "/{organization_id}/metrics/{sample_id}/incident", response_model=IncidentResponse
)
async def promote_alert(
    sample_id: UUID, context: Create, session: CurrentUserDatabaseDependency
):
    sample = await session.scalar(
        select(MetricSample)
        .where(
            MetricSample.organization_id == context.organization_id,
            MetricSample.id == sample_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if sample is None:
        raise missing()
    if not sample.is_anomaly:
        raise HTTPException(
            409, "Only an anomaly can be promoted", headers=NO_STORE_HEADERS
        )
    repo = IncidentRepository(session, context=context)
    if sample.incident_id:
        existing = await repo.incident(sample.incident_id)
        if existing is None:
            raise missing()
        return IncidentResponse.model_validate(existing)
    incident = Incident(
        organization_id=context.organization_id,
        service_id=sample.service_id,
        created_by=context.user_id,
        title=f"Anomaly: {sample.metric.replace('_', ' ')}",
        description=(
            f"Observed {sample.value:g}; historical threshold {sample.threshold:g}. "
            "Investigate service health."
        ),
        severity="high",
        status="open",
    )
    session.add(incident)
    await session.flush()
    sample.incident_id = incident.id
    repo.event(incident, "created", f"Promoted from metric alert {sample.id}")
    await session.refresh(incident)
    response = IncidentResponse.model_validate(incident)
    await session.commit()
    return response
