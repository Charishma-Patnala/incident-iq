"""Tenant-scoped incident workflow endpoints."""

from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from app.api.dependencies.authorization import require_permission
from app.api.dependencies.current_user import CurrentUserDatabaseDependency
from app.core.exception_handlers import NO_STORE_HEADERS
from app.models.incident import Incident, Service
from app.repositories.incident import IncidentRepository
from app.schemas.incident import (
    Assignment,
    AutomationPolicy,
    IncidentAdvice,
    IncidentCreate,
    IncidentResponse,
    IncidentStatus,
    NoteCreate,
    ServiceCreate,
    ServiceResponse,
    Severity,
    SeverityUpdate,
    StatusUpdate,
    Summary,
    TimelineEvent,
)
from app.security.authorization import AuthorizationContext
from app.security.permissions import Permission
from app.services.incident_advice import recommend
from app.services.telemetry import lock_service
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError


def no_store(response: Response) -> None:
    response.headers.update(NO_STORE_HEADERS)


router = APIRouter(tags=["Incident management"], dependencies=[Depends(no_store)])
Read = Annotated[
    AuthorizationContext, Depends(require_permission(Permission.INCIDENT_READ))
]
Create = Annotated[
    AuthorizationContext, Depends(require_permission(Permission.INCIDENT_CREATE))
]
Resolve = Annotated[
    AuthorizationContext, Depends(require_permission(Permission.INCIDENT_RESOLVE))
]
Assign = Annotated[
    AuthorizationContext, Depends(require_permission(Permission.INCIDENT_ASSIGN))
]
Manage = Annotated[
    AuthorizationContext,
    Depends(require_permission(Permission.ORGANIZATION_MANAGE_SETTINGS)),
]
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0)]


def missing() -> HTTPException:
    return HTTPException(404, "Resource not found", headers=NO_STORE_HEADERS)


async def required_incident(
    repo: IncidentRepository, incident_id: UUID, lock: bool = False
) -> Incident:
    result = await repo.incident(incident_id, lock=lock)
    if result is None:
        raise missing()
    return result


@router.get("/{organization_id}/services", response_model=list[ServiceResponse])
async def list_services(
    context: Read,
    session: CurrentUserDatabaseDependency,
    limit: Limit = 100,
    offset: Offset = 0,
):
    return await IncidentRepository(session, context=context).services(limit, offset)


@router.post(
    "/{organization_id}/services", response_model=ServiceResponse, status_code=201
)
async def create_service(
    body: ServiceCreate, context: Manage, session: CurrentUserDatabaseDependency
):
    item = Service(organization_id=context.organization_id, **body.model_dump())
    session.add(item)
    try:
        await session.flush()
        await session.refresh(item)
        response = ServiceResponse.model_validate(item)
        await session.commit()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(
            409, "Service could not be created", headers=NO_STORE_HEADERS
        ) from None
    return response


@router.patch(
    "/{organization_id}/services/{service_id}/automation",
    response_model=ServiceResponse,
)
async def update_automation(
    service_id: UUID,
    body: AutomationPolicy,
    context: Manage,
    session: CurrentUserDatabaseDependency,
):
    service = await lock_service(session, context.organization_id, service_id)
    if service is None:
        raise missing()
    service.auto_incidents = body.auto_incidents
    await session.flush()
    response = ServiceResponse.model_validate(service)
    await session.commit()
    return response


@router.get("/{organization_id}/summary", response_model=Summary)
async def summary(context: Read, session: CurrentUserDatabaseDependency):
    return await IncidentRepository(session, context=context).summary()


@router.get("/{organization_id}/incidents", response_model=list[IncidentResponse])
async def list_incidents(
    context: Read,
    session: CurrentUserDatabaseDependency,
    status: IncidentStatus | None = None,
    severity: Severity | None = None,
    limit: Limit = 100,
    offset: Offset = 0,
):
    return await IncidentRepository(session, context=context).incidents(
        limit, offset, status, severity
    )


@router.post(
    "/{organization_id}/incidents", response_model=IncidentResponse, status_code=201
)
async def create_incident(
    body: IncidentCreate, context: Create, session: CurrentUserDatabaseDependency
):
    repo = IncidentRepository(session, context=context)
    if await repo.service(body.service_id) is None:
        raise missing()
    incident = Incident(
        organization_id=context.organization_id,
        created_by=context.user_id,
        status=IncidentStatus.OPEN,
        **body.model_dump(),
    )
    session.add(incident)
    await session.flush()
    await repo.event(incident, "created", "Incident reported")
    await session.refresh(incident)
    response = IncidentResponse.model_validate(incident)
    await session.commit()
    return response


@router.get(
    "/{organization_id}/incidents/{incident_id}", response_model=IncidentResponse
)
async def get_incident(
    incident_id: UUID, context: Read, session: CurrentUserDatabaseDependency
):
    return await required_incident(
        IncidentRepository(session, context=context), incident_id
    )


async def save_change(session, incident) -> IncidentResponse:
    await session.flush()
    await session.refresh(incident)
    response = IncidentResponse.model_validate(incident)
    await session.commit()
    return response


@router.patch(
    "/{organization_id}/incidents/{incident_id}/status", response_model=IncidentResponse
)
async def change_status(
    incident_id: UUID,
    body: StatusUpdate,
    context: Resolve,
    session: CurrentUserDatabaseDependency,
):
    repo = IncidentRepository(session, context=context)
    # Match ingestion lock ordering (service first, incident second).
    current = await required_incident(repo, incident_id)
    if await lock_service(session, context.organization_id, current.service_id) is None:
        raise missing()
    incident = await required_incident(repo, incident_id, lock=True)
    if incident.status == body.status:
        return IncidentResponse.model_validate(incident)
    transitions = {
        "open": {"investigating", "resolved"},
        "investigating": {"resolved"},
        "resolved": {"open"},
    }
    if body.status not in transitions[incident.status]:
        raise HTTPException(409, "Invalid status transition", headers=NO_STORE_HEADERS)
    if body.status == IncidentStatus.OPEN and incident.automation_metric:
        active = await session.scalar(
            select(Incident.id).where(
                Incident.organization_id == context.organization_id,
                Incident.service_id == incident.service_id,
                Incident.automation_metric == incident.automation_metric,
                Incident.status != "resolved",
                Incident.id != incident.id,
            )
        )
        if active is not None:
            raise HTTPException(
                409,
                "A newer automated incident is already active",
                headers=NO_STORE_HEADERS,
            )
    previous = incident.status
    incident.status = body.status
    incident.resolved_at = (
        datetime.now(UTC) if body.status == IncidentStatus.RESOLVED else None
    )
    await repo.event(
        incident, "status_changed", f"{previous} → {body.status}. {body.note}".strip()
    )
    return await save_change(session, incident)


@router.patch(
    "/{organization_id}/incidents/{incident_id}/severity",
    response_model=IncidentResponse,
)
async def change_severity(
    incident_id: UUID,
    body: SeverityUpdate,
    context: Resolve,
    session: CurrentUserDatabaseDependency,
):
    repo = IncidentRepository(session, context=context)
    incident = await required_incident(repo, incident_id, lock=True)
    if incident.severity != body.severity:
        await repo.event(
            incident, "severity_changed", f"{incident.severity} → {body.severity}"
        )
        incident.severity = body.severity
    return await save_change(session, incident)


@router.patch(
    "/{organization_id}/incidents/{incident_id}/assignment",
    response_model=IncidentResponse,
)
async def assign_incident(
    incident_id: UUID,
    body: Assignment,
    context: Assign,
    session: CurrentUserDatabaseDependency,
):
    repo = IncidentRepository(session, context=context)
    incident = await required_incident(repo, incident_id, lock=True)
    if body.assignee_id is not None and not await repo.active_member(body.assignee_id):
        raise missing()
    if incident.assignee_id != body.assignee_id:
        incident.assignee_id = body.assignee_id
        await repo.event(
            incident,
            "assignment_changed",
            f"Assigned to {body.assignee_id}" if body.assignee_id else "Unassigned",
        )
    return await save_change(session, incident)


@router.get(
    "/{organization_id}/incidents/{incident_id}/timeline",
    response_model=list[TimelineEvent],
)
async def timeline(
    incident_id: UUID,
    context: Read,
    session: CurrentUserDatabaseDependency,
    limit: Limit = 100,
    offset: Offset = 0,
):
    repo = IncidentRepository(session, context=context)
    await required_incident(repo, incident_id)
    return await repo.timeline(incident_id, limit, offset)


@router.post(
    "/{organization_id}/incidents/{incident_id}/notes", response_model=IncidentResponse
)
async def add_note(
    incident_id: UUID,
    body: NoteCreate,
    context: Create,
    session: CurrentUserDatabaseDependency,
):
    repo = IncidentRepository(session, context=context)
    incident = await required_incident(repo, incident_id, lock=True)
    await repo.event(incident, "note", body.detail)
    return await save_change(session, incident)


@router.get(
    "/{organization_id}/incidents/{incident_id}/advice", response_model=IncidentAdvice
)
async def incident_advice(
    incident_id: UUID, context: Read, session: CurrentUserDatabaseDependency
):
    incident = await required_incident(
        IncidentRepository(session, context=context), incident_id
    )
    return recommend(incident.title, incident.description, Severity(incident.severity))
