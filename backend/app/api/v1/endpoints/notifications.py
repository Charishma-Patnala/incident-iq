"""Tenant-scoped notification inbox and admin delivery history."""

from datetime import datetime
from uuid import UUID

from app.api.dependencies.current_user import CurrentUserDatabaseDependency
from app.api.v1.endpoints.incidents import (
    Limit,
    Manage,
    Offset,
    Read,
    missing,
    no_store,
)
from app.models.incident import Incident, IncidentEvent
from app.models.notification import NotificationDelivery, NotificationReceipt
from app.services.notifications import INBOX_ACTIONS
from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict
from sqlalchemy import and_, func, select
from sqlalchemy.dialects.postgresql import insert

router = APIRouter(tags=["Notifications"], dependencies=[Depends(no_store)])


class InboxItem(BaseModel):
    id: UUID
    incident_id: UUID
    title: str
    action: str
    created_at: datetime
    read_at: datetime | None


class Inbox(BaseModel):
    items: list[InboxItem]
    unread: int


class DeliveryItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    event_id: UUID
    channel: str
    state: str
    attempts: int
    created_at: datetime
    next_attempt_at: datetime
    finished_at: datetime | None
    error_code: str | None


@router.get("/{organization_id}/notifications", response_model=Inbox)
async def inbox(
    context: Read,
    session: CurrentUserDatabaseDependency,
    unread_only: bool = False,
    limit: Limit = 100,
    offset: Offset = 0,
):
    scope = (
        IncidentEvent.organization_id == context.organization_id,
        IncidentEvent.action.in_(INBOX_ACTIONS),
    )
    receipt = and_(
        NotificationReceipt.organization_id == IncidentEvent.organization_id,
        NotificationReceipt.event_id == IncidentEvent.id,
        NotificationReceipt.user_id == context.user_id,
    )
    source = (
        select(
            IncidentEvent.id,
            IncidentEvent.incident_id,
            Incident.title,
            IncidentEvent.action,
            IncidentEvent.created_at,
            NotificationReceipt.read_at,
        )
        .join(
            Incident,
            and_(
                Incident.organization_id == IncidentEvent.organization_id,
                Incident.id == IncidentEvent.incident_id,
            ),
        )
        .outerjoin(NotificationReceipt, receipt)
        .where(*scope)
    )
    unread = await session.scalar(
        select(func.count())
        .select_from(IncidentEvent)
        .outerjoin(NotificationReceipt, receipt)
        .where(*scope, NotificationReceipt.read_at.is_(None))
    )
    if unread_only:
        source = source.where(NotificationReceipt.read_at.is_(None))
    rows = await session.execute(
        source.order_by(IncidentEvent.created_at.desc(), IncidentEvent.id.desc())
        .limit(limit)
        .offset(offset)
    )
    return {"items": [dict(row) for row in rows.mappings()], "unread": unread or 0}


@router.post("/{organization_id}/notifications/{event_id}/read", status_code=204)
async def mark_read(
    event_id: UUID, context: Read, session: CurrentUserDatabaseDependency
):
    exists = await session.scalar(
        select(IncidentEvent.id).where(
            IncidentEvent.organization_id == context.organization_id,
            IncidentEvent.id == event_id,
            IncidentEvent.action.in_(INBOX_ACTIONS),
        )
    )
    if exists is None:
        raise missing()
    await session.execute(
        insert(NotificationReceipt)
        .values(
            organization_id=context.organization_id,
            event_id=event_id,
            user_id=context.user_id,
        )
        .on_conflict_do_nothing()
    )
    await session.commit()


@router.get(
    "/{organization_id}/notification-deliveries", response_model=list[DeliveryItem]
)
async def delivery_history(
    context: Manage,
    session: CurrentUserDatabaseDependency,
    limit: Limit = 100,
    offset: Offset = 0,
):
    jobs = await session.scalars(
        select(NotificationDelivery)
        .where(NotificationDelivery.organization_id == context.organization_id)
        .order_by(
            NotificationDelivery.created_at.desc(), NotificationDelivery.id.desc()
        )
        .limit(limit)
        .offset(offset)
    )
    return list(jobs)
