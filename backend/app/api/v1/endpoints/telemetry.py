"""Admin-managed collector keys and minimally privileged telemetry ingestion."""

import hashlib
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated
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
from app.core.exception_handlers import NO_STORE_HEADERS, AccessAuthenticationError
from app.models.telemetry import AlertGroup, CollectorKey
from app.repositories.incident import IncidentRepository
from app.schemas.metric import MetricResponse
from app.schemas.telemetry import (
    AlertGroupResponse,
    CollectorCreate,
    CollectorIssued,
    CollectorResponse,
    ObservationCreate,
)
from app.services.telemetry import (
    ObservationConflict,
    ingest_locked,
    lock_service,
    window_start,
)
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import func, select

management_router = APIRouter(
    tags=["Collectors and alerts"], dependencies=[Depends(no_store)]
)
ingestion_router = APIRouter(
    tags=["Collector ingestion"], dependencies=[Depends(no_store)]
)
collector_scheme = HTTPBearer(auto_error=False, scheme_name="CollectorToken")
Credentials = Annotated[HTTPAuthorizationCredentials | None, Depends(collector_scheme)]
KEY_PATTERN = re.compile(r"iqc_[A-Za-z0-9_-]{43}")
MAX_ACTIVE_KEYS = 10
SAMPLES_PER_MINUTE = 120


def digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


@management_router.post(
    "/{organization_id}/services/{service_id}/collectors",
    response_model=CollectorIssued,
    status_code=201,
)
async def issue_collector(
    service_id: UUID,
    body: CollectorCreate,
    context: Manage,
    session: CurrentUserDatabaseDependency,
):
    service = await lock_service(session, context.organization_id, service_id)
    if service is None:
        raise missing()
    now = datetime.now(UTC)
    active = await session.scalar(
        select(func.count())
        .select_from(CollectorKey)
        .where(
            CollectorKey.organization_id == context.organization_id,
            CollectorKey.service_id == service_id,
            CollectorKey.expires_at > now,
            CollectorKey.revoked_at.is_(None),
        )
    )
    if active >= MAX_ACTIVE_KEYS:
        raise HTTPException(
            409, "Active collector limit reached", headers=NO_STORE_HEADERS
        )
    token = "iqc_" + secrets.token_urlsafe(32)
    key = CollectorKey(
        organization_id=context.organization_id,
        service_id=service_id,
        name=body.name,
        secret_hash=digest(token),
        expires_at=now + timedelta(days=90),
    )
    session.add(key)
    await session.flush()
    await session.refresh(key)
    result = CollectorIssued(
        **CollectorResponse.model_validate(key).model_dump(), token=token
    )
    await session.commit()
    return result


@management_router.get(
    "/{organization_id}/services/{service_id}/collectors",
    response_model=list[CollectorResponse],
)
async def list_collectors(
    service_id: UUID,
    context: Manage,
    session: CurrentUserDatabaseDependency,
    limit: Limit = 100,
    offset: Offset = 0,
):
    if await IncidentRepository(session, context=context).service(service_id) is None:
        raise missing()
    return list(
        await session.scalars(
            select(CollectorKey)
            .where(
                CollectorKey.organization_id == context.organization_id,
                CollectorKey.service_id == service_id,
            )
            .order_by(CollectorKey.created_at.desc(), CollectorKey.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )


@management_router.post(
    "/{organization_id}/services/{service_id}/collectors/{key_id}/revoke",
    response_model=CollectorResponse,
)
async def revoke_collector(
    service_id: UUID,
    key_id: UUID,
    context: Manage,
    session: CurrentUserDatabaseDependency,
):
    key = await session.scalar(
        select(CollectorKey)
        .where(
            CollectorKey.organization_id == context.organization_id,
            CollectorKey.service_id == service_id,
            CollectorKey.id == key_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if key is None:
        raise missing()
    if key.revoked_at is None:
        key.revoked_at = datetime.now(UTC)
    result = CollectorResponse.model_validate(key)
    await session.commit()
    return result


@ingestion_router.post("/observations", response_model=MetricResponse, status_code=201)
async def collect(
    body: ObservationCreate,
    request: Request,
    credentials: Credentials,
    session: CurrentUserDatabaseDependency,
):
    if (
        len(request.headers.getlist("authorization")) != 1
        or credentials is None
        or credentials.scheme.lower() != "bearer"
        or KEY_PATTERN.fullmatch(credentials.credentials) is None
    ):
        raise AccessAuthenticationError()
    key = await session.scalar(
        select(CollectorKey)
        .where(CollectorKey.secret_hash == digest(credentials.credentials))
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    now = datetime.now(UTC)
    if key is None or key.revoked_at is not None or key.expires_at <= now:
        raise AccessAuthenticationError()
    minute = window_start(now, 1)
    if key.window_start != minute:
        key.window_start, key.window_count = minute, 0
    if key.window_count >= SAMPLES_PER_MINUTE:
        raise HTTPException(
            429,
            "Collector rate limit exceeded",
            headers={**NO_STORE_HEADERS, "Retry-After": "60"},
        )
    key.window_count += 1
    service = await lock_service(session, key.organization_id, key.service_id)
    if service is None:
        raise AccessAuthenticationError()
    try:
        sample = await ingest_locked(session, service, body, body.observation_id)
    except ObservationConflict:
        # Count authenticated conflicting requests too.
        await session.commit()
        raise HTTPException(
            409, "Observation identifier already used", headers=NO_STORE_HEADERS
        ) from None
    result = MetricResponse.model_validate(sample)
    await session.commit()
    return result


@management_router.get(
    "/{organization_id}/alert-groups", response_model=list[AlertGroupResponse]
)
async def list_alert_groups(
    context: Read,
    session: CurrentUserDatabaseDependency,
    limit: Limit = 100,
    offset: Offset = 0,
):
    return list(
        await session.scalars(
            select(AlertGroup)
            .where(AlertGroup.organization_id == context.organization_id)
            .order_by(AlertGroup.last_seen.desc(), AlertGroup.id.desc())
            .limit(limit)
            .offset(offset)
        )
    )
