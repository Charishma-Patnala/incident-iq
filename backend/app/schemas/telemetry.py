from uuid import UUID

from app.schemas.base import RequestSchema, ResponseSchema
from app.schemas.metric import MetricCreate, MetricType
from pydantic import AwareDatetime, Field


class CollectorCreate(RequestSchema):
    name: str = Field(min_length=1, max_length=80)


class CollectorResponse(ResponseSchema):
    id: UUID
    organization_id: UUID
    service_id: UUID
    name: str
    created_at: AwareDatetime
    expires_at: AwareDatetime
    revoked_at: AwareDatetime | None


class CollectorIssued(CollectorResponse):
    # Serialize a plain value explicitly only in the one-time issuance route.
    token: str


class ObservationCreate(MetricCreate):
    observation_id: UUID


class AlertGroupResponse(ResponseSchema):
    id: UUID
    organization_id: UUID
    service_id: UUID
    metric: MetricType
    window_start: AwareDatetime
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    sample_count: int
    peak_value: float
    peak_ratio: float
    incident_id: UUID | None
