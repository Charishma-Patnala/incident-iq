from enum import StrEnum
from uuid import UUID

from app.schemas.base import RequestSchema, ResponseSchema
from pydantic import AwareDatetime, Field, model_validator


class MetricType(StrEnum):
    LATENCY = "latency_ms"
    ERRORS = "error_rate_percent"
    CPU = "cpu_percent"


class MetricCreate(RequestSchema):
    metric: MetricType
    value: float = Field(ge=0, le=100_000_000, allow_inf_nan=False)

    @model_validator(mode="after")
    def validate_percent(self):
        if self.metric != MetricType.LATENCY and self.value > 100:
            raise ValueError("Percentage metrics must be within 0–100")
        return self


class MetricResponse(ResponseSchema):
    id: UUID
    organization_id: UUID
    service_id: UUID
    metric: MetricType
    value: float
    baseline_count: int
    baseline_mean: float | None
    threshold: float | None
    is_anomaly: bool
    incident_id: UUID | None
    created_at: AwareDatetime
