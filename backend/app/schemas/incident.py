"""Public API contracts for the incident management workflow."""

from enum import StrEnum
from typing import Annotated
from uuid import UUID

from app.schemas.base import RequestSchema, ResponseSchema
from pydantic import AwareDatetime, Field, StringConstraints

Name = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)
]
Title = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)
]
Description = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=8000)
]


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"


class ServiceCreate(RequestSchema):
    name: Name
    description: str = Field(default="", max_length=2000)


class ServiceResponse(ResponseSchema):
    id: UUID
    organization_id: UUID
    name: str
    description: str
    auto_incidents: bool
    created_at: AwareDatetime


class IncidentCreate(RequestSchema):
    service_id: UUID
    title: Title
    description: Description
    severity: Severity = Severity.MEDIUM


class IncidentResponse(ResponseSchema):
    id: UUID
    organization_id: UUID
    service_id: UUID
    title: str
    description: str
    severity: Severity
    status: IncidentStatus
    created_by: UUID | None
    automation_metric: str | None
    assignee_id: UUID | None
    created_at: AwareDatetime
    updated_at: AwareDatetime
    resolved_at: AwareDatetime | None


class StatusUpdate(RequestSchema):
    status: IncidentStatus
    note: str = Field(default="", max_length=2000)


class SeverityUpdate(RequestSchema):
    severity: Severity


class Assignment(RequestSchema):
    assignee_id: UUID | None


class NoteCreate(RequestSchema):
    detail: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)
    ]


class TimelineEvent(ResponseSchema):
    id: UUID
    incident_id: UUID
    actor_id: UUID | None
    action: str
    detail: str
    created_at: AwareDatetime


class IncidentAdvice(ResponseSchema):
    method: str
    suggested_severity: Severity
    category: str
    recommendations: list[str]


class Summary(ResponseSchema):
    open: int
    investigating: int
    resolved: int
    critical: int
    services: int


class AutomationPolicy(RequestSchema):
    auto_incidents: bool
