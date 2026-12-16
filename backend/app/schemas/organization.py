from uuid import UUID

from app.schemas.base import ResponseSchema
from app.security.roles import Role
from pydantic import AwareDatetime, Field


class OrganizationResponse(ResponseSchema):
    """Public representation of an organization."""

    id: UUID

    name: str = Field(
        min_length=1,
        max_length=150,
    )

    slug: str = Field(
        min_length=1,
        max_length=100,
    )

    created_at: AwareDatetime

    updated_at: AwareDatetime


class MembershipResponse(ResponseSchema):
    """Public representation of an organization membership."""

    id: UUID

    user_id: UUID

    organization_id: UUID

    role: Role

    created_at: AwareDatetime
