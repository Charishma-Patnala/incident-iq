from uuid import UUID

from app.schemas.base import ResponseSchema
from pydantic import AwareDatetime, EmailStr, Field


class UserResponse(ResponseSchema):
    """Public representation of an IncidentIQ user."""

    id: UUID

    email: EmailStr

    full_name: str = Field(
        min_length=1,
        max_length=150,
    )

    is_active: bool

    created_at: AwareDatetime

    updated_at: AwareDatetime
