"""Protected organization API endpoints."""

from typing import Annotated

from app.api.dependencies.authorization import require_permission
from app.api.dependencies.current_user import (
    CurrentUserDatabaseDependency,
)
from app.api.v1.endpoints.auth import ErrorResponse
from app.core.exception_handlers import (
    NO_STORE_HEADERS,
    AuthorizationError,
)
from app.models.organization import Organization
from app.schemas.organization import OrganizationResponse
from app.security.authorization import AuthorizationContext
from app.security.permissions import Permission
from fastapi import APIRouter, Depends, Response, status
from sqlalchemy import select

router = APIRouter(tags=["Organizations"])


OrganizationReadDependency = Annotated[
    AuthorizationContext,
    Depends(require_permission(Permission.ORGANIZATION_READ)),
]


@router.get(
    "/{organization_id}",
    response_model=OrganizationResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve an authorized organization",
    description=(
        "Retrieve an organization using the authenticated user's "
        "current organization membership. Requires the "
        "organization:read permission. Organization access "
        "is denied when the authenticated user does not hold "
        "a valid membership in the requested organization."
    ),
    responses={
        401: {
            "model": ErrorResponse,
            "description": "Invalid or missing access token",
            "headers": {
                "WWW-Authenticate": {
                    "description": "Authentication challenge",
                    "schema": {
                        "type": "string",
                        "example": "Bearer",
                    },
                },
            },
        },
        403: {
            "model": ErrorResponse,
            "description": "Insufficient organization permissions",
        },
        422: {
            "model": ErrorResponse,
            "description": "Invalid organization identifier",
        },
        500: {
            "model": ErrorResponse,
            "description": "Unexpected server error",
        },
    },
)
async def get_organization(
    response: Response,
    context: OrganizationReadDependency,
    session: CurrentUserDatabaseDependency,
) -> OrganizationResponse:
    """Retrieve an organization within the verified tenant scope."""

    statement = (
        select(Organization)
        .where(Organization.id == context.organization_id)
        .execution_options(populate_existing=True)
    )

    result = await session.execute(statement)

    organization = result.scalar_one_or_none()

    if organization is None:
        raise AuthorizationError()

    profile = OrganizationResponse.model_validate(organization)

    for name, value in NO_STORE_HEADERS.items():
        response.headers[name] = value

    return profile
