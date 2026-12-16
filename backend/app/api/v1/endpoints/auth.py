"""Authentication API endpoints."""

from app.api.dependencies.auth import AuthServiceDependency
from app.core.exception_handlers import (
    NO_STORE_HEADERS,
    authentication_error_response,
)
from app.schemas.auth import AuthResponse, RegisterRequest
from app.services.exceptions import (
    InvalidRegistrationError,
    RegistrationConflictError,
)
from fastapi import APIRouter, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel

router = APIRouter(tags=["Authentication"])


class ErrorDetail(BaseModel):
    """Public authentication error details."""

    code: str
    message: str


class ErrorResponse(BaseModel):
    """Public authentication error response."""

    detail: ErrorDetail


@router.post(
    "/register",
    response_model=AuthResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user",
    description=(
        "Create a user account and issue an access token and "
        "refresh token. Registration does not assign organization "
        "memberships or privileged roles."
    ),
    responses={
        409: {
            "model": ErrorResponse,
            "description": "Registration conflict",
        },
        422: {
            "model": ErrorResponse,
            "description": "Invalid registration request",
        },
        500: {
            "model": ErrorResponse,
            "description": "Unexpected server error",
        },
    },
)
async def register(
    payload: RegisterRequest,
    response: Response,
    auth_service: AuthServiceDependency,
) -> AuthResponse | JSONResponse:
    """Register a user through the transactional service layer."""

    try:
        result = await auth_service.register(payload)

    except RegistrationConflictError:
        return authentication_error_response(
            status_code=status.HTTP_409_CONFLICT,
            code="REGISTRATION_CONFLICT",
            message="Unable to register with this email",
        )

    except InvalidRegistrationError:
        return authentication_error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            code="INVALID_REGISTRATION",
            message="Invalid registration details",
        )

    for name, value in NO_STORE_HEADERS.items():
        response.headers[name] = value

    return result
