"""Authentication API endpoints."""

from app.api.dependencies.auth import AuthServiceDependency
from app.api.dependencies.current_user import CurrentUserDependency
from app.core.exception_handlers import (
    NO_STORE_HEADERS,
    authentication_error_response,
)
from app.schemas.auth import (
    AuthResponse,
    LoginRequest,
    LogoutRequest,
    LogoutResponse,
    RefreshRequest,
    RegisterRequest,
    TokenResponse,
)
from app.schemas.user import UserResponse
from app.services.exceptions import (
    InvalidCredentialsError,
    InvalidRegistrationError,
    InvalidSessionError,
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
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code="INVALID_REGISTRATION",
            message="Invalid registration details",
        )

    for name, value in NO_STORE_HEADERS.items():
        response.headers[name] = value

    return result


@router.post(
    "/login",
    response_model=AuthResponse,
    status_code=status.HTTP_200_OK,
    summary="Authenticate an existing user",
    description=(
        "Authenticate an active user using email and password. "
        "Successful authentication creates an independent session "
        "and returns an access token and refresh token."
    ),
    responses={
        401: {
            "model": ErrorResponse,
            "description": "Invalid authentication credentials",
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
        422: {
            "model": ErrorResponse,
            "description": "Invalid login request",
        },
        500: {
            "model": ErrorResponse,
            "description": "Unexpected server error",
        },
    },
)
async def login(
    payload: LoginRequest,
    response: Response,
    auth_service: AuthServiceDependency,
) -> AuthResponse | JSONResponse:
    """Authenticate a user through the transactional service layer."""

    try:
        result = await auth_service.login(payload)

    except InvalidCredentialsError:
        error_response = authentication_error_response(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_CREDENTIALS",
            message="Invalid email or password",
        )

        error_response.headers["WWW-Authenticate"] = "Bearer"

        return error_response

    for name, value in NO_STORE_HEADERS.items():
        response.headers[name] = value

    return result


@router.post(
    "/refresh",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    summary="Refresh an authentication session",
    description=(
        "Rotate an active refresh token and issue a new access token "
        "and refresh token. The original session expiration is "
        "preserved. Reuse of a previously rotated, unexpired token "
        "revokes the corresponding session family."
    ),
    responses={
        401: {
            "model": ErrorResponse,
            "description": "Invalid authentication session",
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
        422: {
            "model": ErrorResponse,
            "description": "Invalid refresh request",
        },
        500: {
            "model": ErrorResponse,
            "description": "Unexpected server error",
        },
    },
)
async def refresh(
    payload: RefreshRequest,
    response: Response,
    auth_service: AuthServiceDependency,
) -> TokenResponse | JSONResponse:
    """Rotate a refresh credential through the service layer."""

    try:
        result = await auth_service.refresh(payload)

    except InvalidSessionError:
        error_response = authentication_error_response(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_SESSION",
            message="Invalid authentication session",
        )

        error_response.headers["WWW-Authenticate"] = "Bearer"

        return error_response

    for name, value in NO_STORE_HEADERS.items():
        response.headers[name] = value

    return result


@router.post(
    "/logout",
    response_model=LogoutResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke an authentication session",
    description=(
        "Revoke the refresh token family associated with the "
        "submitted credential. Logout is idempotent and does not "
        "disclose whether a session exists. Previously issued "
        "access tokens may remain valid until expiration."
    ),
    responses={
        422: {
            "model": ErrorResponse,
            "description": "Invalid logout request",
        },
        500: {
            "model": ErrorResponse,
            "description": "Unexpected server error",
        },
    },
)
async def logout(
    payload: LogoutRequest,
    response: Response,
    auth_service: AuthServiceDependency,
) -> LogoutResponse:
    """Revoke an authentication session through the service layer."""

    result = await auth_service.logout(payload)

    for name, value in NO_STORE_HEADERS.items():
        response.headers[name] = value

    return result


@router.get(
    "/me",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve the authenticated user profile",
    description=(
        "Return the public profile of the authenticated active user. "
        "A valid access token is required. The user identity is "
        "derived exclusively from the validated access token."
    ),
    responses={
        401: {
            "model": ErrorResponse,
            "description": "Invalid or missing access token",
            "headers": {
                "WWW-Authenticate": {
                    "description": "Bearer authentication challenge",
                    "schema": {
                        "type": "string",
                        "example": "Bearer",
                    },
                },
            },
        },
        500: {
            "model": ErrorResponse,
            "description": "Unexpected server error",
        },
    },
)
async def get_my_profile(
    response: Response,
    current_user: CurrentUserDependency,
) -> UserResponse:
    """Return the authenticated user's public profile."""

    for name, value in NO_STORE_HEADERS.items():
        response.headers[name] = value

    return current_user
