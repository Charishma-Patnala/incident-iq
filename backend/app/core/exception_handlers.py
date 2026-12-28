"""Safe HTTP exception handling for IncidentIQ."""

import structlog
from app.security.exceptions import TenantIsolationError
from fastapi import Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

logger = structlog.get_logger()

NO_STORE_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
}


def authentication_error_response(
    *,
    status_code: int,
    code: str,
    message: str,
) -> JSONResponse:
    """Build a public error response without sensitive information."""

    return JSONResponse(
        status_code=status_code,
        content={
            "detail": {
                "code": code,
                "message": message,
            }
        },
        headers=NO_STORE_HEADERS,
    )


async def request_validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """Return validation errors without echoing submitted inputs."""

    return authentication_error_response(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        code="VALIDATION_ERROR",
        message="Request validation failed",
    )


async def internal_server_error_handler(
    request: Request,
    exc: Exception,
) -> JSONResponse:
    """Return a sanitized error with the original request identifier."""

    logger.error(
        "unhandled_application_error",
        exception_type=type(exc).__name__,
    )

    response = authentication_error_response(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        code="INTERNAL_SERVER_ERROR",
        message="An unexpected error occurred",
    )

    request_id = getattr(
        getattr(request, "state", None),
        "request_id",
        None,
    )

    if isinstance(request_id, str):
        response.headers["X-Request-ID"] = request_id

    return response


class AccessAuthenticationError(Exception):
    """Raised when a protected request cannot be authenticated."""

    def __init__(self) -> None:
        super().__init__("Invalid or missing access token")


async def access_authentication_exception_handler(
    request: Request,
    exc: AccessAuthenticationError,
) -> JSONResponse:
    """Return a consistent and sanitized authentication failure."""

    response = authentication_error_response(
        status_code=status.HTTP_401_UNAUTHORIZED,
        code="INVALID_ACCESS_TOKEN",
        message="Invalid or missing access token",
    )

    response.headers["WWW-Authenticate"] = "Bearer"

    return response


class AuthorizationError(Exception):
    """Raised when an authenticated request is not authorized."""

    def __init__(self) -> None:
        super().__init__("You do not have permission to perform this action")


async def authorization_exception_handler(
    request: Request,
    exc: AuthorizationError,
) -> JSONResponse:
    """Return a consistent and sanitized authorization failure."""

    return authentication_error_response(
        status_code=status.HTTP_403_FORBIDDEN,
        code="INSUFFICIENT_PERMISSIONS",
        message="You do not have permission to perform this action",
    )


async def tenant_isolation_exception_handler(
    request: Request,
    exc: TenantIsolationError,
) -> JSONResponse:
    """Handle unexpected violations of the tenant security boundary.

    Record a dedicated security event without exposing tenant
    identifiers, credentials, resource data, or exception details.

    Preserve the generic public internal server error contract.
    """

    logger.error(
        "tenant_isolation_violation",
        exception_type=type(exc).__name__,
    )

    return authentication_error_response(
        status_code=500,
        code="INTERNAL_SERVER_ERROR",
        message="An unexpected error occurred",
    )
