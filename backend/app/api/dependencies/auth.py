"""Dependency injection for authentication API endpoints."""

from typing import Annotated

from app.core.config import settings
from app.services.auth import (
    AuthenticationService,
    get_authentication_service,
)
from fastapi import Depends


def get_auth_service() -> AuthenticationService:
    """Provide the application authentication service safely."""
    if settings.app_env == "testing":
        raise RuntimeError("Authentication tests must override get_auth_service")

    return get_authentication_service()


AuthServiceDependency = Annotated[
    AuthenticationService,
    Depends(get_auth_service),
]
