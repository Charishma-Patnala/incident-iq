"""Authentication dependencies for protected IncidentIQ resources."""

from collections.abc import AsyncIterator
from typing import Annotated

from app.core.config import settings
from app.core.exception_handlers import AccessAuthenticationError
from app.database.session import AsyncSessionLocal
from app.repositories.user import UserRepository
from app.schemas.user import UserResponse
from app.security.exceptions import TokenError
from app.security.jwt import (
    AccessTokenClaims,
    JWTService,
    get_jwt_service,
)
from fastapi import Depends, Request
from fastapi.security import (
    HTTPAuthorizationCredentials,
    HTTPBearer,
)
from sqlalchemy.ext.asyncio import AsyncSession

access_token_scheme = HTTPBearer(
    auto_error=False,
    scheme_name="AccessToken",
    bearerFormat="JWT",
    description="Enter a valid IncidentIQ access token.",
)


BearerCredentialsDependency = Annotated[
    HTTPAuthorizationCredentials | None,
    Depends(access_token_scheme),
]


JWTServiceDependency = Annotated[
    JWTService,
    Depends(get_jwt_service),
]


async def get_access_token_claims(
    request: Request,
    credentials: BearerCredentialsDependency,
    jwt_service: JWTServiceDependency,
) -> AccessTokenClaims:
    """Extract and validate an access token from the request."""

    authorization_headers = request.headers.getlist("authorization")

    if len(authorization_headers) != 1:
        raise AccessAuthenticationError()

    if credentials is None:
        raise AccessAuthenticationError()

    if credentials.scheme.lower() != "bearer":
        raise AccessAuthenticationError()

    try:
        return jwt_service.decode_access_token(
            credentials.credentials,
        )

    except TokenError:
        raise AccessAuthenticationError() from None


AccessTokenClaimsDependency = Annotated[
    AccessTokenClaims,
    Depends(get_access_token_claims),
]


async def get_current_user_db() -> AsyncIterator[AsyncSession]:
    """Provide a request-scoped session for protected resources."""

    if settings.app_env == "testing":
        raise RuntimeError("Authentication tests must override get_current_user_db")

    async with AsyncSessionLocal() as session:
        yield session


CurrentUserDatabaseDependency = Annotated[
    AsyncSession,
    Depends(get_current_user_db),
]


async def get_current_user(
    claims: AccessTokenClaimsDependency,
    session: CurrentUserDatabaseDependency,
) -> UserResponse:
    """Resolve a validated access token to an active user."""

    repository = UserRepository(session)

    user = await repository.get_active_by_id(
        claims.user_id,
    )

    if user is None:
        raise AccessAuthenticationError()

    return UserResponse.model_validate(user)


CurrentUserDependency = Annotated[
    UserResponse,
    Depends(get_current_user),
]
