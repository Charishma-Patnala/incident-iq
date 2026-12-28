"""Authentication business logic and transaction orchestration."""

from dataclasses import dataclass, field
from uuid import UUID

from app.core.config import settings
from app.database.session import AsyncSessionLocal
from app.models.user import User
from app.repositories.exceptions import DuplicateEmailError
from app.repositories.user import UserRepository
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
from app.security.exceptions import RefreshTokenError
from app.security.jwt import JWTService, get_jwt_service
from app.security.password import (
    MAX_PASSWORD_BYTES,
    PasswordService,
    get_password_service,
)
from app.services.exceptions import (
    InvalidCredentialsError,
    InvalidRegistrationError,
    InvalidSessionError,
    RegistrationConflictError,
)
from app.services.refresh_token import (
    RefreshTokenResult,
    RefreshTokenService,
)
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
)

MAX_LOGIN_ATTEMPTS = 3


@dataclass(frozen=True, slots=True)
class CredentialSnapshot:
    """Immutable credential state read before password verification."""

    user_id: UUID
    email: str
    password_hash: str = field(repr=False)
    is_active: bool


def is_supported_password(password: str) -> bool:
    """Reject unsupported password encodings before cryptographic work."""
    if not isinstance(password, str) or not password:
        return False

    try:
        encoded = password.encode("utf-8")
    except UnicodeEncodeError:
        return False

    return len(encoded) <= MAX_PASSWORD_BYTES


class AuthenticationService:
    """Coordinate user authentication and session lifecycle operations."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        password_service: PasswordService,
        jwt_service: JWTService,
        refresh_token_service: RefreshTokenService,
    ) -> None:
        self._session_factory = session_factory
        self._password_service = password_service
        self._jwt_service = jwt_service
        self._refresh_token_service = refresh_token_service

    def _build_token_response(
        self,
        refresh_result: RefreshTokenResult,
    ) -> TokenResponse:
        """Build a token response without exposing it to the caller."""
        access_token = self._jwt_service.create_access_token(refresh_result.user_id)

        return TokenResponse(
            access_token=access_token,
            refresh_token=refresh_result.refresh_token,
            expires_in=self._jwt_service.access_token_expires_in,
        )

    def _build_auth_response(
        self,
        user: User,
        refresh_result: RefreshTokenResult,
    ) -> AuthResponse:
        """Convert internal database objects into public response models."""
        return AuthResponse(
            user=UserResponse.model_validate(user),
            tokens=self._build_token_response(refresh_result),
        )

    async def _read_credentials(
        self,
        email: str,
    ) -> CredentialSnapshot | None:
        """Read credentials using a short-lived database transaction."""
        async with self._session_factory.begin() as session:
            repository = UserRepository(session)

            user = await repository.get_by_email(email)

            if user is None:
                return None

            return CredentialSnapshot(
                user_id=user.id,
                email=user.email,
                password_hash=user.password_hash,
                is_active=user.is_active,
            )

    async def register(
        self,
        request: RegisterRequest,
    ) -> AuthResponse:
        """Create a user and initial session atomically."""
        password = request.password.get_secret_value()

        if not is_supported_password(password):
            raise InvalidRegistrationError()

        if "\x00" in request.full_name:
            raise InvalidRegistrationError()

        password_hash = await self._password_service.hash_password_async(password)

        try:
            async with self._session_factory.begin() as session:
                repository = UserRepository(session)

                user = await repository.create(
                    email=str(request.email),
                    full_name=request.full_name,
                    password_hash=password_hash,
                )

                refresh_result = await self._refresh_token_service.issue_in_transaction(
                    session,
                    user.id,
                )

                response = self._build_auth_response(
                    user,
                    refresh_result,
                )

        except DuplicateEmailError:
            raise RegistrationConflictError() from None

        return response

    async def login(
        self,
        request: LoginRequest,
    ) -> AuthResponse:
        """Verify credentials and issue a session with state revalidation."""
        password = request.password.get_secret_value()
        email = str(request.email)

        if not is_supported_password(password):
            raise InvalidCredentialsError()

        for _ in range(MAX_LOGIN_ATTEMPTS):
            snapshot = await self._read_credentials(email)

            if snapshot is None or not snapshot.is_active:
                await self._password_service.verify_dummy_password_async(password)

                raise InvalidCredentialsError()

            verification = await self._password_service.verify_and_update_async(
                password,
                snapshot.password_hash,
            )

            if not verification.verified:
                raise InvalidCredentialsError()

            async with self._session_factory.begin() as session:
                repository = UserRepository(session)

                user = await repository.get_by_id_for_update(snapshot.user_id)

                if user is None or not user.is_active or user.email != snapshot.email:
                    raise InvalidCredentialsError()

                if user.password_hash != snapshot.password_hash:
                    # Release the transaction and row lock before
                    # verifying the new credential state.
                    continue

                if verification.updated_hash is not None:
                    updated = await repository.compare_and_set_password_hash(
                        user.id,
                        expected_hash=snapshot.password_hash,
                        new_hash=verification.updated_hash,
                    )

                    if not updated:
                        raise InvalidCredentialsError()

                    # Fetch updated_at and other database-generated
                    # values before synchronous Pydantic validation.
                    await session.refresh(user)

                refresh_result = await self._refresh_token_service.issue_in_transaction(
                    session,
                    user.id,
                )

                response = self._build_auth_response(
                    user,
                    refresh_result,
                )

            return response

        raise InvalidCredentialsError()

    async def refresh(
        self,
        request: RefreshRequest,
    ) -> TokenResponse:
        """Rotate a refresh credential and issue a new access token."""
        try:
            return await self._refresh_token_service.rotate_with_response(
                request.refresh_token.get_secret_value(),
                self._build_token_response,
            )

        except RefreshTokenError:
            # Rotation has already committed any required security
            # revocations before propagating a domain failure.
            raise InvalidSessionError() from None

    async def logout(
        self,
        request: LogoutRequest,
    ) -> LogoutResponse:
        """Revoke the presented session family idempotently."""
        await self._refresh_token_service.revoke(
            request.refresh_token.get_secret_value()
        )

        return LogoutResponse()


def get_authentication_service() -> AuthenticationService:
    """Build the application authentication service."""
    refresh_service = RefreshTokenService(
        AsyncSessionLocal,
        expire_days=settings.refresh_token_expire_days,
    )

    return AuthenticationService(
        AsyncSessionLocal,
        password_service=get_password_service(),
        jwt_service=get_jwt_service(),
        refresh_token_service=refresh_service,
    )
