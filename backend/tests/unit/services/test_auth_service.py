from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from app.schemas.auth import (
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
)
from app.security.exceptions import (
    ExpiredRefreshTokenError,
    InactiveRefreshUserError,
    InvalidRefreshTokenError,
    RefreshTokenReuseError,
)
from app.security.password import PasswordVerificationResult
from app.services.auth import (
    AuthenticationService,
    CredentialSnapshot,
    is_supported_password,
)
from app.services.exceptions import (
    AuthenticationError,
    InvalidCredentialsError,
    InvalidRegistrationError,
    InvalidSessionError,
    RegistrationConflictError,
)
from app.services.refresh_token import RefreshTokenResult

pytestmark = pytest.mark.unit

PASSWORD = "unit-test-password-123"


@pytest.fixture
def service_dependencies():
    session_factory = MagicMock()
    password_service = MagicMock()
    jwt_service = MagicMock()
    refresh_service = MagicMock()

    password_service.hash_password_async = AsyncMock()
    password_service.verify_dummy_password_async = AsyncMock()
    password_service.verify_and_update_async = AsyncMock()

    refresh_service.rotate_with_response = AsyncMock()
    refresh_service.revoke = AsyncMock()

    jwt_service.create_access_token.return_value = "signed-access-token"
    jwt_service.access_token_expires_in = 900

    service = AuthenticationService(
        session_factory,
        password_service=password_service,
        jwt_service=jwt_service,
        refresh_token_service=refresh_service,
    )

    return (
        service,
        session_factory,
        password_service,
        jwt_service,
        refresh_service,
    )


@pytest.mark.parametrize(
    "password",
    [
        "password",
        " ",
        "a" * 1024,
        "😀" * 256,
        "日本語のパスワード",
    ],
)
def test_supported_password(password):
    assert is_supported_password(password)


@pytest.mark.parametrize(
    "password",
    [
        None,
        123,
        b"password",
        "",
        "a" * 1025,
        "😀" * 257,
        "\ud800",
    ],
)
def test_unsupported_password(password):
    assert not is_supported_password(password)


@pytest.mark.parametrize(
    ("exception_type", "message"),
    [
        (
            InvalidCredentialsError,
            "Invalid email or password",
        ),
        (
            RegistrationConflictError,
            "Unable to register with this email",
        ),
        (
            InvalidRegistrationError,
            "Invalid registration details",
        ),
        (
            InvalidSessionError,
            "Invalid authentication session",
        ),
    ],
)
def test_authentication_exceptions(exception_type, message):
    error = exception_type()

    assert isinstance(error, AuthenticationError)
    assert str(error) == message


def test_credential_snapshot_hides_hash():
    snapshot = CredentialSnapshot(
        user_id=uuid4(),
        email="user@example.com",
        password_hash="sensitive-password-hash",
        is_active=True,
    )

    assert "sensitive-password-hash" not in repr(snapshot)


def test_password_verification_result_hides_hash():
    result = PasswordVerificationResult(
        verified=True,
        updated_hash="sensitive-upgraded-hash",
    )

    assert "sensitive-upgraded-hash" not in repr(result)


async def test_unknown_user_uses_dummy_verification(
    service_dependencies,
    monkeypatch,
):
    service, factory, password_service, _, _ = service_dependencies

    monkeypatch.setattr(
        service,
        "_read_credentials",
        AsyncMock(return_value=None),
    )

    request = LoginRequest(
        email="unknown@example.com",
        password=PASSWORD,
    )

    with pytest.raises(InvalidCredentialsError):
        await service.login(request)

    password_service.verify_dummy_password_async.assert_awaited_once_with(PASSWORD)

    password_service.verify_and_update_async.assert_not_awaited()
    factory.begin.assert_not_called()


async def test_inactive_user_uses_dummy_verification(
    service_dependencies,
    monkeypatch,
):
    service, _, password_service, _, _ = service_dependencies

    snapshot = CredentialSnapshot(
        user_id=uuid4(),
        email="inactive@example.com",
        password_hash="stored-hash",
        is_active=False,
    )

    monkeypatch.setattr(
        service,
        "_read_credentials",
        AsyncMock(return_value=snapshot),
    )

    request = LoginRequest(
        email=snapshot.email,
        password=PASSWORD,
    )

    with pytest.raises(InvalidCredentialsError):
        await service.login(request)

    password_service.verify_dummy_password_async.assert_awaited_once_with(PASSWORD)

    password_service.verify_and_update_async.assert_not_awaited()


async def test_wrong_password_does_not_start_write_transaction(
    service_dependencies,
    monkeypatch,
):
    service, factory, password_service, _, _ = service_dependencies

    snapshot = CredentialSnapshot(
        user_id=uuid4(),
        email="user@example.com",
        password_hash="stored-hash",
        is_active=True,
    )

    monkeypatch.setattr(
        service,
        "_read_credentials",
        AsyncMock(return_value=snapshot),
    )

    password_service.verify_and_update_async.return_value = PasswordVerificationResult(
        verified=False
    )

    request = LoginRequest(
        email=snapshot.email,
        password=PASSWORD,
    )

    with pytest.raises(InvalidCredentialsError):
        await service.login(request)

    factory.begin.assert_not_called()


async def test_invalid_unicode_login_password(
    service_dependencies,
):
    service, factory, password_service, _, _ = service_dependencies

    request = LoginRequest.model_construct(
        email="user@example.com",
        password=LoginRequest(
            email="user@example.com",
            password="\ud800",
        ).password,
    )

    with pytest.raises(InvalidCredentialsError):
        await service.login(request)

    factory.begin.assert_not_called()
    password_service.verify_and_update_async.assert_not_awaited()


async def test_registration_rejects_null_in_name(
    service_dependencies,
):
    service, factory, password_service, _, _ = service_dependencies

    request = RegisterRequest(
        email="user@example.com",
        full_name="Test\x00User",
        password=PASSWORD,
    )

    with pytest.raises(InvalidRegistrationError):
        await service.register(request)

    factory.begin.assert_not_called()
    password_service.hash_password_async.assert_not_awaited()


@pytest.mark.parametrize(
    "exception_type",
    [
        InvalidRefreshTokenError,
        ExpiredRefreshTokenError,
        RefreshTokenReuseError,
        InactiveRefreshUserError,
    ],
)
async def test_refresh_errors_are_generic(
    service_dependencies,
    exception_type,
):
    service, _, _, _, refresh_service = service_dependencies

    refresh_service.rotate_with_response.side_effect = exception_type()

    request = RefreshRequest(
        refresh_token="a" * 43,
    )

    with pytest.raises(
        InvalidSessionError,
        match="Invalid authentication session",
    ):
        await service.refresh(request)


async def test_refresh_builds_token_response(
    service_dependencies,
):
    service, _, _, jwt_service, refresh_service = service_dependencies

    result = RefreshTokenResult(
        user_id=uuid4(),
        family_id=uuid4(),
        token_id=uuid4(),
        refresh_token="b" * 43,
        expires_at=datetime.now(UTC),
    )

    async def rotate(raw_token, response_factory):
        assert raw_token == "a" * 43
        return response_factory(result)

    refresh_service.rotate_with_response.side_effect = rotate

    response = await service.refresh(RefreshRequest(refresh_token="a" * 43))

    assert response.access_token.get_secret_value() == ("signed-access-token")

    assert response.refresh_token.get_secret_value() == "b" * 43
    assert response.expires_in == 900
    assert response.token_type == "bearer"

    jwt_service.create_access_token.assert_called_once_with(result.user_id)


@pytest.mark.parametrize("revoked_count", [0, 1, 5])
async def test_logout_is_idempotent(
    service_dependencies,
    revoked_count,
):
    service, _, _, _, refresh_service = service_dependencies

    refresh_service.revoke.return_value = revoked_count

    response = await service.logout(LogoutRequest(refresh_token="a" * 43))

    assert response.message == "Successfully logged out"

    refresh_service.revoke.assert_awaited_once_with("a" * 43)


async def test_unexpected_refresh_failure_propagates(
    service_dependencies,
):
    service, _, _, _, refresh_service = service_dependencies

    refresh_service.rotate_with_response.side_effect = RuntimeError(
        "Database unavailable"
    )

    with pytest.raises(RuntimeError, match="Database unavailable"):
        await service.refresh(RefreshRequest(refresh_token="a" * 43))
