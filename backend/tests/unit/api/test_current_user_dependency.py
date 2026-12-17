"""Unit tests for protected-resource authentication dependencies."""

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from app.api.dependencies import current_user as dependency
from app.api.v1.endpoints.auth import get_my_profile
from app.core.exception_handlers import (
    AccessAuthenticationError,
    access_authentication_exception_handler,
)
from app.schemas.user import UserResponse
from app.security.exceptions import (
    ExpiredTokenError,
    InvalidTokenError,
)
from app.security.jwt import AccessTokenClaims, JWTService
from fastapi import Request, Response
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.ext.asyncio import AsyncSession

pytestmark = pytest.mark.unit

TEST_TOKEN = "test-access-token"

EXPECTED_ERROR = {
    "detail": {
        "code": "INVALID_ACCESS_TOKEN",
        "message": "Invalid or missing access token",
    }
}


def make_request(
    authorization_headers: list[str] | None = None,
) -> Request:
    """Construct a request without starting an HTTP server."""

    headers = [
        (b"authorization", value.encode("ascii"))
        for value in authorization_headers or []
    ]

    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/api/v1/auth/me",
            "headers": headers,
        }
    )


def make_credentials(
    scheme: str = "Bearer",
    token: str = TEST_TOKEN,
) -> HTTPAuthorizationCredentials:
    """Construct extracted HTTP authentication credentials."""

    return HTTPAuthorizationCredentials(
        scheme=scheme,
        credentials=token,
    )


@pytest.fixture
def claims() -> AccessTokenClaims:
    """Provide a validated access-token identity."""

    now = datetime.now(UTC)

    return AccessTokenClaims(
        user_id=uuid4(),
        token_id=uuid4(),
        issuer="incidentiq",
        audience="incidentiq-api",
        issued_at=now,
        expires_at=now + timedelta(minutes=15),
        token_type="access",
    )


@pytest.fixture
def jwt_service(claims: AccessTokenClaims) -> MagicMock:
    """Provide an isolated JWT service mock."""

    service = MagicMock(spec=JWTService)
    service.decode_access_token.return_value = claims

    return service


@pytest.fixture
def database_session() -> MagicMock:
    """Provide an isolated asynchronous database session mock."""

    return MagicMock(spec=AsyncSession)


@pytest.fixture
def user_record(
    claims: AccessTokenClaims,
) -> SimpleNamespace:
    """Provide an ORM-like user containing private fields."""

    now = datetime.now(UTC)

    return SimpleNamespace(
        id=claims.user_id,
        email="profile-unit@example.com",
        full_name="Profile Unit Test",
        password_hash="private-password-hash",
        is_active=True,
        created_at=now,
        updated_at=now,
        memberships=[],
        refresh_tokens=[],
    )


@pytest.fixture
def repository(
    monkeypatch: pytest.MonkeyPatch,
    user_record: SimpleNamespace,
) -> MagicMock:
    """Replace the repository with an isolated mock."""

    repository_class = MagicMock()
    repository_class.return_value.get_active_by_id = AsyncMock(
        return_value=user_record,
    )

    monkeypatch.setattr(
        dependency,
        "UserRepository",
        repository_class,
    )

    return repository_class


async def test_valid_credentials_return_claims(
    claims: AccessTokenClaims,
    jwt_service: MagicMock,
) -> None:
    result = await dependency.get_access_token_claims(
        make_request([f"Bearer {TEST_TOKEN}"]),
        make_credentials(),
        jwt_service,
    )

    assert result is claims

    jwt_service.decode_access_token.assert_called_once_with(
        TEST_TOKEN,
    )


@pytest.mark.parametrize(
    "scheme",
    ["Bearer", "bearer", "BEARER", "bEaReR"],
)
async def test_bearer_scheme_is_case_insensitive(
    scheme: str,
    claims: AccessTokenClaims,
    jwt_service: MagicMock,
) -> None:
    result = await dependency.get_access_token_claims(
        make_request([f"{scheme} {TEST_TOKEN}"]),
        make_credentials(scheme=scheme),
        jwt_service,
    )

    assert result is claims

    jwt_service.decode_access_token.assert_called_once_with(
        TEST_TOKEN,
    )


async def test_missing_authorization_header_is_rejected(
    jwt_service: MagicMock,
) -> None:
    with pytest.raises(AccessAuthenticationError):
        await dependency.get_access_token_claims(
            make_request(),
            None,
            jwt_service,
        )

    jwt_service.decode_access_token.assert_not_called()


@pytest.mark.parametrize(
    "headers",
    [
        ["Bearer first", "Bearer second"],
        ["Bearer first", "Bearer first"],
        ["Bearer first", "Basic second"],
        ["Bearer first", "Bearer second", "Bearer third"],
    ],
)
async def test_duplicate_authorization_headers_are_rejected(
    headers: list[str],
    jwt_service: MagicMock,
) -> None:
    with pytest.raises(AccessAuthenticationError):
        await dependency.get_access_token_claims(
            make_request(headers),
            make_credentials(),
            jwt_service,
        )

    jwt_service.decode_access_token.assert_not_called()


@pytest.mark.parametrize(
    "header",
    ["Bearer", "Basic example", ""],
)
async def test_missing_extracted_credentials_are_rejected(
    header: str,
    jwt_service: MagicMock,
) -> None:
    with pytest.raises(AccessAuthenticationError):
        await dependency.get_access_token_claims(
            make_request([header]),
            None,
            jwt_service,
        )

    jwt_service.decode_access_token.assert_not_called()


@pytest.mark.parametrize(
    "scheme",
    ["Basic", "Digest", "Token"],
)
async def test_unsupported_extracted_scheme_is_rejected(
    scheme: str,
    jwt_service: MagicMock,
) -> None:
    with pytest.raises(AccessAuthenticationError):
        await dependency.get_access_token_claims(
            make_request([f"{scheme} {TEST_TOKEN}"]),
            make_credentials(scheme=scheme),
            jwt_service,
        )

    jwt_service.decode_access_token.assert_not_called()


@pytest.mark.parametrize(
    "error_type",
    [InvalidTokenError, ExpiredTokenError],
)
async def test_token_errors_become_authentication_errors(
    error_type: type[Exception],
    jwt_service: MagicMock,
) -> None:
    jwt_service.decode_access_token.side_effect = error_type()

    with pytest.raises(AccessAuthenticationError) as captured:
        await dependency.get_access_token_claims(
            make_request([f"Bearer {TEST_TOKEN}"]),
            make_credentials(),
            jwt_service,
        )

    assert str(captured.value) == "Invalid or missing access token"
    assert captured.value.__suppress_context__ is True

    jwt_service.decode_access_token.assert_called_once_with(
        TEST_TOKEN,
    )


async def test_unexpected_jwt_error_propagates(
    jwt_service: MagicMock,
) -> None:
    jwt_service.decode_access_token.side_effect = RuntimeError(
        "Unexpected JWT failure",
    )

    with pytest.raises(RuntimeError, match="Unexpected JWT failure"):
        await dependency.get_access_token_claims(
            make_request([f"Bearer {TEST_TOKEN}"]),
            make_credentials(),
            jwt_service,
        )


async def test_testing_database_dependency_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        dependency,
        "settings",
        SimpleNamespace(app_env="testing"),
    )

    session_factory = MagicMock()

    monkeypatch.setattr(
        dependency,
        "AsyncSessionLocal",
        session_factory,
    )

    generator = dependency.get_current_user_db()

    try:
        with pytest.raises(
            RuntimeError,
            match="Authentication tests must override",
        ):
            await anext(generator)

    finally:
        await generator.aclose()

    session_factory.assert_not_called()


@pytest.mark.parametrize(
    "environment",
    ["development", "production"],
)
async def test_database_dependency_yields_and_closes_session(
    environment: str,
    monkeypatch: pytest.MonkeyPatch,
    database_session: MagicMock,
) -> None:
    monkeypatch.setattr(
        dependency,
        "settings",
        SimpleNamespace(app_env=environment),
    )

    session_context = MagicMock()
    session_context.__aenter__ = AsyncMock(
        return_value=database_session,
    )
    session_context.__aexit__ = AsyncMock(
        return_value=False,
    )

    session_factory = MagicMock(
        return_value=session_context,
    )

    monkeypatch.setattr(
        dependency,
        "AsyncSessionLocal",
        session_factory,
    )

    generator = dependency.get_current_user_db()

    try:
        result = await anext(generator)

        assert result is database_session

        session_factory.assert_called_once_with()
        session_context.__aenter__.assert_awaited_once()
        session_context.__aexit__.assert_not_awaited()

        with pytest.raises(StopAsyncIteration):
            await anext(generator)

        session_context.__aexit__.assert_awaited_once()

    finally:
        await generator.aclose()


async def test_database_session_closes_on_dependency_failure(
    monkeypatch: pytest.MonkeyPatch,
    database_session: MagicMock,
) -> None:
    monkeypatch.setattr(
        dependency,
        "settings",
        SimpleNamespace(app_env="development"),
    )

    session_context = MagicMock()
    session_context.__aenter__ = AsyncMock(
        return_value=database_session,
    )
    session_context.__aexit__ = AsyncMock(
        return_value=False,
    )

    monkeypatch.setattr(
        dependency,
        "AsyncSessionLocal",
        MagicMock(return_value=session_context),
    )

    generator = dependency.get_current_user_db()

    try:
        assert await anext(generator) is database_session

        with pytest.raises(
            RuntimeError,
            match="Protected operation failed",
        ):
            await generator.athrow(
                RuntimeError("Protected operation failed"),
            )

        session_context.__aexit__.assert_awaited_once()

    finally:
        await generator.aclose()


async def test_current_user_is_resolved_from_token_subject(
    claims: AccessTokenClaims,
    database_session: MagicMock,
    repository: MagicMock,
) -> None:
    result = await dependency.get_current_user(
        claims,
        database_session,
    )

    assert isinstance(result, UserResponse)
    assert result.id == claims.user_id

    repository.assert_called_once_with(database_session)

    repository.return_value.get_active_by_id.assert_awaited_once_with(
        claims.user_id,
    )


async def test_current_user_returns_public_profile(
    claims: AccessTokenClaims,
    database_session: MagicMock,
    repository: MagicMock,
    user_record: SimpleNamespace,
) -> None:
    result = await dependency.get_current_user(
        claims,
        database_session,
    )

    assert result.email == user_record.email
    assert result.full_name == user_record.full_name
    assert result.is_active is True
    assert result.created_at == user_record.created_at
    assert result.updated_at == user_record.updated_at

    repository.return_value.get_active_by_id.assert_awaited_once()


async def test_current_user_excludes_private_fields(
    claims: AccessTokenClaims,
    database_session: MagicMock,
    repository: MagicMock,
) -> None:
    result = await dependency.get_current_user(
        claims,
        database_session,
    )

    payload = result.model_dump()

    assert set(payload) == {
        "id",
        "email",
        "full_name",
        "is_active",
        "created_at",
        "updated_at",
    }

    assert "password_hash" not in payload
    assert "memberships" not in payload
    assert "refresh_tokens" not in payload

    assert "private-password-hash" not in result.model_dump_json()

    repository.return_value.get_active_by_id.assert_awaited_once()


async def test_unavailable_active_user_is_rejected(
    claims: AccessTokenClaims,
    database_session: MagicMock,
    repository: MagicMock,
) -> None:
    repository.return_value.get_active_by_id.return_value = None

    with pytest.raises(AccessAuthenticationError):
        await dependency.get_current_user(
            claims,
            database_session,
        )

    repository.return_value.get_active_by_id.assert_awaited_once_with(
        claims.user_id,
    )


async def test_repository_failure_propagates(
    claims: AccessTokenClaims,
    database_session: MagicMock,
    repository: MagicMock,
) -> None:
    repository.return_value.get_active_by_id.side_effect = RuntimeError(
        "Database lookup failed",
    )

    with pytest.raises(RuntimeError, match="Database lookup failed"):
        await dependency.get_current_user(
            claims,
            database_session,
        )


async def test_profile_lookup_does_not_commit(
    claims: AccessTokenClaims,
    database_session: MagicMock,
    repository: MagicMock,
) -> None:
    await dependency.get_current_user(
        claims,
        database_session,
    )

    database_session.commit.assert_not_called()
    database_session.flush.assert_not_called()

    repository.return_value.get_active_by_id.assert_awaited_once()


def test_access_authentication_error_has_generic_message() -> None:
    error = AccessAuthenticationError()

    assert str(error) == "Invalid or missing access token"


async def test_authentication_exception_handler_returns_401() -> None:
    response = await access_authentication_exception_handler(
        make_request(),
        AccessAuthenticationError(),
    )

    assert response.status_code == 401


async def test_authentication_exception_handler_returns_safe_body() -> None:
    response = await access_authentication_exception_handler(
        make_request([f"Bearer {TEST_TOKEN}"]),
        AccessAuthenticationError(),
    )

    assert json.loads(response.body) == EXPECTED_ERROR
    assert TEST_TOKEN.encode() not in response.body


async def test_authentication_exception_handler_includes_challenge() -> None:
    response = await access_authentication_exception_handler(
        make_request(),
        AccessAuthenticationError(),
    )

    assert response.headers["www-authenticate"] == "Bearer"


async def test_authentication_exception_handler_prevents_caching() -> None:
    response = await access_authentication_exception_handler(
        make_request(),
        AccessAuthenticationError(),
    )

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


async def test_profile_endpoint_returns_authenticated_user(
    user_record: SimpleNamespace,
) -> None:
    user = UserResponse.model_validate(user_record)
    response = Response()

    result = await get_my_profile(
        response=response,
        current_user=user,
    )

    assert result is user


async def test_profile_endpoint_prevents_caching(
    user_record: SimpleNamespace,
) -> None:
    user = UserResponse.model_validate(user_record)
    response = Response()

    await get_my_profile(
        response=response,
        current_user=user,
    )

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
