"""Unit tests for the login HTTP endpoint."""

from datetime import UTC, datetime
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from app.api.v1.endpoints.auth import login
from app.schemas.auth import (
    AuthResponse,
    LoginRequest,
    TokenResponse,
)
from app.schemas.user import UserResponse
from app.services.exceptions import InvalidCredentialsError
from fastapi import Response
from fastapi.responses import JSONResponse

pytestmark = pytest.mark.unit


@pytest.fixture
def login_payload():
    return LoginRequest(
        email="unit-login@example.com",
        password="unit-test-password-123",
    )


@pytest.fixture
def auth_result():
    now = datetime.now(UTC)

    return AuthResponse(
        user=UserResponse(
            id=uuid4(),
            email="unit-login@example.com",
            full_name="Unit Test User",
            is_active=True,
            created_at=now,
            updated_at=now,
        ),
        tokens=TokenResponse(
            access_token="unit-test-access-token",
            refresh_token="unit-test-refresh-token",
            expires_in=900,
        ),
    )


async def test_login_delegates_to_service(
    login_payload,
    auth_result,
):
    service = AsyncMock()
    service.login.return_value = auth_result

    response = Response()

    result = await login(
        login_payload,
        response,
        service,
    )

    service.login.assert_awaited_once_with(login_payload)

    assert result is auth_result


async def test_login_success_prevents_caching(
    login_payload,
    auth_result,
):
    service = AsyncMock()
    service.login.return_value = auth_result

    response = Response()

    await login(
        login_payload,
        response,
        service,
    )

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


async def test_invalid_credentials_returns_401(
    login_payload,
):
    service = AsyncMock()
    service.login.side_effect = InvalidCredentialsError()

    result = await login(
        login_payload,
        Response(),
        service,
    )

    assert isinstance(result, JSONResponse)
    assert result.status_code == 401


async def test_invalid_credentials_returns_safe_body(
    login_payload,
):
    service = AsyncMock()
    service.login.side_effect = InvalidCredentialsError()

    result = await login(
        login_payload,
        Response(),
        service,
    )

    assert b"INVALID_CREDENTIALS" in result.body
    assert b"Invalid email or password" in result.body

    assert str(login_payload.email).encode() not in result.body

    password = login_payload.password.get_secret_value()

    assert password.encode() not in result.body


async def test_invalid_credentials_headers(
    login_payload,
):
    service = AsyncMock()
    service.login.side_effect = InvalidCredentialsError()

    result = await login(
        login_payload,
        Response(),
        service,
    )

    assert result.headers["www-authenticate"] == "Bearer"
    assert result.headers["cache-control"] == "no-store"
    assert result.headers["pragma"] == "no-cache"


async def test_unexpected_exception_propagates(
    login_payload,
):
    service = AsyncMock()
    service.login.side_effect = RuntimeError("Simulated internal failure")

    with pytest.raises(RuntimeError):
        await login(
            login_payload,
            Response(),
            service,
        )
