"""Unit tests for refresh and logout HTTP endpoints."""

import json
from unittest.mock import AsyncMock

import pytest
from app.api.v1.endpoints.auth import logout, refresh
from app.schemas.auth import (
    LogoutRequest,
    LogoutResponse,
    RefreshRequest,
    TokenResponse,
)
from app.services.exceptions import InvalidSessionError
from fastapi import Response
from fastapi.responses import JSONResponse

pytestmark = pytest.mark.unit

TEST_TOKEN = "A" * 43


@pytest.fixture
def refresh_payload():
    return RefreshRequest(refresh_token=TEST_TOKEN)


@pytest.fixture
def logout_payload():
    return LogoutRequest(refresh_token=TEST_TOKEN)


@pytest.fixture
def token_result():
    return TokenResponse(
        access_token="unit-test-access-token",
        refresh_token="B" * 43,
        expires_in=900,
    )


async def test_refresh_delegates_to_service(
    refresh_payload,
    token_result,
):
    service = AsyncMock()
    service.refresh.return_value = token_result

    result = await refresh(
        refresh_payload,
        Response(),
        service,
    )

    service.refresh.assert_awaited_once_with(refresh_payload)

    assert result is token_result


async def test_refresh_success_prevents_caching(
    refresh_payload,
    token_result,
):
    service = AsyncMock()
    service.refresh.return_value = token_result

    response = Response()

    await refresh(refresh_payload, response, service)

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


async def test_refresh_invalid_session_returns_401(
    refresh_payload,
):
    service = AsyncMock()
    service.refresh.side_effect = InvalidSessionError()

    result = await refresh(
        refresh_payload,
        Response(),
        service,
    )

    assert isinstance(result, JSONResponse)
    assert result.status_code == 401


async def test_refresh_invalid_session_returns_safe_body(
    refresh_payload,
):
    service = AsyncMock()
    service.refresh.side_effect = InvalidSessionError()

    result = await refresh(
        refresh_payload,
        Response(),
        service,
    )

    assert json.loads(result.body) == {
        "detail": {
            "code": "INVALID_SESSION",
            "message": "Invalid authentication session",
        }
    }

    assert TEST_TOKEN.encode() not in result.body


async def test_refresh_invalid_session_headers(
    refresh_payload,
):
    service = AsyncMock()
    service.refresh.side_effect = InvalidSessionError()

    result = await refresh(
        refresh_payload,
        Response(),
        service,
    )

    assert result.headers["www-authenticate"] == "Bearer"
    assert result.headers["cache-control"] == "no-store"
    assert result.headers["pragma"] == "no-cache"


async def test_refresh_unexpected_exception_propagates(
    refresh_payload,
):
    service = AsyncMock()
    service.refresh.side_effect = RuntimeError("Simulated refresh failure")

    with pytest.raises(RuntimeError):
        await refresh(refresh_payload, Response(), service)


async def test_logout_delegates_to_service(logout_payload):
    service = AsyncMock()
    expected = LogoutResponse()
    service.logout.return_value = expected

    result = await logout(
        logout_payload,
        Response(),
        service,
    )

    service.logout.assert_awaited_once_with(logout_payload)

    assert result is expected


async def test_logout_returns_confirmation(logout_payload):
    service = AsyncMock()
    service.logout.return_value = LogoutResponse()

    result = await logout(
        logout_payload,
        Response(),
        service,
    )

    assert result.model_dump() == {"message": "Successfully logged out"}


async def test_logout_success_prevents_caching(logout_payload):
    service = AsyncMock()
    service.logout.return_value = LogoutResponse()

    response = Response()

    await logout(logout_payload, response, service)

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


async def test_logout_unexpected_exception_propagates(
    logout_payload,
):
    service = AsyncMock()
    service.logout.side_effect = RuntimeError("Simulated logout failure")

    with pytest.raises(RuntimeError):
        await logout(logout_payload, Response(), service)
