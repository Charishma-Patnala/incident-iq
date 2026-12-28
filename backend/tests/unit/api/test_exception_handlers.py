import json
from unittest.mock import MagicMock

import pytest
from app.core import exception_handlers
from fastapi import Request
from fastapi.exceptions import RequestValidationError

pytestmark = pytest.mark.unit

SENSITIVE_VALUE = "sensitive-test-password-123"


@pytest.fixture
def request_object():
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/auth/register",
            "headers": [],
        }
    )


@pytest.mark.parametrize(
    ("status_code", "code", "message"),
    [
        (
            409,
            "REGISTRATION_CONFLICT",
            "Unable to register with this email",
        ),
        (
            422,
            "INVALID_REGISTRATION",
            "Invalid registration details",
        ),
        (
            500,
            "INTERNAL_SERVER_ERROR",
            "An unexpected error occurred",
        ),
    ],
)
def test_authentication_error_response(
    status_code,
    code,
    message,
):
    response = exception_handlers.authentication_error_response(
        status_code=status_code,
        code=code,
        message=message,
    )

    assert response.status_code == status_code

    assert json.loads(response.body) == {
        "detail": {
            "code": code,
            "message": message,
        }
    }

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


async def test_validation_handler_removes_sensitive_input(
    request_object,
):
    error = RequestValidationError(
        [
            {
                "type": "value_error",
                "loc": ("body", "password"),
                "msg": f"Invalid password: {SENSITIVE_VALUE}",
                "input": SENSITIVE_VALUE,
                "ctx": {
                    "error": ValueError(SENSITIVE_VALUE),
                },
            }
        ],
        body={
            "password": SENSITIVE_VALUE,
        },
    )

    response = await exception_handlers.request_validation_exception_handler(
        request_object,
        error,
    )

    assert response.status_code == 422

    assert SENSITIVE_VALUE not in response.body.decode()

    assert json.loads(response.body) == {
        "detail": {
            "code": "VALIDATION_ERROR",
            "message": "Request validation failed",
        }
    }


async def test_validation_handler_removes_sensitive_field_name(
    request_object,
):
    error = RequestValidationError(
        [
            {
                "type": "extra_forbidden",
                "loc": ("body", SENSITIVE_VALUE),
                "msg": "Extra inputs are not permitted",
                "input": "value",
            }
        ]
    )

    response = await exception_handlers.request_validation_exception_handler(
        request_object,
        error,
    )

    assert SENSITIVE_VALUE not in response.body.decode()


async def test_internal_error_handler_hides_exception_details(
    request_object,
    monkeypatch,
):
    logger = MagicMock()

    monkeypatch.setattr(
        exception_handlers,
        "logger",
        logger,
    )

    error = RuntimeError(SENSITIVE_VALUE)

    response = await exception_handlers.internal_server_error_handler(
        request_object,
        error,
    )

    assert response.status_code == 500
    assert SENSITIVE_VALUE not in response.body.decode()

    logger.error.assert_called_once_with(
        "unhandled_application_error",
        exception_type="RuntimeError",
    )

    assert SENSITIVE_VALUE not in str(logger.mock_calls)


async def test_internal_error_handler_prevents_caching(
    request_object,
):
    response = await exception_handlers.internal_server_error_handler(
        request_object,
        RuntimeError("Test failure"),
    )

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
