"""Unit tests for tenant isolation exception handling."""

import json
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from app.core import exception_handlers
from app.core.exception_handlers import (
    AccessAuthenticationError,
    AuthorizationError,
    access_authentication_exception_handler,
    authorization_exception_handler,
    internal_server_error_handler,
    request_validation_exception_handler,
    tenant_isolation_exception_handler,
)
from app.main import app
from app.security.exceptions import (
    SecurityError,
    TenantIsolationError,
)
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from httpx import ASGITransport, AsyncClient
from starlette.responses import JSONResponse

pytestmark = pytest.mark.unit


EXPECTED_INTERNAL_ERROR = {
    "detail": {
        "code": "INTERNAL_SERVER_ERROR",
        "message": "An unexpected error occurred",
    },
}

EXPECTED_AUTHORIZATION_ERROR = {
    "detail": {
        "code": "INSUFFICIENT_PERMISSIONS",
        "message": ("You do not have permission to perform this action"),
    },
}

EXPECTED_AUTHENTICATION_ERROR = {
    "detail": {
        "code": "INVALID_ACCESS_TOKEN",
        "message": "Invalid or missing access token",
    },
}

EXPECTED_VALIDATION_ERROR = {
    "detail": {
        "code": "VALIDATION_ERROR",
        "message": "Request validation failed",
    },
}


SENSITIVE_VALUES = (
    "tenant-secret-organization-id",
    "private-membership-identifier",
    "private-user-identifier",
    "synthetic-access-token-secret",
    "synthetic-refresh-token-secret",
    "synthetic-password-secret",
    "synthetic-database-password",
    "private-user@example.com",
    "SELECT * FROM organization_memberships",
    "postgresql://private-database",
)


class DerivedTenantIsolationError(TenantIsolationError):
    """Test-only subclass for exception dispatch verification."""


def make_request(
    *,
    path: str = "/api/v1/organizations/test",
    method: str = "GET",
    headers: list[tuple[bytes, bytes]] | None = None,
    query_string: bytes = b"",
) -> Request:
    """Construct an isolated Starlette request."""
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "root_path": "",
        "query_string": query_string,
        "headers": headers or [],
        "client": ("127.0.0.1", 12345),
        "server": ("test", 80),
    }

    return Request(scope)


def response_payload(response: JSONResponse) -> dict:
    """Decode the JSON body of a direct handler response."""
    return json.loads(response.body)


def assert_internal_error_response(response):
    """Verify the public internal server error contract."""
    assert response.status_code == 500

    assert response_payload(response) == EXPECTED_INTERNAL_ERROR

    assert response.headers["cache-control"] == "no-store"

    assert response.headers["pragma"] == "no-cache"

    assert "www-authenticate" not in response.headers


@pytest.fixture
def request_object():
    return make_request()


@pytest.fixture
def tenant_error():
    return TenantIsolationError()


@pytest.fixture
def mocked_logger(monkeypatch):
    """Capture only the exception handler module's logging calls."""
    logger = MagicMock()

    monkeypatch.setattr(
        exception_handlers,
        "logger",
        logger,
    )

    return logger


@pytest.fixture
def isolated_app():
    """Create a test-only app without production database access."""
    test_app = FastAPI(debug=False)

    test_app.add_exception_handler(
        TenantIsolationError,
        tenant_isolation_exception_handler,
    )

    test_app.add_exception_handler(
        AccessAuthenticationError,
        access_authentication_exception_handler,
    )

    test_app.add_exception_handler(
        AuthorizationError,
        authorization_exception_handler,
    )

    test_app.add_exception_handler(
        RequestValidationError,
        request_validation_exception_handler,
    )

    test_app.add_exception_handler(
        Exception,
        internal_server_error_handler,
    )

    @test_app.get("/tenant-error")
    async def raise_tenant_error():
        raise TenantIsolationError()

    @test_app.get("/derived-tenant-error")
    async def raise_derived_tenant_error():
        raise DerivedTenantIsolationError()

    @test_app.get("/sensitive-tenant-error")
    async def raise_sensitive_tenant_error():
        error = TenantIsolationError()

        error.args = (
            "synthetic-access-token-secret",
            "private-user@example.com",
        )

        raise error

    @test_app.get("/authorization-error")
    async def raise_authorization_error():
        raise AuthorizationError()

    @test_app.get("/authentication-error")
    async def raise_authentication_error():
        raise AccessAuthenticationError()

    @test_app.get("/unexpected-error")
    async def raise_unexpected_error():
        raise RuntimeError(
            "synthetic-database-password",
        )

    @test_app.get("/validate/{organization_id}")
    async def validate_organization_id(
        organization_id: int,
    ):
        return {
            "organization_id": organization_id,
        }

    @test_app.get("/healthy")
    async def healthy():
        return {
            "status": "healthy",
        }

    return test_app


@pytest.fixture
async def isolated_client(isolated_app):
    transport = ASGITransport(
        app=isolated_app,
        raise_app_exceptions=False,
    )

    async with AsyncClient(
        transport=transport,
        base_url="http://test",
    ) as client:
        yield client


# ============================================================
# GROUP 1: Exception contract
# ============================================================


class TestTenantIsolationException:
    def test_inherits_security_error(self, tenant_error):
        assert isinstance(
            tenant_error,
            SecurityError,
        )

    def test_inherits_exception(self, tenant_error):
        assert isinstance(
            tenant_error,
            Exception,
        )

    def test_has_expected_message(self, tenant_error):
        assert str(tenant_error) == "Tenant isolation validation failed"

    def test_has_expected_arguments(self, tenant_error):
        assert tenant_error.args == ("Tenant isolation validation failed",)

    def test_can_be_raised_and_caught(self):
        with pytest.raises(TenantIsolationError):
            raise TenantIsolationError()

    def test_can_be_caught_as_security_error(self):
        with pytest.raises(SecurityError):
            raise TenantIsolationError()

    def test_is_not_authorization_error(self, tenant_error):
        assert not isinstance(
            tenant_error,
            AuthorizationError,
        )

    def test_is_not_authentication_error(self, tenant_error):
        assert not isinstance(
            tenant_error,
            AccessAuthenticationError,
        )

    def test_instances_are_independent(self):
        first = TenantIsolationError()
        second = TenantIsolationError()

        assert first is not second

        assert first.args == second.args


# ============================================================
# GROUP 2: Direct HTTP response contract
# ============================================================


class TestTenantIsolationResponse:
    async def test_returns_json_response(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        assert isinstance(response, JSONResponse)

    async def test_returns_http_500(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        assert response.status_code == 500

    async def test_returns_exact_error_payload(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        assert response_payload(response) == EXPECTED_INTERNAL_ERROR

    async def test_returns_json_content_type(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        assert response.headers["content-type"] == "application/json"

    async def test_prevents_response_caching(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        assert response.headers["cache-control"] == "no-store"

    async def test_includes_pragma_no_cache(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        assert response.headers["pragma"] == "no-cache"

    async def test_has_no_authentication_challenge(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        assert "www-authenticate" not in response.headers

    async def test_does_not_set_cookie(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        assert "set-cookie" not in response.headers

    async def test_does_not_redirect(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        assert "location" not in response.headers

    async def test_does_not_expose_exception_class(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        assert b"TenantIsolationError" not in response.body

    async def test_does_not_expose_internal_exception_message(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        assert str(tenant_error).encode() not in response.body


# ============================================================
# GROUP 3: Sensitive information protection
# ============================================================


class TestTenantErrorSanitization:
    @pytest.mark.parametrize(
        "sensitive_value",
        SENSITIVE_VALUES,
    )
    async def test_exception_arguments_are_not_exposed(
        self,
        request_object,
        tenant_error,
        mocked_logger,
        sensitive_value,
    ):
        tenant_error.args = (sensitive_value,)

        response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        assert_internal_error_response(response)

        assert sensitive_value.encode() not in response.body

        assert sensitive_value not in str(
            dict(response.headers),
        )

        assert sensitive_value not in repr(
            mocked_logger.mock_calls,
        )

    @pytest.mark.parametrize(
        "attribute_name",
        [
            "organization_id",
            "user_id",
            "membership_id",
            "resource_id",
            "password",
            "token",
        ],
    )
    async def test_exception_attributes_are_not_exposed(
        self,
        request_object,
        tenant_error,
        mocked_logger,
        attribute_name,
    ):
        sensitive_value = f"private-{uuid4()}"

        setattr(
            tenant_error,
            attribute_name,
            sensitive_value,
        )

        response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        assert_internal_error_response(response)

        assert sensitive_value.encode() not in response.body

        assert sensitive_value not in repr(
            mocked_logger.mock_calls,
        )

    @pytest.mark.parametrize(
        "header_name",
        [
            b"authorization",
            b"cookie",
            b"x-organization-id",
            b"x-tenant-id",
            b"x-api-key",
        ],
    )
    async def test_request_headers_are_not_exposed(
        self,
        tenant_error,
        mocked_logger,
        header_name,
    ):
        sensitive_value = f"private-{uuid4()}"

        request = make_request(
            headers=[
                (
                    header_name,
                    sensitive_value.encode(),
                ),
            ],
        )

        response = await tenant_isolation_exception_handler(
            request,
            tenant_error,
        )

        assert_internal_error_response(response)

        assert sensitive_value.encode() not in response.body

        assert sensitive_value not in repr(
            mocked_logger.mock_calls,
        )

    async def test_request_path_is_not_exposed(
        self,
        tenant_error,
        mocked_logger,
    ):
        organization_id = str(uuid4())

        request = make_request(
            path=f"/api/v1/organizations/{organization_id}",
        )

        response = await tenant_isolation_exception_handler(
            request,
            tenant_error,
        )

        assert_internal_error_response(response)

        assert organization_id.encode() not in response.body

        assert organization_id not in repr(
            mocked_logger.mock_calls,
        )

    async def test_query_string_is_not_exposed(
        self,
        tenant_error,
        mocked_logger,
    ):
        sensitive_value = "synthetic-query-token-secret"

        request = make_request(
            query_string=(f"token={sensitive_value}".encode()),
        )

        response = await tenant_isolation_exception_handler(
            request,
            tenant_error,
        )

        assert_internal_error_response(response)

        assert sensitive_value.encode() not in response.body

        assert sensitive_value not in repr(
            mocked_logger.mock_calls,
        )

    async def test_exception_cause_is_not_exposed(
        self,
        request_object,
        mocked_logger,
    ):
        sensitive_value = "synthetic-cause-secret"

        error = TenantIsolationError()

        error.__cause__ = RuntimeError(
            sensitive_value,
        )

        response = await tenant_isolation_exception_handler(
            request_object,
            error,
        )

        assert_internal_error_response(response)

        assert sensitive_value.encode() not in response.body

        assert sensitive_value not in repr(
            mocked_logger.mock_calls,
        )

    async def test_exception_context_is_not_exposed(
        self,
        request_object,
        mocked_logger,
    ):
        sensitive_value = "synthetic-context-secret"

        error = TenantIsolationError()

        error.__context__ = RuntimeError(
            sensitive_value,
        )

        response = await tenant_isolation_exception_handler(
            request_object,
            error,
        )

        assert_internal_error_response(response)

        assert sensitive_value.encode() not in response.body

        assert sensitive_value not in repr(
            mocked_logger.mock_calls,
        )

    async def test_exception_notes_are_not_exposed(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        sensitive_value = "synthetic-exception-note-secret"

        tenant_error.add_note(
            sensitive_value,
        )

        response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        assert_internal_error_response(response)

        assert sensitive_value.encode() not in response.body

        assert sensitive_value not in repr(
            mocked_logger.mock_calls,
        )


# ============================================================
# GROUP 4: Security logging
# ============================================================


class TestTenantIsolationLogging:
    async def test_logs_expected_security_event(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        mocked_logger.error.assert_called_once_with(
            "tenant_isolation_violation",
            exception_type="TenantIsolationError",
        )

    async def test_logs_exactly_once(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        assert len(mocked_logger.mock_calls) == 1

    async def test_uses_error_log_level(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        mocked_logger.error.assert_called_once()

        mocked_logger.info.assert_not_called()

        mocked_logger.warning.assert_not_called()

        mocked_logger.debug.assert_not_called()

    async def test_does_not_request_exception_traceback(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        mocked_logger.exception.assert_not_called()

        kwargs = mocked_logger.error.call_args.kwargs

        assert "exc_info" not in kwargs

        assert "stack_info" not in kwargs

    async def test_does_not_pass_exception_object_to_logger(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        args = mocked_logger.error.call_args.args

        kwargs = mocked_logger.error.call_args.kwargs

        assert tenant_error not in args

        assert tenant_error not in kwargs.values()

    async def test_logs_derived_exception_type(
        self,
        request_object,
        mocked_logger,
    ):
        error = DerivedTenantIsolationError()

        response = await tenant_isolation_exception_handler(
            request_object,
            error,
        )

        assert_internal_error_response(response)

        mocked_logger.error.assert_called_once_with(
            "tenant_isolation_violation",
            exception_type="DerivedTenantIsolationError",
        )

    async def test_repeated_violations_generate_separate_events(
        self,
        request_object,
        mocked_logger,
    ):
        for _ in range(3):
            await tenant_isolation_exception_handler(
                request_object,
                TenantIsolationError(),
            )

        assert mocked_logger.error.call_count == 3

        for call in mocked_logger.error.call_args_list:
            assert call.args == ("tenant_isolation_violation",)

            assert call.kwargs == {
                "exception_type": "TenantIsolationError",
            }

    async def test_security_event_differs_from_generic_error(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        await internal_server_error_handler(
            request_object,
            RuntimeError("Synthetic internal failure"),
        )

        calls = mocked_logger.error.call_args_list

        assert len(calls) == 2

        assert calls[0].args == ("tenant_isolation_violation",)

        assert calls[1].args == ("unhandled_application_error",)


# ============================================================
# GROUP 5: Error contract separation
# ============================================================


class TestSecurityErrorContractSeparation:
    async def test_tenant_error_matches_generic_500_body(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        tenant_response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        generic_response = await internal_server_error_handler(
            request_object,
            RuntimeError("Private database failure"),
        )

        assert tenant_response.status_code == 500

        assert generic_response.status_code == 500

        assert tenant_response.body == generic_response.body

    async def test_tenant_error_matches_generic_500_headers(
        self,
        request_object,
        tenant_error,
        mocked_logger,
    ):
        tenant_response = await tenant_isolation_exception_handler(
            request_object,
            tenant_error,
        )

        generic_response = await internal_server_error_handler(
            request_object,
            RuntimeError("Private database failure"),
        )

        assert dict(tenant_response.headers) == dict(
            generic_response.headers,
        )

    async def test_authorization_failure_remains_403(
        self,
        request_object,
    ):
        response = await authorization_exception_handler(
            request_object,
            AuthorizationError(),
        )

        assert response.status_code == 403

        assert response_payload(response) == EXPECTED_AUTHORIZATION_ERROR

        assert "www-authenticate" not in response.headers

    async def test_authentication_failure_remains_401(
        self,
        request_object,
    ):
        response = await access_authentication_exception_handler(
            request_object,
            AccessAuthenticationError(),
        )

        assert response.status_code == 401

        assert response_payload(response) == EXPECTED_AUTHENTICATION_ERROR

        assert response.headers["www-authenticate"] == "Bearer"

    async def test_validation_failure_remains_422(
        self,
        request_object,
    ):
        error = RequestValidationError(
            [
                {
                    "type": "value_error",
                    "loc": ("body", "password"),
                    "msg": "Invalid value",
                    "input": "synthetic-password-secret",
                },
            ],
        )

        response = await request_validation_exception_handler(
            request_object,
            error,
        )

        assert response.status_code == 422

        assert response_payload(response) == EXPECTED_VALIDATION_ERROR

        assert b"synthetic-password-secret" not in response.body

    @pytest.mark.parametrize(
        "handler,error_type,expected_status",
        [
            (
                tenant_isolation_exception_handler,
                TenantIsolationError,
                500,
            ),
            (
                authorization_exception_handler,
                AuthorizationError,
                403,
            ),
            (
                access_authentication_exception_handler,
                AccessAuthenticationError,
                401,
            ),
            (
                internal_server_error_handler,
                RuntimeError,
                500,
            ),
        ],
    )
    async def test_security_responses_prevent_caching(
        self,
        request_object,
        mocked_logger,
        handler,
        error_type,
        expected_status,
    ):
        response = await handler(
            request_object,
            error_type(),
        )

        assert response.status_code == expected_status

        assert response.headers["cache-control"] == "no-store"

        assert response.headers["pragma"] == "no-cache"


# ============================================================
# GROUP 6: Production exception handler registration
# ============================================================


class TestProductionExceptionHandlerRegistration:
    @pytest.mark.parametrize(
        "exception_type,expected_handler",
        [
            (
                TenantIsolationError,
                tenant_isolation_exception_handler,
            ),
            (
                AuthorizationError,
                authorization_exception_handler,
            ),
            (
                AccessAuthenticationError,
                access_authentication_exception_handler,
            ),
            (
                RequestValidationError,
                request_validation_exception_handler,
            ),
            (
                Exception,
                internal_server_error_handler,
            ),
        ],
    )
    def test_expected_handler_is_registered(
        self,
        exception_type,
        expected_handler,
    ):
        assert app.exception_handlers[exception_type] is expected_handler

    def test_production_debug_mode_is_disabled(self):
        assert app.debug is False

    def test_tenant_handler_is_not_generic_handler(self):
        assert (
            app.exception_handlers[TenantIsolationError]
            is not app.exception_handlers[Exception]
        )

    def test_tenant_handler_is_not_authorization_handler(self):
        assert (
            app.exception_handlers[TenantIsolationError]
            is not app.exception_handlers[AuthorizationError]
        )

    def test_tenant_handler_is_not_authentication_handler(self):
        assert (
            app.exception_handlers[TenantIsolationError]
            is not app.exception_handlers[AccessAuthenticationError]
        )


# ============================================================
# GROUP 7: Isolated HTTP exception dispatch
# ============================================================


class TestTenantIsolationHTTPDispatch:
    @pytest.mark.parametrize(
        "path,expected_status,expected_payload",
        [
            (
                "/tenant-error",
                500,
                EXPECTED_INTERNAL_ERROR,
            ),
            (
                "/derived-tenant-error",
                500,
                EXPECTED_INTERNAL_ERROR,
            ),
            (
                "/sensitive-tenant-error",
                500,
                EXPECTED_INTERNAL_ERROR,
            ),
            (
                "/unexpected-error",
                500,
                EXPECTED_INTERNAL_ERROR,
            ),
            (
                "/authorization-error",
                403,
                EXPECTED_AUTHORIZATION_ERROR,
            ),
            (
                "/authentication-error",
                401,
                EXPECTED_AUTHENTICATION_ERROR,
            ),
            (
                "/validate/invalid",
                422,
                EXPECTED_VALIDATION_ERROR,
            ),
        ],
    )
    async def test_http_error_contract(
        self,
        isolated_client,
        mocked_logger,
        path,
        expected_status,
        expected_payload,
    ):
        response = await isolated_client.get(path)

        assert response.status_code == expected_status

        assert response.json() == expected_payload

        assert response.headers["cache-control"] == "no-store"

        assert response.headers["pragma"] == "no-cache"

        assert response.headers["content-type"] == "application/json"

    @pytest.mark.parametrize(
        "path,expected_exception_type",
        [
            (
                "/tenant-error",
                "TenantIsolationError",
            ),
            (
                "/derived-tenant-error",
                "DerivedTenantIsolationError",
            ),
            (
                "/sensitive-tenant-error",
                "TenantIsolationError",
            ),
        ],
    )
    async def test_http_dispatch_uses_tenant_handler(
        self,
        isolated_client,
        mocked_logger,
        path,
        expected_exception_type,
    ):
        response = await isolated_client.get(path)

        assert response.status_code == 500

        mocked_logger.error.assert_called_once_with(
            "tenant_isolation_violation",
            exception_type=expected_exception_type,
        )

    async def test_http_dispatch_sanitizes_sensitive_exception(
        self,
        isolated_client,
        mocked_logger,
    ):
        response = await isolated_client.get(
            "/sensitive-tenant-error",
        )

        assert response.status_code == 500

        assert response.json() == EXPECTED_INTERNAL_ERROR

        assert "synthetic-access-token-secret" not in response.text

        assert "private-user@example.com" not in response.text

        assert "Traceback" not in response.text

        assert "TenantIsolationError" not in response.text

    async def test_generic_failure_uses_generic_handler(
        self,
        isolated_client,
        mocked_logger,
    ):
        response = await isolated_client.get(
            "/unexpected-error",
        )

        assert response.status_code == 500

        mocked_logger.error.assert_called_once_with(
            "unhandled_application_error",
            exception_type="RuntimeError",
        )

    async def test_generic_and_tenant_http_responses_match(
        self,
        isolated_client,
        mocked_logger,
    ):
        tenant_response = await isolated_client.get(
            "/tenant-error",
        )

        generic_response = await isolated_client.get(
            "/unexpected-error",
        )

        assert tenant_response.status_code == 500

        assert generic_response.status_code == 500

        assert tenant_response.content == generic_response.content

        assert dict(tenant_response.headers) == dict(
            generic_response.headers,
        )

    @pytest.mark.parametrize(
        "path",
        [
            "/authorization-error",
            "/authentication-error",
            "/validate/invalid",
        ],
    )
    async def test_ordinary_client_errors_are_not_tenant_violations(
        self,
        isolated_client,
        mocked_logger,
        path,
    ):
        response = await isolated_client.get(path)

        assert response.status_code in (
            401,
            403,
            422,
        )

        mocked_logger.error.assert_not_called()

    @pytest.mark.parametrize(
        "path",
        [
            "/tenant-error",
            "/derived-tenant-error",
            "/authorization-error",
            "/unexpected-error",
        ],
    )
    async def test_non_authentication_errors_have_no_challenge(
        self,
        isolated_client,
        mocked_logger,
        path,
    ):
        response = await isolated_client.get(path)

        assert "www-authenticate" not in response.headers

    async def test_authentication_error_has_bearer_challenge(
        self,
        isolated_client,
    ):
        response = await isolated_client.get(
            "/authentication-error",
        )

        assert response.status_code == 401

        assert response.headers["www-authenticate"] == "Bearer"

    async def test_application_remains_usable_after_violation(
        self,
        isolated_client,
        mocked_logger,
    ):
        failed = await isolated_client.get(
            "/tenant-error",
        )

        healthy = await isolated_client.get(
            "/healthy",
        )

        assert failed.status_code == 500

        assert healthy.status_code == 200

        assert healthy.json() == {
            "status": "healthy",
        }

    async def test_repeated_http_violations_are_independent(
        self,
        isolated_client,
        mocked_logger,
    ):
        first = await isolated_client.get(
            "/tenant-error",
        )

        second = await isolated_client.get(
            "/derived-tenant-error",
        )

        assert first.status_code == 500

        assert second.status_code == 500

        assert first.json() == second.json()

        calls = mocked_logger.error.call_args_list

        assert len(calls) == 2

        assert calls[0].kwargs == {
            "exception_type": "TenantIsolationError",
        }

        assert calls[1].kwargs == {
            "exception_type": "DerivedTenantIsolationError",
        }
