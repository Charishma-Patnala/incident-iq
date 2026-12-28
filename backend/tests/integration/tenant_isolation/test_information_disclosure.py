"""Security tests for information disclosure and fail-closed behavior."""

from uuid import uuid4

import pytest
from app.core import exception_handlers
from app.repositories.organization import OrganizationRepository
from app.repositories.user import UserRepository
from app.security.exceptions import TenantIsolationError
from security_fixtures import organization_url
from sqlalchemy.exc import SQLAlchemyError

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


# ---------------------------------------------------------------------------
# Expected public security response contracts
# ---------------------------------------------------------------------------

ERROR_CONTRACTS = {
    401: {
        "detail": {
            "code": "INVALID_ACCESS_TOKEN",
            "message": "Invalid or missing access token",
        }
    },
    403: {
        "detail": {
            "code": "INSUFFICIENT_PERMISSIONS",
            "message": ("You do not have permission to perform this action"),
        }
    },
    422: {
        "detail": {
            "code": "VALIDATION_ERROR",
            "message": "Request validation failed",
        }
    },
    500: {
        "detail": {
            "code": "INTERNAL_SERVER_ERROR",
            "message": "An unexpected error occurred",
        }
    },
}


PUBLIC_ORGANIZATION_FIELDS = {
    "id",
    "name",
    "slug",
    "created_at",
    "updated_at",
}


# Synthetic sensitive information used only for testing.
# These values are not real credentials.

SENSITIVE_MARKERS = (
    "incidentiq-private-sql-marker",
    "incidentiq-private-password-marker",
    "incidentiq-private-token-marker",
    "incidentiq-private-tenant-marker",
)


FAULT_MESSAGE = " | ".join(SENSITIVE_MARKERS)


# ---------------------------------------------------------------------------
# Shared assertion and fault-injection helpers
# ---------------------------------------------------------------------------


def assert_no_store(response):
    """Require security-sensitive responses to disable caching."""

    cache_directives = {
        directive.strip().lower()
        for directive in response.headers.get(
            "cache-control",
            "",
        ).split(",")
    }

    assert "no-store" in cache_directives

    assert response.headers.get("pragma", "").lower() == "no-cache"


def assert_no_disclosure(response, *sensitive_values):
    """Reject sensitive values in the response body and headers."""

    observable_response = (
        response.text
        + "\n"
        + "\n".join(f"{name}: {value}" for name, value in response.headers.items())
    ).lower()

    for value in sensitive_values:
        if value is not None and str(value):
            assert str(value).lower() not in observable_response


def assert_safe_error(response, expected_status):
    """Verify the exact public error contract."""

    assert response.status_code == expected_status

    assert response.json() == ERROR_CONTRACTS[expected_status]

    assert response.headers.get(
        "content-type",
        "",
    ).startswith("application/json")

    assert_no_store(response)

    assert_no_disclosure(
        response,
        *SENSITIVE_MARKERS,
        "Traceback (most recent call last)",
        "sqlalchemy.exc",
        "asyncpg.exceptions",
        "postgresql+asyncpg://",
    )

    if expected_status == 401:
        assert response.headers.get("www-authenticate") == "Bearer"


def assert_public_organization(
    response,
    expected_organization,
):
    """Verify that a successful response contains public fields only."""

    assert response.status_code == 200

    payload = response.json()

    assert set(payload) == PUBLIC_ORGANIZATION_FIELDS

    assert payload["id"] == str(expected_organization.id)

    assert payload["name"] == (expected_organization.name)

    assert payload["slug"] == (expected_organization.slug)

    assert_no_store(response)


def inject_failure(
    monkeypatch,
    target,
    method_name,
    exception_type,
):
    """Inject a synthetic failure into an async repository method."""

    async def failing_method(*args, **kwargs):
        raise exception_type(FAULT_MESSAGE)

    monkeypatch.setattr(
        target,
        method_name,
        failing_method,
    )


def inject_named_failure(
    monkeypatch,
    failure_name,
):
    """Select the repository boundary to fail."""

    failures = {
        "current_user": (
            UserRepository,
            "get_active_by_id",
            SQLAlchemyError,
        ),
        "membership": (
            UserRepository,
            "get_membership",
            SQLAlchemyError,
        ),
        "organization": (
            OrganizationRepository,
            "get_current",
            SQLAlchemyError,
        ),
        "ownership": (
            OrganizationRepository,
            "get_current",
            TenantIsolationError,
        ),
        "unexpected": (
            OrganizationRepository,
            "get_current",
            RuntimeError,
        ),
    }

    target, method_name, exception_type = failures[failure_name]

    if failure_name == "ownership":

        async def ownership_failure(*args, **kwargs):
            raise TenantIsolationError()

        monkeypatch.setattr(
            target,
            method_name,
            ownership_failure,
        )

        return

    inject_failure(
        monkeypatch,
        target,
        method_name,
        exception_type,
    )


# ---------------------------------------------------------------------------
# 1. Tenant existence disclosure
# ---------------------------------------------------------------------------


class TestTenantExistenceDisclosure:
    """Existing foreign tenants must resemble nonexistent tenants."""

    @pytest.mark.parametrize(
        ("identity_name", "organization_name"),
        (
            ("user_a", "organization_b_id"),
            ("user_a", "organization_c_id"),
            ("user_b", "organization_a_id"),
            ("user_b", "organization_c_id"),
            ("user_c", "organization_c_id"),
            ("user_d", "organization_a_id"),
            ("user_d", "organization_b_id"),
            ("user_d", "organization_c_id"),
            ("user_e", "organization_c_id"),
            ("user_f", "organization_a_id"),
            ("user_f", "organization_b_id"),
            ("user_f", "organization_c_id"),
        ),
    )
    async def test_existing_and_unknown_tenants_are_equivalent(
        self,
        security_client,
        adversarial_data,
        identity_name,
        organization_name,
    ):
        identity = getattr(
            adversarial_data,
            identity_name,
        )

        foreign_id = getattr(
            adversarial_data,
            organization_name,
        )

        unknown_id = adversarial_data.unknown_organization_id

        headers = identity.authorization_headers()

        foreign_response = await security_client.get(
            organization_url(foreign_id),
            headers=headers,
        )

        unknown_response = await security_client.get(
            organization_url(unknown_id),
            headers=headers,
        )

        assert_safe_error(foreign_response, 403)
        assert_safe_error(unknown_response, 403)

        assert foreign_response.content == unknown_response.content

        for header_name in (
            "content-type",
            "content-length",
            "cache-control",
            "pragma",
            "www-authenticate",
        ):
            assert foreign_response.headers.get(
                header_name
            ) == unknown_response.headers.get(header_name)

        assert_no_disclosure(
            foreign_response,
            foreign_id,
            identity.user_id,
            identity.access_token,
        )

        assert_no_disclosure(
            unknown_response,
            unknown_id,
            identity.user_id,
            identity.access_token,
        )


# ---------------------------------------------------------------------------
# 2. Authentication disclosure
# ---------------------------------------------------------------------------


class TestAuthenticationDisclosure:
    """Authentication errors must not expose tenant existence."""

    @pytest.mark.parametrize(
        "organization_name",
        (
            "organization_a_id",
            "organization_b_id",
            "organization_c_id",
            "unknown_organization_id",
        ),
    )
    @pytest.mark.parametrize(
        "authentication_type",
        (
            "missing",
            "malformed",
            "unsupported_scheme",
        ),
    )
    async def test_generic_authentication_failure(
        self,
        security_client,
        adversarial_data,
        organization_name,
        authentication_type,
    ):
        organization_id = getattr(
            adversarial_data,
            organization_name,
        )

        malformed_token = "incidentiq-invalid-test-token-marker"

        headers_by_type = {
            "missing": {},
            "malformed": {
                "Authorization": (f"Bearer {malformed_token}"),
            },
            "unsupported_scheme": {
                "Authorization": (f"Basic {malformed_token}"),
            },
        }

        response = await security_client.get(
            organization_url(organization_id),
            headers=headers_by_type[authentication_type],
        )

        assert_safe_error(response, 401)

        assert_no_disclosure(
            response,
            organization_id,
            malformed_token,
        )


# ---------------------------------------------------------------------------
# 3. Validation disclosure
# ---------------------------------------------------------------------------


class TestValidationDisclosure:
    """Invalid tenant identifiers must not be reflected."""

    @pytest.mark.parametrize(
        "invalid_identifier",
        (
            "incidentiq-invalid-identifier-marker",
            "123456789987654321",
            "incidentiq.invalid.identifier",
            "not-a-valid-uuid-tenant-marker",
        ),
    )
    async def test_invalid_identifier_is_not_reflected(
        self,
        security_client,
        adversarial_data,
        invalid_identifier,
    ):
        identity = adversarial_data.user_a

        response = await security_client.get(
            organization_url(invalid_identifier),
            headers=identity.authorization_headers(),
        )

        assert_safe_error(response, 422)

        assert_no_disclosure(
            response,
            invalid_identifier,
            identity.user_id,
            identity.access_token,
        )


# ---------------------------------------------------------------------------
# 4. Sensitive response disclosure
# ---------------------------------------------------------------------------


class TestSensitiveResponseDisclosure:
    """Successful responses must expose only public tenant fields."""

    @pytest.mark.parametrize(
        ("identity_name", "organization_name"),
        (
            ("user_a", "organization_a"),
            ("user_b", "organization_b"),
            ("user_c", "organization_a"),
            ("user_c", "organization_b"),
            ("user_e", "organization_a"),
            ("user_e", "organization_b"),
        ),
    )
    async def test_authorized_response_is_tenant_local(
        self,
        security_client,
        adversarial_data,
        tenant_data,
        identity_name,
        organization_name,
    ):
        identity = getattr(
            adversarial_data,
            identity_name,
        )

        organization = getattr(
            tenant_data,
            organization_name,
        )

        response = await security_client.get(
            organization_url(organization.id),
            headers=identity.authorization_headers(),
        )

        assert_public_organization(
            response,
            organization,
        )

        assert_no_disclosure(
            response,
            identity.access_token,
            identity.user_id,
            "password_hash",
            "token_hash",
            "refresh_token",
            "membership_id",
            "permissions",
        )

        for foreign_organization in tenant_data.organizations:
            if foreign_organization.id == organization.id:
                continue

            assert_no_disclosure(
                response,
                foreign_organization.id,
                foreign_organization.name,
                foreign_organization.slug,
            )

        for user in tenant_data.users:
            assert_no_disclosure(
                response,
                user.id,
                user.email,
                user.password_hash,
            )

        for membership in tenant_data.memberships:
            assert_no_disclosure(
                response,
                membership.id,
            )


# ---------------------------------------------------------------------------
# 5. Fail-closed behavior
# ---------------------------------------------------------------------------


class TestFailClosedBehavior:
    """Internal failures must never return protected resources."""

    @pytest.mark.parametrize(
        "failure_name",
        (
            "current_user",
            "membership",
            "organization",
            "ownership",
            "unexpected",
        ),
    )
    async def test_internal_failure_returns_safe_error(
        self,
        security_client,
        adversarial_data,
        tenant_data,
        monkeypatch,
        failure_name,
    ):
        identity = adversarial_data.user_a

        inject_named_failure(
            monkeypatch,
            failure_name,
        )

        response = await security_client.get(
            organization_url(adversarial_data.organization_a_id),
            headers=identity.authorization_headers(),
        )

        assert_safe_error(response, 500)

        assert_no_disclosure(
            response,
            identity.user_id,
            identity.access_token,
            tenant_data.organization_a.id,
            tenant_data.organization_a.name,
            tenant_data.organization_a.slug,
            tenant_data.organization_b.id,
            tenant_data.organization_b.name,
            tenant_data.organization_b.slug,
        )


# ---------------------------------------------------------------------------
# 6. Security exception logging
# ---------------------------------------------------------------------------


class TestSecurityExceptionLogging:
    """Application exception handlers must log sanitized metadata."""

    @pytest.mark.parametrize(
        (
            "failure_name",
            "expected_event",
            "expected_exception_type",
        ),
        (
            (
                "ownership",
                "tenant_isolation_violation",
                "TenantIsolationError",
            ),
            (
                "unexpected",
                "unhandled_application_error",
                "RuntimeError",
            ),
        ),
    )
    async def test_exception_logging_is_sanitized(
        self,
        security_client,
        adversarial_data,
        monkeypatch,
        failure_name,
        expected_event,
        expected_exception_type,
    ):
        captured_events = []

        def capture_error(event, *args, **kwargs):
            captured_events.append(
                {
                    "event": event,
                    "args": args,
                    **kwargs,
                }
            )

        monkeypatch.setattr(
            exception_handlers.logger,
            "error",
            capture_error,
        )

        inject_named_failure(
            monkeypatch,
            failure_name,
        )

        identity = adversarial_data.user_a

        response = await security_client.get(
            organization_url(adversarial_data.organization_a_id),
            headers=identity.authorization_headers(),
        )

        assert_safe_error(response, 500)

        matching_events = [
            event for event in captured_events if event["event"] == expected_event
        ]

        assert len(matching_events) == 1

        event = matching_events[0]

        assert event == {
            "event": expected_event,
            "args": (),
            "exception_type": expected_exception_type,
        }

        logged_data = repr(captured_events).lower()

        for sensitive_value in (
            *SENSITIVE_MARKERS,
            identity.access_token,
            str(identity.user_id),
            str(adversarial_data.organization_a_id),
        ):
            assert sensitive_value.lower() not in logged_data


# ---------------------------------------------------------------------------
# 7. Cache protection
# ---------------------------------------------------------------------------


class TestSecurityResponseCacheProtection:
    """All tested security-sensitive responses must disable caching."""

    @pytest.mark.parametrize(
        "expected_status",
        (200, 401, 403, 422, 500),
    )
    async def test_security_response_cache_headers(
        self,
        security_client,
        adversarial_data,
        tenant_data,
        monkeypatch,
        expected_status,
    ):
        identity = adversarial_data.user_a

        headers = identity.authorization_headers()

        organization_id = adversarial_data.organization_a_id

        if expected_status == 401:
            headers = {}

        elif expected_status == 403:
            organization_id = adversarial_data.organization_b_id

        elif expected_status == 422:
            organization_id = "incidentiq-cache-validation-marker"

        elif expected_status == 500:
            inject_named_failure(
                monkeypatch,
                "unexpected",
            )

        response = await security_client.get(
            organization_url(organization_id),
            headers=headers,
        )

        assert response.status_code == expected_status

        assert_no_store(response)

        if expected_status == 200:
            assert_public_organization(
                response,
                tenant_data.organization_a,
            )

        else:
            assert_safe_error(
                response,
                expected_status,
            )


# ---------------------------------------------------------------------------
# 8. Failure recovery
# ---------------------------------------------------------------------------


class TestFailureRecovery:
    """Failed requests must not contaminate subsequent tenant requests."""

    @pytest.mark.parametrize(
        "failure_name",
        (
            "current_user",
            "membership",
            "organization",
            "ownership",
            "unexpected",
        ),
    )
    async def test_authorized_requests_recover_after_failure(
        self,
        security_client,
        adversarial_data,
        tenant_data,
        monkeypatch,
        db_session,
        failure_name,
    ):
        identity_a = adversarial_data.user_a
        identity_b = adversarial_data.user_b

        url_a = organization_url(adversarial_data.organization_a_id)

        url_b = organization_url(adversarial_data.organization_b_id)

        initial_response = await security_client.get(
            url_a,
            headers=identity_a.authorization_headers(),
        )

        assert_public_organization(
            initial_response,
            tenant_data.organization_a,
        )

        with monkeypatch.context() as fault_patch:
            inject_named_failure(
                fault_patch,
                failure_name,
            )

            failed_response = await security_client.get(
                url_a,
                headers=(identity_a.authorization_headers()),
            )

            assert_safe_error(
                failed_response,
                500,
            )

        recovered_response = await security_client.get(
            url_a,
            headers=identity_a.authorization_headers(),
        )

        assert_public_organization(
            recovered_response,
            tenant_data.organization_a,
        )

        foreign_response = await security_client.get(
            url_b,
            headers=identity_a.authorization_headers(),
        )

        assert_safe_error(
            foreign_response,
            403,
        )

        independent_tenant_response = await security_client.get(
            url_b,
            headers=(identity_b.authorization_headers()),
        )

        assert_public_organization(
            independent_tenant_response,
            tenant_data.organization_b,
        )

        unknown_response = await security_client.get(
            organization_url(uuid4()),
            headers=identity_a.authorization_headers(),
        )

        assert_safe_error(
            unknown_response,
            403,
        )

        assert db_session.in_transaction()
