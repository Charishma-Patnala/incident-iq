"""Functional integration tests for the organization API."""

from datetime import datetime
from uuid import UUID, uuid4

import pytest
from app.api.dependencies.current_user import get_current_user_db
from app.main import app
from app.models.organization import Organization
from app.security.roles import Role
from sqlalchemy import select

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

ORGANIZATION_URL = "/api/v1/organizations"

EXPECTED_FORBIDDEN = {
    "detail": {
        "code": "INSUFFICIENT_PERMISSIONS",
        "message": ("You do not have permission to perform this action"),
    }
}

EXPECTED_UNAUTHORIZED = {
    "detail": {
        "code": "INVALID_ACCESS_TOKEN",
        "message": "Invalid or missing access token",
    }
}

EXPECTED_FIELDS = {
    "id",
    "name",
    "slug",
    "created_at",
    "updated_at",
}


def assert_no_store(response) -> None:
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


def assert_forbidden(response) -> None:
    assert response.status_code == 403
    assert response.json() == EXPECTED_FORBIDDEN
    assert "www-authenticate" not in response.headers

    assert_no_store(response)


@pytest.mark.parametrize("role", list(Role))
async def test_every_role_can_read_organization(
    rbac_client,
    rbac_context,
    role,
):
    account = await rbac_context.create_user()

    organization = await rbac_context.create_organization()

    await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=role,
    )

    response = await rbac_client.get(
        f"{ORGANIZATION_URL}/{organization.id}",
        headers=rbac_context.headers(account),
    )

    assert response.status_code == 200
    assert response.json() == organization.model_dump(mode="json")

    assert_no_store(response)


async def test_organization_response_contains_only_public_fields(
    rbac_client,
    rbac_context,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=Role.ADMIN,
    )

    response = await rbac_client.get(
        f"{ORGANIZATION_URL}/{organization.id}",
        headers=rbac_context.headers(account),
    )

    assert response.status_code == 200

    payload = response.json()

    assert set(payload) == EXPECTED_FIELDS
    assert UUID(payload["id"]) == organization.id

    created_at = datetime.fromisoformat(payload["created_at"])
    updated_at = datetime.fromisoformat(payload["updated_at"])

    assert created_at.utcoffset() is not None
    assert updated_at.utcoffset() is not None
    assert updated_at >= created_at


async def test_missing_authentication_returns_401(
    rbac_client,
    rbac_context,
):
    organization = await rbac_context.create_organization()

    response = await rbac_client.get(f"{ORGANIZATION_URL}/{organization.id}")

    assert response.status_code == 401
    assert response.json() == EXPECTED_UNAUTHORIZED
    assert response.headers["www-authenticate"] == "Bearer"

    assert_no_store(response)


async def test_user_without_membership_receives_403(
    rbac_client,
    rbac_context,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    response = await rbac_client.get(
        f"{ORGANIZATION_URL}/{organization.id}",
        headers=rbac_context.headers(account),
    )

    assert_forbidden(response)


async def test_nonexistent_organization_receives_403(
    rbac_client,
    rbac_context,
):
    account = await rbac_context.create_user()

    response = await rbac_client.get(
        f"{ORGANIZATION_URL}/{uuid4()}",
        headers=rbac_context.headers(account),
    )

    assert_forbidden(response)


async def test_missing_membership_and_missing_organization_match(
    rbac_client,
    rbac_context,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    headers = rbac_context.headers(account)

    existing = await rbac_client.get(
        f"{ORGANIZATION_URL}/{organization.id}",
        headers=headers,
    )

    nonexistent = await rbac_client.get(
        f"{ORGANIZATION_URL}/{uuid4()}",
        headers=headers,
    )

    assert_forbidden(existing)
    assert_forbidden(nonexistent)

    assert existing.json() == nonexistent.json()


async def test_admin_in_one_organization_cannot_read_another(
    rbac_client,
    rbac_context,
):
    account = await rbac_context.create_user()

    first = await rbac_context.create_organization(name="First Organization")

    second = await rbac_context.create_organization(name="Second Organization")

    await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=first.id,
        role=Role.ADMIN,
    )

    headers = rbac_context.headers(account)

    allowed = await rbac_client.get(
        f"{ORGANIZATION_URL}/{first.id}",
        headers=headers,
    )

    denied = await rbac_client.get(
        f"{ORGANIZATION_URL}/{second.id}",
        headers=headers,
    )

    assert allowed.status_code == 200
    assert allowed.json()["id"] == str(first.id)

    assert_forbidden(denied)


async def test_user_can_read_multiple_authorized_organizations(
    rbac_client,
    rbac_context,
):
    account = await rbac_context.create_user()

    first = await rbac_context.create_organization()
    second = await rbac_context.create_organization()

    await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=first.id,
        role=Role.ADMIN,
    )

    await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=second.id,
        role=Role.VIEWER,
    )

    for organization in (first, second):
        response = await rbac_client.get(
            f"{ORGANIZATION_URL}/{organization.id}",
            headers=rbac_context.headers(account),
        )

        assert response.status_code == 200
        assert response.json()["id"] == str(organization.id)


async def test_malformed_organization_uuid_returns_422(
    rbac_client,
    rbac_context,
):
    account = await rbac_context.create_user()

    response = await rbac_client.get(
        f"{ORGANIZATION_URL}/not-a-uuid",
        headers=rbac_context.headers(account),
    )

    assert response.status_code == 422

    assert response.json() == {
        "detail": {
            "code": "VALIDATION_ERROR",
            "message": "Request validation failed",
        }
    }

    assert_no_store(response)


async def test_organization_response_contains_request_id(
    rbac_client,
    rbac_context,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=Role.VIEWER,
    )

    response = await rbac_client.get(
        f"{ORGANIZATION_URL}/{organization.id}",
        headers=rbac_context.headers(account),
    )

    assert response.status_code == 200
    assert response.headers.get("x-request-id")


async def test_organization_read_returns_latest_database_values(
    rbac_client,
    rbac_context,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=Role.VIEWER,
    )

    async with rbac_context.factory.begin() as session:
        record = await session.get(
            Organization,
            organization.id,
        )

        assert record is not None

        record.name = "Updated Organization Name"

    response = await rbac_client.get(
        f"{ORGANIZATION_URL}/{organization.id}",
        headers=rbac_context.headers(account),
    )

    assert response.status_code == 200
    assert response.json()["name"] == "Updated Organization Name"


async def test_organization_read_does_not_modify_record(
    rbac_client,
    rbac_context,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=Role.ADMIN,
    )

    async def read_state():
        async with rbac_context.factory() as session:
            result = await session.execute(
                select(
                    Organization.name,
                    Organization.slug,
                    Organization.created_at,
                    Organization.updated_at,
                ).where(Organization.id == organization.id)
            )

            return tuple(result.one())

    before = await read_state()

    response = await rbac_client.get(
        f"{ORGANIZATION_URL}/{organization.id}",
        headers=rbac_context.headers(account),
    )

    after = await read_state()

    assert response.status_code == 200
    assert before == after


async def test_request_reuses_database_dependency(
    rbac_client,
    rbac_context,
    monkeypatch,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=Role.ADMIN,
    )

    opened_sessions = []
    completed_sessions = []

    async def tracked_database():
        async with rbac_context.factory() as session:
            opened_sessions.append(session)

            try:
                yield session
            finally:
                completed_sessions.append(session)

    monkeypatch.setitem(
        app.dependency_overrides,
        get_current_user_db,
        tracked_database,
    )

    response = await rbac_client.get(
        f"{ORGANIZATION_URL}/{organization.id}",
        headers=rbac_context.headers(account),
    )

    assert response.status_code == 200

    assert len(opened_sessions) == 1
    assert len(completed_sessions) == 1

    assert opened_sessions[0] is completed_sessions[0]


async def test_organization_openapi_contract(
    rbac_client,
):
    response = await rbac_client.get("/openapi.json")

    assert response.status_code == 200

    operation = response.json()["paths"]["/api/v1/organizations/{organization_id}"][
        "get"
    ]

    assert operation["security"] == [{"AccessToken": []}]

    assert {
        "200",
        "401",
        "403",
        "422",
        "500",
    } <= set(operation["responses"])

    parameters = operation["parameters"]

    organization_parameters = [
        parameter for parameter in parameters if parameter["name"] == "organization_id"
    ]

    assert len(organization_parameters) == 1

    parameter = organization_parameters[0]

    assert parameter["in"] == "path"
    assert parameter["required"] is True
    assert parameter["schema"]["format"] == "uuid"

    assert "requestBody" not in operation


@pytest.mark.parametrize(
    "method",
    ["POST", "PUT", "PATCH", "DELETE"],
)
async def test_organization_rejects_unsupported_methods(
    rbac_client,
    rbac_context,
    method,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=Role.ADMIN,
    )

    response = await rbac_client.request(
        method,
        f"{ORGANIZATION_URL}/{organization.id}",
        headers=rbac_context.headers(account),
    )

    assert response.status_code == 405
