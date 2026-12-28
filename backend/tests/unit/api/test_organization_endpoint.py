"""Unit tests for protected organization retrieval and authorization errors."""

import json
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from app.api.v1.endpoints.organizations import get_organization
from app.core.exception_handlers import (
    AuthorizationError,
    authorization_exception_handler,
)
from app.models.organization import Organization
from app.schemas.organization import OrganizationResponse
from app.security.authorization import AuthorizationContext
from app.security.roles import Role
from fastapi import Request, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

pytestmark = pytest.mark.unit


EXPECTED_ERROR = {
    "detail": {
        "code": "INSUFFICIENT_PERMISSIONS",
        "message": "You do not have permission to perform this action",
    },
}

PUBLIC_FIELDS = {
    "id",
    "name",
    "slug",
    "created_at",
    "updated_at",
}


@pytest.fixture
def context():
    return AuthorizationContext(
        user_id=uuid4(),
        organization_id=uuid4(),
        membership_id=uuid4(),
        role=Role.VIEWER,
    )


@pytest.fixture
def organization_record(context):
    now = datetime.now(UTC)

    return SimpleNamespace(
        id=context.organization_id,
        name="RBAC Unit Organization",
        slug="rbac-unit-organization",
        created_at=now,
        updated_at=now,
        memberships=["private-membership-data"],
        internal_secret="private-organization-data",
    )


@pytest.fixture
def database_result(organization_record):
    result = MagicMock()

    result.scalar_one_or_none.return_value = organization_record

    return result


@pytest.fixture
def database_session(database_result):
    session = MagicMock(spec=AsyncSession)

    session.execute.return_value = database_result

    return session


@pytest.fixture
def response():
    return Response()


@pytest.fixture
def request_object(context):
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": (f"/api/v1/organizations/{context.organization_id}"),
            "headers": [],
        }
    )


async def test_organization_endpoint_returns_public_schema(
    response,
    context,
    database_session,
    organization_record,
):
    result = await get_organization(
        response,
        context,
        database_session,
    )

    assert isinstance(result, OrganizationResponse)

    assert result.id == organization_record.id
    assert result.name == organization_record.name
    assert result.slug == organization_record.slug

    assert result.created_at == organization_record.created_at
    assert result.updated_at == organization_record.updated_at


async def test_organization_query_uses_verified_tenant_identifier(
    response,
    context,
    database_session,
):
    await get_organization(
        response,
        context,
        database_session,
    )

    database_session.execute.assert_awaited_once()

    statement = database_session.execute.await_args.args[0]

    expected_statement = (
        select(Organization)
        .where(Organization.id == context.organization_id)
        .execution_options(populate_existing=True)
    )

    assert statement.compare(expected_statement)

    assert statement.get_execution_options()["populate_existing"] is True

    compiled = statement.compile()

    assert list(compiled.params.values()) == [
        context.organization_id,
    ]


async def test_organization_query_does_not_use_user_identifier(
    response,
    context,
    database_session,
):
    await get_organization(
        response,
        context,
        database_session,
    )

    statement = database_session.execute.await_args.args[0]

    parameter_values = list(
        statement.compile().params.values(),
    )

    assert context.organization_id in parameter_values
    assert context.user_id not in parameter_values
    assert context.membership_id not in parameter_values


async def test_organization_query_reads_single_result(
    response,
    context,
    database_session,
    database_result,
):
    await get_organization(
        response,
        context,
        database_session,
    )

    database_result.scalar_one_or_none.assert_called_once_with()


async def test_missing_organization_is_denied(
    response,
    context,
    database_session,
    database_result,
):
    database_result.scalar_one_or_none.return_value = None

    with pytest.raises(AuthorizationError):
        await get_organization(
            response,
            context,
            database_session,
        )


async def test_organization_response_prevents_caching(
    response,
    context,
    database_session,
):
    await get_organization(
        response,
        context,
        database_session,
    )

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


async def test_organization_response_exposes_exact_public_fields(
    response,
    context,
    database_session,
):
    result = await get_organization(
        response,
        context,
        database_session,
    )

    payload = result.model_dump(mode="json")

    assert set(payload) == PUBLIC_FIELDS

    assert payload["id"] == str(context.organization_id)


async def test_private_organization_data_is_not_serialized(
    response,
    context,
    database_session,
):
    result = await get_organization(
        response,
        context,
        database_session,
    )

    serialized = result.model_dump_json()

    assert "private-membership-data" not in serialized
    assert "private-organization-data" not in serialized
    assert "memberships" not in serialized
    assert "internal_secret" not in serialized


async def test_organization_endpoint_is_read_only(
    response,
    context,
    database_session,
):
    await get_organization(
        response,
        context,
        database_session,
    )

    database_session.execute.assert_awaited_once()

    database_session.add.assert_not_called()
    database_session.add_all.assert_not_called()
    database_session.delete.assert_not_called()
    database_session.flush.assert_not_called()
    database_session.commit.assert_not_called()
    database_session.rollback.assert_not_called()


async def test_database_execution_failure_propagates(
    response,
    context,
    database_session,
):
    error = RuntimeError("Unexpected organization query failure")

    database_session.execute.side_effect = error

    with pytest.raises(RuntimeError) as captured:
        await get_organization(
            response,
            context,
            database_session,
        )

    assert captured.value is error


async def test_database_result_failure_propagates(
    response,
    context,
    database_session,
    database_result,
):
    error = RuntimeError("Unexpected result processing failure")

    database_result.scalar_one_or_none.side_effect = error

    with pytest.raises(RuntimeError) as captured:
        await get_organization(
            response,
            context,
            database_session,
        )

    assert captured.value is error


def test_authorization_error_has_generic_message():
    error = AuthorizationError()

    assert str(error) == ("You do not have permission to perform this action")


async def test_authorization_handler_returns_http_403(
    request_object,
):
    result = await authorization_exception_handler(
        request_object,
        AuthorizationError(),
    )

    assert result.status_code == 403
    assert json.loads(result.body) == EXPECTED_ERROR


async def test_authorization_error_response_prevents_caching(
    request_object,
):
    result = await authorization_exception_handler(
        request_object,
        AuthorizationError(),
    )

    assert result.headers["cache-control"] == "no-store"
    assert result.headers["pragma"] == "no-cache"


async def test_authorization_error_has_no_authentication_challenge(
    request_object,
):
    result = await authorization_exception_handler(
        request_object,
        AuthorizationError(),
    )

    assert "www-authenticate" not in result.headers


async def test_authorization_handler_does_not_expose_exception_details(
    request_object,
):
    sensitive_value = "private-membership-and-tenant-information"

    error = AuthorizationError()
    error.args = (sensitive_value,)

    result = await authorization_exception_handler(
        request_object,
        error,
    )

    assert result.status_code == 403
    assert sensitive_value not in result.body.decode()

    assert json.loads(result.body) == EXPECTED_ERROR


async def test_authorization_error_uses_json_content_type(
    request_object,
):
    result = await authorization_exception_handler(
        request_object,
        AuthorizationError(),
    )

    assert result.headers["content-type"] == "application/json"
