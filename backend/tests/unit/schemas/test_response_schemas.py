import json
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from app.models.membership import OrganizationMembership
from app.models.organization import Organization
from app.models.user import User
from app.schemas.auth import (
    AuthResponse,
    LogoutResponse,
    TokenResponse,
)
from app.schemas.organization import (
    MembershipResponse,
    OrganizationResponse,
)
from app.schemas.user import UserResponse
from app.security.roles import Role
from pydantic import SecretStr, ValidationError

pytestmark = pytest.mark.unit


@pytest.fixture
def timestamp():
    return datetime.now(UTC)


@pytest.fixture
def user_model(timestamp):
    return User(
        id=uuid4(),
        email="engineer@example.com",
        full_name="Incident Engineer",
        password_hash="private-test-password-hash",
        is_active=True,
        created_at=timestamp,
        updated_at=timestamp,
    )


@pytest.fixture
def organization_model(timestamp):
    return Organization(
        id=uuid4(),
        name="IncidentIQ Engineering",
        slug="incidentiq-engineering",
        created_at=timestamp,
        updated_at=timestamp,
    )


@pytest.fixture
def membership_model(
    user_model,
    organization_model,
    timestamp,
):
    return OrganizationMembership(
        id=uuid4(),
        user_id=user_model.id,
        organization_id=organization_model.id,
        role=Role.ENGINEER,
        created_at=timestamp,
    )


@pytest.fixture
def token_data():
    return {
        "access_token": "example-access-token",
        "refresh_token": "example-refresh-token",
        "expires_in": 900,
    }


def test_user_response_from_orm(user_model):
    response = UserResponse.model_validate(user_model)

    assert response.id == user_model.id
    assert response.email == user_model.email
    assert response.full_name == user_model.full_name
    assert response.is_active is True
    assert response.created_at == user_model.created_at
    assert response.updated_at == user_model.updated_at


def test_user_response_contains_only_public_fields(user_model):
    response = UserResponse.model_validate(user_model)

    assert set(response.model_dump()) == {
        "id",
        "email",
        "full_name",
        "is_active",
        "created_at",
        "updated_at",
    }


def test_user_response_excludes_password_hash(user_model):
    response = UserResponse.model_validate(user_model)

    assert "password_hash" not in response.model_dump()

    assert user_model.password_hash not in response.model_dump_json()


def test_user_response_excludes_global_role(user_model):
    response = UserResponse.model_validate(user_model)

    assert "role" not in response.model_dump()


def test_user_response_uuid_serialization(user_model):
    response = UserResponse.model_validate(user_model)

    result = response.model_dump(mode="json")

    assert result["id"] == str(user_model.id)


def test_user_response_timestamp_serialization(user_model):
    response = UserResponse.model_validate(user_model)

    result = response.model_dump(mode="json")

    assert isinstance(result["created_at"], str)
    assert isinstance(result["updated_at"], str)

    parsed = datetime.fromisoformat(result["created_at"])

    assert parsed == user_model.created_at


@pytest.mark.parametrize(
    "field",
    [
        "created_at",
        "updated_at",
    ],
)
def test_user_response_rejects_naive_timestamp(
    user_model,
    field,
):
    data = UserResponse.model_validate(user_model).model_dump()

    data[field] = datetime(2026, 1, 1)

    with pytest.raises(ValidationError):
        UserResponse(**data)


def test_inactive_user_response(user_model):
    user_model.is_active = False

    response = UserResponse.model_validate(user_model)

    assert response.is_active is False


def test_user_response_rejects_invalid_uuid(user_model):
    data = UserResponse.model_validate(user_model).model_dump()

    data["id"] = "invalid-uuid"

    with pytest.raises(ValidationError):
        UserResponse(**data)


def test_organization_response_from_orm(organization_model):
    response = OrganizationResponse.model_validate(organization_model)

    assert response.id == organization_model.id
    assert response.name == organization_model.name
    assert response.slug == organization_model.slug
    assert response.created_at == organization_model.created_at
    assert response.updated_at == organization_model.updated_at


def test_organization_response_public_fields(organization_model):
    response = OrganizationResponse.model_validate(organization_model)

    assert set(response.model_dump()) == {
        "id",
        "name",
        "slug",
        "created_at",
        "updated_at",
    }


def test_membership_response_from_orm(membership_model):
    response = MembershipResponse.model_validate(membership_model)

    assert response.id == membership_model.id
    assert response.user_id == membership_model.user_id
    assert response.organization_id == membership_model.organization_id
    assert response.role is Role.ENGINEER
    assert response.created_at == membership_model.created_at


@pytest.mark.parametrize("role", list(Role))
def test_membership_response_accepts_supported_roles(
    membership_model,
    role,
):
    data = MembershipResponse.model_validate(membership_model).model_dump()

    data["role"] = role.value

    response = MembershipResponse(**data)

    assert response.role is role


@pytest.mark.parametrize(
    "role",
    [
        "superuser",
        "owner",
        "ADMIN",
        "",
        None,
    ],
)
def test_membership_response_rejects_invalid_roles(
    membership_model,
    role,
):
    data = MembershipResponse.model_validate(membership_model).model_dump()

    data["role"] = role

    with pytest.raises(ValidationError):
        MembershipResponse(**data)


def test_membership_role_json_serialization(membership_model):
    response = MembershipResponse.model_validate(membership_model)

    result = response.model_dump(mode="json")

    assert result["role"] == "engineer"


def test_membership_response_does_not_load_relationships(
    membership_model,
):
    response = MembershipResponse.model_validate(membership_model)

    result = response.model_dump()

    assert "user" not in result
    assert "organization" not in result


def test_valid_token_response(token_data):
    response = TokenResponse(**token_data)

    assert isinstance(response.access_token, SecretStr)
    assert isinstance(response.refresh_token, SecretStr)

    assert response.token_type == "bearer"
    assert response.expires_in == 900


def test_token_response_masks_repr(token_data):
    response = TokenResponse(**token_data)

    assert token_data["access_token"] not in repr(response)
    assert token_data["refresh_token"] not in repr(response)


def test_token_response_python_dump_retains_secrets(token_data):
    response = TokenResponse(**token_data)

    result = response.model_dump()

    assert isinstance(result["access_token"], SecretStr)
    assert isinstance(result["refresh_token"], SecretStr)


def test_token_response_json_returns_real_tokens(token_data):
    response = TokenResponse(**token_data)

    result = response.model_dump(mode="json")

    assert result["access_token"] == token_data["access_token"]
    assert result["refresh_token"] == token_data["refresh_token"]
    assert result["token_type"] == "bearer"
    assert result["expires_in"] == 900


def test_token_response_json_string(token_data):
    response = TokenResponse(**token_data)

    result = json.loads(response.model_dump_json())

    assert result["access_token"] == token_data["access_token"]
    assert result["refresh_token"] == token_data["refresh_token"]


@pytest.mark.parametrize(
    "expires_in",
    [
        0,
        -1,
        3601,
        "900",
        900.5,
        True,
        None,
    ],
)
def test_token_response_rejects_invalid_expiration(
    token_data,
    expires_in,
):
    token_data["expires_in"] = expires_in

    with pytest.raises(ValidationError):
        TokenResponse(**token_data)


@pytest.mark.parametrize("expires_in", [1, 3600])
def test_token_response_expiration_boundaries(
    token_data,
    expires_in,
):
    token_data["expires_in"] = expires_in

    response = TokenResponse(**token_data)

    assert response.expires_in == expires_in


@pytest.mark.parametrize(
    "token_type",
    [
        "basic",
        "Bearer",
        "",
        None,
    ],
)
def test_token_response_rejects_invalid_token_type(
    token_data,
    token_type,
):
    token_data["token_type"] = token_type

    with pytest.raises(ValidationError):
        TokenResponse(**token_data)


@pytest.mark.parametrize(
    "field",
    [
        "access_token",
        "refresh_token",
        "expires_in",
    ],
)
def test_token_response_requires_fields(token_data, field):
    token_data.pop(field)

    with pytest.raises(ValidationError):
        TokenResponse(**token_data)


def test_auth_response(user_model, token_data):
    response = AuthResponse(
        user=UserResponse.model_validate(user_model),
        tokens=TokenResponse(**token_data),
    )

    assert response.user.id == user_model.id
    assert response.tokens.expires_in == 900


def test_auth_response_json_serialization(user_model, token_data):
    response = AuthResponse(
        user=UserResponse.model_validate(user_model),
        tokens=TokenResponse(**token_data),
    )

    result = response.model_dump(mode="json")

    assert result["user"]["id"] == str(user_model.id)

    assert result["tokens"]["access_token"] == token_data["access_token"]

    assert result["tokens"]["refresh_token"] == token_data["refresh_token"]

    assert "password_hash" not in result["user"]


def test_logout_response():
    response = LogoutResponse()

    assert response.message == "Successfully logged out"


def test_logout_response_rejects_invalid_message():
    with pytest.raises(ValidationError):
        LogoutResponse(message="Unexpected message")
