"""HTTP integration tests for reusable RBAC dependencies."""

from uuid import uuid4

import pytest
from app.security.roles import Role

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

EXPECTED_FORBIDDEN = {
    "detail": {
        "code": "INSUFFICIENT_PERMISSIONS",
        "message": ("You do not have permission to perform this action"),
    }
}

EXPECTED_PERMISSIONS = {
    Role.VIEWER: {
        "organization:read",
        "incidents:read",
    },
    Role.ENGINEER: {
        "organization:read",
        "incidents:read",
        "incidents:create",
        "incidents:resolve",
    },
    Role.MANAGER: {
        "organization:read",
        "incidents:read",
        "incidents:create",
        "incidents:resolve",
        "incidents:assign",
        "members:read",
    },
    Role.ADMIN: {
        "organization:read",
        "organization:manage_settings",
        "incidents:read",
        "incidents:create",
        "incidents:resolve",
        "incidents:assign",
        "members:read",
        "members:manage",
        "members:assign_role",
    },
}

POLICY_MATRIX = [
    ("admin", Role.ADMIN, 200),
    ("admin", Role.MANAGER, 403),
    ("admin", Role.ENGINEER, 403),
    ("admin", Role.VIEWER, 403),
    ("engineer", Role.ADMIN, 403),
    ("engineer", Role.MANAGER, 403),
    ("engineer", Role.ENGINEER, 200),
    ("engineer", Role.VIEWER, 403),
    ("management", Role.ADMIN, 200),
    ("management", Role.MANAGER, 200),
    ("management", Role.ENGINEER, 403),
    ("management", Role.VIEWER, 403),
    ("create", Role.ADMIN, 200),
    ("create", Role.MANAGER, 200),
    ("create", Role.ENGINEER, 200),
    ("create", Role.VIEWER, 403),
    ("assign", Role.ADMIN, 200),
    ("assign", Role.MANAGER, 200),
    ("assign", Role.ENGINEER, 403),
    ("assign", Role.VIEWER, 403),
    ("all", Role.ADMIN, 200),
    ("all", Role.MANAGER, 200),
    ("all", Role.ENGINEER, 403),
    ("all", Role.VIEWER, 403),
    ("any", Role.ADMIN, 200),
    ("any", Role.MANAGER, 200),
    ("any", Role.ENGINEER, 200),
    ("any", Role.VIEWER, 403),
]


def assert_forbidden(response):
    assert response.status_code == 403
    assert response.json() == EXPECTED_FORBIDDEN
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    assert "www-authenticate" not in response.headers


@pytest.mark.parametrize("role", list(Role))
async def test_context_matches_committed_membership(
    rbac_policy_client,
    rbac_context,
    role,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    membership_id = await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=role,
    )

    response = await rbac_policy_client.get(
        f"/policies/{organization.id}/context",
        headers=rbac_context.headers(account),
    )

    assert response.status_code == 200

    payload = response.json()

    assert payload["user_id"] == str(account.user.id)
    assert payload["organization_id"] == str(organization.id)
    assert payload["membership_id"] == str(membership_id)
    assert payload["role"] == role.value

    assert set(payload["permissions"]) == EXPECTED_PERMISSIONS[role]


@pytest.mark.parametrize(
    ("policy", "role", "expected_status"),
    POLICY_MATRIX,
)
async def test_policy_enforcement_matrix(
    rbac_policy_client,
    rbac_context,
    policy,
    role,
    expected_status,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    membership_id = await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=role,
    )

    response = await rbac_policy_client.get(
        f"/policies/{organization.id}/{policy}",
        headers=rbac_context.headers(account),
    )

    assert response.status_code == expected_status

    if expected_status == 403:
        assert_forbidden(response)
        return

    payload = response.json()

    assert payload["user_id"] == str(account.user.id)
    assert payload["organization_id"] == str(organization.id)
    assert payload["membership_id"] == str(membership_id)
    assert payload["role"] == role.value

    assert set(payload["permissions"]) == EXPECTED_PERMISSIONS[role]


@pytest.mark.parametrize(
    "policy",
    [
        "context",
        "admin",
        "engineer",
        "management",
        "create",
        "assign",
        "all",
        "any",
    ],
)
async def test_every_policy_requires_membership(
    rbac_policy_client,
    rbac_context,
    policy,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    response = await rbac_policy_client.get(
        f"/policies/{organization.id}/{policy}",
        headers=rbac_context.headers(account),
    )

    assert_forbidden(response)


@pytest.mark.parametrize(
    "policy",
    [
        "context",
        "admin",
        "engineer",
        "management",
        "create",
        "assign",
        "all",
        "any",
    ],
)
async def test_every_policy_requires_authentication(
    rbac_policy_client,
    policy,
):
    response = await rbac_policy_client.get(f"/policies/{uuid4()}/{policy}")

    assert response.status_code == 401

    assert response.json() == {
        "detail": {
            "code": "INVALID_ACCESS_TOKEN",
            "message": "Invalid or missing access token",
        }
    }

    assert response.headers["www-authenticate"] == "Bearer"


async def test_same_user_has_different_roles_in_two_organizations(
    rbac_policy_client,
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

    headers = rbac_context.headers(account)

    first_response = await rbac_policy_client.get(
        f"/policies/{first.id}/admin",
        headers=headers,
    )

    second_response = await rbac_policy_client.get(
        f"/policies/{second.id}/admin",
        headers=headers,
    )

    assert first_response.status_code == 200
    assert first_response.json()["role"] == "admin"

    assert_forbidden(second_response)

    viewer_context = await rbac_policy_client.get(
        f"/policies/{second.id}/context",
        headers=headers,
    )

    assert viewer_context.status_code == 200
    assert viewer_context.json()["role"] == "viewer"


async def test_different_users_have_different_roles_in_same_organization(
    rbac_policy_client,
    rbac_context,
):
    admin = await rbac_context.create_user()
    viewer = await rbac_context.create_user()

    organization = await rbac_context.create_organization()

    await rbac_context.add_membership(
        user_id=admin.user.id,
        organization_id=organization.id,
        role=Role.ADMIN,
    )

    await rbac_context.add_membership(
        user_id=viewer.user.id,
        organization_id=organization.id,
        role=Role.VIEWER,
    )

    admin_response = await rbac_policy_client.get(
        f"/policies/{organization.id}/admin",
        headers=rbac_context.headers(admin),
    )

    viewer_response = await rbac_policy_client.get(
        f"/policies/{organization.id}/admin",
        headers=rbac_context.headers(viewer),
    )

    assert admin_response.status_code == 200
    assert admin_response.json()["user_id"] == str(admin.user.id)

    assert_forbidden(viewer_response)
