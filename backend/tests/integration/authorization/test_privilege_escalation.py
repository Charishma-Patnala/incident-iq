"""Horizontal and vertical privilege escalation integration tests."""

from types import SimpleNamespace
from uuid import uuid4

import jwt
import pytest
import pytest_asyncio
from app.core.config import settings
from app.models.membership import OrganizationMembership
from app.security.roles import Role
from sqlalchemy import delete, update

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


def assert_forbidden(response):
    assert response.status_code == 403
    assert response.json() == EXPECTED_FORBIDDEN

    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"

    assert "www-authenticate" not in response.headers


@pytest_asyncio.fixture
async def privilege_subject(rbac_context):
    """Create different privileges for one identity across tenants."""

    account = await rbac_context.create_user()
    other_account = await rbac_context.create_user()

    admin_org = await rbac_context.create_organization(
        name="Administrator Organization",
    )

    viewer_org = await rbac_context.create_organization(
        name="Viewer Organization",
    )

    unrelated_org = await rbac_context.create_organization(
        name="Unrelated Organization",
    )

    admin_membership_id = await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=admin_org.id,
        role=Role.ADMIN,
    )

    viewer_membership_id = await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=viewer_org.id,
        role=Role.VIEWER,
    )

    other_membership_id = await rbac_context.add_membership(
        user_id=other_account.user.id,
        organization_id=unrelated_org.id,
        role=Role.ADMIN,
    )

    return SimpleNamespace(
        account=account,
        other_account=other_account,
        admin_org=admin_org,
        viewer_org=viewer_org,
        unrelated_org=unrelated_org,
        admin_membership_id=admin_membership_id,
        viewer_membership_id=viewer_membership_id,
        other_membership_id=other_membership_id,
    )


@pytest.mark.parametrize(
    "role",
    list(Role),
)
async def test_no_role_grants_access_to_unrelated_organization(
    rbac_client,
    rbac_context,
    role,
):
    account = await rbac_context.create_user()

    allowed_org = await rbac_context.create_organization()
    forbidden_org = await rbac_context.create_organization()

    await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=allowed_org.id,
        role=role,
    )

    headers = rbac_context.headers(account)

    allowed = await rbac_client.get(
        f"{ORGANIZATION_URL}/{allowed_org.id}",
        headers=headers,
    )

    forbidden = await rbac_client.get(
        f"{ORGANIZATION_URL}/{forbidden_org.id}",
        headers=headers,
    )

    assert allowed.status_code == 200
    assert allowed.json()["id"] == str(allowed_org.id)

    assert_forbidden(forbidden)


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
async def test_unrelated_tenant_denied_by_every_policy(
    rbac_policy_client,
    rbac_context,
    privilege_subject,
    policy,
):
    response = await rbac_policy_client.get(
        f"/policies/{privilege_subject.unrelated_org.id}/{policy}",
        headers=rbac_context.headers(privilege_subject.account),
    )

    assert_forbidden(response)


@pytest.mark.parametrize(
    "policy",
    [
        "admin",
        "engineer",
        "management",
        "create",
        "assign",
        "all",
        "any",
    ],
)
async def test_viewer_cannot_borrow_admin_privileges_from_other_tenant(
    rbac_policy_client,
    rbac_context,
    privilege_subject,
    policy,
):
    response = await rbac_policy_client.get(
        f"/policies/{privilege_subject.viewer_org.id}/{policy}",
        headers=rbac_context.headers(privilege_subject.account),
    )

    assert_forbidden(response)


@pytest.mark.parametrize(
    ("role", "policy"),
    [
        (Role.VIEWER, "admin"),
        (Role.ENGINEER, "admin"),
        (Role.MANAGER, "admin"),
        (Role.VIEWER, "management"),
        (Role.ENGINEER, "management"),
        (Role.VIEWER, "create"),
        (Role.VIEWER, "assign"),
        (Role.ENGINEER, "assign"),
        (Role.VIEWER, "all"),
        (Role.ENGINEER, "all"),
        (Role.VIEWER, "any"),
        (Role.ADMIN, "engineer"),
        (Role.MANAGER, "engineer"),
        (Role.VIEWER, "engineer"),
    ],
)
async def test_vertical_privilege_escalation_is_denied(
    rbac_policy_client,
    rbac_context,
    role,
    policy,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=role,
    )

    response = await rbac_policy_client.get(
        f"/policies/{organization.id}/{policy}",
        headers=rbac_context.headers(account),
    )

    assert_forbidden(response)


@pytest.mark.parametrize(
    "header_name",
    [
        "X-User-ID",
        "X-Organization-ID",
        "X-Tenant-ID",
        "X-Role",
        "X-Permissions",
        "X-Membership-ID",
        "X-Admin",
    ],
)
async def test_forged_headers_cannot_grant_privileged_access(
    rbac_policy_client,
    rbac_context,
    privilege_subject,
    header_name,
):
    values = {
        "X-User-ID": str(privilege_subject.other_account.user.id),
        "X-Organization-ID": str(privilege_subject.admin_org.id),
        "X-Tenant-ID": str(privilege_subject.admin_org.id),
        "X-Role": "admin",
        "X-Permissions": "members:manage,incidents:assign",
        "X-Membership-ID": str(privilege_subject.admin_membership_id),
        "X-Admin": "true",
    }

    headers = rbac_context.headers(privilege_subject.account)

    headers[header_name] = values[header_name]

    response = await rbac_policy_client.get(
        f"/policies/{privilege_subject.viewer_org.id}/admin",
        headers=headers,
    )

    assert_forbidden(response)


@pytest.mark.parametrize(
    "parameter",
    [
        "user_id",
        "organization_id",
        "tenant_id",
        "role",
        "permissions",
        "membership_id",
        "is_admin",
    ],
)
async def test_forged_query_parameters_cannot_grant_privileges(
    rbac_policy_client,
    rbac_context,
    privilege_subject,
    parameter,
):
    values = {
        "user_id": str(privilege_subject.other_account.user.id),
        "organization_id": str(privilege_subject.admin_org.id),
        "tenant_id": str(privilege_subject.admin_org.id),
        "role": "admin",
        "permissions": "members:manage",
        "membership_id": str(privilege_subject.admin_membership_id),
        "is_admin": "true",
    }

    response = await rbac_policy_client.get(
        f"/policies/{privilege_subject.viewer_org.id}/admin",
        headers=rbac_context.headers(privilege_subject.account),
        params={parameter: values[parameter]},
    )

    assert_forbidden(response)


async def test_combined_identity_and_tenant_spoofing_is_denied(
    rbac_client,
    rbac_context,
    privilege_subject,
):
    headers = rbac_context.headers(privilege_subject.account)

    headers.update(
        {
            "X-User-ID": str(privilege_subject.other_account.user.id),
            "X-Organization-ID": str(privilege_subject.admin_org.id),
            "X-Role": "admin",
            "X-Permissions": "organization:read,members:manage",
            "X-Membership-ID": str(privilege_subject.other_membership_id),
        }
    )

    response = await rbac_client.get(
        f"{ORGANIZATION_URL}/{privilege_subject.unrelated_org.id}",
        headers=headers,
        params={
            "user_id": str(privilege_subject.other_account.user.id),
            "organization_id": str(privilege_subject.admin_org.id),
            "role": "admin",
            "is_admin": "true",
        },
    )

    assert_forbidden(response)


async def test_authorized_context_ignores_forged_identity(
    rbac_policy_client,
    rbac_context,
    privilege_subject,
):
    headers = rbac_context.headers(privilege_subject.account)

    headers.update(
        {
            "X-User-ID": str(privilege_subject.other_account.user.id),
            "X-Role": "admin",
            "X-Organization-ID": str(privilege_subject.admin_org.id),
        }
    )

    response = await rbac_policy_client.get(
        f"/policies/{privilege_subject.viewer_org.id}/context",
        headers=headers,
        params={
            "role": "admin",
            "organization_id": str(privilege_subject.admin_org.id),
        },
    )

    assert response.status_code == 200

    assert response.json() == {
        "user_id": str(privilege_subject.account.user.id),
        "organization_id": str(privilege_subject.viewer_org.id),
        "membership_id": str(privilege_subject.viewer_membership_id),
        "role": "viewer",
        "permissions": [
            "incidents:read",
            "organization:read",
        ],
    }


async def test_authorized_resource_cannot_be_redirected_by_client(
    rbac_client,
    rbac_context,
    privilege_subject,
):
    headers = rbac_context.headers(privilege_subject.account)

    headers["X-Organization-ID"] = str(privilege_subject.unrelated_org.id)

    response = await rbac_client.get(
        f"{ORGANIZATION_URL}/{privilege_subject.viewer_org.id}",
        headers=headers,
        params={
            "organization_id": str(privilege_subject.unrelated_org.id),
            "tenant_id": str(privilege_subject.unrelated_org.id),
        },
    )

    assert response.status_code == 200

    assert response.json() == (privilege_subject.viewer_org.model_dump(mode="json"))


@pytest.mark.parametrize(
    "claims",
    [
        {"role": "admin"},
        {"roles": ["admin"]},
        {"permissions": ["members:manage", "incidents:assign"]},
        {"is_admin": True},
        {"scope": "admin members:manage"},
        {"membership_role": "admin"},
    ],
)
async def test_signed_extra_privilege_claims_are_not_authoritative(
    rbac_policy_client,
    privilege_subject,
    claims,
):
    assert settings.app_env == "testing"

    original_token = privilege_subject.account.tokens.access_token.get_secret_value()

    payload = jwt.decode(
        original_token,
        options={"verify_signature": False},
    )

    payload.update(claims)

    token = jwt.encode(
        payload,
        bytes.fromhex(settings.jwt_secret_key.get_secret_value()),
        algorithm="HS256",
        headers={"typ": "JWT"},
    )

    headers = {"Authorization": f"Bearer {token}"}

    context_response = await rbac_policy_client.get(
        f"/policies/{privilege_subject.viewer_org.id}/context",
        headers=headers,
    )

    assert context_response.status_code == 200
    assert context_response.json()["role"] == "viewer"

    assert context_response.json()["permissions"] == [
        "incidents:read",
        "organization:read",
    ]

    admin_response = await rbac_policy_client.get(
        f"/policies/{privilege_subject.viewer_org.id}/admin",
        headers=headers,
    )

    assert_forbidden(admin_response)


async def test_signed_tenant_claim_cannot_grant_cross_tenant_access(
    rbac_client,
    privilege_subject,
):
    assert settings.app_env == "testing"

    original_token = privilege_subject.account.tokens.access_token.get_secret_value()

    payload = jwt.decode(
        original_token,
        options={"verify_signature": False},
    )

    payload.update(
        {
            "organization_id": str(privilege_subject.unrelated_org.id),
            "membership_id": str(privilege_subject.other_membership_id),
            "role": "admin",
        }
    )

    token = jwt.encode(
        payload,
        bytes.fromhex(settings.jwt_secret_key.get_secret_value()),
        algorithm="HS256",
        headers={"typ": "JWT"},
    )

    response = await rbac_client.get(
        f"{ORGANIZATION_URL}/{privilege_subject.unrelated_org.id}",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert_forbidden(response)


async def test_old_token_cannot_preserve_downgraded_privileges(
    rbac_policy_client,
    rbac_context,
    privilege_subject,
):
    headers = rbac_context.headers(privilege_subject.account)

    url = f"/policies/{privilege_subject.admin_org.id}/admin"

    before = await rbac_policy_client.get(
        url,
        headers=headers,
    )

    assert before.status_code == 200

    async with rbac_context.factory.begin() as session:
        await session.execute(
            update(OrganizationMembership)
            .where(OrganizationMembership.id == privilege_subject.admin_membership_id)
            .values(role=Role.VIEWER.value)
        )

    after = await rbac_policy_client.get(
        url,
        headers=headers,
    )

    assert_forbidden(after)

    context = await rbac_policy_client.get(
        f"/policies/{privilege_subject.admin_org.id}/context",
        headers=headers,
    )

    assert context.status_code == 200
    assert context.json()["role"] == "viewer"


async def test_old_token_cannot_restore_deleted_membership(
    rbac_client,
    rbac_context,
    privilege_subject,
):
    headers = rbac_context.headers(privilege_subject.account)

    url = f"{ORGANIZATION_URL}/{privilege_subject.admin_org.id}"

    before = await rbac_client.get(
        url,
        headers=headers,
    )

    assert before.status_code == 200

    async with rbac_context.factory.begin() as session:
        await session.execute(
            delete(OrganizationMembership).where(
                OrganizationMembership.id == privilege_subject.admin_membership_id
            )
        )

    after = await rbac_client.get(
        url,
        headers=headers,
    )

    assert_forbidden(after)

    other_membership = await rbac_client.get(
        f"{ORGANIZATION_URL}/{privilege_subject.viewer_org.id}",
        headers=headers,
    )

    assert other_membership.status_code == 200


async def test_deleted_membership_cannot_be_replaced_by_forged_id(
    rbac_policy_client,
    rbac_context,
    privilege_subject,
):
    async with rbac_context.factory.begin() as session:
        await session.execute(
            delete(OrganizationMembership).where(
                OrganizationMembership.id == privilege_subject.admin_membership_id
            )
        )

    headers = rbac_context.headers(privilege_subject.account)

    headers["X-Membership-ID"] = str(privilege_subject.admin_membership_id)

    response = await rbac_policy_client.get(
        f"/policies/{privilege_subject.admin_org.id}/admin",
        headers=headers,
        params={
            "membership_id": str(privilege_subject.admin_membership_id),
            "role": "admin",
        },
    )

    assert_forbidden(response)


async def test_nonexistent_tenant_cannot_be_created_by_claimed_role(
    rbac_policy_client,
    rbac_context,
    privilege_subject,
):
    headers = rbac_context.headers(privilege_subject.account)

    headers["X-Role"] = "admin"

    response = await rbac_policy_client.get(
        f"/policies/{uuid4()}/admin",
        headers=headers,
        params={"role": "admin"},
    )

    assert_forbidden(response)
