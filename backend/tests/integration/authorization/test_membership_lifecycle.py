"""Integration tests for committed membership lifecycle changes."""

import pytest
from app.models.membership import OrganizationMembership
from app.models.organization import Organization
from app.models.user import User
from app.security.roles import Role
from sqlalchemy import delete, update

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


def assert_forbidden(response):
    assert response.status_code == 403
    assert response.json() == EXPECTED_FORBIDDEN


async def test_role_downgrade_applies_to_existing_access_token(
    rbac_policy_client,
    rbac_context,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    membership_id = await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=Role.ADMIN,
    )

    headers = rbac_context.headers(account)
    url = f"/policies/{organization.id}/admin"

    before = await rbac_policy_client.get(
        url,
        headers=headers,
    )

    assert before.status_code == 200

    async with rbac_context.factory.begin() as session:
        await session.execute(
            update(OrganizationMembership)
            .where(OrganizationMembership.id == membership_id)
            .values(role=Role.VIEWER.value)
        )

    after = await rbac_policy_client.get(
        url,
        headers=headers,
    )

    assert_forbidden(after)

    context = await rbac_policy_client.get(
        f"/policies/{organization.id}/context",
        headers=headers,
    )

    assert context.status_code == 200
    assert context.json()["role"] == "viewer"


async def test_role_upgrade_applies_to_existing_access_token(
    rbac_policy_client,
    rbac_context,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    membership_id = await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=Role.VIEWER,
    )

    headers = rbac_context.headers(account)
    url = f"/policies/{organization.id}/create"

    before = await rbac_policy_client.get(
        url,
        headers=headers,
    )

    assert_forbidden(before)

    async with rbac_context.factory.begin() as session:
        await session.execute(
            update(OrganizationMembership)
            .where(OrganizationMembership.id == membership_id)
            .values(role=Role.ENGINEER.value)
        )

    after = await rbac_policy_client.get(
        url,
        headers=headers,
    )

    assert after.status_code == 200
    assert after.json()["role"] == "engineer"


async def test_membership_removal_denies_subsequent_requests(
    rbac_client,
    rbac_context,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    membership_id = await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=Role.ADMIN,
    )

    headers = rbac_context.headers(account)
    url = f"/api/v1/organizations/{organization.id}"

    before = await rbac_client.get(
        url,
        headers=headers,
    )

    assert before.status_code == 200

    async with rbac_context.factory.begin() as session:
        await session.execute(
            delete(OrganizationMembership).where(
                OrganizationMembership.id == membership_id
            )
        )

    after = await rbac_client.get(
        url,
        headers=headers,
    )

    assert_forbidden(after)


async def test_membership_creation_grants_subsequent_access(
    rbac_client,
    rbac_context,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    headers = rbac_context.headers(account)
    url = f"/api/v1/organizations/{organization.id}"

    before = await rbac_client.get(
        url,
        headers=headers,
    )

    assert_forbidden(before)

    await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=Role.VIEWER,
    )

    after = await rbac_client.get(
        url,
        headers=headers,
    )

    assert after.status_code == 200
    assert after.json()["id"] == str(organization.id)


async def test_recreated_membership_uses_new_identity(
    rbac_policy_client,
    rbac_context,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    original_id = await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=Role.ADMIN,
    )

    async with rbac_context.factory.begin() as session:
        await session.execute(
            delete(OrganizationMembership).where(
                OrganizationMembership.id == original_id
            )
        )

    replacement_id = await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=Role.VIEWER,
    )

    response = await rbac_policy_client.get(
        f"/policies/{organization.id}/context",
        headers=rbac_context.headers(account),
    )

    assert response.status_code == 200
    assert replacement_id != original_id

    assert response.json()["membership_id"] == str(replacement_id)
    assert response.json()["role"] == "viewer"


async def test_organization_deletion_denies_subsequent_access(
    rbac_client,
    rbac_context,
):
    account = await rbac_context.create_user()
    organization = await rbac_context.create_organization()

    membership_id = await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=Role.ADMIN,
    )

    headers = rbac_context.headers(account)
    url = f"/api/v1/organizations/{organization.id}"

    before = await rbac_client.get(
        url,
        headers=headers,
    )

    assert before.status_code == 200

    async with rbac_context.factory.begin() as session:
        await session.execute(
            delete(Organization).where(Organization.id == organization.id)
        )

    async with rbac_context.factory() as session:
        membership = await session.get(
            OrganizationMembership,
            membership_id,
        )

        assert membership is None

    after = await rbac_client.get(
        url,
        headers=headers,
    )

    assert_forbidden(after)


async def test_role_change_is_scoped_to_one_organization(
    rbac_policy_client,
    rbac_context,
):
    account = await rbac_context.create_user()

    first = await rbac_context.create_organization()
    second = await rbac_context.create_organization()

    first_membership_id = await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=first.id,
        role=Role.ADMIN,
    )

    await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=second.id,
        role=Role.ADMIN,
    )

    async with rbac_context.factory.begin() as session:
        await session.execute(
            update(OrganizationMembership)
            .where(OrganizationMembership.id == first_membership_id)
            .values(role=Role.VIEWER.value)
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

    assert_forbidden(first_response)

    assert second_response.status_code == 200
    assert second_response.json()["role"] == "admin"


async def test_inactive_admin_cannot_access_organization(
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

    headers = rbac_context.headers(account)
    url = f"/api/v1/organizations/{organization.id}"

    before = await rbac_client.get(
        url,
        headers=headers,
    )

    assert before.status_code == 200

    async with rbac_context.factory.begin() as session:
        await session.execute(
            update(User).where(User.id == account.user.id).values(is_active=False)
        )

    after = await rbac_client.get(
        url,
        headers=headers,
    )

    assert after.status_code == 401

    assert after.json() == {
        "detail": {
            "code": "INVALID_ACCESS_TOKEN",
            "message": "Invalid or missing access token",
        }
    }

    assert after.headers["www-authenticate"] == "Bearer"
