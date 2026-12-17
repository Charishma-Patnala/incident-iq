"""Concurrency tests for organization-scoped authorization."""

import asyncio
from uuid import uuid4

import pytest
from app.models.membership import OrganizationMembership
from app.models.user import User
from app.repositories.user import UserRepository
from app.security.roles import Role
from sqlalchemy import delete, update

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

TIMEOUT = 20

ORGANIZATION_URL = "/api/v1/organizations"
POLICY_URL = "/policies"

FORBIDDEN = {
    "detail": {
        "code": "INSUFFICIENT_PERMISSIONS",
        "message": ("You do not have permission to perform this action"),
    },
}

UNAUTHORIZED = {
    "detail": {
        "code": "INVALID_ACCESS_TOKEN",
        "message": "Invalid or missing access token",
    },
}

INTERNAL_ERROR = {
    "detail": {
        "code": "INTERNAL_SERVER_ERROR",
        "message": "An unexpected error occurred",
    },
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


async def run_concurrently(*operations):
    """Run operations concurrently with bounded execution."""

    tasks = [asyncio.create_task(operation) for operation in operations]

    try:
        return await asyncio.wait_for(
            asyncio.gather(*tasks),
            timeout=TIMEOUT,
        )

    finally:
        for task in tasks:
            if not task.done():
                task.cancel()

        await asyncio.gather(
            *tasks,
            return_exceptions=True,
        )


def assert_forbidden(response):
    assert response.status_code == 403
    assert response.json() == FORBIDDEN
    assert response.headers["Cache-Control"] == "no-store"
    assert "WWW-Authenticate" not in response.headers


def assert_unauthorized(response):
    assert response.status_code == 401
    assert response.json() == UNAUTHORIZED
    assert response.headers["WWW-Authenticate"] == "Bearer"
    assert response.headers["Cache-Control"] == "no-store"


def assert_context(
    response,
    *,
    user_id,
    organization_id,
    membership_id,
    role,
):
    assert response.status_code == 200

    assert response.json() == {
        "user_id": str(user_id),
        "organization_id": str(organization_id),
        "membership_id": str(membership_id),
        "role": role.value,
        "permissions": sorted(EXPECTED_PERMISSIONS[role]),
    }


async def create_member(
    context,
    organization,
    role,
):
    account = await context.create_user()

    membership_id = await context.add_membership(
        user_id=account.user.id,
        organization_id=organization.id,
        role=role,
    )

    return account, membership_id


async def test_concurrent_authorized_organization_reads(
    rbac_context,
    rbac_client,
):
    organization = await rbac_context.create_organization()

    account, _ = await create_member(
        rbac_context,
        organization,
        Role.VIEWER,
    )

    headers = rbac_context.headers(account)

    responses = await run_concurrently(
        *(
            rbac_client.get(
                f"{ORGANIZATION_URL}/{organization.id}",
                headers=headers,
            )
            for _ in range(8)
        )
    )

    for response in responses:
        assert response.status_code == 200
        assert response.json()["id"] == str(organization.id)
        assert response.json()["name"] == organization.name
        assert response.headers["Cache-Control"] == "no-store"


async def test_same_user_concurrent_multiple_organizations(
    rbac_context,
    rbac_client,
):
    account = await rbac_context.create_user()

    organizations = [
        await rbac_context.create_organization(
            name=f"Concurrent Organization {index}",
        )
        for index in range(4)
    ]

    for organization, role in zip(
        organizations,
        Role,
        strict=True,
    ):
        await rbac_context.add_membership(
            user_id=account.user.id,
            organization_id=organization.id,
            role=role,
        )

    responses = await run_concurrently(
        *(
            rbac_client.get(
                f"{ORGANIZATION_URL}/{organization.id}",
                headers=rbac_context.headers(account),
            )
            for organization in organizations
        )
    )

    for response, organization in zip(
        responses,
        organizations,
        strict=True,
    ):
        assert response.status_code == 200
        assert response.json()["id"] == str(organization.id)
        assert response.json()["name"] == organization.name


async def test_different_users_concurrent_same_organization(
    rbac_context,
    rbac_policy_client,
):
    organization = await rbac_context.create_organization()

    members = [
        await create_member(
            rbac_context,
            organization,
            role,
        )
        for role in Role
    ]

    responses = await run_concurrently(
        *(
            rbac_policy_client.get(
                f"{POLICY_URL}/{organization.id}/context",
                headers=rbac_context.headers(account),
            )
            for account, _ in members
        )
    )

    for response, member, role in zip(
        responses,
        members,
        Role,
        strict=True,
    ):
        account, membership_id = member

        assert_context(
            response,
            user_id=account.user.id,
            organization_id=organization.id,
            membership_id=membership_id,
            role=role,
        )


async def test_concurrent_admin_and_viewer_same_user(
    rbac_context,
    rbac_policy_client,
):
    account = await rbac_context.create_user()

    admin_org = await rbac_context.create_organization()
    viewer_org = await rbac_context.create_organization()

    admin_membership = await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=admin_org.id,
        role=Role.ADMIN,
    )

    await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=viewer_org.id,
        role=Role.VIEWER,
    )

    headers = rbac_context.headers(account)

    admin_response, viewer_response = await run_concurrently(
        rbac_policy_client.get(
            f"{POLICY_URL}/{admin_org.id}/admin",
            headers=headers,
        ),
        rbac_policy_client.get(
            f"{POLICY_URL}/{viewer_org.id}/admin",
            headers=headers,
        ),
    )

    assert_context(
        admin_response,
        user_id=account.user.id,
        organization_id=admin_org.id,
        membership_id=admin_membership,
        role=Role.ADMIN,
    )

    assert_forbidden(viewer_response)


async def test_concurrent_mixed_authentication_results(
    rbac_context,
    rbac_client,
):
    organization = await rbac_context.create_organization()

    member, _ = await create_member(
        rbac_context,
        organization,
        Role.ENGINEER,
    )

    outsider = await rbac_context.create_user()

    url = f"{ORGANIZATION_URL}/{organization.id}"

    allowed, forbidden, missing, invalid = await run_concurrently(
        rbac_client.get(
            url,
            headers=rbac_context.headers(member),
        ),
        rbac_client.get(
            url,
            headers=rbac_context.headers(outsider),
        ),
        rbac_client.get(url),
        rbac_client.get(
            url,
            headers={"Authorization": "Bearer invalid"},
        ),
    )

    assert allowed.status_code == 200
    assert allowed.json()["id"] == str(organization.id)

    assert_forbidden(forbidden)
    assert_unauthorized(missing)
    assert_unauthorized(invalid)


async def test_concurrent_cross_tenant_access_attempts(
    rbac_context,
    rbac_client,
):
    first_org = await rbac_context.create_organization()
    second_org = await rbac_context.create_organization()

    first_user, _ = await create_member(
        rbac_context,
        first_org,
        Role.ADMIN,
    )

    second_user, _ = await create_member(
        rbac_context,
        second_org,
        Role.ADMIN,
    )

    first_allowed, first_denied, second_allowed, second_denied = await run_concurrently(
        rbac_client.get(
            f"{ORGANIZATION_URL}/{first_org.id}",
            headers=rbac_context.headers(first_user),
        ),
        rbac_client.get(
            f"{ORGANIZATION_URL}/{second_org.id}",
            headers=rbac_context.headers(first_user),
        ),
        rbac_client.get(
            f"{ORGANIZATION_URL}/{second_org.id}",
            headers=rbac_context.headers(second_user),
        ),
        rbac_client.get(
            f"{ORGANIZATION_URL}/{first_org.id}",
            headers=rbac_context.headers(second_user),
        ),
    )

    assert first_allowed.status_code == 200
    assert first_allowed.json()["id"] == str(first_org.id)

    assert second_allowed.status_code == 200
    assert second_allowed.json()["id"] == str(second_org.id)

    assert_forbidden(first_denied)
    assert_forbidden(second_denied)


async def test_concurrent_contexts_preserve_membership_identity(
    rbac_context,
    rbac_policy_client,
):
    account = await rbac_context.create_user()

    first_org = await rbac_context.create_organization()
    second_org = await rbac_context.create_organization()

    first_membership = await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=first_org.id,
        role=Role.MANAGER,
    )

    second_membership = await rbac_context.add_membership(
        user_id=account.user.id,
        organization_id=second_org.id,
        role=Role.ENGINEER,
    )

    headers = rbac_context.headers(account)

    responses = await run_concurrently(
        *(
            rbac_policy_client.get(
                f"{POLICY_URL}/{organization.id}/context",
                headers=headers,
            )
            for organization in [first_org, second_org] * 3
        )
    )

    for index, response in enumerate(responses):
        if index % 2 == 0:
            organization = first_org
            membership_id = first_membership
            role = Role.MANAGER

        else:
            organization = second_org
            membership_id = second_membership
            role = Role.ENGINEER

        assert_context(
            response,
            user_id=account.user.id,
            organization_id=organization.id,
            membership_id=membership_id,
            role=role,
        )


async def test_concurrent_requests_use_independent_sessions(
    rbac_context,
    rbac_client,
    monkeypatch,
):
    organization = await rbac_context.create_organization()

    account, _ = await create_member(
        rbac_context,
        organization,
        Role.ADMIN,
    )

    request_count = 4
    barrier = asyncio.Barrier(request_count)
    sessions = []

    original = UserRepository.get_membership

    async def synchronized_lookup(
        self,
        *,
        user_id,
        organization_id,
    ):
        sessions.append(self._session)

        await asyncio.wait_for(
            barrier.wait(),
            timeout=TIMEOUT,
        )

        return await original(
            self,
            user_id=user_id,
            organization_id=organization_id,
        )

    monkeypatch.setattr(
        UserRepository,
        "get_membership",
        synchronized_lookup,
    )

    responses = await run_concurrently(
        *(
            rbac_client.get(
                f"{ORGANIZATION_URL}/{organization.id}",
                headers=rbac_context.headers(account),
            )
            for _ in range(request_count)
        )
    )

    assert len(sessions) == request_count

    assert len({id(session) for session in sessions}) == request_count

    for response in responses:
        assert response.status_code == 200
        assert response.json()["id"] == str(organization.id)

    for session in sessions:
        assert not session.in_transaction()


@pytest.mark.parametrize(
    ("policy", "allowed_roles"),
    [
        ("admin", {Role.ADMIN}),
        ("engineer", {Role.ENGINEER}),
        ("management", {Role.ADMIN, Role.MANAGER}),
        (
            "create",
            {Role.ADMIN, Role.MANAGER, Role.ENGINEER},
        ),
        ("assign", {Role.ADMIN, Role.MANAGER}),
        ("all", {Role.ADMIN, Role.MANAGER}),
        (
            "any",
            {Role.ADMIN, Role.MANAGER, Role.ENGINEER},
        ),
    ],
)
async def test_concurrent_permission_policy_evaluation(
    rbac_context,
    rbac_policy_client,
    policy,
    allowed_roles,
):
    organization = await rbac_context.create_organization()

    members = [
        await create_member(
            rbac_context,
            organization,
            role,
        )
        for role in Role
    ]

    responses = await run_concurrently(
        *(
            rbac_policy_client.get(
                f"{POLICY_URL}/{organization.id}/{policy}",
                headers=rbac_context.headers(account),
            )
            for account, _ in members
        )
    )

    for response, member, role in zip(
        responses,
        members,
        Role,
        strict=True,
    ):
        account, membership_id = member

        if role in allowed_roles:
            assert_context(
                response,
                user_id=account.user.id,
                organization_id=organization.id,
                membership_id=membership_id,
                role=role,
            )

        else:
            assert_forbidden(response)


@pytest.mark.parametrize(
    ("initial_role", "new_role", "expected_status"),
    [
        (Role.ADMIN, Role.VIEWER, 403),
        (Role.VIEWER, Role.ADMIN, 200),
    ],
    ids=["downgrade", "upgrade"],
)
async def test_concurrent_requests_after_committed_role_change(
    rbac_context,
    rbac_policy_client,
    initial_role,
    new_role,
    expected_status,
):
    organization = await rbac_context.create_organization()

    account, membership_id = await create_member(
        rbac_context,
        organization,
        initial_role,
    )

    url = f"{POLICY_URL}/{organization.id}/admin"
    headers = rbac_context.headers(account)

    before = await rbac_policy_client.get(
        url,
        headers=headers,
    )

    assert before.status_code == (200 if initial_role == Role.ADMIN else 403)

    async with rbac_context.factory.begin() as session:
        await session.execute(
            update(OrganizationMembership)
            .where(OrganizationMembership.id == membership_id)
            .values(role=new_role.value)
        )

    responses = await run_concurrently(
        *(
            rbac_policy_client.get(
                url,
                headers=headers,
            )
            for _ in range(6)
        )
    )

    for response in responses:
        assert response.status_code == expected_status

        if expected_status == 200:
            assert_context(
                response,
                user_id=account.user.id,
                organization_id=organization.id,
                membership_id=membership_id,
                role=new_role,
            )

        else:
            assert_forbidden(response)


async def test_concurrent_requests_after_membership_deletion(
    rbac_context,
    rbac_client,
):
    organization = await rbac_context.create_organization()

    account, membership_id = await create_member(
        rbac_context,
        organization,
        Role.ADMIN,
    )

    url = f"{ORGANIZATION_URL}/{organization.id}"
    headers = rbac_context.headers(account)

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

    responses = await run_concurrently(
        *(rbac_client.get(url, headers=headers) for _ in range(6))
    )

    for response in responses:
        assert_forbidden(response)


async def test_concurrent_requests_after_account_deactivation(
    rbac_context,
    rbac_client,
):
    organization = await rbac_context.create_organization()

    account, _ = await create_member(
        rbac_context,
        organization,
        Role.ADMIN,
    )

    url = f"{ORGANIZATION_URL}/{organization.id}"
    headers = rbac_context.headers(account)

    before = await rbac_client.get(
        url,
        headers=headers,
    )

    assert before.status_code == 200

    async with rbac_context.factory.begin() as session:
        await session.execute(
            update(User).where(User.id == account.user.id).values(is_active=False)
        )

    responses = await run_concurrently(
        *(rbac_client.get(url, headers=headers) for _ in range(6))
    )

    for response in responses:
        assert_unauthorized(response)


async def test_inflight_membership_snapshot_after_downgrade(
    rbac_context,
    rbac_policy_client,
    monkeypatch,
):
    organization = await rbac_context.create_organization()

    account, membership_id = await create_member(
        rbac_context,
        organization,
        Role.ADMIN,
    )

    membership_loaded = asyncio.Event()
    release_request = asyncio.Event()

    original = UserRepository.get_membership
    lookup_count = 0

    async def paused_lookup(
        self,
        *,
        user_id,
        organization_id,
    ):
        nonlocal lookup_count

        membership = await original(
            self,
            user_id=user_id,
            organization_id=organization_id,
        )

        lookup_count += 1

        if lookup_count == 1:
            membership_loaded.set()

            await asyncio.wait_for(
                release_request.wait(),
                timeout=TIMEOUT,
            )

        return membership

    monkeypatch.setattr(
        UserRepository,
        "get_membership",
        paused_lookup,
    )

    url = f"{POLICY_URL}/{organization.id}/admin"
    headers = rbac_context.headers(account)

    inflight = asyncio.create_task(
        rbac_policy_client.get(
            url,
            headers=headers,
        )
    )

    try:
        await asyncio.wait_for(
            membership_loaded.wait(),
            timeout=TIMEOUT,
        )

        async with rbac_context.factory.begin() as session:
            await session.execute(
                update(OrganizationMembership)
                .where(OrganizationMembership.id == membership_id)
                .values(role=Role.VIEWER.value)
            )

        fresh_response = await asyncio.wait_for(
            rbac_policy_client.get(
                url,
                headers=headers,
            ),
            timeout=TIMEOUT,
        )

        assert_forbidden(fresh_response)

        release_request.set()

        old_response = await asyncio.wait_for(
            inflight,
            timeout=TIMEOUT,
        )

        assert_context(
            old_response,
            user_id=account.user.id,
            organization_id=organization.id,
            membership_id=membership_id,
            role=Role.ADMIN,
        )

    finally:
        release_request.set()

        if not inflight.done():
            inflight.cancel()

        await asyncio.gather(
            inflight,
            return_exceptions=True,
        )


async def test_concurrent_repository_failure_isolation(
    rbac_context,
    rbac_client,
    monkeypatch,
):
    organization = await rbac_context.create_organization()

    healthy_user, _ = await create_member(
        rbac_context,
        organization,
        Role.ADMIN,
    )

    failing_user, _ = await create_member(
        rbac_context,
        organization,
        Role.ADMIN,
    )

    barrier = asyncio.Barrier(2)
    original = UserRepository.get_membership

    async def selectively_failing_lookup(
        self,
        *,
        user_id,
        organization_id,
    ):
        await asyncio.wait_for(
            barrier.wait(),
            timeout=TIMEOUT,
        )

        if user_id == failing_user.user.id:
            raise RuntimeError("synthetic-private-repository-failure")

        return await original(
            self,
            user_id=user_id,
            organization_id=organization_id,
        )

    url = f"{ORGANIZATION_URL}/{organization.id}"

    with monkeypatch.context() as patch:
        patch.setattr(
            UserRepository,
            "get_membership",
            selectively_failing_lookup,
        )

        healthy, failed = await run_concurrently(
            rbac_client.get(
                url,
                headers=rbac_context.headers(healthy_user),
            ),
            rbac_client.get(
                url,
                headers=rbac_context.headers(failing_user),
            ),
        )

    assert healthy.status_code == 200
    assert healthy.json()["id"] == str(organization.id)

    assert failed.status_code == 500
    assert failed.json() == INTERNAL_ERROR
    assert failed.headers["Cache-Control"] == "no-store"

    assert "synthetic-private-repository-failure" not in failed.text

    recovered = await rbac_client.get(
        url,
        headers=rbac_context.headers(failing_user),
    )

    assert recovered.status_code == 200


async def test_concurrent_missing_and_existing_organizations(
    rbac_context,
    rbac_client,
):
    organization = await rbac_context.create_organization()

    member, _ = await create_member(
        rbac_context,
        organization,
        Role.VIEWER,
    )

    outsider = await rbac_context.create_user()

    existing_url = f"{ORGANIZATION_URL}/{organization.id}"

    missing_url = f"{ORGANIZATION_URL}/{uuid4()}"

    allowed, existing_denied, missing_denied = await run_concurrently(
        rbac_client.get(
            existing_url,
            headers=rbac_context.headers(member),
        ),
        rbac_client.get(
            existing_url,
            headers=rbac_context.headers(outsider),
        ),
        rbac_client.get(
            missing_url,
            headers=rbac_context.headers(outsider),
        ),
    )

    assert allowed.status_code == 200

    assert_forbidden(existing_denied)
    assert_forbidden(missing_denied)

    assert existing_denied.json() == missing_denied.json()
