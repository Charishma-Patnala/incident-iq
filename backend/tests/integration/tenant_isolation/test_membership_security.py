"""Adversarial security tests for tenant-scoped membership access."""

from uuid import uuid4

import pytest
from app.models.membership import OrganizationMembership
from app.repositories.membership import MembershipRepository
from app.security.exceptions import TenantIsolationError
from app.security.roles import Role
from sqlalchemy import select

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


CONTEXT_NAMES = (
    "context_a",
    "context_b",
    "context_c_a",
    "context_c_b",
    "context_e_a",
    "context_e_b",
)


MEMBERSHIP_NAMES = (
    "membership_a_a",
    "membership_b_b",
    "membership_c_a",
    "membership_c_b",
    "membership_e_a",
    "membership_e_b",
)


USER_NAMES = (
    "user_a",
    "user_b",
    "user_c",
    "user_d",
    "user_e",
    "user_f",
)


CONTEXT_ORGANIZATIONS = {
    "context_a": "a",
    "context_b": "b",
    "context_c_a": "a",
    "context_c_b": "b",
    "context_e_a": "a",
    "context_e_b": "b",
}


ORGANIZATION_MEMBERSHIPS = {
    "a": (
        "membership_a_a",
        "membership_c_a",
        "membership_e_a",
    ),
    "b": (
        "membership_b_b",
        "membership_c_b",
        "membership_e_b",
    ),
}


EXPECTED_USER_MEMBERSHIPS = {
    "a": {
        "user_a": "membership_a_a",
        "user_c": "membership_c_a",
        "user_e": "membership_e_a",
    },
    "b": {
        "user_b": "membership_b_b",
        "user_c": "membership_c_b",
        "user_e": "membership_e_b",
    },
}


def make_repository(db_session, tenant_data, context_name):
    """Construct a repository using an existing tenant context."""

    context = getattr(tenant_data, context_name)

    return MembershipRepository(
        session=db_session,
        context=context,
    )


def expected_memberships(tenant_data, context_name):
    """Resolve the independently defined expected tenant records."""

    organization_label = CONTEXT_ORGANIZATIONS[context_name]

    return [
        getattr(tenant_data, membership_name)
        for membership_name in ORGANIZATION_MEMBERSHIPS[organization_label]
    ]


def assert_membership_matches(actual, expected):
    """Verify the complete security-relevant membership identity."""

    assert actual is not None
    assert actual.id == expected.id
    assert actual.user_id == expected.user_id
    assert actual.organization_id == expected.organization_id
    assert actual.role == expected.role
    assert actual.created_at == expected.created_at


def assert_exact_memberships(actual, expected, organization_id):
    """Reject foreign records, missing records and duplicate records."""

    actual_ids = {membership.id for membership in actual}
    expected_ids = {membership.id for membership in expected}

    assert len(actual) == len(expected)
    assert actual_ids == expected_ids

    expected_by_id = {membership.id: membership for membership in expected}

    for membership in actual:
        assert membership.organization_id == organization_id

        assert_membership_matches(
            membership,
            expected_by_id[membership.id],
        )


class TestMembershipIdentifierAccessMatrix:
    """Verify every context against every known membership UUID."""

    @pytest.mark.parametrize(
        "context_name",
        CONTEXT_NAMES,
    )
    @pytest.mark.parametrize(
        "membership_name",
        MEMBERSHIP_NAMES,
    )
    async def test_membership_id_is_tenant_scoped(
        self,
        db_session,
        tenant_data,
        context_name,
        membership_name,
    ):
        repository = make_repository(
            db_session,
            tenant_data,
            context_name,
        )

        context = getattr(tenant_data, context_name)

        membership = getattr(
            tenant_data,
            membership_name,
        )

        organization_label = CONTEXT_ORGANIZATIONS[context_name]

        allowed_memberships = ORGANIZATION_MEMBERSHIPS[organization_label]

        result = await repository.get_by_id(membership.id)

        if membership_name in allowed_memberships:
            assert_membership_matches(
                result,
                membership,
            )

            assert result.organization_id == context.organization_id
        else:
            assert result is None


class TestUserIdentifierAccessMatrix:
    """Verify every context against every known global user."""

    @pytest.mark.parametrize(
        "context_name",
        CONTEXT_NAMES,
    )
    @pytest.mark.parametrize(
        "user_name",
        USER_NAMES,
    )
    async def test_user_lookup_is_tenant_scoped(
        self,
        db_session,
        tenant_data,
        context_name,
        user_name,
    ):
        repository = make_repository(
            db_session,
            tenant_data,
            context_name,
        )

        context = getattr(tenant_data, context_name)

        user = getattr(tenant_data, user_name)

        organization_label = CONTEXT_ORGANIZATIONS[context_name]

        expected_name = EXPECTED_USER_MEMBERSHIPS[organization_label].get(user_name)

        result = await repository.get_by_user_id(user.id)

        if expected_name is None:
            assert result is None
        else:
            expected = getattr(
                tenant_data,
                expected_name,
            )

            assert_membership_matches(
                result,
                expected,
            )

            assert result.user_id == user.id

            assert result.organization_id == context.organization_id


class TestUnknownIdentifierIsolation:
    """Unknown and foreign identifiers must not return records."""

    @pytest.mark.parametrize(
        "context_name",
        CONTEXT_NAMES,
    )
    @pytest.mark.parametrize(
        "lookup_type",
        ("membership", "user"),
    )
    async def test_unknown_and_foreign_lookups_return_none(
        self,
        db_session,
        tenant_data,
        context_name,
        lookup_type,
    ):
        repository = make_repository(
            db_session,
            tenant_data,
            context_name,
        )

        organization_label = CONTEXT_ORGANIZATIONS[context_name]

        if organization_label == "a":
            foreign_membership = tenant_data.membership_b_b
            foreign_user = tenant_data.user_b
        else:
            foreign_membership = tenant_data.membership_a_a
            foreign_user = tenant_data.user_a

        unknown_id = uuid4()

        if lookup_type == "membership":
            foreign_result = await repository.get_by_id(foreign_membership.id)

            unknown_result = await repository.get_by_id(unknown_id)
        else:
            foreign_result = await repository.get_by_user_id(foreign_user.id)

            unknown_result = await repository.get_by_user_id(unknown_id)

        assert foreign_result is None
        assert unknown_result is None


class TestMembershipEnumerationIsolation:
    """Membership enumeration must return exactly one tenant's records."""

    @pytest.mark.parametrize(
        "context_name",
        CONTEXT_NAMES,
    )
    async def test_enumeration_contains_only_local_memberships(
        self,
        db_session,
        tenant_data,
        context_name,
    ):
        repository = make_repository(
            db_session,
            tenant_data,
            context_name,
        )

        context = getattr(tenant_data, context_name)

        expected = expected_memberships(
            tenant_data,
            context_name,
        )

        result = await repository.list_memberships()

        assert_exact_memberships(
            result,
            expected,
            context.organization_id,
        )

        foreign_ids = {
            membership.id
            for membership in tenant_data.memberships
            if (membership.organization_id != context.organization_id)
        }

        returned_ids = {membership.id for membership in result}

        assert returned_ids.isdisjoint(foreign_ids)

        assert len(result) == 3


class TestSharedUserRoleIsolation:
    """Shared users must retain independent tenant-specific roles."""

    @pytest.mark.parametrize(
        (
            "context_name",
            "user_name",
            "membership_name",
            "expected_role",
        ),
        [
            (
                "context_a",
                "user_c",
                "membership_c_a",
                Role.ENGINEER,
            ),
            (
                "context_b",
                "user_c",
                "membership_c_b",
                Role.VIEWER,
            ),
            (
                "context_a",
                "user_e",
                "membership_e_a",
                Role.VIEWER,
            ),
            (
                "context_b",
                "user_e",
                "membership_e_b",
                Role.MANAGER,
            ),
        ],
    )
    async def test_shared_user_role_is_organization_specific(
        self,
        db_session,
        tenant_data,
        context_name,
        user_name,
        membership_name,
        expected_role,
    ):
        repository = make_repository(
            db_session,
            tenant_data,
            context_name,
        )

        user = getattr(tenant_data, user_name)

        expected = getattr(
            tenant_data,
            membership_name,
        )

        result = await repository.get_by_user_id(user.id)

        assert_membership_matches(
            result,
            expected,
        )

        assert Role(result.role) is expected_role

        other_memberships = [
            membership
            for membership in tenant_data.memberships
            if (membership.user_id == user.id and membership.id != expected.id)
        ]

        assert len(other_memberships) == 1

        foreign_membership = other_memberships[0]

        assert result.organization_id != foreign_membership.organization_id

        assert Role(result.role) is not Role(foreign_membership.role)

        assert await repository.get_by_id(foreign_membership.id) is None


class TestSequentialRepositoryIsolation:
    """Alternating repositories must preserve independent tenant scopes."""

    @pytest.mark.parametrize(
        "first_context,second_context,user_name",
        [
            ("context_a", "context_b", "user_c"),
            ("context_b", "context_a", "user_c"),
            ("context_c_a", "context_c_b", "user_e"),
            ("context_e_b", "context_e_a", "user_e"),
        ],
    )
    async def test_alternating_repositories_preserve_scope(
        self,
        db_session,
        tenant_data,
        first_context,
        second_context,
        user_name,
    ):
        first_repository = make_repository(
            db_session,
            tenant_data,
            first_context,
        )

        second_repository = make_repository(
            db_session,
            tenant_data,
            second_context,
        )

        user = getattr(tenant_data, user_name)

        first_result = await first_repository.get_by_user_id(user.id)

        second_result = await second_repository.get_by_user_id(user.id)

        assert first_result is not None
        assert second_result is not None

        assert first_result.id != second_result.id

        assert first_result.organization_id != second_result.organization_id

        assert await first_repository.get_by_id(second_result.id) is None

        assert await second_repository.get_by_id(first_result.id) is None

        first_again = await first_repository.get_by_user_id(user.id)

        second_again = await second_repository.get_by_user_id(user.id)

        assert_membership_matches(
            first_again,
            first_result,
        )

        assert_membership_matches(
            second_again,
            second_result,
        )

        first_list = await first_repository.list_memberships()

        second_list = await second_repository.list_memberships()

        assert_exact_memberships(
            first_list,
            expected_memberships(
                tenant_data,
                first_context,
            ),
            first_repository.organization_id,
        )

        assert_exact_memberships(
            second_list,
            expected_memberships(
                tenant_data,
                second_context,
            ),
            second_repository.organization_id,
        )


class TestMembershipIdentityMapSecurity:
    """Previously loaded foreign objects must not bypass tenant filters."""

    @pytest.mark.parametrize(
        "context_name,foreign_membership_name",
        [
            ("context_a", "membership_b_b"),
            ("context_b", "membership_a_a"),
            ("context_c_a", "membership_c_b"),
            ("context_e_b", "membership_e_a"),
        ],
    )
    async def test_cached_foreign_membership_remains_inaccessible(
        self,
        db_session,
        tenant_data,
        context_name,
        foreign_membership_name,
    ):
        repository = make_repository(
            db_session,
            tenant_data,
            context_name,
        )

        foreign_membership = getattr(
            tenant_data,
            foreign_membership_name,
        )

        statement = select(OrganizationMembership).where(
            OrganizationMembership.id == foreign_membership.id
        )

        query_result = await db_session.execute(statement)

        cached_membership = query_result.scalar_one()

        assert cached_membership is foreign_membership

        assert cached_membership in db_session.identity_map.values()

        assert cached_membership.organization_id != repository.organization_id

        result = await repository.get_by_id(cached_membership.id)

        assert result is None

        user_result = await repository.get_by_user_id(cached_membership.user_id)

        if user_result is not None:
            assert user_result.organization_id == repository.organization_id

            assert user_result.id != cached_membership.id

        memberships = await repository.list_memberships()

        assert_exact_memberships(
            memberships,
            expected_memberships(
                tenant_data,
                context_name,
            ),
            repository.organization_id,
        )


class TestMembershipLifecycleIsolation:
    """Changes in one tenant must not expose records in another tenant."""

    @pytest.mark.parametrize(
        "context_name,foreign_membership_name",
        [
            ("context_a", "membership_c_b"),
            ("context_b", "membership_e_a"),
        ],
    )
    async def test_foreign_membership_deletion_preserves_local_scope(
        self,
        db_session,
        tenant_data,
        context_name,
        foreign_membership_name,
    ):
        repository = make_repository(
            db_session,
            tenant_data,
            context_name,
        )

        foreign_membership = getattr(
            tenant_data,
            foreign_membership_name,
        )

        foreign_id = foreign_membership.id

        expected = expected_memberships(
            tenant_data,
            context_name,
        )

        before = await repository.list_memberships()

        assert_exact_memberships(
            before,
            expected,
            repository.organization_id,
        )

        await db_session.delete(foreign_membership)

        await db_session.flush()

        after = await repository.list_memberships()

        assert_exact_memberships(
            after,
            expected,
            repository.organization_id,
        )

        assert await repository.get_by_id(foreign_id) is None

        statement = select(OrganizationMembership.id).where(
            OrganizationMembership.id == foreign_id
        )

        result = await db_session.execute(statement)

        assert result.scalar_one_or_none() is None

    @pytest.mark.parametrize(
        "local_context,foreign_context",
        [
            ("context_a", "context_b"),
            ("context_b", "context_a"),
        ],
    )
    async def test_foreign_membership_insertion_preserves_local_scope(
        self,
        db_session,
        tenant_data,
        local_context,
        foreign_context,
    ):
        local_repository = make_repository(
            db_session,
            tenant_data,
            local_context,
        )

        foreign_repository = make_repository(
            db_session,
            tenant_data,
            foreign_context,
        )

        expected = expected_memberships(
            tenant_data,
            local_context,
        )

        new_membership = OrganizationMembership(
            id=uuid4(),
            user_id=tenant_data.user_d.id,
            organization_id=(foreign_repository.organization_id),
            role=Role.VIEWER.value,
        )

        db_session.add(new_membership)

        await db_session.flush()

        assert await local_repository.get_by_id(new_membership.id) is None

        assert await local_repository.get_by_user_id(tenant_data.user_d.id) is None

        foreign_result = await foreign_repository.get_by_id(new_membership.id)

        assert_membership_matches(
            foreign_result,
            new_membership,
        )

        local_memberships = await local_repository.list_memberships()

        assert_exact_memberships(
            local_memberships,
            expected,
            local_repository.organization_id,
        )

        foreign_memberships = await foreign_repository.list_memberships()

        assert len(foreign_memberships) == 4

        assert all(
            membership.organization_id == foreign_repository.organization_id
            for membership in foreign_memberships
        )

        assert new_membership.id in {
            membership.id for membership in foreign_memberships
        }


class TestMembershipOwnershipDefenseInDepth:
    """Reject foreign query results even if a SQL predicate is weakened."""

    @pytest.mark.parametrize(
        "operation",
        (
            "get_by_id",
            "get_by_user_id",
            "list_memberships",
        ),
    )
    async def test_missing_tenant_predicate_fails_closed(
        self,
        db_session,
        tenant_data,
        monkeypatch,
        operation,
    ):
        from sqlalchemy import true

        repository = make_repository(
            db_session,
            tenant_data,
            "context_a",
        )

        def unsafe_tenant_predicate(
            ownership_column,
        ):
            return true()

        monkeypatch.setattr(
            repository,
            "_tenant_predicate",
            unsafe_tenant_predicate,
        )

        with pytest.raises(TenantIsolationError):
            if operation == "get_by_id":
                await repository.get_by_id(tenant_data.membership_b_b.id)
            elif operation == "get_by_user_id":
                await repository.get_by_user_id(tenant_data.user_b.id)
            else:
                await repository.list_memberships()

        assert db_session.in_transaction()

        safe_repository = make_repository(
            db_session,
            tenant_data,
            "context_a",
        )

        result = await safe_repository.list_memberships()

        assert_exact_memberships(
            result,
            expected_memberships(
                tenant_data,
                "context_a",
            ),
            safe_repository.organization_id,
        )


class TestInvalidMembershipTenantContext:
    """Membership repositories must reject missing or invalid contexts."""

    @pytest.mark.parametrize(
        "context_type",
        (
            "none",
            "dictionary",
            "uuid",
        ),
    )
    def test_invalid_context_cannot_create_repository(
        self,
        db_session,
        tenant_data,
        context_type,
    ):
        invalid_contexts = {
            "none": None,
            "dictionary": {
                "organization_id": (tenant_data.organization_a.id),
                "role": "admin",
            },
            "uuid": tenant_data.organization_a.id,
        }

        with pytest.raises(TenantIsolationError):
            MembershipRepository(
                session=db_session,
                context=invalid_contexts[context_type],
            )
