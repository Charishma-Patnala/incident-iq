from dataclasses import FrozenInstanceError, dataclass
from uuid import uuid4

import pytest
from app.models.membership import OrganizationMembership
from app.models.organization import Organization
from app.models.user import User
from app.repositories.membership import MembershipRepository
from app.repositories.organization import OrganizationRepository
from app.security.authorization import AuthorizationContext
from app.security.exceptions import TenantIsolationError
from app.security.roles import Role
from sqlalchemy import inspect, update
from sqlalchemy.ext.asyncio import AsyncSession

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


@dataclass(frozen=True, slots=True)
class IdentityMapData:
    organization_a: Organization
    organization_b: Organization
    user_a: User
    user_b: User
    user_c: User
    membership_a: OrganizationMembership
    membership_b: OrganizationMembership
    membership_c_a: OrganizationMembership
    membership_c_b: OrganizationMembership
    context_a: AuthorizationContext
    context_b: AuthorizationContext
    context_c_a: AuthorizationContext
    context_c_b: AuthorizationContext


def build_context(
    membership: OrganizationMembership,
) -> AuthorizationContext:
    return AuthorizationContext(
        user_id=membership.user_id,
        organization_id=membership.organization_id,
        membership_id=membership.id,
        role=Role(membership.role),
    )


@pytest.fixture
async def identity_data(
    db_session: AsyncSession,
) -> IdentityMapData:
    organization_a = Organization(
        id=uuid4(),
        name="Identity Map Organization A",
        slug=f"identity-map-{uuid4().hex}",
    )

    organization_b = Organization(
        id=uuid4(),
        name="Identity Map Organization B",
        slug=f"identity-map-{uuid4().hex}",
    )

    users = [
        User(
            id=uuid4(),
            email=f"identity-map-{uuid4().hex}@example.com",
            full_name=f"Identity Map User {label}",
            password_hash="synthetic-test-hash",
        )
        for label in ("A", "B", "C")
    ]

    user_a, user_b, user_c = users

    db_session.add_all([organization_a, organization_b, *users])

    await db_session.flush()

    membership_a = OrganizationMembership(
        id=uuid4(),
        user_id=user_a.id,
        organization_id=organization_a.id,
        role=Role.ADMIN.value,
    )

    membership_b = OrganizationMembership(
        id=uuid4(),
        user_id=user_b.id,
        organization_id=organization_b.id,
        role=Role.ADMIN.value,
    )

    membership_c_a = OrganizationMembership(
        id=uuid4(),
        user_id=user_c.id,
        organization_id=organization_a.id,
        role=Role.ENGINEER.value,
    )

    membership_c_b = OrganizationMembership(
        id=uuid4(),
        user_id=user_c.id,
        organization_id=organization_b.id,
        role=Role.VIEWER.value,
    )

    db_session.add_all(
        [
            membership_a,
            membership_b,
            membership_c_a,
            membership_c_b,
        ]
    )

    await db_session.flush()

    return IdentityMapData(
        organization_a=organization_a,
        organization_b=organization_b,
        user_a=user_a,
        user_b=user_b,
        user_c=user_c,
        membership_a=membership_a,
        membership_b=membership_b,
        membership_c_a=membership_c_a,
        membership_c_b=membership_c_b,
        context_a=build_context(membership_a),
        context_b=build_context(membership_b),
        context_c_a=build_context(membership_c_a),
        context_c_b=build_context(membership_c_b),
    )


TENANT_PAIRS = [
    ("context_a", "context_b"),
    ("context_b", "context_a"),
    ("context_c_a", "context_c_b"),
    ("context_c_b", "context_c_a"),
]


class TestIdentityMapBehavior:
    @pytest.mark.parametrize(
        "attribute",
        ["organization_a", "organization_b"],
    )
    async def test_organization_identity_is_reused(
        self,
        db_session,
        identity_data,
        attribute,
    ):
        original = getattr(identity_data, attribute)

        first = await db_session.get(
            Organization,
            original.id,
        )

        second = await db_session.get(
            Organization,
            original.id,
        )

        assert first is original
        assert second is first
        assert inspect(first).persistent

    @pytest.mark.parametrize(
        "attribute",
        [
            "membership_a",
            "membership_b",
            "membership_c_a",
            "membership_c_b",
        ],
    )
    async def test_membership_identity_is_reused(
        self,
        db_session,
        identity_data,
        attribute,
    ):
        original = getattr(identity_data, attribute)

        first = await db_session.get(
            OrganizationMembership,
            original.id,
        )

        second = await db_session.get(
            OrganizationMembership,
            original.id,
        )

        assert first is original
        assert second is first
        assert inspect(first).persistent

    @pytest.mark.parametrize(
        "attribute",
        ["organization_a", "organization_b"],
    )
    async def test_organization_is_in_identity_map(
        self,
        db_session,
        identity_data,
        attribute,
    ):
        organization = getattr(identity_data, attribute)

        identity_key = inspect(organization).key

        assert identity_key is not None
        assert identity_key in db_session.identity_map

        assert db_session.identity_map[identity_key] is organization


class TestPreloadedForeignOrganizations:
    @pytest.mark.parametrize(
        ("current_name", "foreign_name"),
        TENANT_PAIRS,
    )
    async def test_foreign_organization_does_not_change_scope(
        self,
        db_session,
        identity_data,
        current_name,
        foreign_name,
    ):
        current = getattr(identity_data, current_name)
        foreign = getattr(identity_data, foreign_name)

        foreign_object = await db_session.get(
            Organization,
            foreign.organization_id,
        )

        assert foreign_object is not None
        assert inspect(foreign_object).persistent

        repository = OrganizationRepository(
            session=db_session,
            context=current,
        )

        result = await repository.get_current()

        assert result is not None
        assert result.id == current.organization_id
        assert result.id != foreign.organization_id
        assert result is not foreign_object

    async def test_two_organization_repositories_share_session(
        self,
        db_session,
        identity_data,
    ):
        repository_a = OrganizationRepository(
            session=db_session,
            context=identity_data.context_a,
        )

        repository_b = OrganizationRepository(
            session=db_session,
            context=identity_data.context_b,
        )

        result_a = await repository_a.get_current()
        result_b = await repository_b.get_current()

        assert result_a is identity_data.organization_a
        assert result_b is identity_data.organization_b
        assert result_a is not result_b

        assert await repository_a.get_current() is result_a
        assert await repository_b.get_current() is result_b


class TestPreloadedForeignMemberships:
    @pytest.mark.parametrize(
        ("current_name", "foreign_name"),
        TENANT_PAIRS,
    )
    async def test_foreign_membership_id_returns_none(
        self,
        db_session,
        identity_data,
        current_name,
        foreign_name,
    ):
        current = getattr(identity_data, current_name)
        foreign = getattr(identity_data, foreign_name)

        foreign_object = await db_session.get(
            OrganizationMembership,
            foreign.membership_id,
        )

        assert foreign_object is not None
        assert inspect(foreign_object).persistent

        identity_key = inspect(foreign_object).key

        assert identity_key in db_session.identity_map

        repository = MembershipRepository(
            session=db_session,
            context=current,
        )

        result = await repository.get_by_id(foreign.membership_id)

        assert result is None

        assert db_session.identity_map[identity_key] is foreign_object

    @pytest.mark.parametrize(
        ("current_name", "foreign_name"),
        [
            ("context_a", "context_b"),
            ("context_b", "context_a"),
        ],
    )
    async def test_foreign_only_user_returns_none(
        self,
        db_session,
        identity_data,
        current_name,
        foreign_name,
    ):
        current = getattr(identity_data, current_name)
        foreign = getattr(identity_data, foreign_name)

        foreign_object = await db_session.get(
            OrganizationMembership,
            foreign.membership_id,
        )

        assert foreign_object is not None

        repository = MembershipRepository(
            session=db_session,
            context=current,
        )

        result = await repository.get_by_user_id(foreign.user_id)

        assert result is None

    @pytest.mark.parametrize(
        "context_name",
        [
            "context_a",
            "context_b",
            "context_c_a",
            "context_c_b",
        ],
    )
    async def test_listing_ignores_foreign_identity_map_objects(
        self,
        db_session,
        identity_data,
        context_name,
    ):
        context = getattr(identity_data, context_name)

        all_memberships = [
            identity_data.membership_a,
            identity_data.membership_b,
            identity_data.membership_c_a,
            identity_data.membership_c_b,
        ]

        for membership in all_memberships:
            assert inspect(membership).persistent
            assert inspect(membership).key in db_session.identity_map

        repository = MembershipRepository(
            session=db_session,
            context=context,
        )

        results = await repository.list_memberships()

        expected_ids = {
            membership.id
            for membership in all_memberships
            if membership.organization_id == context.organization_id
        }

        assert len(results) == 2
        assert {item.id for item in results} == expected_ids

        assert all(item.organization_id == context.organization_id for item in results)


class TestSharedUserIdentityIsolation:
    async def test_shared_user_has_separate_orm_memberships(
        self,
        db_session,
        identity_data,
    ):
        repository_a = MembershipRepository(
            session=db_session,
            context=identity_data.context_a,
        )

        repository_b = MembershipRepository(
            session=db_session,
            context=identity_data.context_b,
        )

        membership_a = await repository_a.get_by_user_id(identity_data.user_c.id)

        membership_b = await repository_b.get_by_user_id(identity_data.user_c.id)

        assert membership_a is not None
        assert membership_b is not None

        assert membership_a.user_id == membership_b.user_id
        assert membership_a.id != membership_b.id
        assert membership_a is not membership_b

        assert membership_a.organization_id != membership_b.organization_id

        assert membership_a.role == Role.ENGINEER.value
        assert membership_b.role == Role.VIEWER.value

    @pytest.mark.parametrize(
        ("current_name", "foreign_name"),
        [
            ("context_c_a", "context_c_b"),
            ("context_c_b", "context_c_a"),
        ],
    )
    async def test_shared_user_cannot_retrieve_foreign_membership(
        self,
        db_session,
        identity_data,
        current_name,
        foreign_name,
    ):
        current = getattr(identity_data, current_name)
        foreign = getattr(identity_data, foreign_name)

        assert current.user_id == foreign.user_id

        repository = MembershipRepository(
            session=db_session,
            context=current,
        )

        own = await repository.get_by_user_id(current.user_id)

        foreign_result = await repository.get_by_id(foreign.membership_id)

        assert own is not None
        assert own.id == current.membership_id
        assert foreign_result is None

    @pytest.mark.parametrize("iterations", [1, 5, 10])
    async def test_repeated_tenant_switching_preserves_roles(
        self,
        db_session,
        identity_data,
        iterations,
    ):
        repository_a = MembershipRepository(
            session=db_session,
            context=identity_data.context_c_a,
        )

        repository_b = MembershipRepository(
            session=db_session,
            context=identity_data.context_c_b,
        )

        for _ in range(iterations):
            result_a = await repository_a.get_by_user_id(identity_data.user_c.id)

            result_b = await repository_b.get_by_user_id(identity_data.user_c.id)

            assert result_a is not None
            assert result_b is not None

            assert result_a is identity_data.membership_c_a
            assert result_b is identity_data.membership_c_b

            assert result_a.role == Role.ENGINEER.value
            assert result_b.role == Role.VIEWER.value


class TestPopulateExistingBehavior:
    @pytest.mark.parametrize(
        ("context_name", "organization_name"),
        [
            ("context_a", "organization_a"),
            ("context_b", "organization_b"),
        ],
    )
    async def test_repository_refreshes_stale_organization(
        self,
        db_session,
        identity_data,
        context_name,
        organization_name,
    ):
        context = getattr(identity_data, context_name)

        original = getattr(
            identity_data,
            organization_name,
        )

        old_name = original.name
        new_name = "Updated Identity Map Organization"

        await db_session.execute(
            update(Organization)
            .where(Organization.id == original.id)
            .values(name=new_name)
            .execution_options(synchronize_session=False)
        )

        assert original.name == old_name

        repository = OrganizationRepository(
            session=db_session,
            context=context,
        )

        refreshed = await repository.get_current()

        assert refreshed is original
        assert refreshed.name == new_name

    @pytest.mark.parametrize(
        ("context_name", "membership_name", "new_role"),
        [
            ("context_c_a", "membership_c_a", Role.VIEWER),
            ("context_c_b", "membership_c_b", Role.MANAGER),
        ],
    )
    @pytest.mark.parametrize(
        "method",
        ["get_by_id", "get_by_user_id", "list_memberships"],
    )
    async def test_repository_refreshes_stale_membership(
        self,
        db_session,
        identity_data,
        context_name,
        membership_name,
        new_role,
        method,
    ):
        context = getattr(identity_data, context_name)
        original = getattr(identity_data, membership_name)

        old_role = original.role

        await db_session.execute(
            update(OrganizationMembership)
            .where(OrganizationMembership.id == original.id)
            .values(role=new_role.value)
            .execution_options(synchronize_session=False)
        )

        assert original.role == old_role

        repository = MembershipRepository(
            session=db_session,
            context=context,
        )

        if method == "get_by_id":
            refreshed = await repository.get_by_id(original.id)

        elif method == "get_by_user_id":
            refreshed = await repository.get_by_user_id(original.user_id)

        else:
            memberships = await repository.list_memberships()

            refreshed = next(item for item in memberships if item.id == original.id)

        assert refreshed is original
        assert refreshed.role == new_role.value

        assert refreshed.organization_id == context.organization_id

    async def test_refreshing_one_tenant_preserves_other_role(
        self,
        db_session,
        identity_data,
    ):
        membership_a = identity_data.membership_c_a
        membership_b = identity_data.membership_c_b

        await db_session.execute(
            update(OrganizationMembership)
            .where(OrganizationMembership.id == membership_a.id)
            .values(role=Role.MANAGER.value)
            .execution_options(synchronize_session=False)
        )

        repository_a = MembershipRepository(
            session=db_session,
            context=identity_data.context_c_a,
        )

        repository_b = MembershipRepository(
            session=db_session,
            context=identity_data.context_c_b,
        )

        result_a = await repository_a.get_by_id(membership_a.id)

        result_b = await repository_b.get_by_id(membership_b.id)

        assert result_a is membership_a
        assert result_b is membership_b

        assert result_a.role == Role.MANAGER.value
        assert result_b.role == Role.VIEWER.value


class TestAuthorizationContextIsolation:
    @pytest.mark.parametrize(
        "field",
        [
            "user_id",
            "organization_id",
            "membership_id",
            "role",
            "permissions",
        ],
    )
    def test_context_fields_are_immutable(
        self,
        identity_data,
        field,
    ):
        context = identity_data.context_a

        with pytest.raises(FrozenInstanceError):
            setattr(context, field, None)

    def test_shared_user_contexts_are_independent(
        self,
        identity_data,
    ):
        context_a = identity_data.context_c_a
        context_b = identity_data.context_c_b

        assert context_a is not context_b
        assert context_a.user_id == context_b.user_id

        assert context_a.organization_id != context_b.organization_id

        assert context_a.membership_id != context_b.membership_id
        assert context_a.role is Role.ENGINEER
        assert context_b.role is Role.VIEWER

        assert context_a.permissions != context_b.permissions

    @pytest.mark.parametrize(
        "repository_class",
        [OrganizationRepository, MembershipRepository],
    )
    @pytest.mark.parametrize(
        "invalid_value",
        [None, "invalid-organization", 123],
    )
    async def test_corrupted_context_is_rejected(
        self,
        db_session,
        identity_data,
        repository_class,
        invalid_value,
    ):
        context = build_context(identity_data.membership_a)

        object.__setattr__(
            context,
            "organization_id",
            invalid_value,
        )

        with pytest.raises(TenantIsolationError):
            repository_class(
                session=db_session,
                context=context,
            )

    async def test_context_remains_authorization_snapshot(
        self,
        db_session,
        identity_data,
    ):
        context = identity_data.context_c_a
        original_permissions = context.permissions

        await db_session.execute(
            update(OrganizationMembership)
            .where(OrganizationMembership.id == context.membership_id)
            .values(role=Role.VIEWER.value)
            .execution_options(synchronize_session=False)
        )

        repository = MembershipRepository(
            session=db_session,
            context=context,
        )

        refreshed = await repository.get_by_id(context.membership_id)

        assert refreshed is not None
        assert refreshed.role == Role.VIEWER.value

        assert context.role is Role.ENGINEER
        assert context.permissions == original_permissions

        fresh_context = build_context(refreshed)

        assert fresh_context.role is Role.VIEWER
        assert fresh_context.permissions != context.permissions


class TestRepositoryContextIndependence:
    @pytest.mark.parametrize("iterations", [1, 5, 10])
    async def test_alternating_repositories_remain_isolated(
        self,
        db_session,
        identity_data,
        iterations,
    ):
        organization_a = OrganizationRepository(
            session=db_session,
            context=identity_data.context_a,
        )

        organization_b = OrganizationRepository(
            session=db_session,
            context=identity_data.context_b,
        )

        membership_a = MembershipRepository(
            session=db_session,
            context=identity_data.context_a,
        )

        membership_b = MembershipRepository(
            session=db_session,
            context=identity_data.context_b,
        )

        for _ in range(iterations):
            result_a = await organization_a.get_current()
            result_b = await organization_b.get_current()

            assert result_a is not None
            assert result_b is not None

            assert result_a.id == organization_a.organization_id
            assert result_b.id == organization_b.organization_id

            members_a = await membership_a.list_memberships()
            members_b = await membership_b.list_memberships()

            assert len(members_a) == 2
            assert len(members_b) == 2

            assert all(item.organization_id == result_a.id for item in members_a)

            assert all(item.organization_id == result_b.id for item in members_b)

            assert {item.id for item in members_a}.isdisjoint(
                item.id for item in members_b
            )

    async def test_foreign_lookup_does_not_poison_repository(
        self,
        db_session,
        identity_data,
    ):
        repository = MembershipRepository(
            session=db_session,
            context=identity_data.context_a,
        )

        foreign = await repository.get_by_id(identity_data.membership_b.id)

        own = await repository.get_by_id(identity_data.membership_a.id)

        assert foreign is None
        assert own is identity_data.membership_a

        assert repository.organization_id == identity_data.organization_a.id
