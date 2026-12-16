from uuid import uuid4

import pytest
import pytest_asyncio
from app.models.membership import OrganizationMembership
from app.models.organization import Organization
from app.models.user import User
from app.repositories.exceptions import DuplicateEmailError
from app.repositories.user import UserRepository
from app.security.roles import Role
from sqlalchemy import func, select, text

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


@pytest.fixture
def repository(db_session):
    return UserRepository(db_session)


@pytest_asyncio.fixture
async def user(repository):
    return await repository.create(
        email=f"{uuid4().hex}@example.com",
        full_name="Test Engineer",
        password_hash="test-password-hash",
    )


async def create_organization(db_session):
    organization = Organization(
        name="Test Organization",
        slug=f"test-{uuid4().hex}",
    )

    db_session.add(organization)
    await db_session.flush()

    return organization


async def create_membership(
    db_session,
    *,
    user_id,
    organization_id,
    role=Role.VIEWER,
):
    membership = OrganizationMembership(
        user_id=user_id,
        organization_id=organization_id,
        role=role.value,
    )

    db_session.add(membership)
    await db_session.flush()

    return membership


async def test_create_persists_user(repository, db_session):
    user = await repository.create(
        email="new-user@example.com",
        full_name="New User",
        password_hash="encoded-hash",
    )

    assert user.id is not None
    assert user.email == "new-user@example.com"
    assert user.full_name == "New User"
    assert user.password_hash == "encoded-hash"
    assert user.is_active is True
    assert user.created_at is not None
    assert user.updated_at is not None

    stored = await db_session.get(User, user.id)

    assert stored is not None


async def test_create_normalizes_email(repository):
    user = await repository.create(
        email=" NEW-USER@EXAMPLE.COM ",
        full_name="New User",
        password_hash="encoded-hash",
    )

    assert user.email == "new-user@example.com"


async def test_create_normalizes_full_name(repository):
    user = await repository.create(
        email="new-user@example.com",
        full_name="  New User  ",
        password_hash="encoded-hash",
    )

    assert user.full_name == "New User"


async def test_get_by_id(repository, user):
    result = await repository.get_by_id(user.id)

    assert result is not None
    assert result.id == user.id


async def test_get_by_id_missing_user(repository):
    assert await repository.get_by_id(uuid4()) is None


async def test_get_by_email(repository, user):
    result = await repository.get_by_email(user.email)

    assert result is not None
    assert result.id == user.id


async def test_get_by_email_normalizes_input(repository, user):
    result = await repository.get_by_email(f"  {user.email.upper()}  ")

    assert result is not None
    assert result.id == user.id


async def test_get_by_email_missing_user(repository):
    result = await repository.get_by_email("missing-user@example.com")

    assert result is None


async def test_get_by_email_rejects_empty_input(repository):
    with pytest.raises(ValueError):
        await repository.get_by_email(" ")


async def test_email_exists(repository, user):
    assert await repository.email_exists(user.email) is True


async def test_email_exists_normalized(repository, user):
    assert await repository.email_exists(f" {user.email.upper()} ") is True


async def test_email_does_not_exist(repository):
    assert await repository.email_exists("missing@example.com") is False


async def test_duplicate_email_rejected(repository, user):
    with pytest.raises(DuplicateEmailError):
        await repository.create(
            email=user.email,
            full_name="Duplicate User",
            password_hash="another-hash",
        )


async def test_duplicate_normalized_email_rejected(
    repository,
    user,
):
    with pytest.raises(DuplicateEmailError):
        await repository.create(
            email=f" {user.email.upper()} ",
            full_name="Duplicate User",
            password_hash="another-hash",
        )


async def test_duplicate_email_preserves_outer_transaction(
    repository,
    user,
    db_session,
):
    with pytest.raises(DuplicateEmailError):
        await repository.create(
            email=user.email,
            full_name="Duplicate User",
            password_hash="another-hash",
        )

    result = await db_session.execute(text("SELECT 1"))

    assert result.scalar_one() == 1

    stored = await repository.get_by_id(user.id)

    assert stored is not None

    second_user = await repository.create(
        email="another-user@example.com",
        full_name="Another User",
        password_hash="another-hash",
    )

    assert second_user.id != user.id


async def test_duplicate_email_creates_only_one_record(
    repository,
    user,
    db_session,
):
    with pytest.raises(DuplicateEmailError):
        await repository.create(
            email=user.email,
            full_name="Duplicate User",
            password_hash="another-hash",
        )

    statement = select(func.count()).select_from(User).where(User.email == user.email)

    count = await db_session.scalar(statement)

    assert count == 1


async def test_duplicate_email_does_not_replace_password(
    repository,
    user,
):
    original_hash = user.password_hash

    with pytest.raises(DuplicateEmailError):
        await repository.create(
            email=user.email,
            full_name="Duplicate User",
            password_hash="replacement-hash",
        )

    stored = await repository.get_by_id(user.id)

    assert stored.password_hash == original_hash


async def test_get_by_id_for_update(repository, user):
    locked_user = await repository.get_by_id_for_update(user.id)

    assert locked_user is not None
    assert locked_user.id == user.id


async def test_get_by_id_for_update_missing_user(repository):
    assert await repository.get_by_id_for_update(uuid4()) is None


async def test_get_active_user(repository, user):
    active_user = await repository.get_active_by_id(user.id)

    assert active_user is not None
    assert active_user.id == user.id


async def test_get_active_missing_user(repository):
    assert await repository.get_active_by_id(uuid4()) is None


async def test_deactivate_user(repository, user):
    assert (
        await repository.set_active(
            user.id,
            is_active=False,
        )
        is True
    )

    stored = await repository.get_by_id(user.id)

    assert stored.is_active is False


async def test_inactive_user_excluded_from_active_lookup(
    repository,
    user,
):
    await repository.set_active(
        user.id,
        is_active=False,
    )

    assert await repository.get_active_by_id(user.id) is None


async def test_inactive_user_remains_accessible_by_email(
    repository,
    user,
):
    await repository.set_active(
        user.id,
        is_active=False,
    )

    stored = await repository.get_by_email(user.email)

    assert stored is not None
    assert stored.is_active is False


async def test_reactivate_user(repository, user):
    await repository.set_active(
        user.id,
        is_active=False,
    )

    assert (
        await repository.set_active(
            user.id,
            is_active=True,
        )
        is True
    )

    assert await repository.get_active_by_id(user.id) is not None


async def test_deactivate_user_is_idempotent(repository, user):
    assert (
        await repository.set_active(
            user.id,
            is_active=False,
        )
        is True
    )

    assert (
        await repository.set_active(
            user.id,
            is_active=False,
        )
        is True
    )


async def test_set_active_missing_user(repository):
    assert (
        await repository.set_active(
            uuid4(),
            is_active=False,
        )
        is False
    )


async def test_update_password_hash(repository, user):
    assert (
        await repository.update_password_hash(
            user.id,
            password_hash="replacement-hash",
        )
        is True
    )

    stored = await repository.get_by_id(user.id)

    assert stored.password_hash == "replacement-hash"


async def test_update_password_hash_missing_user(repository):
    assert (
        await repository.update_password_hash(
            uuid4(),
            password_hash="replacement-hash",
        )
        is False
    )


async def test_update_password_hash_rejects_invalid_hash(
    repository,
    user,
):
    with pytest.raises(ValueError):
        await repository.update_password_hash(
            user.id,
            password_hash="",
        )


async def test_compare_and_set_password_hash_success(
    repository,
    user,
):
    original_hash = user.password_hash

    updated = await repository.compare_and_set_password_hash(
        user.id,
        expected_hash=original_hash,
        new_hash="upgraded-hash",
    )

    assert updated is True

    stored = await repository.get_by_id(user.id)

    assert stored.password_hash == "upgraded-hash"


async def test_compare_and_set_rejects_stale_hash(
    repository,
    user,
):
    original_hash = user.password_hash

    await repository.update_password_hash(
        user.id,
        password_hash="changed-password-hash",
    )

    updated = await repository.compare_and_set_password_hash(
        user.id,
        expected_hash=original_hash,
        new_hash="stale-upgrade-hash",
    )

    assert updated is False

    stored = await repository.get_by_id(user.id)

    assert stored.password_hash == "changed-password-hash"


async def test_compare_and_set_rejects_missing_user(repository):
    updated = await repository.compare_and_set_password_hash(
        uuid4(),
        expected_hash="old-hash",
        new_hash="new-hash",
    )

    assert updated is False


async def test_compare_and_set_rejects_inactive_user(
    repository,
    user,
):
    original_hash = user.password_hash

    await repository.set_active(
        user.id,
        is_active=False,
    )

    updated = await repository.compare_and_set_password_hash(
        user.id,
        expected_hash=original_hash,
        new_hash="upgraded-hash",
    )

    assert updated is False

    stored = await repository.get_by_id(user.id)

    assert stored.password_hash == original_hash


@pytest.mark.parametrize(
    ("expected_hash", "new_hash"),
    [
        ("", "new-hash"),
        ("old-hash", ""),
        ("old-hash", "a" * 256),
    ],
)
async def test_compare_and_set_rejects_invalid_hashes(
    repository,
    user,
    expected_hash,
    new_hash,
):
    with pytest.raises(ValueError):
        await repository.compare_and_set_password_hash(
            user.id,
            expected_hash=expected_hash,
            new_hash=new_hash,
        )


async def test_get_membership(
    repository,
    user,
    db_session,
):
    organization = await create_organization(db_session)

    membership = await create_membership(
        db_session,
        user_id=user.id,
        organization_id=organization.id,
        role=Role.ENGINEER,
    )

    result = await repository.get_membership(
        user_id=user.id,
        organization_id=organization.id,
    )

    assert result is not None
    assert result.id == membership.id
    assert result.role == Role.ENGINEER.value


async def test_get_membership_missing_organization(
    repository,
    user,
):
    result = await repository.get_membership(
        user_id=user.id,
        organization_id=uuid4(),
    )

    assert result is None


async def test_membership_is_scoped_to_organization(
    repository,
    user,
    db_session,
):
    organization_a = await create_organization(db_session)
    organization_b = await create_organization(db_session)

    await create_membership(
        db_session,
        user_id=user.id,
        organization_id=organization_a.id,
        role=Role.ADMIN,
    )

    result = await repository.get_membership(
        user_id=user.id,
        organization_id=organization_b.id,
    )

    assert result is None


async def test_membership_is_scoped_to_user(
    repository,
    user,
    db_session,
):
    organization = await create_organization(db_session)

    await create_membership(
        db_session,
        user_id=user.id,
        organization_id=organization.id,
    )

    result = await repository.get_membership(
        user_id=uuid4(),
        organization_id=organization.id,
    )

    assert result is None


async def test_list_memberships_empty(repository, user):
    assert await repository.list_memberships(user.id) == []


async def test_list_memberships_missing_user(repository):
    assert await repository.list_memberships(uuid4()) == []


async def test_list_memberships_across_organizations(
    repository,
    user,
    db_session,
):
    organization_a = await create_organization(db_session)
    organization_b = await create_organization(db_session)

    await create_membership(
        db_session,
        user_id=user.id,
        organization_id=organization_a.id,
        role=Role.ADMIN,
    )

    await create_membership(
        db_session,
        user_id=user.id,
        organization_id=organization_b.id,
        role=Role.VIEWER,
    )

    memberships = await repository.list_memberships(user.id)

    assert len(memberships) == 2

    roles = {membership.organization_id: membership.role for membership in memberships}

    assert roles == {
        organization_a.id: Role.ADMIN.value,
        organization_b.id: Role.VIEWER.value,
    }


async def test_list_memberships_excludes_other_users(
    repository,
    user,
    db_session,
):
    other_user = await repository.create(
        email=f"{uuid4().hex}@example.com",
        full_name="Other User",
        password_hash="other-hash",
    )

    organization = await create_organization(db_session)

    await create_membership(
        db_session,
        user_id=user.id,
        organization_id=organization.id,
    )

    await create_membership(
        db_session,
        user_id=other_user.id,
        organization_id=organization.id,
        role=Role.ADMIN,
    )

    memberships = await repository.list_memberships(user.id)

    assert len(memberships) == 1
    assert memberships[0].user_id == user.id


async def test_repository_does_not_commit_outer_transaction(
    repository,
    test_engine,
):
    user = await repository.create(
        email="uncommitted@example.com",
        full_name="Uncommitted User",
        password_hash="test-hash",
    )

    async with test_engine.connect() as connection:
        result = await connection.execute(select(User.id).where(User.id == user.id))

        assert result.scalar_one_or_none() is None
