from collections.abc import AsyncIterator
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from app.models import (
    Organization,
    OrganizationMembership,
    User,
)
from argon2 import PasswordHasher
from sqlalchemy import delete, select, text
from sqlalchemy.exc import IntegrityError, InvalidRequestError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession
from sqlalchemy.orm import selectinload

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


@pytest.fixture(scope="module")
def sample_password_hash() -> str:
    return PasswordHasher().hash("Membership-Integration-Test-Password-123!")


@pytest_asyncio.fixture
async def membership_session(
    test_engine: AsyncEngine,
) -> AsyncIterator[AsyncSession]:
    async with test_engine.connect() as connection:
        transaction = await connection.begin()

        try:
            database_name = await connection.scalar(text("SELECT current_database()"))

            if database_name != "incidentiq_test":
                raise RuntimeError("Membership tests require incidentiq_test")

            is_superuser = await connection.scalar(
                text(
                    """
                    SELECT rolsuper
                    FROM pg_roles
                    WHERE rolname = current_user
                    """
                )
            )

            if is_superuser is not False:
                raise RuntimeError("Membership tests require a restricted role")

            await connection.run_sync(
                lambda sync_connection: User.__table__.create(
                    sync_connection,
                    checkfirst=True,
                )
            )

            await connection.run_sync(
                lambda sync_connection: OrganizationMembership.__table__.create(
                    sync_connection,
                    checkfirst=True,
                )
            )

            async with AsyncSession(
                bind=connection,
                expire_on_commit=False,
                autoflush=False,
                join_transaction_mode="create_savepoint",
            ) as session:
                yield session

        finally:
            if transaction.is_active:
                await transaction.rollback()


async def create_user(
    session: AsyncSession,
    password_hash: str,
) -> User:
    user = User(
        email=f"user-{uuid4().hex}@example.com",
        full_name="Membership Test User",
        password_hash=password_hash,
    )

    session.add(user)

    await session.flush()

    return user


async def create_organization(
    session: AsyncSession,
) -> Organization:
    organization = Organization(
        name="Membership Test Organization",
        slug=f"org-{uuid4().hex}",
    )

    session.add(organization)

    await session.flush()

    return organization


async def create_membership(
    session: AsyncSession,
    user_id: UUID,
    organization_id: UUID,
    role: str = "viewer",
) -> OrganizationMembership:
    membership = OrganizationMembership(
        user_id=user_id,
        organization_id=organization_id,
        role=role,
    )

    session.add(membership)

    await session.flush()

    return membership


async def test_create_membership(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization = await create_organization(membership_session)

    membership = await create_membership(
        membership_session,
        user.id,
        organization.id,
        role="admin",
    )

    await membership_session.commit()

    assert isinstance(membership.id, UUID)
    assert membership.user_id == user.id
    assert membership.organization_id == organization.id
    assert membership.role == "admin"


async def test_default_membership_role(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization = await create_organization(membership_session)

    membership = OrganizationMembership(
        user_id=user.id,
        organization_id=organization.id,
    )

    membership_session.add(membership)

    await membership_session.flush()

    assert membership.role == "viewer"


async def test_database_default_membership_role(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization = await create_organization(membership_session)

    result = await membership_session.execute(
        text(
            """
            INSERT INTO organization_memberships (
                id,
                user_id,
                organization_id
            )
            VALUES (
                :id,
                :user_id,
                :organization_id
            )
            RETURNING role
            """
        ),
        {
            "id": uuid4(),
            "user_id": user.id,
            "organization_id": organization.id,
        },
    )

    assert result.scalar_one() == "viewer"


async def test_membership_timestamp(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization = await create_organization(membership_session)

    membership = await create_membership(
        membership_session,
        user.id,
        organization.id,
    )

    await membership_session.refresh(membership)

    assert membership.created_at is not None
    assert membership.created_at.tzinfo is not None


async def test_user_can_join_multiple_organizations(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization_a = await create_organization(membership_session)

    organization_b = await create_organization(membership_session)

    await create_membership(
        membership_session,
        user.id,
        organization_a.id,
        role="admin",
    )

    await create_membership(
        membership_session,
        user.id,
        organization_b.id,
        role="viewer",
    )

    result = await membership_session.execute(
        select(OrganizationMembership).where(OrganizationMembership.user_id == user.id)
    )

    memberships = result.scalars().all()

    assert len(memberships) == 2

    roles = {membership.organization_id: membership.role for membership in memberships}

    assert roles[organization_a.id] == "admin"
    assert roles[organization_b.id] == "viewer"


async def test_organization_can_have_multiple_users(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user_a = await create_user(
        membership_session,
        sample_password_hash,
    )

    user_b = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization = await create_organization(membership_session)

    await create_membership(
        membership_session,
        user_a.id,
        organization.id,
        role="admin",
    )

    await create_membership(
        membership_session,
        user_b.id,
        organization.id,
        role="engineer",
    )

    result = await membership_session.execute(
        select(OrganizationMembership).where(
            OrganizationMembership.organization_id == organization.id
        )
    )

    memberships = result.scalars().all()

    assert len(memberships) == 2

    assert {membership.user_id for membership in memberships} == {user_a.id, user_b.id}


async def test_duplicate_membership_is_rejected(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization = await create_organization(membership_session)

    first_membership = await create_membership(
        membership_session,
        user.id,
        organization.id,
        role="admin",
    )

    user_id = user.id
    organization_id = organization.id
    membership_id = first_membership.id

    await membership_session.commit()

    duplicate = OrganizationMembership(
        user_id=user_id,
        organization_id=organization_id,
        role="viewer",
    )

    membership_session.add(duplicate)

    with pytest.raises(IntegrityError):
        await membership_session.flush()

    await membership_session.rollback()

    result = await membership_session.execute(
        select(OrganizationMembership).where(
            OrganizationMembership.user_id == user_id,
            OrganizationMembership.organization_id == organization_id,
        )
    )

    saved_membership = result.scalar_one()

    assert saved_membership.id == membership_id
    assert saved_membership.role == "admin"


async def test_nonexistent_user_is_rejected(
    membership_session: AsyncSession,
):
    organization = await create_organization(membership_session)

    membership = OrganizationMembership(
        user_id=uuid4(),
        organization_id=organization.id,
        role="viewer",
    )

    membership_session.add(membership)

    with pytest.raises(IntegrityError):
        await membership_session.flush()

    await membership_session.rollback()


async def test_nonexistent_organization_is_rejected(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    membership = OrganizationMembership(
        user_id=user.id,
        organization_id=uuid4(),
        role="viewer",
    )

    membership_session.add(membership)

    with pytest.raises(IntegrityError):
        await membership_session.flush()

    await membership_session.rollback()


@pytest.mark.parametrize(
    "invalid_role",
    [
        "superuser",
        "ADMIN",
        "",
        None,
    ],
)
async def test_database_rejects_invalid_roles(
    membership_session: AsyncSession,
    sample_password_hash: str,
    invalid_role: str | None,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization = await create_organization(membership_session)

    with pytest.raises(IntegrityError):
        await membership_session.execute(
            text(
                """
                INSERT INTO organization_memberships (
                    id,
                    user_id,
                    organization_id,
                    role
                )
                VALUES (
                    :id,
                    :user_id,
                    :organization_id,
                    :role
                )
                """
            ),
            {
                "id": uuid4(),
                "user_id": user.id,
                "organization_id": organization.id,
                "role": invalid_role,
            },
        )

    await membership_session.rollback()


async def test_update_membership_role(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization = await create_organization(membership_session)

    membership = await create_membership(
        membership_session,
        user.id,
        organization.id,
        role="viewer",
    )

    await membership_session.commit()

    membership.role = "engineer"

    await membership_session.commit()
    await membership_session.refresh(membership)

    assert membership.role == "engineer"


async def test_load_user_memberships(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization = await create_organization(membership_session)

    await create_membership(
        membership_session,
        user.id,
        organization.id,
        role="admin",
    )

    result = await membership_session.execute(
        select(User).options(selectinload(User.memberships)).where(User.id == user.id)
    )

    saved_user = result.scalar_one()

    assert len(saved_user.memberships) == 1
    assert saved_user.memberships[0].role == "admin"


async def test_load_organization_memberships(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization = await create_organization(membership_session)

    await create_membership(
        membership_session,
        user.id,
        organization.id,
    )

    result = await membership_session.execute(
        select(Organization)
        .options(selectinload(Organization.memberships))
        .where(Organization.id == organization.id)
    )

    saved_organization = result.scalar_one()

    assert len(saved_organization.memberships) == 1

    assert saved_organization.memberships[0].user_id == user.id


async def test_load_membership_parents(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization = await create_organization(membership_session)

    membership = await create_membership(
        membership_session,
        user.id,
        organization.id,
    )

    result = await membership_session.execute(
        select(OrganizationMembership)
        .options(
            selectinload(OrganizationMembership.user),
            selectinload(OrganizationMembership.organization),
        )
        .where(OrganizationMembership.id == membership.id)
    )

    saved_membership = result.scalar_one()

    assert saved_membership.user.id == user.id

    assert saved_membership.organization.id == organization.id


async def test_implicit_relationship_loading_is_blocked(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    membership_session.expire(
        user,
        ["memberships"],
    )

    with pytest.raises(InvalidRequestError):
        _ = user.memberships


async def test_delete_user_cascades_memberships(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization = await create_organization(membership_session)

    membership = await create_membership(
        membership_session,
        user.id,
        organization.id,
    )

    user_id = user.id
    organization_id = organization.id
    membership_id = membership.id

    await membership_session.execute(delete(User).where(User.id == user_id))

    await membership_session.commit()

    result = await membership_session.execute(
        select(OrganizationMembership).where(OrganizationMembership.id == membership_id)
    )

    assert result.scalar_one_or_none() is None

    result = await membership_session.execute(
        select(Organization).where(Organization.id == organization_id)
    )

    assert result.scalar_one().id == organization_id


async def test_delete_organization_cascades_memberships(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization = await create_organization(membership_session)

    membership = await create_membership(
        membership_session,
        user.id,
        organization.id,
    )

    user_id = user.id
    organization_id = organization.id
    membership_id = membership.id

    await membership_session.execute(
        delete(Organization).where(Organization.id == organization_id)
    )

    await membership_session.commit()

    result = await membership_session.execute(
        select(OrganizationMembership).where(OrganizationMembership.id == membership_id)
    )

    assert result.scalar_one_or_none() is None

    result = await membership_session.execute(select(User).where(User.id == user_id))

    assert result.scalar_one().id == user_id


async def test_delete_membership_preserves_parents(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization = await create_organization(membership_session)

    membership = await create_membership(
        membership_session,
        user.id,
        organization.id,
    )

    user_id = user.id
    organization_id = organization.id
    membership_id = membership.id

    await membership_session.delete(membership)

    await membership_session.commit()

    result = await membership_session.execute(
        select(OrganizationMembership).where(OrganizationMembership.id == membership_id)
    )

    assert result.scalar_one_or_none() is None

    assert await membership_session.get(User, user_id) is not None

    assert (
        await membership_session.get(
            Organization,
            organization_id,
        )
        is not None
    )


async def test_organization_scoped_membership_query(
    membership_session: AsyncSession,
    sample_password_hash: str,
):
    user = await create_user(
        membership_session,
        sample_password_hash,
    )

    organization_a = await create_organization(membership_session)

    organization_b = await create_organization(membership_session)

    await create_membership(
        membership_session,
        user.id,
        organization_a.id,
        role="admin",
    )

    await create_membership(
        membership_session,
        user.id,
        organization_b.id,
        role="viewer",
    )

    result = await membership_session.execute(
        select(OrganizationMembership).where(
            OrganizationMembership.user_id == user.id,
            OrganizationMembership.organization_id == organization_b.id,
        )
    )

    membership = result.scalar_one()

    assert membership.organization_id == organization_b.id
    assert membership.role == "viewer"
