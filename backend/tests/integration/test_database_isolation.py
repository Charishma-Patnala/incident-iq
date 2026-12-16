from uuid import uuid4

import pytest
from app.models.organization import Organization
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


async def test_connected_database_is_test_database(
    test_engine: AsyncEngine,
):
    async with test_engine.connect() as connection:
        result = await connection.execute(text("SELECT current_database()"))

        assert result.scalar_one() == "incidentiq_test"


async def test_connected_role_is_test_role(
    test_engine: AsyncEngine,
):
    async with test_engine.connect() as connection:
        result = await connection.execute(text("SELECT current_user"))

        assert result.scalar_one() == "incident_test"


async def test_test_role_cannot_connect_to_development(
    test_engine: AsyncEngine,
):
    async with test_engine.connect() as connection:
        result = await connection.execute(
            text(
                """
                SELECT has_database_privilege(
                    current_user,
                    'incidentiq',
                    'CONNECT'
                )
                """
            )
        )

        assert result.scalar_one() is False


async def test_test_role_is_not_superuser(
    test_engine: AsyncEngine,
):
    async with test_engine.connect() as connection:
        result = await connection.execute(
            text(
                """
                SELECT rolsuper
                FROM pg_roles
                WHERE rolname = current_user
                """
            )
        )

        assert result.scalar_one() is False


async def test_organization_can_be_created(
    db_session: AsyncSession,
):
    organization = Organization(
        name="Test Organization",
        slug=f"test-{uuid4().hex}",
    )

    db_session.add(organization)

    await db_session.commit()

    result = await db_session.execute(
        select(Organization).where(Organization.slug == organization.slug)
    )

    saved_organization = result.scalar_one()

    assert saved_organization.id is not None

    assert saved_organization.name == "Test Organization"


async def test_session_commit_remains_isolated(
    db_session: AsyncSession,
    test_engine: AsyncEngine,
):
    organization = Organization(
        name="Isolated Organization",
        slug=f"isolated-{uuid4().hex}",
    )

    db_session.add(organization)

    await db_session.commit()

    # The test session can see its own changes.
    result = await db_session.execute(
        select(Organization).where(Organization.slug == organization.slug)
    )

    assert result.scalar_one_or_none() is not None

    # An independent database connection cannot see
    # the uncommitted outer transaction.
    async with test_engine.connect() as connection:
        result = await connection.execute(
            text(
                """
                SELECT COUNT(*)
                FROM organizations
                WHERE slug = :slug
                """
            ),
            {"slug": organization.slug},
        )

        assert result.scalar_one() == 0


async def test_outer_transaction_rollback(
    test_engine: AsyncEngine,
):
    slug = f"rollback-{uuid4().hex}"

    async with test_engine.connect() as connection:
        transaction = await connection.begin()

        try:
            async with AsyncSession(
                bind=connection,
                expire_on_commit=False,
                join_transaction_mode="create_savepoint",
            ) as session:
                organization = Organization(
                    name="Rollback Organization",
                    slug=slug,
                )

                session.add(organization)

                await session.commit()

                result = await session.execute(
                    select(Organization).where(Organization.slug == slug)
                )

                assert result.scalar_one_or_none() is not None

        finally:
            if transaction.is_active:
                await transaction.rollback()

    # Verify that the outer rollback removed the record.
    async with test_engine.connect() as connection:
        result = await connection.execute(
            text(
                """
                SELECT COUNT(*)
                FROM organizations
                WHERE slug = :slug
                """
            ),
            {"slug": slug},
        )

        assert result.scalar_one() == 0
