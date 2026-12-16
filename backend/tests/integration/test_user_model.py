from collections.abc import AsyncIterator
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from app.models.user import User
from argon2 import PasswordHasher
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


@pytest.fixture(scope="module")
def sample_password_hash() -> str:
    return PasswordHasher().hash(
        "Integration-Test-Password-123!"
    )


@pytest_asyncio.fixture
async def user_session(
    test_engine: AsyncEngine,
) -> AsyncIterator[AsyncSession]:
    async with test_engine.connect() as connection:
        transaction = await connection.begin()

        try:
            await connection.run_sync(
                lambda sync_connection: (
                    User.__table__.create(
                        sync_connection,
                        checkfirst=True,
                    )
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


def build_user(
    password_hash: str,
    **overrides,
) -> User:
    user_data = {
        "email": f"user-{uuid4().hex}@example.com",
        "full_name": "Integration Test User",
        "password_hash": password_hash,
    }

    user_data.update(overrides)

    return User(**user_data)


async def test_create_user(
    user_session: AsyncSession,
    sample_password_hash: str,
):
    user = build_user(sample_password_hash)

    user_session.add(user)

    await user_session.commit()

    assert isinstance(user.id, UUID)

    result = await user_session.execute(
        select(User).where(User.id == user.id)
    )

    saved_user = result.scalar_one()

    assert saved_user.email == user.email

    assert (
        saved_user.full_name
        == "Integration Test User"
    )

    assert (
        saved_user.password_hash
        == sample_password_hash
    )


async def test_user_default_active_status(
    user_session: AsyncSession,
    sample_password_hash: str,
):
    user = build_user(sample_password_hash)

    user_session.add(user)

    await user_session.flush()

    assert user.is_active is True


async def test_user_timestamps(
    user_session: AsyncSession,
    sample_password_hash: str,
):
    user = build_user(sample_password_hash)

    user_session.add(user)

    await user_session.flush()

    await user_session.refresh(user)

    assert user.created_at is not None
    assert user.updated_at is not None

    assert user.created_at.tzinfo is not None
    assert user.updated_at.tzinfo is not None

    assert user.updated_at >= user.created_at


async def test_user_ids_are_unique(
    user_session: AsyncSession,
    sample_password_hash: str,
):
    first_user = build_user(sample_password_hash)

    second_user = build_user(sample_password_hash)

    user_session.add_all(
        [first_user, second_user]
    )

    await user_session.flush()

    assert first_user.id != second_user.id


async def test_duplicate_email_is_rejected(
    user_session: AsyncSession,
    sample_password_hash: str,
):
    email = f"duplicate-{uuid4().hex}@example.com"

    first_user = build_user(
        sample_password_hash,
        email=email,
    )

    user_session.add(first_user)

    await user_session.commit()

    duplicate_user = build_user(
        sample_password_hash,
        email=email,
    )

    user_session.add(duplicate_user)

    with pytest.raises(IntegrityError):
        await user_session.flush()

    await user_session.rollback()

    result = await user_session.execute(
        select(User).where(User.email == email)
    )

    assert result.scalar_one().id == first_user.id


async def test_case_insensitive_duplicate_email(
    user_session: AsyncSession,
    sample_password_hash: str,
):
    email = f"case-{uuid4().hex}@example.com"

    first_user = build_user(
        sample_password_hash,
        email=email,
    )

    user_session.add(first_user)

    await user_session.commit()

    second_user = build_user(
        sample_password_hash,
        email=email.upper(),
    )

    user_session.add(second_user)

    with pytest.raises(IntegrityError):
        await user_session.flush()

    await user_session.rollback()


async def test_deactivate_user(
    user_session: AsyncSession,
    sample_password_hash: str,
):
    user = build_user(sample_password_hash)

    user_session.add(user)

    await user_session.commit()

    user.is_active = False

    await user_session.commit()

    await user_session.refresh(user)

    assert user.is_active is False


async def test_update_user_full_name(
    user_session: AsyncSession,
    sample_password_hash: str,
):
    user = build_user(sample_password_hash)

    user_session.add(user)

    await user_session.commit()

    original_created_at = user.created_at

    user.full_name = "Updated User Name"

    await user_session.commit()

    await user_session.refresh(user)

    assert user.full_name == "Updated User Name"

    assert user.created_at == original_created_at

    assert user.updated_at >= original_created_at


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("email", None),
        ("email", "UPPERCASE@EXAMPLE.COM"),
        ("email", ""),
        ("full_name", None),
        ("full_name", "   "),
        ("password_hash", None),
        ("password_hash", ""),
    ],
)
async def test_database_constraints(
    user_session: AsyncSession,
    sample_password_hash: str,
    field: str,
    value: str | None,
):
    parameters = {
        "id": uuid4(),
        "email": f"constraint-{uuid4().hex}@example.com",
        "full_name": "Constraint Test User",
        "password_hash": sample_password_hash,
    }

    parameters[field] = value

    with pytest.raises(IntegrityError):
        await user_session.execute(
            text(
                """
                INSERT INTO users (
                    id,
                    email,
                    full_name,
                    password_hash
                )
                VALUES (
                    :id,
                    :email,
                    :full_name,
                    :password_hash
                )
                """
            ),
            parameters,
        )

    await user_session.rollback()