import hashlib
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from app.models import RefreshToken, User
from sqlalchemy import delete, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession
from sqlalchemy.orm import selectinload

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]


@pytest_asyncio.fixture
async def token_session(
    test_engine: AsyncEngine,
) -> AsyncIterator[AsyncSession]:
    async with test_engine.connect() as connection:
        transaction = await connection.begin()

        try:
            await connection.run_sync(
                lambda sync_connection: User.__table__.create(
                    sync_connection,
                    checkfirst=True,
                )
            )

            await connection.run_sync(
                lambda sync_connection: RefreshToken.__table__.create(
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


async def create_user(session: AsyncSession) -> User:
    user = User(
        email=f"user-{uuid4().hex}@example.com",
        full_name="Refresh Token Test User",
        password_hash="integration-test-hash-placeholder",
    )

    session.add(user)
    await session.flush()

    return user


def build_token(
    user_id: UUID,
    **overrides,
) -> RefreshToken:
    now = datetime.now(UTC)

    token_data = {
        "user_id": user_id,
        "token_hash": hashlib.sha256(uuid4().bytes).hexdigest(),
        "family_id": uuid4(),
        "created_at": now,
        "expires_at": now + timedelta(days=7),
    }

    token_data.update(overrides)

    return RefreshToken(**token_data)


async def test_create_refresh_token(token_session):
    user = await create_user(token_session)
    token = build_token(user.id)

    token_session.add(token)
    await token_session.commit()

    assert isinstance(token.id, UUID)

    result = await token_session.execute(
        select(RefreshToken).where(RefreshToken.id == token.id)
    )

    saved_token = result.scalar_one()

    assert saved_token.user_id == user.id
    assert saved_token.token_hash == token.token_hash
    assert saved_token.family_id == token.family_id
    assert saved_token.is_active() is True


async def test_default_token_id_and_family_id(token_session):
    user = await create_user(token_session)

    token = RefreshToken(
        user_id=user.id,
        token_hash=hashlib.sha256(b"default-family-test").hexdigest(),
        expires_at=datetime.now(UTC) + timedelta(days=7),
    )

    token_session.add(token)
    await token_session.flush()

    assert isinstance(token.id, UUID)
    assert isinstance(token.family_id, UUID)


async def test_default_creation_timestamp(token_session):
    user = await create_user(token_session)

    token = RefreshToken(
        user_id=user.id,
        token_hash=hashlib.sha256(b"default-timestamp-test").hexdigest(),
        expires_at=datetime.now(UTC) + timedelta(days=7),
    )

    token_session.add(token)
    await token_session.flush()
    await token_session.refresh(token)

    assert token.created_at is not None
    assert token.created_at.tzinfo is not None
    assert token.expires_at > token.created_at


async def test_multiple_tokens_for_one_user(token_session):
    user = await create_user(token_session)

    first_token = build_token(user.id)
    second_token = build_token(user.id)

    token_session.add_all([first_token, second_token])
    await token_session.commit()

    result = await token_session.execute(
        select(RefreshToken).where(RefreshToken.user_id == user.id)
    )

    tokens = result.scalars().all()

    assert len(tokens) == 2
    assert first_token.id != second_token.id


async def test_independent_session_families(token_session):
    user = await create_user(token_session)

    first_token = build_token(user.id)
    second_token = build_token(user.id)

    token_session.add_all([first_token, second_token])
    await token_session.flush()

    assert first_token.family_id != second_token.family_id


async def test_multiple_tokens_in_same_family(token_session):
    user = await create_user(token_session)
    family_id = uuid4()

    first_token = build_token(
        user.id,
        family_id=family_id,
    )

    second_token = build_token(
        user.id,
        family_id=family_id,
    )

    token_session.add_all([first_token, second_token])
    await token_session.flush()

    result = await token_session.execute(
        select(RefreshToken).where(RefreshToken.family_id == family_id)
    )

    assert len(result.scalars().all()) == 2


async def test_duplicate_token_hash_is_rejected(token_session):
    user = await create_user(token_session)

    first_token = build_token(user.id)

    token_session.add(first_token)
    await token_session.commit()

    first_id = first_token.id
    token_hash = first_token.token_hash

    duplicate = build_token(
        user.id,
        token_hash=token_hash,
    )

    token_session.add(duplicate)

    with pytest.raises(IntegrityError):
        await token_session.flush()

    await token_session.rollback()

    result = await token_session.execute(
        select(RefreshToken).where(RefreshToken.token_hash == token_hash)
    )

    assert result.scalar_one().id == first_id


async def test_nonexistent_user_is_rejected(token_session):
    token = build_token(uuid4())

    token_session.add(token)

    with pytest.raises(IntegrityError):
        await token_session.flush()

    await token_session.rollback()


@pytest.mark.parametrize(
    "invalid_hash",
    [
        "",
        "a" * 63,
        "A" * 64,
        "z" * 64,
        None,
    ],
)
async def test_database_rejects_invalid_hash(
    token_session,
    invalid_hash,
):
    user = await create_user(token_session)
    now = datetime.now(UTC)

    statement = text(
        """
        INSERT INTO refresh_tokens (
            id,
            user_id,
            token_hash,
            family_id,
            created_at,
            expires_at
        )
        VALUES (
            :id,
            :user_id,
            :token_hash,
            :family_id,
            :created_at,
            :expires_at
        )
        """
    )

    with pytest.raises(IntegrityError):
        await token_session.execute(
            statement,
            {
                "id": uuid4(),
                "user_id": user.id,
                "token_hash": invalid_hash,
                "family_id": uuid4(),
                "created_at": now,
                "expires_at": now + timedelta(days=7),
            },
        )

    await token_session.rollback()


@pytest.mark.parametrize("offset", [0, -1])
async def test_invalid_expiration_is_rejected(
    token_session,
    offset,
):
    user = await create_user(token_session)
    now = datetime.now(UTC)

    token = build_token(
        user.id,
        created_at=now,
        expires_at=now + timedelta(seconds=offset),
    )

    token_session.add(token)

    with pytest.raises(IntegrityError):
        await token_session.flush()

    await token_session.rollback()


async def test_invalid_revocation_is_rejected(token_session):
    user = await create_user(token_session)
    now = datetime.now(UTC)

    token = build_token(
        user.id,
        created_at=now,
        revoked_at=now - timedelta(seconds=1),
    )

    token_session.add(token)

    with pytest.raises(IntegrityError):
        await token_session.flush()

    await token_session.rollback()


async def test_revocation_is_persisted(token_session):
    user = await create_user(token_session)
    token = build_token(user.id)

    token_session.add(token)
    await token_session.commit()

    token.revoke()

    await token_session.commit()
    await token_session.refresh(token)

    assert token.revoked_at is not None
    assert token.is_revoked is True
    assert token.is_active() is False


async def test_rotation_relationship(token_session):
    user = await create_user(token_session)

    original = build_token(user.id)

    token_session.add(original)
    await token_session.flush()

    replacement = build_token(
        user.id,
        family_id=original.family_id,
    )

    token_session.add(replacement)
    await token_session.flush()

    original.revoke()
    original.replaced_by_id = replacement.id

    await token_session.commit()
    await token_session.refresh(original)

    assert original.is_revoked is True
    assert original.replaced_by_id == replacement.id
    assert replacement.family_id == original.family_id
    assert replacement.is_active() is True


async def test_replacement_requires_revocation(token_session):
    user = await create_user(token_session)

    original = build_token(user.id)
    replacement = build_token(
        user.id,
        family_id=original.family_id,
    )

    token_session.add_all([original, replacement])
    await token_session.flush()

    original.replaced_by_id = replacement.id

    with pytest.raises(IntegrityError):
        await token_session.flush()

    await token_session.rollback()


async def test_self_replacement_is_rejected(token_session):
    user = await create_user(token_session)
    token = build_token(user.id)

    token_session.add(token)
    await token_session.flush()

    token.revoke()
    token.replaced_by_id = token.id

    with pytest.raises(IntegrityError):
        await token_session.flush()

    await token_session.rollback()


async def test_nonexistent_replacement_is_rejected(token_session):
    user = await create_user(token_session)
    token = build_token(user.id)

    token_session.add(token)
    await token_session.flush()

    token.revoke()
    token.replaced_by_id = uuid4()

    with pytest.raises(IntegrityError):
        await token_session.flush()

    await token_session.rollback()


async def test_duplicate_replacement_is_rejected(token_session):
    user = await create_user(token_session)
    family_id = uuid4()

    first = build_token(user.id, family_id=family_id)
    second = build_token(user.id, family_id=family_id)
    replacement = build_token(user.id, family_id=family_id)

    token_session.add_all([first, second, replacement])
    await token_session.flush()

    first.revoke()
    second.revoke()

    first.replaced_by_id = replacement.id
    second.replaced_by_id = replacement.id

    with pytest.raises(IntegrityError):
        await token_session.flush()

    await token_session.rollback()


async def test_load_user_refresh_tokens(token_session):
    user = await create_user(token_session)

    token_session.add_all(
        [
            build_token(user.id),
            build_token(user.id),
        ]
    )

    await token_session.commit()

    result = await token_session.execute(
        select(User)
        .options(selectinload(User.refresh_tokens))
        .where(User.id == user.id)
    )

    saved_user = result.scalar_one()

    assert len(saved_user.refresh_tokens) == 2


async def test_load_token_user(token_session):
    user = await create_user(token_session)
    token = build_token(user.id)

    token_session.add(token)
    await token_session.commit()

    result = await token_session.execute(
        select(RefreshToken)
        .options(selectinload(RefreshToken.user))
        .where(RefreshToken.id == token.id)
    )

    saved_token = result.scalar_one()

    assert saved_token.user.id == user.id


async def test_delete_user_cascades_tokens(token_session):
    user = await create_user(token_session)
    user_id = user.id

    token_session.add_all(
        [
            build_token(user_id),
            build_token(user_id),
        ]
    )

    await token_session.commit()

    await token_session.execute(delete(User).where(User.id == user_id))

    await token_session.commit()

    result = await token_session.execute(
        select(RefreshToken).where(RefreshToken.user_id == user_id)
    )

    assert result.scalars().all() == []


async def test_delete_token_preserves_user(token_session):
    user = await create_user(token_session)
    user_id = user.id

    token = build_token(user_id)

    token_session.add(token)
    await token_session.commit()

    await token_session.delete(token)
    await token_session.commit()

    result = await token_session.execute(select(User).where(User.id == user_id))

    assert result.scalar_one().id == user_id


async def test_delete_replacement_sets_reference_null(token_session):
    user = await create_user(token_session)

    original = build_token(user.id)
    replacement = build_token(
        user.id,
        family_id=original.family_id,
    )

    token_session.add_all([original, replacement])
    await token_session.flush()

    original.revoke()
    original.replaced_by_id = replacement.id

    await token_session.commit()

    await token_session.delete(replacement)
    await token_session.commit()
    await token_session.refresh(original)

    assert original.replaced_by_id is None
    assert original.is_revoked is True


async def test_family_scoped_query(token_session):
    user = await create_user(token_session)

    first_family = uuid4()
    second_family = uuid4()

    token_session.add_all(
        [
            build_token(user.id, family_id=first_family),
            build_token(user.id, family_id=first_family),
            build_token(user.id, family_id=second_family),
        ]
    )

    await token_session.commit()

    result = await token_session.execute(
        select(RefreshToken).where(
            RefreshToken.user_id == user.id,
            RefreshToken.family_id == first_family,
        )
    )

    tokens = result.scalars().all()

    assert len(tokens) == 2
    assert all(token.family_id == first_family for token in tokens)


async def test_lookup_by_token_hash(token_session):
    user = await create_user(token_session)
    token = build_token(user.id)

    token_session.add(token)
    await token_session.commit()

    result = await token_session.execute(
        select(RefreshToken).where(RefreshToken.token_hash == token.token_hash)
    )

    assert result.scalar_one().id == token.id
