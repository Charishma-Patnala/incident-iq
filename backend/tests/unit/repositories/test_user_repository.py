from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from app.models.user import User
from app.repositories.exceptions import (
    DuplicateEmailError,
    RepositoryError,
)
from app.repositories.user import (
    UserRepository,
    is_duplicate_email_error,
    normalize_user_email,
    validate_password_hash,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

pytestmark = pytest.mark.unit


@pytest.fixture
def session():
    mock_session = MagicMock(spec=AsyncSession)

    @asynccontextmanager
    async def nested_transaction():
        yield

    mock_session.begin_nested.side_effect = nested_transaction

    return mock_session


@pytest.fixture
def repository(session):
    return UserRepository(session)


def make_integrity_error(
    *,
    sqlstate="23505",
    constraint="uq_users_email",
):
    original = Exception("Database constraint violation")
    original.sqlstate = sqlstate
    original.constraint_name = constraint

    return IntegrityError(
        statement=None,
        params=None,
        orig=original,
    )


@pytest.mark.parametrize(
    ("email", "expected"),
    [
        ("user@example.com", "user@example.com"),
        ("USER@EXAMPLE.COM", "user@example.com"),
        (" User@Example.com ", "user@example.com"),
        ("\tUser@Example.com\n", "user@example.com"),
        ("a" * 254, "a" * 254),
    ],
)
def test_normalize_user_email(email, expected):
    assert normalize_user_email(email) == expected


@pytest.mark.parametrize(
    "email",
    [None, 123, True, [], {}, b"user@example.com"],
)
def test_normalize_email_rejects_non_strings(email):
    with pytest.raises(TypeError):
        normalize_user_email(email)


@pytest.mark.parametrize(
    "email",
    ["", " ", "\t\n", "a" * 255, "user\x00@example.com"],
)
def test_normalize_email_rejects_invalid_values(email):
    with pytest.raises(ValueError):
        normalize_user_email(email)


@pytest.mark.parametrize(
    "password_hash",
    [
        "$argon2id$v=19$example",
        "test-hash",
        "a" * 255,
    ],
)
def test_validate_password_hash(password_hash):
    assert validate_password_hash(password_hash) is None


@pytest.mark.parametrize(
    "password_hash",
    [None, 123, True, [], {}, b"hash"],
)
def test_password_hash_rejects_non_strings(password_hash):
    with pytest.raises(TypeError):
        validate_password_hash(password_hash)


@pytest.mark.parametrize(
    "password_hash",
    ["", " ", "\t\n", "a" * 256, "hash\x00value"],
)
def test_password_hash_rejects_invalid_values(password_hash):
    with pytest.raises(ValueError):
        validate_password_hash(password_hash)


def test_duplicate_email_exception_hierarchy():
    error = DuplicateEmailError()

    assert isinstance(error, RepositoryError)
    assert str(error) == "A user with this email already exists"


def test_duplicate_email_error_detected():
    error = make_integrity_error()

    assert is_duplicate_email_error(error) is True


@pytest.mark.parametrize(
    ("sqlstate", "constraint"),
    [
        ("23505", "users_pkey"),
        ("23505", "another_unique_constraint"),
        ("23502", "uq_users_email"),
        ("23503", "uq_users_email"),
        ("23514", "uq_users_email"),
        (None, "uq_users_email"),
        ("23505", None),
    ],
)
def test_unrelated_integrity_errors_not_translated(
    sqlstate,
    constraint,
):
    error = make_integrity_error(
        sqlstate=sqlstate,
        constraint=constraint,
    )

    assert is_duplicate_email_error(error) is False


def test_duplicate_error_detected_in_exception_cause():
    driver_error = Exception("Driver error")
    driver_error.constraint_name = "uq_users_email"

    wrapper = Exception("Adapter error")
    wrapper.sqlstate = "23505"
    wrapper.__cause__ = driver_error

    error = IntegrityError(None, None, wrapper)

    assert is_duplicate_email_error(error) is True


def test_duplicate_error_detected_from_diagnostics():
    original = Exception("Database error")
    original.pgcode = "23505"
    original.diag = SimpleNamespace(constraint_name="uq_users_email")

    error = IntegrityError(None, None, original)

    assert is_duplicate_email_error(error) is True


def test_error_without_database_metadata():
    error = IntegrityError(
        None,
        None,
        Exception("Unknown database error"),
    )

    assert is_duplicate_email_error(error) is False


def test_cyclic_exception_chain_terminates():
    original = Exception("Database error")
    original.__cause__ = original

    error = IntegrityError(None, None, original)

    assert is_duplicate_email_error(error) is False


@pytest.mark.asyncio
async def test_create_normalizes_user(repository, session):
    user = await repository.create(
        email=" User@Example.com ",
        full_name=" Test User ",
        password_hash="test-hash",
    )

    assert isinstance(user, User)
    assert user.email == "user@example.com"
    assert user.full_name == "Test User"
    assert user.password_hash == "test-hash"
    assert user.is_active is True

    session.add.assert_called_once_with(user)
    assert session.flush.await_count == 2
    session.begin_nested.assert_called_once()
    session.commit.assert_not_awaited()
    session.rollback.assert_not_awaited()


@pytest.mark.asyncio
async def test_create_translates_duplicate_email(
    repository,
    session,
):
    session.flush.side_effect = [
        None,
        make_integrity_error(),
    ]

    with pytest.raises(DuplicateEmailError):
        await repository.create(
            email="user@example.com",
            full_name="Test User",
            password_hash="test-hash",
        )

    session.commit.assert_not_awaited()
    session.rollback.assert_not_awaited()


@pytest.mark.asyncio
async def test_create_preserves_unrelated_integrity_error(
    repository,
    session,
):
    original = make_integrity_error(
        constraint="users_pkey",
    )

    session.flush.side_effect = [None, original]

    with pytest.raises(IntegrityError) as captured:
        await repository.create(
            email="user@example.com",
            full_name="Test User",
            password_hash="test-hash",
        )

    assert captured.value is original


@pytest.mark.asyncio
async def test_create_does_not_translate_preflush_error(
    repository,
    session,
):
    original = make_integrity_error()
    session.flush.side_effect = original

    with pytest.raises(IntegrityError) as captured:
        await repository.create(
            email="user@example.com",
            full_name="Test User",
            password_hash="test-hash",
        )

    assert captured.value is original
    session.begin_nested.assert_not_called()
    session.add.assert_not_called()


@pytest.mark.asyncio
async def test_create_rejects_invalid_hash_before_database_access(
    repository,
    session,
):
    with pytest.raises(ValueError):
        await repository.create(
            email="user@example.com",
            full_name="Test User",
            password_hash="",
        )

    session.add.assert_not_called()
    session.flush.assert_not_awaited()


@pytest.mark.asyncio
async def test_get_by_id_returns_user(repository, session):
    user = MagicMock(spec=User)
    result = MagicMock()
    result.scalar_one_or_none.return_value = user

    session.execute.return_value = result

    assert await repository.get_by_id(uuid4()) is user


@pytest.mark.asyncio
async def test_get_by_email_normalizes_query(repository, session):
    result = MagicMock()
    result.scalar_one_or_none.return_value = None

    session.execute.return_value = result

    assert await repository.get_by_email(" USER@EXAMPLE.COM ") is None

    statement = session.execute.await_args.args[0]
    parameters = statement.compile().params

    assert "user@example.com" in parameters.values()


@pytest.mark.asyncio
async def test_get_by_id_for_update_requests_row_lock(
    repository,
    session,
):
    result = MagicMock()
    result.scalar_one_or_none.return_value = None

    session.execute.return_value = result

    await repository.get_by_id_for_update(uuid4())

    statement = session.execute.await_args.args[0]

    assert "FOR UPDATE" in str(statement)


@pytest.mark.asyncio
async def test_set_active_rejects_non_boolean(
    repository,
    session,
):
    with pytest.raises(TypeError):
        await repository.set_active(
            uuid4(),
            is_active="false",
        )

    session.execute.assert_not_awaited()


@pytest.mark.asyncio
async def test_set_active_missing_user(repository, session):
    repository.get_by_id_for_update = AsyncMock(return_value=None)

    assert (
        await repository.set_active(
            uuid4(),
            is_active=False,
        )
        is False
    )

    session.flush.assert_not_awaited()


@pytest.mark.asyncio
async def test_set_active_updates_user(repository, session):
    user = SimpleNamespace(is_active=True)

    repository.get_by_id_for_update = AsyncMock(return_value=user)

    assert (
        await repository.set_active(
            uuid4(),
            is_active=False,
        )
        is True
    )

    assert user.is_active is False
    session.flush.assert_awaited_once()
    session.commit.assert_not_awaited()


@pytest.mark.asyncio
async def test_set_active_is_idempotent(repository, session):
    user = SimpleNamespace(is_active=False)

    repository.get_by_id_for_update = AsyncMock(return_value=user)

    assert (
        await repository.set_active(
            uuid4(),
            is_active=False,
        )
        is True
    )

    session.flush.assert_not_awaited()


@pytest.mark.asyncio
async def test_update_password_hash_missing_user(
    repository,
    session,
):
    repository.get_by_id_for_update = AsyncMock(return_value=None)

    assert (
        await repository.update_password_hash(
            uuid4(),
            password_hash="new-hash",
        )
        is False
    )

    session.flush.assert_not_awaited()


@pytest.mark.asyncio
async def test_update_password_hash_updates_user(
    repository,
    session,
):
    user = SimpleNamespace(password_hash="old-hash")

    repository.get_by_id_for_update = AsyncMock(return_value=user)

    assert (
        await repository.update_password_hash(
            uuid4(),
            password_hash="new-hash",
        )
        is True
    )

    assert user.password_hash == "new-hash"
    session.flush.assert_awaited_once()
    session.commit.assert_not_awaited()


@pytest.mark.parametrize("matched", [True, False])
@pytest.mark.asyncio
async def test_compare_and_set_returns_match_result(
    repository,
    session,
    matched,
):
    user_id = uuid4()

    result = MagicMock()
    result.scalar_one_or_none.return_value = user_id if matched else None

    session.execute.return_value = result

    updated = await repository.compare_and_set_password_hash(
        user_id,
        expected_hash="old-hash",
        new_hash="new-hash",
    )

    assert updated is matched
    session.execute.assert_awaited_once()
    session.commit.assert_not_awaited()
