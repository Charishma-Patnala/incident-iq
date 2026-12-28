import asyncio
from uuid import uuid4

import pytest
import pytest_asyncio
from app.models.user import User
from app.repositories.exceptions import DuplicateEmailError
from app.repositories.user import UserRepository
from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker

pytestmark = [
    pytest.mark.integration,
    pytest.mark.database,
]

TEST_TIMEOUT = 15
LOCK_OBSERVATION_TIMEOUT = 5


@pytest_asyncio.fixture
async def concurrent_database(test_engine):
    session_factory = async_sessionmaker(
        bind=test_engine,
        expire_on_commit=False,
        autoflush=False,
    )

    prefix = f"repository-{uuid4().hex}-"

    try:
        yield session_factory, prefix

    finally:
        async with session_factory.begin() as session:
            await session.execute(
                delete(User).where(
                    User.email.startswith(
                        prefix,
                        autoescape=True,
                    )
                )
            )


async def create_committed_user(
    session_factory,
    email,
    password_hash="original-hash",
):
    async with session_factory.begin() as session:
        repository = UserRepository(session)

        user = await repository.create(
            email=email,
            full_name="Concurrency Test User",
            password_hash=password_hash,
        )

        return user.id


async def get_committed_user(session_factory, user_id):
    async with session_factory() as session:
        repository = UserRepository(session)

        return await repository.get_by_id(user_id)


async def run_concurrently(*operations):
    """Run independent operations with bounded execution time."""
    async with asyncio.timeout(TEST_TIMEOUT):
        async with asyncio.TaskGroup() as task_group:
            tasks = [task_group.create_task(operation()) for operation in operations]

    return [task.result() for task in tasks]


async def wait_until_blocked(
    session_factory,
    *,
    blocked_pid,
    blocker_pid,
):
    """Observe actual PostgreSQL lock blocking."""
    async with asyncio.timeout(LOCK_OBSERVATION_TIMEOUT):
        async with session_factory() as session:
            while True:
                result = await session.execute(
                    text(
                        """
                        SELECT pg_blocking_pids(:blocked_pid)
                        """
                    ),
                    {"blocked_pid": blocked_pid},
                )

                blocking_pids = result.scalar_one()

                if blocker_pid in blocking_pids:
                    return

                await asyncio.sleep(0.01)


@pytest.mark.parametrize("request_count", [2, 8])
async def test_concurrent_duplicate_registration(
    concurrent_database,
    request_count,
):
    session_factory, prefix = concurrent_database

    email = f"{prefix}duplicate@example.com"

    barrier = asyncio.Barrier(request_count)

    async def register():
        try:
            async with session_factory.begin() as session:
                repository = UserRepository(session)

                # Acquire independent database connections before
                # releasing the concurrent registration barrier.
                await session.execute(text("SELECT 1"))

                await barrier.wait()

                await repository.create(
                    email=email,
                    full_name="Concurrent User",
                    password_hash="test-hash",
                )

            return "created"

        except DuplicateEmailError:
            return "duplicate"

    results = await run_concurrently(*[register for _ in range(request_count)])

    assert results.count("created") == 1
    assert results.count("duplicate") == request_count - 1

    async with session_factory() as session:
        statement = select(func.count()).select_from(User).where(User.email == email)

        assert await session.scalar(statement) == 1


async def test_concurrent_normalized_duplicate_registration(
    concurrent_database,
):
    session_factory, prefix = concurrent_database

    email = f"{prefix}normalized@example.com"

    barrier = asyncio.Barrier(2)

    async def register(candidate_email):
        try:
            async with session_factory.begin() as session:
                repository = UserRepository(session)

                await session.execute(text("SELECT 1"))
                await barrier.wait()

                await repository.create(
                    email=candidate_email,
                    full_name="Concurrent User",
                    password_hash="test-hash",
                )

            return "created"

        except DuplicateEmailError:
            return "duplicate"

    results = await run_concurrently(
        lambda: register(email),
        lambda: register(f" {email.upper()} "),
    )

    assert sorted(results) == ["created", "duplicate"]


async def test_concurrent_distinct_user_registration(
    concurrent_database,
):
    session_factory, prefix = concurrent_database

    barrier = asyncio.Barrier(2)

    async def register(email):
        async with session_factory.begin() as session:
            repository = UserRepository(session)

            await session.execute(text("SELECT 1"))
            await barrier.wait()

            user = await repository.create(
                email=email,
                full_name="Concurrent User",
                password_hash="test-hash",
            )

            return user.id

    user_ids = await run_concurrently(
        lambda: register(f"{prefix}first@example.com"),
        lambda: register(f"{prefix}second@example.com"),
    )

    assert len(set(user_ids)) == 2


@pytest.mark.parametrize("request_count", [2, 8])
async def test_concurrent_password_rehash_has_one_winner(
    concurrent_database,
    request_count,
):
    session_factory, prefix = concurrent_database

    user_id = await create_committed_user(
        session_factory,
        f"{prefix}rehash@example.com",
    )

    barrier = asyncio.Barrier(request_count)

    async def rehash(candidate_hash):
        async with session_factory.begin() as session:
            repository = UserRepository(session)

            await session.execute(text("SELECT 1"))
            await barrier.wait()

            updated = await repository.compare_and_set_password_hash(
                user_id,
                expected_hash="original-hash",
                new_hash=candidate_hash,
            )

        return updated, candidate_hash

    operations = [
        lambda index=index: rehash(f"upgraded-hash-{index}")
        for index in range(request_count)
    ]

    results = await run_concurrently(*operations)

    winners = [candidate_hash for updated, candidate_hash in results if updated]

    assert len(winners) == 1

    stored = await get_committed_user(
        session_factory,
        user_id,
    )

    assert stored.password_hash == winners[0]


async def test_password_change_wins_against_stale_rehash(
    concurrent_database,
):
    session_factory, prefix = concurrent_database

    user_id = await create_committed_user(
        session_factory,
        f"{prefix}password-change@example.com",
    )

    loop = asyncio.get_running_loop()
    contender_pid = loop.create_future()

    async def stale_rehash():
        async with session_factory.begin() as session:
            repository = UserRepository(session)

            pid = await session.scalar(text("SELECT pg_backend_pid()"))

            contender_pid.set_result(pid)

            return await repository.compare_and_set_password_hash(
                user_id,
                expected_hash="original-hash",
                new_hash="stale-rehash",
            )

    async with asyncio.timeout(TEST_TIMEOUT):
        async with asyncio.TaskGroup() as task_group:
            async with session_factory.begin() as session:
                repository = UserRepository(session)

                blocker_pid = await session.scalar(text("SELECT pg_backend_pid()"))

                assert await repository.update_password_hash(
                    user_id,
                    password_hash="changed-password-hash",
                )

                task = task_group.create_task(stale_rehash())

                blocked_pid = await contender_pid

                await wait_until_blocked(
                    session_factory,
                    blocked_pid=blocked_pid,
                    blocker_pid=blocker_pid,
                )

            # Password change committed; waiting rehash resumes.

    assert task.result() is False

    stored = await get_committed_user(
        session_factory,
        user_id,
    )

    assert stored.password_hash == "changed-password-hash"


async def test_deactivation_wins_against_waiting_rehash(
    concurrent_database,
):
    session_factory, prefix = concurrent_database

    user_id = await create_committed_user(
        session_factory,
        f"{prefix}deactivation@example.com",
    )

    loop = asyncio.get_running_loop()
    contender_pid = loop.create_future()

    async def rehash():
        async with session_factory.begin() as session:
            repository = UserRepository(session)

            pid = await session.scalar(text("SELECT pg_backend_pid()"))

            contender_pid.set_result(pid)

            return await repository.compare_and_set_password_hash(
                user_id,
                expected_hash="original-hash",
                new_hash="upgraded-hash",
            )

    async with asyncio.timeout(TEST_TIMEOUT):
        async with asyncio.TaskGroup() as task_group:
            async with session_factory.begin() as session:
                repository = UserRepository(session)

                blocker_pid = await session.scalar(text("SELECT pg_backend_pid()"))

                assert await repository.set_active(
                    user_id,
                    is_active=False,
                )

                task = task_group.create_task(rehash())

                blocked_pid = await contender_pid

                await wait_until_blocked(
                    session_factory,
                    blocked_pid=blocked_pid,
                    blocker_pid=blocker_pid,
                )

            # Deactivation committed before the rehash proceeds.

    assert task.result() is False

    stored = await get_committed_user(
        session_factory,
        user_id,
    )

    assert stored.is_active is False
    assert stored.password_hash == "original-hash"


async def test_user_row_lock_blocks_concurrent_update(
    concurrent_database,
):
    session_factory, prefix = concurrent_database

    user_id = await create_committed_user(
        session_factory,
        f"{prefix}row-lock@example.com",
    )

    loop = asyncio.get_running_loop()
    contender_pid = loop.create_future()

    async def deactivate():
        async with session_factory.begin() as session:
            repository = UserRepository(session)

            pid = await session.scalar(text("SELECT pg_backend_pid()"))

            contender_pid.set_result(pid)

            return await repository.set_active(
                user_id,
                is_active=False,
            )

    async with asyncio.timeout(TEST_TIMEOUT):
        async with asyncio.TaskGroup() as task_group:
            async with session_factory.begin() as session:
                repository = UserRepository(session)

                blocker_pid = await session.scalar(text("SELECT pg_backend_pid()"))

                locked_user = await repository.get_by_id_for_update(user_id)

                assert locked_user is not None

                task = task_group.create_task(deactivate())

                blocked_pid = await contender_pid

                await wait_until_blocked(
                    session_factory,
                    blocked_pid=blocked_pid,
                    blocker_pid=blocker_pid,
                )

                assert not task.done()

            # The user-row lock has now been released.

    assert task.result() is True

    stored = await get_committed_user(
        session_factory,
        user_id,
    )

    assert stored.is_active is False


async def test_different_users_can_update_independently(
    concurrent_database,
):
    session_factory, prefix = concurrent_database

    user_a = await create_committed_user(
        session_factory,
        f"{prefix}user-a@example.com",
    )

    user_b = await create_committed_user(
        session_factory,
        f"{prefix}user-b@example.com",
    )

    async with session_factory.begin() as session:
        repository = UserRepository(session)

        locked_user = await repository.get_by_id_for_update(user_a)

        assert locked_user is not None

        async with asyncio.timeout(LOCK_OBSERVATION_TIMEOUT):
            async with session_factory.begin() as other_session:
                other_repository = UserRepository(other_session)

                assert await other_repository.set_active(
                    user_b,
                    is_active=False,
                )

        assert locked_user.is_active is True

    stored = await get_committed_user(
        session_factory,
        user_b,
    )

    assert stored.is_active is False


async def test_caller_rollback_removes_created_user(
    concurrent_database,
):
    session_factory, prefix = concurrent_database

    email = f"{prefix}rollback@example.com"

    async with session_factory() as session:
        transaction = await session.begin()

        repository = UserRepository(session)

        user = await repository.create(
            email=email,
            full_name="Rollback User",
            password_hash="test-hash",
        )

        user_id = user.id

        await transaction.rollback()

    stored = await get_committed_user(
        session_factory,
        user_id,
    )

    assert stored is None


async def test_caller_rollback_preserves_original_password(
    concurrent_database,
):
    session_factory, prefix = concurrent_database

    user_id = await create_committed_user(
        session_factory,
        f"{prefix}rollback-password@example.com",
    )

    async with session_factory() as session:
        transaction = await session.begin()

        repository = UserRepository(session)

        assert await repository.update_password_hash(
            user_id,
            password_hash="temporary-hash",
        )

        await transaction.rollback()

    stored = await get_committed_user(
        session_factory,
        user_id,
    )

    assert stored.password_hash == "original-hash"


async def test_caller_rollback_preserves_account_status(
    concurrent_database,
):
    session_factory, prefix = concurrent_database

    user_id = await create_committed_user(
        session_factory,
        f"{prefix}rollback-status@example.com",
    )

    async with session_factory() as session:
        transaction = await session.begin()

        repository = UserRepository(session)

        assert await repository.set_active(
            user_id,
            is_active=False,
        )

        await transaction.rollback()

    stored = await get_committed_user(
        session_factory,
        user_id,
    )

    assert stored.is_active is True
