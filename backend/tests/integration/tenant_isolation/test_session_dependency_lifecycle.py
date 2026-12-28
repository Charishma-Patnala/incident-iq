"""PostgreSQL integration tests for production session lifecycle."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from app.database import session as database_session
from app.models.organization import Organization
from sqlalchemy import delete, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)


@dataclass(frozen=True, slots=True)
class LifecycleRecord:
    """Provide a unique synthetic organization for lifecycle tests."""

    organization_id: UUID
    slug: str

    def build(self) -> Organization:
        """Create a new organization instance."""

        return Organization(
            id=self.organization_id,
            name="Session Lifecycle Integration Organization",
            slug=self.slug,
        )


@pytest_asyncio.fixture
async def scoped_session_factory(
    test_engine: AsyncEngine,
    monkeypatch: pytest.MonkeyPatch,
) -> async_sessionmaker[AsyncSession]:
    """Redirect the production dependency to the guarded test engine."""

    async with test_engine.connect() as connection:
        identity = (
            await connection.execute(
                text(
                    "SELECT current_database(), current_user",
                ),
            )
        ).one()

    if tuple(identity) != (
        "incidentiq_test",
        "incident_test",
    ):
        pytest.fail(
            "Session lifecycle tests require the dedicated test database",
        )

    factory = database_session.create_session_factory(
        test_engine,
    )

    monkeypatch.setattr(
        database_session,
        "AsyncSessionLocal",
        factory,
    )

    return factory


@pytest_asyncio.fixture
async def lifecycle_record(
    scoped_session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[LifecycleRecord]:
    """Create unique fixture metadata with narrowly scoped cleanup."""

    organization_id = uuid4()

    record = LifecycleRecord(
        organization_id=organization_id,
        slug=f"lifecycle20-{organization_id.hex}",
    )

    try:
        yield record

    finally:
        async with scoped_session_factory.begin() as session:
            await session.execute(
                delete(Organization).where(
                    Organization.id == record.organization_id,
                    Organization.slug == record.slug,
                ),
            )


async def assert_record_absent(
    session_factory: async_sessionmaker[AsyncSession],
    record: LifecycleRecord,
) -> None:
    """Verify record absence using a separate database session."""

    async with session_factory() as verification_session:
        result = await verification_session.get(
            Organization,
            record.organization_id,
        )

        assert result is None


class TestProductionSessionDependencyLifecycle:
    """Exercise real PostgreSQL sessions through production get_db."""

    async def test_dependency_uses_verified_test_database(
        self,
        scoped_session_factory,
    ):
        """The acquired session must target the dedicated database."""

        async with asynccontextmanager(
            database_session.get_db,
        )() as session:
            identity = (
                await session.execute(
                    text(
                        "SELECT current_database(), current_user",
                    ),
                )
            ).one()

            assert tuple(identity) == (
                "incidentiq_test",
                "incident_test",
            )

            assert session.in_transaction()

        assert not session.in_transaction()

    async def test_normal_exit_rolls_back_uncommitted_changes(
        self,
        scoped_session_factory,
        lifecycle_record: LifecycleRecord,
    ):
        """Normal dependency exit must not commit pending changes."""

        async with asynccontextmanager(
            database_session.get_db,
        )() as session:
            session.add(lifecycle_record.build())

            await session.flush()

            organization_id = await session.scalar(
                select(Organization.id).where(
                    Organization.id == lifecycle_record.organization_id,
                ),
            )

            assert organization_id == (lifecycle_record.organization_id)

            assert session.in_transaction()

        assert not session.in_transaction()

        await assert_record_absent(
            scoped_session_factory,
            lifecycle_record,
        )

    async def test_application_failure_rolls_back_changes(
        self,
        scoped_session_factory,
        lifecycle_record: LifecycleRecord,
    ):
        """Application errors must rollback the active transaction."""

        error = RuntimeError(
            "synthetic-lifecycle-application-failure",
        )

        with pytest.raises(RuntimeError) as captured:
            async with asynccontextmanager(
                database_session.get_db,
            )() as session:
                session.add(lifecycle_record.build())

                await session.flush()

                assert session.in_transaction()

                raise error

        assert captured.value is error

        assert not session.in_transaction()

        await assert_record_absent(
            scoped_session_factory,
            lifecycle_record,
        )

    async def test_database_failure_allows_subsequent_session(
        self,
        scoped_session_factory,
    ):
        """An aborted transaction must not affect later sessions."""

        with pytest.raises(DBAPIError) as captured:
            async with asynccontextmanager(
                database_session.get_db,
            )() as failed_session:
                await failed_session.execute(
                    text("SELECT 1 / 0"),
                )

        assert (
            getattr(
                captured.value.orig,
                "sqlstate",
                None,
            )
            == "22012"
        )

        assert not failed_session.in_transaction()

        async with asynccontextmanager(
            database_session.get_db,
        )() as recovery_session:
            assert recovery_session is not failed_session

            result = await recovery_session.scalar(
                text("SELECT 1"),
            )

            assert result == 1

        assert not recovery_session.in_transaction()

    async def test_cancelled_task_rolls_back_and_releases_session(
        self,
        scoped_session_factory,
        lifecycle_record: LifecycleRecord,
    ):
        """Cancel an active task without leaking uncommitted data."""

        ready = asyncio.Event()
        hold = asyncio.Event()

        acquired_sessions: list[AsyncSession] = []

        async def operation() -> None:
            async with asynccontextmanager(
                database_session.get_db,
            )() as session:
                acquired_sessions.append(session)

                session.add(lifecycle_record.build())

                await session.flush()

                ready.set()

                await hold.wait()

        task = asyncio.create_task(operation())

        try:
            await asyncio.wait_for(
                ready.wait(),
                timeout=10,
            )

            assert len(acquired_sessions) == 1

            assert acquired_sessions[0].in_transaction()

            await assert_record_absent(
                scoped_session_factory,
                lifecycle_record,
            )

            task.cancel()

            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(
                    task,
                    timeout=10,
                )

            assert task.cancelled()

            assert not acquired_sessions[0].in_transaction()

        finally:
            if not task.done():
                task.cancel()

            await asyncio.gather(
                task,
                return_exceptions=True,
            )

        await assert_record_absent(
            scoped_session_factory,
            lifecycle_record,
        )
