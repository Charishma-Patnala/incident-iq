"""Unit tests for the production database session dependency."""

import asyncio
from contextlib import asynccontextmanager
from unittest.mock import MagicMock, Mock

import pytest
from app.database import session as database_session
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession


def make_session_context() -> tuple[MagicMock, MagicMock]:
    """Create an isolated mock session and async context manager."""

    session = MagicMock(spec=AsyncSession)

    context = MagicMock()
    context.__aenter__.return_value = session
    context.__aexit__.return_value = False

    return session, context


@pytest.fixture
def dependency_mocks(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[MagicMock, MagicMock, Mock]:
    """Replace the default application session factory safely."""

    session, context = make_session_context()

    factory = Mock(return_value=context)

    monkeypatch.setattr(
        database_session,
        "AsyncSessionLocal",
        factory,
    )

    return session, context, factory


class TestDatabaseSessionDependency:
    """Verify production request-session lifecycle behavior."""

    async def test_successful_dependency_scope(
        self,
        dependency_mocks,
    ):
        """Yield the acquired session and close its context."""

        session, context, factory = dependency_mocks

        async with asynccontextmanager(
            database_session.get_db,
        )() as acquired_session:
            assert acquired_session is session

            context.__aenter__.assert_awaited_once()
            context.__aexit__.assert_not_awaited()

        factory.assert_called_once_with()

        context.__aexit__.assert_awaited_once_with(
            None,
            None,
            None,
        )

        session.commit.assert_not_awaited()
        session.rollback.assert_not_awaited()

    @pytest.mark.parametrize(
        "error_type",
        [
            RuntimeError,
            SQLAlchemyError,
        ],
    )
    async def test_exception_rolls_back_and_propagates(
        self,
        dependency_mocks,
        error_type,
    ):
        """Rollback failed operations without suppressing exceptions."""

        session, context, factory = dependency_mocks

        error = error_type("synthetic-session-failure")

        with pytest.raises(error_type) as captured:
            async with asynccontextmanager(
                database_session.get_db,
            )() as acquired_session:
                assert acquired_session is session

                raise error

        assert captured.value is error

        factory.assert_called_once_with()

        session.rollback.assert_awaited_once_with()
        session.commit.assert_not_awaited()

        context.__aenter__.assert_awaited_once()
        context.__aexit__.assert_awaited_once()

    async def test_cancellation_propagates_and_exits_context(
        self,
        dependency_mocks,
    ):
        """Cancellation must not prevent async context cleanup."""

        session, context, factory = dependency_mocks

        cancellation = asyncio.CancelledError(
            "synthetic-session-cancellation",
        )

        with pytest.raises(asyncio.CancelledError) as captured:
            async with asynccontextmanager(
                database_session.get_db,
            )() as acquired_session:
                assert acquired_session is session

                raise cancellation

        assert captured.value is cancellation

        factory.assert_called_once_with()

        context.__aenter__.assert_awaited_once()
        context.__aexit__.assert_awaited_once()

        session.commit.assert_not_awaited()

    async def test_separate_dependency_scopes_use_separate_sessions(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ):
        """Every dependency acquisition uses its own session."""

        first_session, first_context = make_session_context()

        second_session, second_context = make_session_context()

        factory = Mock(
            side_effect=[
                first_context,
                second_context,
            ],
        )

        monkeypatch.setattr(
            database_session,
            "AsyncSessionLocal",
            factory,
        )

        async with asynccontextmanager(
            database_session.get_db,
        )() as active_first:
            async with asynccontextmanager(
                database_session.get_db,
            )() as active_second:
                assert active_first is first_session
                assert active_second is second_session

                assert active_first is not active_second

                first_context.__aexit__.assert_not_awaited()
                second_context.__aexit__.assert_not_awaited()

        assert factory.call_count == 2

        first_context.__aexit__.assert_awaited_once()
        second_context.__aexit__.assert_awaited_once()

        first_session.commit.assert_not_awaited()
        second_session.commit.assert_not_awaited()

    async def test_session_factory_failure_propagates(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ):
        """A failed session acquisition must not yield a session."""

        error = RuntimeError(
            "synthetic-session-acquisition-failure",
        )

        factory = Mock(side_effect=error)

        monkeypatch.setattr(
            database_session,
            "AsyncSessionLocal",
            factory,
        )

        with pytest.raises(RuntimeError) as captured:
            async with asynccontextmanager(
                database_session.get_db,
            )():
                pytest.fail(
                    "A session must not be yielded after acquisition failure",
                )

        assert captured.value is error

        factory.assert_called_once_with()
