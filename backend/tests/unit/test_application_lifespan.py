"""Unit tests for IncidentIQ application startup and shutdown."""

import asyncio
from unittest.mock import Mock, call

import pytest
from app import main as app_main
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncEngine


@pytest.fixture
def lifespan_mocks(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[Mock, Mock]:
    """Replace engine disposal and logging with isolated mocks."""

    mocked_engine = Mock(spec=AsyncEngine)
    mocked_logger = Mock()

    monkeypatch.setattr(
        app_main,
        "engine",
        mocked_engine,
    )

    monkeypatch.setattr(
        app_main,
        "logger",
        mocked_logger,
    )

    return mocked_engine, mocked_logger


def expected_startup_call():
    """Return the application's expected startup log event."""

    return call(
        "application_started",
        application=app_main.settings.app_name,
        environment=app_main.settings.app_env,
    )


class TestApplicationLifespan:
    """Verify application lifecycle and resource cleanup."""

    async def test_normal_startup_and_shutdown(
        self,
        lifespan_mocks,
    ):
        """Dispose the engine when the lifespan exits normally."""

        mocked_engine, mocked_logger = lifespan_mocks

        async with app_main.lifespan(app_main.app):
            assert mocked_logger.info.call_args_list == [
                expected_startup_call(),
            ]

            mocked_engine.dispose.assert_not_awaited()

        mocked_engine.dispose.assert_awaited_once_with()

        assert mocked_logger.info.call_args_list == [
            expected_startup_call(),
            call("application_stopped"),
        ]

    @pytest.mark.parametrize(
        "error_type",
        [
            RuntimeError,
            asyncio.CancelledError,
        ],
    )
    async def test_failed_lifespan_still_disposes_engine(
        self,
        lifespan_mocks,
        error_type,
    ):
        """Dispose the engine even when the lifespan raises."""

        mocked_engine, mocked_logger = lifespan_mocks

        error = error_type("synthetic-lifespan-failure")

        with pytest.raises(error_type) as captured:
            async with app_main.lifespan(app_main.app):
                mocked_engine.dispose.assert_not_awaited()

                raise error

        assert captured.value is error

        mocked_engine.dispose.assert_awaited_once_with()

        assert mocked_logger.info.call_args_list == [
            expected_startup_call(),
            call("application_stopped"),
        ]

    async def test_repeated_lifespan_cycles(
        self,
        lifespan_mocks,
    ):
        """Verify independent startup and shutdown invocations."""

        mocked_engine, mocked_logger = lifespan_mocks

        for cycle in range(2):
            async with app_main.lifespan(app_main.app):
                assert mocked_engine.dispose.await_count == cycle

            assert mocked_engine.dispose.await_count == cycle + 1

        assert mocked_engine.dispose.await_count == 2

        assert mocked_logger.info.call_args_list == [
            expected_startup_call(),
            call("application_stopped"),
            expected_startup_call(),
            call("application_stopped"),
        ]

    async def test_registered_lifespan_with_root_request(
        self,
        lifespan_mocks,
    ):
        """Exercise the registered application lifespan and root API."""

        mocked_engine, mocked_logger = lifespan_mocks

        async with app_main.app.router.lifespan_context(
            app_main.app,
        ):
            transport = ASGITransport(
                app=app_main.app,
            )

            async with AsyncClient(
                transport=transport,
                base_url="http://test",
            ) as client:
                response = await client.get("/")

            assert response.status_code == 200

            assert response.json()["application"] == (app_main.settings.app_name)

            assert response.json()["message"] == ("IncidentIQ API is running")

            assert response.headers.get("X-Request-ID")

            mocked_engine.dispose.assert_not_awaited()

        mocked_engine.dispose.assert_awaited_once_with()

        assert mocked_logger.info.call_args_list == [
            expected_startup_call(),
            call("application_stopped"),
        ]
