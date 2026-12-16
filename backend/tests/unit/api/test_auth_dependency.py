from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from app.api.dependencies import auth

pytestmark = pytest.mark.unit


def test_testing_environment_rejects_default_service(
    monkeypatch,
):
    factory = MagicMock()

    monkeypatch.setattr(
        auth,
        "settings",
        SimpleNamespace(app_env="testing"),
    )

    monkeypatch.setattr(
        auth,
        "get_authentication_service",
        factory,
    )

    with pytest.raises(
        RuntimeError,
        match="must override get_auth_service",
    ):
        auth.get_auth_service()

    factory.assert_not_called()


@pytest.mark.parametrize(
    "environment",
    [
        "development",
        "staging",
        "production",
    ],
)
def test_non_testing_environment_uses_service_factory(
    monkeypatch,
    environment,
):
    expected_service = MagicMock()
    factory = MagicMock(return_value=expected_service)

    monkeypatch.setattr(
        auth,
        "settings",
        SimpleNamespace(app_env=environment),
    )

    monkeypatch.setattr(
        auth,
        "get_authentication_service",
        factory,
    )

    result = auth.get_auth_service()

    assert result is expected_service

    factory.assert_called_once_with()


async def test_registration_without_override_fails_closed(
    monkeypatch,
):
    from app.main import app
    from httpx import ASGITransport, AsyncClient

    factory = MagicMock()

    monkeypatch.setattr(
        auth,
        "get_authentication_service",
        factory,
    )

    monkeypatch.setattr(
        auth,
        "settings",
        SimpleNamespace(app_env="testing"),
    )

    transport = ASGITransport(
        app=app,
        raise_app_exceptions=False,
    )

    async with AsyncClient(
        transport=transport,
        base_url="http://test",
    ) as client:
        response = await client.post(
            "/api/v1/auth/register",
            json={
                "email": "guard-test@example.com",
                "full_name": "Guard Test User",
                "password": "test-only-password-123",
            },
        )

    assert response.status_code == 500

    assert response.json()["detail"]["code"] == ("INTERNAL_SERVER_ERROR")

    factory.assert_not_called()
