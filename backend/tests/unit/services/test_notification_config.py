"""Operator route validation and transport isolation."""

import json
from uuid import uuid4

import pytest
from app.core.notification_config import parse_routes


@pytest.mark.parametrize(
    "route",
    [
        {"slack": "https://evil.example.com/services/a/b/c"},
        {"slack": "https://hooks.slack.com.evil.example.com/services/a/b/c"},
        {"slack": "https://hooks.slack.com/services/a/b/c?secret=1"},
        {"slack": "http://hooks.slack.com/services/a/b/c"},
        {"slack": "https://hooks.slack.com/services/a/b/c\n"},
        {"email": "legit@example.com\nBcc: other@example.com"},
        {"email": "one@example.com,two@example.com"},
        {"email": None},
        {"other": "value"},
        {},
    ],
)
def test_invalid_routes(route):
    with pytest.raises(ValueError, match="Invalid notification route configuration"):
        parse_routes(json.dumps({str(uuid4()): route}))


def test_valid_operator_route():
    organization = uuid4()
    value = {
        "slack": "https://hooks.slack.com/services/a/b/c",
        "email": "alerts@example.com",
    }
    routes = parse_routes(json.dumps({str(organization): value}))
    assert routes[organization].email == value["email"]
    assert routes[organization].slack == value["slack"]
    assert value["slack"] not in repr(routes)


def test_empty_routes_are_disabled():
    assert parse_routes("") == {}
    assert parse_routes("{}") == {}


def test_smtp_port_env_coercion(monkeypatch):
    from app.core.config import Settings

    monkeypatch.setenv("NOTIFICATION_SMTP_PORT", "465")
    assert Settings().notification_smtp_port == 465
    monkeypatch.setenv("NOTIFICATION_SMTP_PORT", "25")
    with pytest.raises(ValueError, match="SMTP port must be 465 or 587"):
        Settings()
