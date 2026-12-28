"""Provider calls are mocked; no test sends a real message."""

import json
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from app.core.config import settings
from app.services import notifications
from app.services.notifications import DeliveryError
from pydantic import SecretStr


def event():
    return SimpleNamespace(
        id=uuid4(), incident_id=uuid4(), action="created", detail="private content"
    )


def test_slack_generic_message_and_no_redirect(monkeypatch):
    connection = MagicMock()
    connection.getresponse.return_value.status = 200
    factory = MagicMock(return_value=connection)
    monkeypatch.setattr(notifications.http.client, "HTTPSConnection", factory)
    item = event()
    notifications.deliver("slack", "https://hooks.slack.com/services/a/b/c", item)
    assert factory.call_args.args == ("hooks.slack.com",)
    assert connection.request.call_args.args == ("POST", "/services/a/b/c")
    text = json.loads(connection.request.call_args.kwargs["body"])["text"]
    assert str(item.id) in text
    assert "private content" not in text
    connection.close.assert_called_once()
    connection.getresponse.return_value.status = 302
    with pytest.raises(DeliveryError) as caught:
        notifications.deliver("slack", "https://hooks.slack.com/services/a/b/c", item)
    assert not caught.value.retryable


def test_slack_rate_limit_retry(monkeypatch):
    connection = MagicMock()
    connection.getresponse.return_value.status = 429
    monkeypatch.setattr(
        notifications.http.client, "HTTPSConnection", lambda *a, **k: connection
    )
    with pytest.raises(DeliveryError) as caught:
        notifications.deliver(
            "slack", "https://hooks.slack.com/services/a/b/c", event()
        )
    assert caught.value.retryable


@pytest.mark.parametrize("port", [465, 587])
def test_email_tls_before_auth(monkeypatch, port):
    transport = MagicMock()
    monkeypatch.setattr(settings, "notification_smtp_host", "smtp.example.com")
    monkeypatch.setattr(settings, "notification_smtp_port", port)
    monkeypatch.setattr(settings, "notification_smtp_sender", "sender@example.com")
    monkeypatch.setattr(settings, "notification_smtp_username", SecretStr("test-user"))
    monkeypatch.setattr(
        settings, "notification_smtp_password", SecretStr("test-password")
    )
    factory = MagicMock(return_value=transport)
    monkeypatch.setattr(
        notifications.smtplib, "SMTP_SSL" if port == 465 else "SMTP", factory
    )
    notifications.deliver("email", "receiver@example.com", event())
    assert factory.call_args.args == ("smtp.example.com", port)
    actions = [call[0] for call in transport.mock_calls]
    if port == 587:
        assert actions.index("starttls") < actions.index("login")
        assert actions.index("login") < actions.index("send_message")
    else:
        assert factory.call_args.kwargs["context"].check_hostname
    mail = transport.send_message.call_args.args[0]
    assert mail["To"] == "receiver@example.com"
    assert "private content" not in mail.get_content()
    assert "test-password" not in str(mail)
