"""Transactional event recording and isolated, operator-configured delivery."""

import hashlib
import hmac
import http.client
import json
import smtplib
import ssl
from email.message import EmailMessage
from uuid import UUID

from app.core.config import settings
from app.core.notification_config import parse_routes
from app.models.incident import Incident, IncidentEvent
from app.models.notification import NotificationDelivery
from sqlalchemy.ext.asyncio import AsyncSession

INBOX_ACTIONS = ("created", "status_changed", "assignment_changed", "severity_changed")
EXTERNAL_ACTIONS = ("created", "status_changed")


def destinations(organization_id: UUID) -> dict[str, str]:
    route = parse_routes(settings.notification_routes_json.get_secret_value()).get(
        organization_id
    )
    if route is None:
        return {}
    return {
        key: value
        for key, value in (("slack", route.slack), ("email", route.email))
        if value
    }


def fingerprint(channel: str, destination: str) -> str:
    parts = [channel, destination]
    if channel == "email":
        parts.extend(
            [
                settings.notification_smtp_host,
                str(settings.notification_smtp_port),
                settings.notification_smtp_sender,
            ]
        )
    return hmac.new(
        settings.jwt_secret_key.get_secret_value().encode(),
        json.dumps(parts).encode(),
        hashlib.sha256,
    ).hexdigest()


async def record_event(
    session: AsyncSession,
    incident: Incident,
    actor_id: UUID | None,
    action: str,
    detail: str,
) -> None:
    """Store the audit event and any external jobs in the same transaction."""
    event = IncidentEvent(
        organization_id=incident.organization_id,
        incident_id=incident.id,
        actor_id=actor_id,
        action=action,
        detail=detail,
    )
    session.add(event)
    if action in EXTERNAL_ACTIONS:
        routes = destinations(incident.organization_id)
        if routes:
            await session.flush()
            for channel, destination in routes.items():
                session.add(
                    NotificationDelivery(
                        organization_id=incident.organization_id,
                        event_id=event.id,
                        channel=channel,
                        route_fingerprint=fingerprint(channel, destination),
                    )
                )


class DeliveryError(Exception):
    def __init__(self, code: str, *, retryable: bool):
        super().__init__(code)
        self.code = code
        self.retryable = retryable


def deliver(channel: str, destination: str, event: IncidentEvent) -> None:
    """No user-authored titles, notes, URLs or recipient data in external messages."""
    action = (
        "Incident opened" if event.action == "created" else "Incident status changed"
    )
    message = (
        f"IncidentIQ: {action}. Incident ID: {event.incident_id}. "
        f"Event ID: {event.id}. Sign in to IncidentIQ to review."
    )
    try:
        if channel == "slack":
            # Config validated against exact Slack HTTPS host; no redirects or proxy.
            connection = http.client.HTTPSConnection(
                "hooks.slack.com", timeout=8, context=ssl.create_default_context()
            )
            try:
                path = destination.removeprefix("https://hooks.slack.com")
                connection.request(
                    "POST",
                    path,
                    body=json.dumps({"text": message}),
                    headers={"Content-Type": "application/json"},
                )
                status = connection.getresponse().status
            finally:
                connection.close()
            if not 200 <= status < 300:
                raise DeliveryError(
                    "slack_rejected", retryable=status == 429 or status >= 500
                )
        elif channel == "email":
            mail = EmailMessage()
            mail["From"] = settings.notification_smtp_sender
            mail["To"] = destination
            mail["Subject"] = "IncidentIQ incident update"
            mail["Message-ID"] = f"<{event.id}@incidentiq.invalid>"
            mail.set_content(message)
            context = ssl.create_default_context()
            if settings.notification_smtp_port == 465:
                transport = smtplib.SMTP_SSL(
                    settings.notification_smtp_host, 465, timeout=8, context=context
                )
            else:
                transport = smtplib.SMTP(
                    settings.notification_smtp_host, 587, timeout=8
                )
            with transport:
                if settings.notification_smtp_port == 587:
                    transport.ehlo()
                    transport.starttls(context=context)
                    transport.ehlo()
                transport.login(
                    settings.notification_smtp_username.get_secret_value(),
                    settings.notification_smtp_password.get_secret_value(),
                )
                transport.send_message(mail)
        else:
            raise DeliveryError("invalid_channel", retryable=False)
    except smtplib.SMTPRecipientsRefused as exc:
        codes = [code for code, _ in exc.recipients.values()]
        raise DeliveryError(
            "email_rejected", retryable=any(400 <= code < 500 for code in codes)
        ) from None
    except smtplib.SMTPResponseException as exc:
        raise DeliveryError(
            "email_rejected", retryable=400 <= exc.smtp_code < 500
        ) from None
    except ssl.SSLCertVerificationError:
        raise DeliveryError("tls_verification", retryable=False) from None
    except (OSError, http.client.HTTPException, smtplib.SMTPException):
        raise DeliveryError("transport_error", retryable=True) from None
