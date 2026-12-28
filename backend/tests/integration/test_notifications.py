"""Inbox isolation, durable outbox, retry and automation regression tests."""

import json
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from app import notification_worker
from app.core.config import settings
from app.models.notification import NotificationDelivery
from app.services.notifications import DeliveryError
from pydantic import SecretStr
from sqlalchemy import select

from .test_incident_mvp import auth
from .test_telemetry import collector_setup as collector_setup

pytestmark = [pytest.mark.integration, pytest.mark.database]


async def test_inbox_receipts_are_per_member_and_tenant(collector_setup, db_session):
    client, owner, outsider, viewer, a, b, service, _ = collector_setup
    body = {"service_id": service, "title": "Checkout issue", "description": "Test"}
    incident = await client.post(a + "/incidents", headers=auth(owner), json=body)
    assert incident.status_code == 201, incident.text
    path = a + "/notifications"
    inbox = await client.get(path, headers=auth(viewer))
    assert inbox.status_code == 200, inbox.text
    assert inbox.headers["cache-control"] == "no-store"
    assert inbox.json()["unread"] == 1
    item = inbox.json()["items"][0]
    read = path + "/" + item["id"] + "/read"
    assert (await client.post(read, headers=auth(viewer))).status_code == 204
    assert (await client.post(read, headers=auth(viewer))).status_code == 204
    assert (
        await client.get(path + "?unread_only=true", headers=auth(viewer))
    ).json() == {"items": [], "unread": 0}
    assert (await client.get(path, headers=auth(owner))).json()["unread"] == 1
    assert (await client.get(path, headers=auth(outsider))).status_code == 403
    assert (await client.get(b + "/notifications", headers=auth(outsider))).json() == {
        "items": [],
        "unread": 0,
    }
    assert (
        await client.post(
            b + "/notifications/" + item["id"] + "/read", headers=auth(outsider)
        )
    ).status_code == 404
    assert (
        await client.get(a + "/notification-deliveries", headers=auth(viewer))
    ).status_code == 403
    assert (
        await client.get(a + "/notification-deliveries", headers=auth(owner))
    ).json() == []
    detail = a + "/incidents/" + incident.json()["id"]
    assert (
        await client.post(
            detail + "/notes", headers=auth(owner), json={"detail": "private note"}
        )
    ).status_code == 200
    assert (await client.get(path, headers=auth(owner))).json()["unread"] == 1


async def test_outbox_retry_and_route_change(collector_setup, db_session, monkeypatch):
    client, owner, outsider, _, a, b, service, _ = collector_setup
    fake_url = "https://hooks.slack.com/services/test/team/fakeSecret"
    monkeypatch.setattr(
        settings,
        "notification_routes_json",
        SecretStr(
            json.dumps(
                {a.split("/")[-1]: {"slack": fake_url, "email": "receiver@example.com"}}
            )
        ),
    )
    response = await client.post(
        a + "/incidents",
        headers=auth(owner),
        json={
            "service_id": service,
            "title": "Private incident content",
            "description": "Internal",
        },
    )
    assert response.status_code == 201, response.text
    jobs = list(await db_session.scalars(select(NotificationDelivery)))
    assert len(jobs) == 2
    assert {job.channel for job in jobs} == {"slack", "email"}
    history = await client.get(a + "/notification-deliveries", headers=auth(owner))
    assert history.status_code == 200
    assert fake_url not in history.text
    assert "route_fingerprint" not in history.text
    assert (
        await client.get(b + "/notification-deliveries", headers=auth(outsider))
    ).json() == []
    calls = []

    def fail(channel, destination, event):
        calls.append(channel)
        raise DeliveryError("transport_error", retryable=True)

    monkeypatch.setattr(notification_worker, "deliver", fail)
    assert await notification_worker.process_one(db_session)
    assert await notification_worker.process_one(db_session)
    assert not await notification_worker.process_one(db_session)
    for job in jobs:
        await db_session.refresh(job)
        assert job.state == "pending" and job.attempts == 1
        assert job.next_attempt_at > datetime.now(UTC)
        job.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
    await db_session.commit()
    # Changed destinations never receive pre-existing queued events.
    monkeypatch.setattr(
        settings,
        "notification_routes_json",
        SecretStr(json.dumps({a.split("/")[-1]: {"slack": fake_url}})),
    )
    monkeypatch.setattr(
        notification_worker,
        "deliver",
        lambda channel, destination, event: calls.append(channel),
    )
    assert await notification_worker.process_one(db_session)
    assert await notification_worker.process_one(db_session)
    for job in jobs:
        await db_session.refresh(job)
    assert {job.channel: job.state for job in jobs} == {
        "slack": "sent",
        "email": "skipped",
    }
    assert len(calls) == 3


async def test_automated_incident_enqueues_once(
    collector_setup, db_session, monkeypatch
):
    client, owner, _, _, a, _, service, path = collector_setup
    monkeypatch.setattr(
        settings,
        "notification_routes_json",
        SecretStr(
            json.dumps(
                {
                    a.split("/")[-1]: {
                        "slack": "https://hooks.slack.com/services/test/team/fakeSecret"
                    }
                }
            )
        ),
    )
    assert (
        await client.patch(
            a + "/services/" + service + "/automation",
            headers=auth(owner),
            json={"auto_incidents": True},
        )
    ).status_code == 200
    key = (await client.post(path, headers=auth(owner), json={"name": "probe"})).json()[
        "token"
    ]
    for latency in [99, 100, 101, 98, 102, 400, 450, 500]:
        result = await client.post(
            "/api/v1/telemetry/observations",
            headers={"Authorization": "Bearer " + key},
            json={
                "metric": "latency_ms",
                "value": latency,
                "observation_id": str(uuid4()),
            },
        )
        assert result.status_code == 201, result.text
    job = (await db_session.scalars(select(NotificationDelivery))).one()
    inbox = (await client.get(a + "/notifications", headers=auth(owner))).json()
    assert inbox["unread"] == 1
    assert inbox["items"][0]["id"] == str(job.event_id)
    incident_id = inbox["items"][0]["incident_id"]
    assert UUID(incident_id)

    # Force permanent failure; no retries are attempted for rejected destinations.
    def reject(*args):
        raise DeliveryError("slack_rejected", retryable=False)

    monkeypatch.setattr(notification_worker, "deliver", reject)
    assert await notification_worker.process_one(db_session)
    await db_session.refresh(job)
    assert job.state == "failed" and job.attempts == 1
    assert not await notification_worker.process_one(db_session)


async def test_event_outbox_rollback_and_bounded_retries(
    collector_setup, db_session, monkeypatch
):
    from app.models.incident import Incident, IncidentEvent
    from app.services.notifications import record_event

    client, owner, _, _, a, _, service, _ = collector_setup
    owner_headers = auth(owner)
    response = await client.post(
        a + "/incidents",
        headers=owner_headers,
        json={"service_id": service, "title": "Retry", "description": "test"},
    )
    assert response.status_code == 201
    incident_id = UUID(response.json()["id"])
    organization = a.split("/")[-1]
    monkeypatch.setattr(
        settings,
        "notification_routes_json",
        SecretStr(
            json.dumps(
                {organization: {"slack": "https://hooks.slack.com/services/a/b/c"}}
            )
        ),
    )
    incident = await db_session.get(Incident, incident_id)
    await record_event(
        db_session, incident, owner.id, "status_changed", "test rollback"
    )
    await db_session.flush()
    assert (await db_session.scalars(select(NotificationDelivery))).one()
    await db_session.rollback()
    assert not list(await db_session.scalars(select(NotificationDelivery)))
    assert len(list(await db_session.scalars(select(IncidentEvent)))) == 1

    response = await client.patch(
        a + "/incidents/" + str(incident_id) + "/status",
        headers=owner_headers,
        json={"status": "investigating"},
    )
    assert response.status_code == 200
    job = (await db_session.scalars(select(NotificationDelivery))).one()

    def fail(*args):
        raise DeliveryError("transport_error", retryable=True)

    monkeypatch.setattr(notification_worker, "deliver", fail)
    for attempt in range(1, 6):
        job.next_attempt_at = datetime.now(UTC) - timedelta(seconds=1)
        await db_session.commit()
        assert await notification_worker.process_one(db_session)
        await db_session.refresh(job)
        assert job.attempts == attempt
        assert job.state == ("failed" if attempt == 5 else "pending")
    assert job.finished_at
    assert not await notification_worker.process_one(db_session)
