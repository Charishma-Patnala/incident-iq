"""Credential lifecycle, retry safety and organization isolation."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from app.api.dependencies.current_user import get_current_user_db
from app.api.v1.endpoints import telemetry
from app.main import app
from app.models.telemetry import CollectorKey
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from .test_incident_mvp import auth, create_user

pytestmark = [pytest.mark.integration, pytest.mark.database]


@pytest.fixture
async def collector_setup(db_session, monkeypatch):
    owner = await create_user(db_session, "Owner")
    outsider = await create_user(db_session, "Outsider")
    viewer = await create_user(db_session, "Viewer")
    await db_session.commit()

    async def override():
        yield db_session

    monkeypatch.setitem(app.dependency_overrides, get_current_user_db, override)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:

        async def organization(user):
            response = await client.post(
                "/api/v1/organizations",
                headers=auth(user),
                json={"name": "Operations", "slug": f"a-{uuid4().hex}"},
            )
            assert response.status_code == 201, response.text
            return "/api/v1/organizations/" + response.json()["id"]

        a, b = await organization(owner), await organization(outsider)
        response = await client.post(
            a + "/members",
            headers=auth(owner),
            json={"email": viewer.email, "role": "viewer"},
        )
        assert response.status_code == 201
        response = await client.post(
            a + "/services",
            headers=auth(owner),
            json={"name": "API"},
        )
        assert response.status_code == 201
        service = response.json()["id"]
        path = f"{a}/services/{service}/collectors"
        yield client, owner, outsider, viewer, a, b, service, path


async def test_collector_lifecycle_and_correlation(collector_setup, db_session):
    client, owner, outsider, viewer, a, b, service, path = collector_setup
    response = await client.post(path, headers=auth(viewer), json={"name": "Forbidden"})
    assert response.status_code == 403
    response = await client.post(path, headers=auth(owner), json={"name": "HTTP probe"})
    assert response.status_code == 201, response.text
    assert response.headers["cache-control"] == "no-store"
    key = response.json()
    token = key["token"]
    headers = {"Authorization": "Bearer " + token}
    stored = await db_session.get(CollectorKey, UUID(key["id"]))
    assert stored.secret_hash == telemetry.digest(token)
    assert stored.secret_hash != token
    listed = await client.get(path, headers=auth(owner))
    assert listed.json() == [{k: v for k, v in key.items() if k != "token"}]
    assert "secret_hash" not in listed.text
    assert (await client.get(path, headers=auth(outsider))).status_code == 403
    assert (await client.get(path, headers=headers)).status_code == 401
    assert (await client.get(a + "/alert-groups", headers=headers)).status_code == 401
    url = "/api/v1/telemetry/observations"

    async def observation(value, observation_id=None):
        body = {
            "metric": "latency_ms",
            "value": value,
            "observation_id": str(observation_id or uuid4()),
        }
        response = await client.post(url, headers=headers, json=body)
        assert response.status_code == 201, response.text
        return response.json()

    invalid = {"metric": "latency_ms", "value": 100, "observation_id": str(uuid4())}
    assert (await client.post(url, json=invalid)).status_code == 401
    assert (
        await client.post(url, headers=auth(owner), json=invalid)
    ).status_code == 401
    assert (
        await client.post(
            url, headers=headers, json={**invalid, "organization_id": str(uuid4())}
        )
    ).status_code == 422
    for value in [99, 100, 101, 98, 102]:
        assert not (await observation(value))["is_anomaly"]
    replay_id = uuid4()
    first = await observation(400, replay_id)
    assert first["is_anomaly"]
    assert (await observation(400, replay_id))["id"] == first["id"]
    response = await client.post(
        url,
        headers=headers,
        json={**invalid, "observation_id": str(replay_id), "value": 401},
    )
    assert response.status_code == 409
    assert (await observation(500))["is_anomaly"]

    groups = await client.get(a + "/alert-groups", headers=auth(viewer))
    assert groups.status_code == 200
    # A real clock could cross a five-minute boundary during the test.
    assert sum(g["sample_count"] for g in groups.json()) == 2
    assert max(g["peak_value"] for g in groups.json()) == 500
    assert all(g["service_id"] == service for g in groups.json())
    assert (await client.get(b + "/alert-groups", headers=auth(outsider))).json() == []
    metrics = await client.get(f"{a}/services/{service}/metrics", headers=auth(owner))
    assert len(metrics.json()) == 7
    foreign_revoke = f"{b}/services/{service}/collectors/{key['id']}/revoke"
    assert (
        await client.post(foreign_revoke, headers=auth(outsider))
    ).status_code == 404
    revoked = await client.post(path + f"/{key['id']}/revoke", headers=auth(owner))
    assert revoked.status_code == 200
    assert revoked.json()["revoked_at"]
    assert (await client.post(url, headers=headers, json=invalid)).status_code == 401


async def test_collector_quota_and_expiry(collector_setup, db_session, monkeypatch):
    client, owner, _, _, _, _, _, path = collector_setup
    monkeypatch.setattr(telemetry, "SAMPLES_PER_MINUTE", 1)
    monkeypatch.setattr(telemetry, "MAX_ACTIVE_KEYS", 1)
    key = (
        await client.post(path, headers=auth(owner), json={"name": "Limited"})
    ).json()
    assert (
        await client.post(path, headers=auth(owner), json={"name": "Second"})
    ).status_code == 409
    headers = {"Authorization": "Bearer " + key["token"]}
    data = {"metric": "cpu_percent", "value": 20, "observation_id": str(uuid4())}
    url = "/api/v1/telemetry/observations"
    assert (await client.post(url, headers=headers, json=data)).status_code == 201
    limited = await client.post(url, headers=headers, json=data)
    assert limited.status_code == 429
    assert limited.headers["retry-after"] == "60"
    stored = await db_session.scalar(
        select(CollectorKey).where(CollectorKey.id == UUID(key["id"]))
    )
    stored.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    await db_session.commit()
    assert (await client.post(url, headers=headers, json=data)).status_code == 401
    assert (
        await client.post(path, headers=auth(owner), json={"name": "Replacement"})
    ).status_code == 201


async def test_worker_uses_prior_same_tenant_metric_history(
    collector_setup, db_session
):
    from app.models.metric import MetricSample
    from app.worker import evaluate_one

    client, owner, outsider, _, a, b, service, _ = collector_setup
    outside = await client.post(
        b + "/services", headers=auth(outsider), json={"name": "Other API"}
    )
    assert outside.status_code == 201
    own_org, foreign_org = UUID(a.split("/")[-1]), UUID(b.split("/")[-1])
    own_service, foreign_service = UUID(service), UUID(outside.json()["id"])
    now = datetime.now(UTC)

    def sample(org, service_id, value, time, metric="latency_ms", state="not_queued"):
        return MetricSample(
            organization_id=org,
            service_id=service_id,
            metric=metric,
            value=value,
            baseline_count=0,
            is_anomaly=False,
            created_at=time,
            ml_state=state,
        )

    for i in range(40):
        prior = now - timedelta(seconds=100 - i)
        db_session.add(sample(own_org, own_service, 90 + i % 21, prior))
        db_session.add(sample(foreign_org, foreign_service, 9999 + i, prior))
        db_session.add(sample(own_org, own_service, i, prior, metric="cpu_percent"))
        db_session.add(
            sample(own_org, own_service, 9999 + i, now + timedelta(seconds=i + 1))
        )
    current = sample(own_org, own_service, 400, now, state="pending")
    db_session.add(current)
    await db_session.commit()
    assert await evaluate_one(db_session) is True
    await db_session.refresh(current)
    assert current.ml_history_count == 40
    assert current.ml_state == "outlier"
    assert current.ml_score < 0
    metric_rows = await client.get(
        f"{a}/services/{service}/metrics", headers=auth(owner)
    )
    evaluated = next(r for r in metric_rows.json() if r["id"] == str(current.id))
    assert evaluated["ml_state"] == "outlier"
    # ML advisory output must never overwrite the existing statistical signal.
    assert evaluated["is_anomaly"] is False


async def test_opt_in_automation_deduplicates_active_incidents(collector_setup):
    client, owner, outsider, viewer, a, b, service, path = collector_setup
    policy = f"{a}/services/{service}/automation"
    body = {"auto_incidents": True}
    assert (
        await client.patch(policy, headers=auth(viewer), json=body)
    ).status_code == 403
    assert (
        await client.patch(
            f"{b}/services/{service}/automation", headers=auth(outsider), json=body
        )
    ).status_code == 404
    enabled = await client.patch(policy, headers=auth(owner), json=body)
    assert enabled.status_code == 200, enabled.text
    assert enabled.json()["auto_incidents"]
    key = (await client.post(path, headers=auth(owner), json={"name": "Agent"})).json()
    headers = {"Authorization": "Bearer " + key["token"]}

    async def submit(value, observation_id=None):
        response = await client.post(
            "/api/v1/telemetry/observations",
            headers=headers,
            json={
                "metric": "latency_ms",
                "value": value,
                "observation_id": str(observation_id or uuid4()),
            },
        )
        assert response.status_code == 201, response.text
        return response.json()

    for value in [99, 100, 101, 98, 102]:
        assert (await submit(value))["incident_id"] is None

    first_id = uuid4()
    first = await submit(400, first_id)
    incident = first["incident_id"]
    assert incident
    assert (await submit(450))["incident_id"] == incident
    assert (await submit(400, first_id))["incident_id"] == incident
    incidents = await client.get(a + "/incidents", headers=auth(viewer))
    assert len(incidents.json()) == 1
    assert incidents.json()[0]["created_by"] is None
    assert incidents.json()[0]["automation_metric"] == "latency_ms"
    events = await client.get(
        f"{a}/incidents/{incident}/timeline", headers=auth(viewer)
    )
    assert len(events.json()) == 1
    assert events.json()[0]["actor_id"] is None
    assert (await client.get(b + "/incidents", headers=auth(outsider))).json() == []
    groups = await client.get(a + "/alert-groups", headers=auth(viewer))
    assert all(group["incident_id"] == incident for group in groups.json())
    # Manual promotion of an already linked sample must not produce another incident.
    promoted = await client.post(
        f"{a}/metrics/{first['id']}/incident", headers=auth(owner)
    )
    assert promoted.json()["id"] == incident
    status = f"{a}/incidents/{incident}/status"
    resolved = await client.patch(
        status, headers=auth(owner), json={"status": "resolved"}
    )
    assert resolved.status_code == 200
    second = await submit(500)
    assert second["incident_id"] != incident
    assert (
        await client.patch(status, headers=auth(owner), json={"status": "open"})
    ).status_code == 409
    assert (
        await client.patch(policy, headers=auth(owner), json={"auto_incidents": False})
    ).status_code == 200
    assert (await submit(510))["incident_id"] is None
