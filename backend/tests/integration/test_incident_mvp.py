"""End-to-end tenant isolation and incident workflow in PostgreSQL."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from app.api.dependencies.current_user import get_current_user_db
from app.main import app
from app.models.user import User
from app.repositories.exceptions import InvalidTokenReplacementError
from app.repositories.refresh_token import RefreshTokenRepository
from app.security.jwt import get_jwt_service
from httpx import ASGITransport, AsyncClient

pytestmark = [pytest.mark.integration, pytest.mark.database]


async def create_user(session, name):
    user = User(
        email=f"{uuid4().hex}@example.com", full_name=name, password_hash="test-hash"
    )
    session.add(user)
    await session.flush()
    return user


def auth(user):
    token = get_jwt_service().create_access_token(user.id)
    return {"Authorization": f"Bearer {token}"}


async def test_incident_lifecycle_and_tenant_boundaries(db_session, monkeypatch):
    owner = await create_user(db_session, "Owner")
    other = await create_user(db_session, "Other")
    viewer = await create_user(db_session, "Viewer")
    await db_session.commit()

    async def override():
        yield db_session

    monkeypatch.setitem(app.dependency_overrides, get_current_user_db, override)
    base = "/api/v1/organizations"
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:

        async def call(method, path, user, code, **kwargs):
            response = await client.request(method, path, headers=auth(user), **kwargs)
            assert response.status_code == code, response.text
            return response.json()

        first = await call(
            "POST", base, owner, 201, json={"name": "First", "slug": f"a-{uuid4().hex}"}
        )
        second = await call(
            "POST",
            base,
            other,
            201,
            json={"name": "Second", "slug": f"b-{uuid4().hex}"},
        )
        a, b = f"{base}/{first['id']}", f"{base}/{second['id']}"
        assert (await call("GET", base, owner, 200))[0]["id"] == first["id"]
        await call(
            "POST",
            f"{a}/members",
            owner,
            201,
            json={"email": viewer.email, "role": "viewer"},
        )
        await call("GET", f"{a}/members", viewer, 403)
        await call("POST", f"{a}/services", viewer, 403, json={"name": "No"})
        service = await call("POST", f"{a}/services", owner, 201, json={"name": "API"})
        outside = await call("POST", f"{b}/services", other, 201, json={"name": "DB"})
        payload = {
            "service_id": outside["id"],
            "title": "API outage",
            "description": "All users affected",
        }
        await call("POST", f"{a}/incidents", owner, 404, json=payload)
        payload["service_id"] = service["id"]
        await call("POST", f"{a}/incidents", viewer, 403, json=payload)
        incident = await call("POST", f"{a}/incidents", owner, 201, json=payload)
        detail = f"{a}/incidents/{incident['id']}"
        foreign = f"{b}/incidents/{incident['id']}"
        await call("GET", foreign, other, 404)
        await call("GET", detail, other, 403)
        await call("GET", detail, viewer, 200)
        await call(
            "PATCH", f"{detail}/status", viewer, 403, json={"status": "resolved"}
        )
        await call(
            "PATCH",
            f"{detail}/assignment",
            owner,
            404,
            json={"assignee_id": str(other.id)},
        )
        await call(
            "PATCH",
            f"{detail}/assignment",
            owner,
            200,
            json={"assignee_id": str(owner.id)},
        )
        await call(
            "PATCH", f"{detail}/severity", owner, 200, json={"severity": "critical"}
        )
        await call(
            "PATCH", f"{detail}/status", owner, 200, json={"status": "investigating"}
        )
        await call("PATCH", f"{detail}/status", owner, 409, json={"status": "open"})
        await call(
            "POST", f"{detail}/notes", owner, 200, json={"detail": "Restart verified"}
        )
        advice = await call("GET", f"{detail}/advice", viewer, 200)
        assert advice["suggested_severity"] == "critical"
        assert (await call("GET", f"{a}/summary", owner, 200))["critical"] == 1
        result = await call(
            "PATCH", f"{detail}/status", owner, 200, json={"status": "resolved"}
        )
        assert result["resolved_at"] is not None
        assert (await call("GET", f"{a}/summary", owner, 200))["resolved"] == 1
        assert await call("GET", f"{b}/incidents", other, 200) == []
        events = await call("GET", f"{detail}/timeline", owner, 200)
        assert {event["action"] for event in events} == {
            "created",
            "assignment_changed",
            "severity_changed",
            "status_changed",
            "note",
        }
        assert len(events) == 6
        await call("GET", f"{foreign}/timeline", other, 404)


async def test_refresh_replacement_rejects_foreign_family_and_user(db_session):
    user = await create_user(db_session, "Owner")
    other = await create_user(db_session, "Other")
    repository = RefreshTokenRepository(db_session)
    now = datetime.now(UTC)
    family = uuid4()

    async def create(owner, family_id):
        from secrets import token_hex

        return await repository.create(
            user_id=owner.id,
            token_hash=token_hex(32),
            family_id=family_id,
            created_at=now,
            expires_at=now + timedelta(days=1),
        )

    original = await create(user, family)
    candidates = [await create(other, family), await create(user, uuid4())]
    for candidate in candidates:
        with pytest.raises(InvalidTokenReplacementError):
            await repository.mark_rotated(
                original, replacement_id=candidate.id, revoked_at=now
            )
        assert original.revoked_at is None
        assert original.replaced_by_id is None
    valid = await create(user, family)
    await repository.mark_rotated(original, replacement_id=valid.id, revoked_at=now)
    assert original.replaced_by_id == valid.id


async def test_anomaly_alert_promotion_is_tenant_bound(db_session, monkeypatch):
    owner = await create_user(db_session, "Operator")
    outsider = await create_user(db_session, "Outsider")
    await db_session.commit()

    async def override():
        yield db_session

    monkeypatch.setitem(app.dependency_overrides, get_current_user_db, override)
    base = "/api/v1/organizations"
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as client:

        async def create_org(user):
            response = await client.post(
                base,
                headers=auth(user),
                json={"name": "Monitoring", "slug": f"metrics-{uuid4().hex}"},
            )
            assert response.status_code == 201
            return f"{base}/{response.json()['id']}"

        org = await create_org(owner)
        foreign = await create_org(outsider)
        response = await client.post(
            org + "/services", headers=auth(owner), json={"name": "Checkout"}
        )
        assert response.status_code == 201
        service = response.json()["id"]
        url = f"{org}/services/{service}/metrics"
        for value in [99, 100, 101, 98, 102]:
            response = await client.post(
                url, headers=auth(owner), json={"metric": "latency_ms", "value": value}
            )
            assert response.status_code == 201
            assert response.json()["is_anomaly"] is False
        normal = response.json()
        response = await client.post(
            url, headers=auth(owner), json={"metric": "latency_ms", "value": 400}
        )
        assert response.status_code == 201
        alert = response.json()
        assert alert["baseline_count"] == 5
        assert alert["is_anomaly"] is True
        route = f"/metrics/{alert['id']}/incident"
        assert (
            await client.post(foreign + route, headers=auth(outsider))
        ).status_code == 404
        assert (
            await client.post(
                f"{org}/metrics/{normal['id']}/incident", headers=auth(owner)
            )
        ).status_code == 409
        promoted = await client.post(org + route, headers=auth(owner))
        assert promoted.status_code == 200
        repeated = await client.post(org + route, headers=auth(owner))
        assert repeated.json()["id"] == promoted.json()["id"]
        history = await client.get(
            url, headers=auth(owner), params={"anomalies_only": True}
        )
        assert len(history.json()) == 1
        assert history.json()[0]["incident_id"] == promoted.json()["id"]
        assert (
            await client.get(
                f"{foreign}/services/{service}/metrics", headers=auth(outsider)
            )
        ).status_code == 404
