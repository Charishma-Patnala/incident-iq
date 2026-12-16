from uuid import UUID

import pytest
from app.core.config import settings
from httpx import AsyncClient


@pytest.mark.integration
async def test_root_endpoint(client: AsyncClient):
    response = await client.get("/")

    assert response.status_code == 200

    data = response.json()

    assert data["application"] == settings.app_name
    assert data["version"] == settings.app_version
    assert data["message"] == "IncidentIQ API is running"


@pytest.mark.integration
async def test_liveness_endpoint(client: AsyncClient):
    response = await client.get("/api/v1/health/live")

    assert response.status_code == 200
    assert response.json()["status"] == "alive"


@pytest.mark.integration
async def test_request_id_header(client: AsyncClient):
    response = await client.get("/")

    assert "x-request-id" in response.headers

    request_id = response.headers["x-request-id"]

    assert UUID(request_id).version == 4


@pytest.mark.integration
async def test_unique_request_ids(client: AsyncClient):
    first_response = await client.get("/")
    second_response = await client.get("/")

    first_id = first_response.headers["x-request-id"]
    second_id = second_response.headers["x-request-id"]

    assert first_id != second_id


@pytest.mark.integration
async def test_invalid_endpoint(client: AsyncClient):
    response = await client.get("/api/v1/nonexistent")

    assert response.status_code == 404


@pytest.mark.integration
async def test_invalid_http_method(client: AsyncClient):
    response = await client.post("/")

    assert response.status_code == 405
