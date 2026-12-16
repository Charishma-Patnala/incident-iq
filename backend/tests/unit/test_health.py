import json
from unittest.mock import patch

import pytest
from app.api.v1.endpoints.health import (
    liveness_check,
    readiness_check,
)


@pytest.mark.unit
async def test_liveness_check():
    result = await liveness_check()

    assert result["status"] == "alive"
    assert "service" in result
    assert "version" in result


@pytest.mark.unit
async def test_readiness_database_failure():
    with patch("app.api.v1.endpoints.health.engine") as mock_engine:
        mock_engine.connect.side_effect = ConnectionRefusedError(
            "Simulated database failure"
        )

        response = await readiness_check()

        mock_engine.connect.assert_called_once()

    assert response.status_code == 503

    body = json.loads(response.body)

    assert body["status"] == "not_ready"
    assert body["database"] == "unavailable"
