"""Statistical anomaly detector tests."""

from secrets import token_hex

import pytest
from app.core.config import Settings
from app.schemas.metric import MetricType
from app.services.anomaly import assess

pytestmark = pytest.mark.unit


def test_insufficient_history():
    result = assess(MetricType.LATENCY, 1000, [100] * 4)
    assert result.threshold is None
    assert not result.is_anomaly


def test_latency_anomaly_and_floor():
    assert not assess(MetricType.LATENCY, 105, [100] * 5).is_anomaly
    assert assess(MetricType.LATENCY, 400, [100] * 5).is_anomaly


def test_percent_floor():
    assert not assess(MetricType.ERRORS, 1, [0] * 5).is_anomaly
    assert assess(MetricType.ERRORS, 10, [0] * 5).is_anomaly


def test_primary_database_url_is_secret():
    url = "postgresql+asyncpg://sample:example-secret@localhost/incidentiq"
    config = Settings(_env_file=None, database_url=url, jwt_secret_key=token_hex(32))
    assert "example-secret" not in repr(config)
    assert config.database_url.get_secret_value() == url
