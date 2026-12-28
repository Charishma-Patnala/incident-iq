import argparse
import json

import httpx
import pytest

from scripts import http_collector


def test_collector_only_allows_encrypted_or_loopback_urls():
    assert http_collector.safe_url("https://example.com/health")
    assert http_collector.safe_url("http://127.0.0.1:8000/health")
    for url in ["http://example.com", "https://user:pass@example.com", "file:///tmp/a"]:
        with pytest.raises(argparse.ArgumentTypeError):
            http_collector.safe_url(url)


def test_collector_probe_sends_no_secret_and_submit_retries_same_id(monkeypatch):
    sent = []
    token = "test-token"
    monkeypatch.setattr(http_collector.time, "sleep", lambda _: None)

    def transport(request):
        if request.method == "GET":
            assert "authorization" not in request.headers
            return httpx.Response(503)
        assert request.headers["authorization"] == "Bearer " + token
        sent.append(json.loads(request.content))
        return httpx.Response(503 if len(sent) == 1 else 201)

    with httpx.Client(transport=httpx.MockTransport(transport)) as client:
        _, failed = http_collector.probe(client, "https://example.com")
        assert failed
        assert http_collector.submit(
            client, "https://api.example.com", token, "latency_ms", 30
        )
    assert len(sent) == 2
    assert sent[0] == sent[1]
