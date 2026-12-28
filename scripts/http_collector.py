"""Monitor an explicitly configured HTTP endpoint from the operator's machine."""

import argparse
import getpass
import os
import sys
import time
from collections import deque
from urllib.parse import urlsplit
from uuid import uuid4

import httpx


def safe_url(value: str) -> str:
    parsed = urlsplit(value)
    if (
        not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or (
            parsed.scheme != "https"
            and not (
                parsed.scheme == "http"
                and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
            )
        )
    ):
        raise argparse.ArgumentTypeError("Use HTTPS, or HTTP on loopback only")
    return value


def probe(client: httpx.Client, url: str) -> tuple[float, bool]:
    start = time.monotonic()
    failed = True
    try:
        # Measure time to response headers, without downloading the payload.
        with client.stream("GET", url) as response:
            failed = not 200 <= response.status_code < 300
    except httpx.RequestError:
        pass
    return (time.monotonic() - start) * 1000, failed


def submit(
    client: httpx.Client, base: str, token: str, metric: str, value: float
) -> bool:
    payload = {"observation_id": str(uuid4()), "metric": metric, "value": value}
    for attempt in range(3):
        delay = 2**attempt
        try:
            response = client.post(
                base.rstrip("/") + "/api/v1/telemetry/observations",
                headers={"Authorization": "Bearer " + token},
                json=payload,
            )
            if response.status_code == 201:
                return True
            if response.status_code in {401, 403, 409, 422}:
                print(
                    f"Collector rejected (HTTP {response.status_code}); "
                    "check configuration.",
                    file=sys.stderr,
                )
                raise SystemExit(1)
            if response.status_code == 429:
                delay = 60
            elif response.status_code < 500:
                print(f"Unexpected HTTP {response.status_code}", file=sys.stderr)
                return False
        except httpx.RequestError:
            pass
        if attempt < 2:
            time.sleep(delay)
    print("Observation not confirmed after retries; continuing.", file=sys.stderr)
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--api", type=safe_url, required=True, help="IncidentIQ base URL"
    )
    parser.add_argument("--target", type=safe_url, required=True, help="HTTP probe URL")
    parser.add_argument(
        "--interval", type=int, default=15, help="Seconds between probes"
    )
    parser.add_argument(
        "--once", action="store_true", help="Perform one probe and exit"
    )
    args = parser.parse_args()
    if args.interval < 5:
        parser.error("Interval must be at least five seconds")
    token = os.getenv("INCIDENTIQ_COLLECTOR_TOKEN") or getpass.getpass(
        "Collector key: "
    )
    if not token:
        parser.error("A collector key is required")
    history: deque[bool] = deque(maxlen=10)
    # Never follow redirects or use environment-configured HTTP proxies.
    with httpx.Client(timeout=10, follow_redirects=False, trust_env=False) as client:
        while True:
            latency, failed = probe(client, args.target)
            history.append(failed)
            error_rate = sum(history) / len(history) * 100
            latency_sent = submit(client, args.api, token, "latency_ms", latency)
            error_sent = submit(
                client, args.api, token, "error_rate_percent", error_rate
            )
            delivery = (
                "submitted" if latency_sent and error_sent else "not fully confirmed"
            )
            print(
                f"Probe {'failed' if failed else 'OK'} | {latency:.1f} ms | "
                f"rolling failure rate {error_rate:.1f}% | " + delivery,
                flush=True,
            )
            if args.once:
                return 0 if latency_sent and error_sent else 1
            time.sleep(args.interval)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nCollector stopped.")
