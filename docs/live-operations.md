# IncidentIQ — live operations release

This additive upgrade starts at merged MVP commit `bec99bb` (migration
`12f08aa36d92`). It preserves existing accounts, workspaces, services,
manual incident workflows and observations. Existing applications can continue
to submit metrics. Migrations add collector keys and correlation, ML review
state, and opt-in automation; new migration head is `12f08aa36d95`.

## 1. Local startup (Mac, existing project)

Stop the old Uvicorn process with Ctrl+C before changing files. Keep the
existing `.env` and development/test database settings private.

```bash
cd ~/Projects/incident-iq
source .venv/bin/activate
docker compose up -d postgres
python -m pip install -r backend/requirements.txt
(cd backend && python -m alembic upgrade head && python -m alembic current)
(cd frontend && npm ci && npm run build)
python scripts/prepare_test_database.py
python -m ruff check backend scripts demo-services
python -m ruff format --check backend
python -m pytest backend/tests -q -o addopts=
```

Do not use a production database as the test database. Back up important data
before applying migrations. Downgrading the last migration intentionally fails
when system-authored incidents/events exist; never delete records to force a
downgrade.

### Terminal 1 — dashboard/API

```bash
cd ~/Projects/incident-iq
source .venv/bin/activate
cd backend
python -m uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000/dashboard/ and sign in.

### Terminal 2 — independent ML worker

```bash
cd ~/Projects/incident-iq
source .venv/bin/activate
cd backend
python -m app.worker
```

The stateless API remains available if this process stops. New readings retain
their pending ML state in PostgreSQL. Restarting the worker resumes processing.
The local Compose overlay also supports a worker via its `worker` profile;
apply migrations before starting it. The worker does not need a public port.

### Terminal 3 — monitored demo service

```bash
cd ~/Projects/incident-iq
source .venv/bin/activate
python demo-services/checkout_demo.py
```

This is a synthetic, loopback-only HTTP service. Its fault injection controls
are intentionally unauthenticated and must never be deployed publicly.

## 2. Create a monitored service and configure automatic incidents

1. In your workspace, select **Services → Register service**.
2. Name the new service **Checkout Live Demo** (use a fresh service to establish
   a clean baseline).
3. Go to **Collectors** and select the new service.
4. Select **Enable automation** and confirm. Automation is disabled by default
   and can be disabled by an administrator at any time.
5. Issue a key named **Local HTTP probe**. Copy its token privately. The
   plaintext key is displayed once. A key can only submit observations for the
   service that issued it. It cannot sign in, list incidents or change a policy.

### Terminal 4 — run the continuous collector

```bash
cd ~/Projects/incident-iq
source .venv/bin/activate
python scripts/http_collector.py \
  --api http://127.0.0.1:8000 \
  --target http://127.0.0.1:8001/health \
  --interval 5
```

Paste the collector key when the program prompts for it (input is hidden).
Do not paste the value into chat, source files or terminal command arguments.
Press Ctrl+C to stop. For a managed collector use a private secret injection
mechanism setting `INCIDENTIQ_COLLECTOR_TOKEN`; use HTTPS outside loopback.
The collector avoids redirects, measures time to response headers and sends
rolling probe failures (last ten probes). Actual intervals can exceed the
setting during slow probes or retry backoff.

Leave the dashboard Monitoring tab open. It refreshes every five seconds while
visible. The baseline needs five previous acceptable samples. For ML review
wait for at least **30** variable prior samples (allow three to four minutes
at a five-second interval). Normal traffic and the ML state will appear.

### Terminal 5 — simulate and recover from a slow service

Only use these commands against the loopback demo service:

```bash
curl -X POST http://127.0.0.1:8001/mode/slow
```

After a new abnormal reading, the Alerts tab displays the correlated signal
group and a linked automated incident. The Incidents and Overview lists
refresh automatically when visible. Subsequent anomalous readings of the
same service and metric attach to the same active automated incident, even
across five-minute group boundaries.

```bash
curl -X POST http://127.0.0.1:8001/mode/healthy
```

Verify recovery in Monitoring first, add an investigation note, assign the
incident, and resolve it. Automation never automatically resolves an incident.
If a new anomaly occurs after resolution, an active incident can be opened
again. Reopening an older automated case when a newer matching case is active
is rejected to preserve deduplication.

For a simulated failure instead, `curl -X POST http://127.0.0.1:8001/mode/down`
makes the demo return HTTP 503 and may also generate an error-rate incident.
Restore healthy mode afterwards. These are simulated application failures;
no external systems are contacted.

## 3. Architecture and guarantees

- A service-bound collector token is random, SHA-256-hashed at rest,
  immediately revocable, expires in 90 days, and has a fixed-window limit of
  120 submissions per minute per key. Up to ten active keys per service.
- A client observation UUID is unique per organization and service. Retrying
  the same content returns the existing observation; conflicting content
  returns HTTP 409. A failed network request can be retried safely.
- Statistical detection uses the previous 20 non-anomalous same-metric
  readings (minimum five), never using the just-submitted value to fit its
  own baseline. The API groups alerts in a PostgreSQL transaction with
  service and metric scope and fixed five-minute windows.
- When enabled, the API atomically opens or links an automated incident, with
  system attribution rather than a fabricated user. A partial unique index
  enforces at most one active automated incident per service/metric. Automated
  incidents default to high severity; statistical magnitude is not verified
  business impact. The administrator can turn the policy off; existing
  incidents remain.
- The ML worker claims pending metric rows with row locks and SKIP LOCKED.
  It trains an Isolation Forest on 30–200 strictly earlier same-service,
  same-tenant, same-metric non-statistical-anomaly observations. Constant
  baselines remain in learning state. Scores are advisory decision margins,
  not calibrated probabilities or proved outages. ML output does not change
  statistical anomaly flags or automatically create incidents.
- A rolled-back worker transaction leaves the job pending; temporary database
  failures retry with bounded backoff. Numerical model errors are marked failed
  for operator review. Existing pre-upgrade samples are not retroactively
  queued, or included in historical alert groups; their measurements remain
  available as historical inputs.
- Dashboard updates use authorized five-second polling, not WebSockets or a
  latency guarantee. No secrets are stored in browser local storage.

## 4. New API endpoints

All URLs are relative to /api/v1. Human endpoints enforce workspace RBAC.
The ingestion endpoint accepts the distinct collector bearer credential.

| Method | Path | Required authority |
|---|---|---|
| POST | /organizations/{org}/services/{service}/collectors | admin |
| GET | /organizations/{org}/services/{service}/collectors | admin |
| POST | /organizations/{org}/services/{service}/collectors/{key}/revoke | admin |
| PATCH | /organizations/{org}/services/{service}/automation | admin |
| POST | /telemetry/observations | collector token |
| GET | /organizations/{org}/alert-groups | incident read |

Example collector JSON body (generate a fresh UUID per observation):

```json
{"metric":"latency_ms","value":105.2,"observation_id":"47c796be-8b2e-47ff-8724-ce0109eb4b45"}
```

Supported metrics are latency_ms, error_rate_percent, cpu_percent. The
HTTP collector itself measures latency and rolling HTTP failure rate;
other producers may send CPU values independently.

## 5. Known boundaries before real-user deployment

The collector retries in memory; it has no persistent local spool. If it loses
connection for longer than its retries, readings may be missed. Worker
throughput, tenant isolation under load, concurrent automation, error budgets,
data retention, database backup/restore, end-to-end browser tests and
failover need production-like staging verification. Request-body limits,
global abuse controls, account recovery/MFA, email verification, secret
rotation, least-privilege runtime roles and security review are release gates.
External notifications, log ingestion, root-cause correlation, on-call
scheduling and an AWS deployment have not been delivered by this increment.
See [production plan](production-aws.md).

## 6. Release verification

Development-environment checks: 3,616 backend tests passed; Ruff lint and
format checks passed; Alembic metadata drift check passed; React production
build passed. A fresh isolated PostgreSQL migration and separate HTTP
collector/API/worker smoke test passed, including controlled degradation,
automatic incident deduplication and the ML outlier review. The browser
binary was unavailable for interactive UI verification in the build
environment; repeat the dashboard workflow locally. Docker build and
GitHub Actions must be re-run for this release.
