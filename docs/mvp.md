# IncidentIQ — MVP setup and demo

Historical MVP documentation: for the current release, see [live operations](live-operations.md).

This release builds on the existing authentication and tenant isolation
implementation. It does not replace your local Git history or your .env file.

## 1. Run locally on the existing Mac setup

Start from the existing project root. Keep your current .env and virtual
environment. Confirm Docker Desktop is running, then:

```bash
cd ~/Projects/incident-iq
source .venv/bin/activate
docker compose up -d postgres
docker compose ps
python -m pip install -r backend/requirements.txt
(cd backend && python -m alembic upgrade head)
(cd frontend && npm ci && npm run build)
(cd backend && python -m uvicorn app.main:app --reload)
```

Open **http://127.0.0.1:8000/dashboard/** while the server runs.
API reference: http://127.0.0.1:8000/docs.
Liveness: http://127.0.0.1:8000/api/v1/health/live.
Readiness: http://127.0.0.1:8000/api/v1/health/ready.

Node.js 22 LTS (or a supported Vite-compatible Node version) and npm are
required for the frontend build. If you prefer hot reload, run
`npm run dev` in frontend in a second terminal and visit
http://127.0.0.1:5173/dashboard/ while the backend runs on port 8000.

For a fresh checkout only, create a local .env with a consistent PostgreSQL
user, database, port and URL. A valid JWT secret is generated using
`python -c 'import secrets; print(secrets.token_hex(32))'`.
Never commit or share actual passwords or secrets. The delivered archive
intentionally does not contain the existing .env or .env.example.

## 2. Test safely

Only run database tests against the dedicated incidentiq_test database as
incident_test. Your existing TEST_DATABASE_URL must point to that restricted role,
not the development database. Run from the repository root after activation:

```bash
python scripts/prepare_test_database.py
python -m pytest backend/tests -q -o addopts=
python -m ruff check backend scripts
python -m ruff format --check backend
```

New migrations: 12f08aa36d91 (services, incidents, incident_events) and
12f08aa36d92 (metric_samples). Both upgrade from the existing authentication
revision 6f87249c68bf without dropping prior authentication data. Do not
downgrade a database with important incident/metric data: downgrade drops
the new tables.

## 3. Demonstrate the workflow

1. Sign in or create a user (minimum 15-character password).
2. Create a workspace, e.g. Operations, slug operations-demo. The creator
   is an admin of that workspace only.
3. Under Services, register Checkout API.
4. Under Incidents, report “Checkout outage”, select the service and a severity.
5. Open the incident, investigate, assign an active team member (admin or
   manager), add notes, and resolve. Verify that the timeline records changes.
6. View rule-based triage suggestions and the updated dashboard counts.
7. Open Monitoring, select Checkout API and latency. Submit five readings
   such as 99, 100, 101, 98, 102 ms, then submit 400 ms. It is flagged against
   its own recent historical baseline. Promote it to an incident, then open
   the new incident and timeline.
8. For a team demo, register a second user using a separate login, then use
   Team → Add registered user as the workspace admin. Choose viewer, engineer
   or manager. The API enforces the permissions server-side.

The login session uses memory-only browser tokens (a page reload requires
sign-in). The frontend displays up to 100 current rows per list; API lists
support limit and offset. The metric setup accepts manual or authenticated
API observations; it is not a live telemetry collector.

## 4. API map

All paths below are relative to /api/v1. Organization resource APIs authorize
the caller against their persisted membership.

| Method | Path | Purpose |
|---|---|---|
| GET, POST | /organizations | List memberships / create workspace |
| GET, POST | /organizations/{organization_id}/members | Team members / add registered user |
| GET, POST | /organizations/{organization_id}/services | Registered services |
| GET | /organizations/{organization_id}/summary | Incident counts |
| GET, POST | /organizations/{organization_id}/incidents | List / create incidents |
| GET | /organizations/{organization_id}/incidents/{incident_id} | Incident detail |
| PATCH | /organizations/{organization_id}/incidents/{incident_id}/status | Investigate, resolve, reopen |
| PATCH | /organizations/{organization_id}/incidents/{incident_id}/severity | Change severity |
| PATCH | /organizations/{organization_id}/incidents/{incident_id}/assignment | Assign or unassign |
| GET | /organizations/{organization_id}/incidents/{incident_id}/timeline | Audit events |
| POST | /organizations/{organization_id}/incidents/{incident_id}/notes | Add note |
| GET | /organizations/{organization_id}/incidents/{incident_id}/advice | Explainable triage suggestions |
| GET, POST | /organizations/{organization_id}/services/{service_id}/metrics | List / record metrics |
| POST | /organizations/{organization_id}/metrics/{sample_id}/incident | Promote anomaly idempotently |

Status transitions: open → investigating or resolved; investigating → resolved;
resolved → open. Severity levels: low, medium, high, critical.

### Statistical anomaly detection

Each metric type and tenant-owned service gets a separate baseline of up to
20 previous non-anomalous observations. Five are required before flagging
anomalies. The upper threshold is mean + max(3 × population standard deviation,
15% of mean, minimum deviation of 10 ms or two percentage points).
New readings greater than that threshold are alerts; no automatic response is
performed. This is deterministic statistical detection and keyword triage,
not a trained AI model or a claim of measured prediction accuracy.

## 5. Optional local container build

The Dockerfile builds the React application and runs FastAPI as a non-root user.
The compose overlay reuses the existing PostgreSQL service and publishes the
app on localhost. Set CONTAINER_DATABASE_URL in your private environment
to the development database URL with host postgres and port 5432 (properly
URL-encode the password); set JWT_SECRET_KEY privately as usual.

```bash
docker compose -f docker-compose.yml -f docker-compose.mvp.yml build app
docker compose -f docker-compose.yml -f docker-compose.mvp.yml run --rm app python -m alembic upgrade head
docker compose -f docker-compose.yml -f docker-compose.mvp.yml up -d
```

The container and GitHub Actions workflow are supplied configurations, not a
verified production deployment. Run them locally or after pushing to GitHub.

## 6. Security and remaining production requirements

- Every new resource endpoint uses persisted organization membership and RBAC.
- Composite foreign keys prevent cross-tenant incident/service/assignment
  references and cross-tenant alert/incident linking.
- A refresh rotation now rejects missing, self, revoked, cross-user and
  cross-family replacements before mutating the original record. Rotation
  still requires the service-level user lock and caller-owned transaction.
- Primary database URLs are masked using SecretStr; application-level error
  logging avoids raw exception traces and parameters. Hosting and database
  logging still require production review.
- Team management supports adding existing users, not invitations or account
  removal/role editing. Workspace creation is open to authenticated users.
- Production-grade security still requires abuse/rate limits, MFA/SSO,
  password recovery, credential verification, database-level RLS, separate
  runtime and migration roles, TLS, secrets rotation, backup and restore,
  security review, and load testing.
- The original roadmap's Redis/Celery jobs, notifications, OpenSearch,
  Prometheus/Grafana integration, automated telemetry collection, trained
  anomaly models and advanced alert correlation are not implemented here.
- Do not expose the local development configuration publicly.

## Verification performed on the delivered development copy

- PostgreSQL 16.2: existing authentication migrations plus both new migrations
  applied successfully; Alembic check reported no schema drift.
- 3,608 automated tests passed (3,601 existing + 7 new); the test runner emitted
  one dependency deprecation warning.
- Python Ruff lint and formatting checks passed.
- React production bundle built successfully; dashboard HTML and all bundled
  assets were returned with HTTP 200 by FastAPI.
- An interactive browser smoke test was attempted but the Chromium executable
  was unavailable in this environment. Complete the walkthrough on your Mac.
- Docker build and GitHub Actions execution were not performed here.
