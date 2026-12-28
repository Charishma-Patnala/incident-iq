# IncidentIQ notification release

This increment builds on the live operations migration head `12f08aa36d95`.
The new head is `12f08aa36d96`. Existing incident records and audit events
are retained. No new Python or Node package is needed.

## In-app notification inbox

- The audit timeline is the durable inbox source. Created, status, assignment
  and severity changes appear; notes are intentionally excluded from the inbox.
- Each organization member has independent read receipts. Prior incident events
  appear unread initially, retaining historical activity. The page polls every
  five seconds while visible, and shows up to 100 recent notifications with an
  unread-only filter and total unread count.
- External jobs only cover **new** incident creation and status transitions after
  routing is configured. No historical external messages are replayed.
- Admins can inspect recent delivery states without seeing secrets or destinations.

### Local setup

From the repository root with the existing virtual environment active:

```sh
docker compose up -d postgres
(cd backend && python -m alembic upgrade head && python -m alembic current)
(cd frontend && npm ci && npm run build)
python scripts/prepare_test_database.py
python -m ruff check backend scripts demo-services
python -m ruff format --check backend
python -m pytest backend/tests -q -o addopts=
```

Start the backend in one terminal:

```sh
cd ~/Projects/incident-iq
source .venv/bin/activate
cd backend
python -m uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000/dashboard/, sign in and select your workspace.
Open **Notifications**. Open/mark a notification read, then choose
**All activity** to see the saved read status. Report a fresh incident or change
its status to observe a new inbox item. A second authorized member retains
their own unread state. No extra worker, Slack subscription, or email account
is required for this inbox.

## Optional external delivery (operator-managed)

The platform operator, not a tenant user, owns notification routes. Use the UUID
from the organization's API response (not the slug). Obtain permission from the
workspace owner and verify the destination belongs to that workspace before
enabling any route. Do not paste real values into screenshots, Git commits,
public messages, or logs. Keep the following variables in the local ignored
`.env` file or the approved secret store for **both API and notification worker**.

Example with placeholders only (do not enable with placeholder values):

```dotenv
NOTIFICATION_ROUTES_JSON='{"YOUR_ORGANIZATION_UUID":{"slack":"https://hooks.slack.com/services/TEAM/CHANNEL/WEBHOOK_TOKEN","email":"alerts@example.com"}}'
NOTIFICATION_SMTP_HOST=your-approved-smtp-host
NOTIFICATION_SMTP_PORT=587
NOTIFICATION_SMTP_SENDER=verified-sender@example.com
NOTIFICATION_SMTP_USERNAME=your-smtp-username
NOTIFICATION_SMTP_PASSWORD=your-smtp-password
```

Use either `slack` or `email` or both; omit email routes and SMTP settings
when email is not configured. Set `NOTIFICATION_ROUTES_JSON={}` to disable
external delivery while keeping the inbox. Email requires an authenticated
TLS SMTP provider (port 587 STARTTLS or port 465 implicit TLS). Slack delivery
is restricted to the exact HTTPS webhook host and path; redirects are not
followed. The worker does not accept arbitrary destinations from API requests.
Messages contain only generic event text and incident/event identifiers, never
user-authored incident titles, descriptions, investigation notes or credentials.
A receiver must sign into IncidentIQ to see the full incident.
The sender and recipient must be verified/approved according to provider policy.
For AWS staging, use a verified SES SMTP sender and approved recipients first.

Restart the API after configuration changes. Start the notification worker
in a separate terminal (in addition to the existing ML worker):

```sh
cd ~/Projects/incident-iq
source .venv/bin/activate
cd backend
python -m app.notification_worker
```

Create a fresh test incident in an approved test workspace. The notification
worker picks up due jobs and records results in the admin delivery table.
Use `python -m app.notification_worker --once` to drain currently due jobs
and exit. A job classified as sent means the provider accepted the request, not
that a recipient read it or that an email reached the inbox.

## Reliability and security boundaries

Audit events and outbox jobs commit in the same PostgreSQL transaction.
The worker claims jobs using row-level locking with SKIP LOCKED; multiple
workers can process different jobs. A failed transaction leaves the job
available for another attempt. There are at most five recorded attempts,
with 10, 30, 120 and 600 second retry delays. Permanent failures are terminal.
Changing/removing a destination or rotating the JWT secret skips existing
jobs for safety; they are not silently redirected. This implementation
does not automatically replay terminal jobs.

External delivery is **at least once**, not exactly once: a provider can accept
a message just before the process or database fails. The worker may resend the
event after rollback. It includes stable event identifiers to aid recognition
of duplicates. Transport I/O uses TLS validation and per-operation socket
timeouts. Production must additionally bound total request time and queue
retention, monitor backlog and failures, and enforce operator-controlled
egress with approved destinations.

The integration tests use isolated PostgreSQL and stubbed outbound delivery.
They verify in-app scope, private read receipts, enqueue deduplication,
retry/permanent failure and route changes without sending real email or Slack
messages. A real approved provider test, notification load tests, staging
deployment, retention and security review remain launch gates.
