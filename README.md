# IncidentIQ

Enterprise-Grade Intelligent Incident Management Platform

![Python](https://img.shields.io/badge/Python-3.12-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791)
![Docker](https://img.shields.io/badge/Docker-Enabled-2496ED)
![Tests](https://img.shields.io/badge/Tests-3608%20Passed-brightgreen)
![Status](https://img.shields.io/badge/Status-MVP%20Implemented-blue)

## Overview

IncidentIQ is an enterprise-style incident management platform
designed to help engineering and operations teams monitor
applications, identify operational issues, manage incidents,
and improve system reliability.

The platform is being developed incrementally using modern
backend engineering practices, asynchronous programming,
modular architecture, automated testing, and observability.

## Problem Statement

Modern distributed applications generate large volumes of
operational events, logs, alerts, and metrics.

Engineering teams need a centralized platform to:

- Identify application failures.
- Monitor service availability.
- Manage operational incidents.
- Reduce incident response time.
- Maintain operational visibility.
- Improve system reliability.

IncidentIQ aims to address these challenges through a
centralized incident management platform.

## Current Features

- Asynchronous REST API using FastAPI.
- PostgreSQL database integration.
- Asynchronous SQLAlchemy database engine.
- Database migrations using Alembic.
- Environment-based application configuration.
- Structured JSON logging.
- Request correlation using unique request IDs.
- Application liveness and readiness endpoints.
- Database failure handling.
- Docker-based PostgreSQL infrastructure.
- Automated unit and integration tests.
- Code coverage reporting.
- Ruff linting and formatting.
- Organization, user, membership and refresh token models.
- Argon2id password hashing and JWT authentication.
- Refresh token rotation, replay detection and logout.
- Authenticated user profile retrieval.
- Organization-scoped RBAC and protected organization retrieval.
- Organization onboarding, service registration and team member addition.
- Tenant-scoped incident lifecycle, assignment, severity and timeline.
- Historical metric anomaly alerts and manual promotion to incidents.
- React dashboard with real API integration.

## Technology Stack

| Category | Technology |
|----------|------------|
| Language | Python 3.12 |
| Backend | FastAPI |
| ASGI Server | Uvicorn |
| Database | PostgreSQL 16 |
| ORM | SQLAlchemy 2 |
| Database Driver | asyncpg |
| Migrations | Alembic |
| Configuration | Pydantic Settings |
| Logging | Structlog |
| Infrastructure | Docker Compose |
| Testing | Pytest |
| Async Testing | Pytest Asyncio |
| HTTP Testing | HTTPX |
| Coverage | Pytest Cov |
| Code Quality | Ruff |
| Version Control | Git |

## Architecture

The backend follows a modular monolith architecture
with clear separation of responsibilities.

```mermaid
flowchart TD
    Client[API Client] --> API[FastAPI Application]
    API --> Middleware[Request ID Middleware]
    Middleware --> Router[API Router]
    Router --> Health[Health Endpoints]
    Health --> Engine[Async SQLAlchemy Engine]
    Engine --> DB[(PostgreSQL)]
    Middleware --> Logs[Structured JSON Logs]
    Config[Application Settings] --> API
    Config --> Engine
    Alembic[Database Migrations] --> DB
```

## Project Structure

```text
incident-iq/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── database/
│   │   ├── middleware/
│   │   ├── models/
│   │   ├── repositories/
│   │   ├── schemas/
│   │   ├── services/
│   │   ├── utils/
│   │   ├── workers/
│   │   └── main.py
│   ├── alembic/
│   ├── tests/
│   │   ├── unit/
│   │   └── integration/
│   ├── alembic.ini
│   ├── pytest.ini
│   └── requirements.txt
├── docs/
├── .env.example
├── .gitignore
├── docker-compose.yml
├── pyproject.toml
└── README.md
```

## Prerequisites

- Python 3.12
- Docker Desktop with Docker Compose
- Git
- A terminal or IDE

## Local Development Setup

### 1. Create a virtual environment

From the project root:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
```

### 2. Install dependencies

```bash
python -m pip install --no-user -r backend/requirements.txt
```

### 3. Configure environment variables

```bash
cp .env.example .env
```

Update the database credentials and DATABASE_URL
in the .env file.

Ensure that the PostgreSQL credentials and database
connection URL are consistent.

Never commit the .env file to version control.

### 4. Start PostgreSQL

```bash
docker compose up -d
docker compose ps
```

Wait until PostgreSQL becomes healthy.

### 5. Apply database migrations

```bash
cd backend
alembic upgrade head
alembic current
```

### 6. Start the application

From the backend directory:

```bash
python -m uvicorn app.main:app --reload
```

## API Documentation

| Resource | URL |
|----------|-----|
| Application | http://127.0.0.1:8000/ |
| Swagger UI | http://127.0.0.1:8000/docs |
| ReDoc | http://127.0.0.1:8000/redoc |
| OpenAPI Schema | http://127.0.0.1:8000/openapi.json |

## Available Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | / | Application information |
| GET | /api/v1/health/live | Liveness check |
| GET | /api/v1/health/ready | Readiness check |
| POST | `/api/v1/auth/register` | Register a new user |
| POST | `/api/v1/auth/login` | Authenticate a user |
| POST | `/api/v1/auth/refresh` | Rotate refresh credentials |
| POST | `/api/v1/auth/logout` | Revoke a refresh session |
| GET | `/api/v1/auth/me` | Retrieve authenticated profile |
| GET | `/api/v1/organizations/{organization_id}` | Retrieve authorized organization |

## Testing

Run from the project root with the virtual environment active:

```bash
python -m pytest
```

Run unit tests:

```bash
python -m pytest -m unit
```

Run integration tests:

```bash
python -m pytest -m integration
```

Generate coverage:

```bash
python -m pytest --cov=app --cov-report=term-missing
```

Generate HTML coverage:

```bash
python -m pytest --cov=app --cov-report=html
```

Database integration tests require a running PostgreSQL
instance with the latest migrations applied. Configure the dedicated
`TEST_DATABASE_URL` for `incidentiq_test` using the restricted test role
`incident_test`; never run integration tests against development data.
Prepare the test database using `python scripts/prepare_test_database.py`
from the project root after provisioning the test database and role.

## Phase 1 Quality Baseline

| Metric | Result |
|--------|--------|
| Automated Tests | 11 |
| Passed Tests | 11 |
| Failed Tests | 0 |
| Statement Coverage | 78% |

These results represent the initial Phase 1 testing baseline.

## Code Quality

Run from the project root:

```bash
python -m ruff check backend
python -m ruff format --check backend
```

Apply supported fixes:

```bash
python -m ruff check backend --fix
python -m ruff format backend
```

## Security Practices

- Environment-based secret management.
- Local environment files excluded from Git.
- Database access restricted to localhost in development.
- Separation of configuration and application logic.

- Argon2id password hashing and validated access JWTs.
- Hashed opaque refresh tokens with rotation and replay detection.
- Organization-scoped authorization based on persisted membership.
- Sanitized authentication and authorization errors.
- Dedicated test database and restricted test role.

Tenant-scoped incident and metric queries are implemented; database-level
row security and additional production security hardening remain planned work.

## Documentation

- [System Architecture](docs/architecture.md)
- [API Reference](docs/api.md)
- [Database Design](docs/database.md)
- [Testing Strategy](docs/testing.md)
- [Development Roadmap](docs/roadmap.md)
- [Password Security](docs/password-security.md)
- [Token Security](docs/token-security.md)
- [Refresh Token Security](docs/refresh-token-security.md)
- [User Repository](docs/user-repository.md)
- [Authentication Service](docs/authentication-service.md)
- [Registration API](docs/registration-api.md)
- [Login API](docs/login-api.md)
- [Refresh and Logout APIs](docs/session-api.md)
- [Current User API](docs/current-user-api.md)
- [RBAC Authorization](docs/rbac-authorization.md)

## Development Status

Phase 1: Backend Foundation — completed.

Phase 2: Authentication and organization-scoped authorization implemented.

Core MVP incident management, metric observations, statistical anomaly alerts
and the React dashboard are implemented. Production hardening, automated
telemetry collection and advanced observability remain planned.

## Author

Developed as a backend engineering portfolio project
demonstrating modern Python application development,
system design, database integration, testing, and
software engineering best practices.

## Authentication — Login API

IncidentIQ supports authentication of existing active users through a secure Login API.

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/v1/auth/register` | Register a new user |
| POST | `/api/v1/auth/login` | Authenticate an existing user |

### Login capabilities

- Argon2id password verification
- JWT access token issuance
- Opaque refresh token issuance
- Independent authentication sessions
- Automatic password hash upgrading
- Transactional authentication
- PostgreSQL row-level locking
- Generic invalid credential responses
- Request validation and mass assignment protection
- Sensitive response cache prevention

### Step 16 verification

| Metric | Result |
|---|---:|
| Login tests | 58 passed |
| Total project tests | 1,208 passed |
| Overall statement coverage | 98% |
| Authentication endpoint coverage | 100% |
| Exception handler coverage | 100% |
| Repeated concurrency runs | 5/5 passed |
| Database verification tests | 35 passed |

For API contracts, architecture, security controls and known limitations, see [Login API Documentation](docs/login-api.md).


## Authentication — Refresh Token and Logout APIs

IncidentIQ supports secure authentication session lifecycle management through refresh token rotation, replay detection and session family revocation.

### Session Management Endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/v1/auth/refresh` | Rotate refresh credentials and issue new tokens |
| POST | `/api/v1/auth/logout` | Revoke an authentication session family |

### Session Security Capabilities

- Cryptographically secure opaque refresh tokens
- SHA-256 refresh token storage
- Single-use refresh token rotation
- Refresh token replay detection
- Compromised session family revocation
- Independent authentication sessions
- Absolute refresh session expiration
- Idempotent logout
- PostgreSQL row-level locking
- Transactional session management
- Generic authentication failure responses
- Sensitive response cache prevention

### Step 17 Verification

| Metric | Result |
|---|---:|
| Refresh and logout tests | 88 passed |
| Total project tests | 1,296 passed |
| Overall statement coverage | 98% |
| Repeated concurrency runs | 5/5 passed |
| Repeated concurrency executions | 40/40 passed |
| Database verification tests | 35 passed |
| Residual test database records | 0 |
| Schema drift | None detected |

For API contracts, architecture, token lifecycle management, concurrency guarantees, testing and known limitations, see [Refresh Token and Logout API Documentation](docs/session-api.md).

Previously issued access JWTs remain valid until expiration unless additional access token revocation controls are implemented.

## Current User and Profile API

IncidentIQ supports authenticated profile retrieval through a reusable HTTP Bearer authentication dependency.

### Protected endpoint

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/v1/auth/me` | Retrieve the authenticated active user's profile |

### Security features

- HTTP Bearer access token authentication.
- JWT signature and required claim validation.
- Active-account verification.
- Identity resolution exclusively from the validated JWT subject.
- Duplicate Authorization header rejection.
- Sanitized authentication errors.
- Explicit public profile response schema.
- Request-scoped asynchronous database sessions.
- No-store authentication responses.
- Independent concurrent request handling.
- OpenAPI authentication scheme integration.

### Verification results

| Metric | Result |
|---|---:|
| Step 18 automated tests | 113 passed |
| Complete project tests | 1,409 passed |
| Overall statement coverage | 98.06% |
| Current-user dependency coverage | 100% |
| Authentication endpoint coverage | 100% |
| Database verification tests | 35 passed |

No new database migrations are required.

Detailed documentation: [Current User and Profile API](docs/current-user-api.md).

## Organization-Scoped RBAC Authorization

IncidentIQ resolves the authenticated user's current organization membership
from PostgreSQL and derives immutable permissions from the assigned role.
The protected organization endpoint requires `organization:read`.

| Role | Permissions granted |
|---|---:|
| Viewer | 2 |
| Engineer | 4 |
| Manager | 6 |
| Admin | 9 |

Reusable dependencies support exact roles, single permissions, ALL permissions
and ANY permissions. Roles and tenant claims supplied by clients do not grant
access. Authorization is a request-time snapshot; resource-level tenant
isolation remains a separate development step.

### Step 19 verification

| Metric | Result |
|---|---:|
| New automated tests | 459 passed |
| Authorization integration tests | 220 passed |
| Complete project tests | 1,868 passed |
| Overall statement coverage | 98.25% |
| Targeted authorization coverage | 100% |
| Residual test database records | 0 |

No new database migrations or dependencies are required.

Detailed documentation: [Organization-Scoped RBAC Authorization](docs/rbac-authorization.md).

## Working IncidentIQ MVP

The incident management release adds organization onboarding, tenant-owned
service registration, incident status/severity/assignee management, timeline
notes, response suggestions, metric observations, statistical anomaly alerts
and one-click incident promotion. A React dashboard connects to the actual
FastAPI endpoints.

See **[MVP setup and demo](docs/mvp.md)** for the exact startup steps, security
boundaries, demo workflow, and outstanding production work. The API root remains
unchanged; after the dashboard is built, open http://127.0.0.1:8000/dashboard/.

The historical test counts above describe earlier checkpoints, not this release.

## Live operations release

The next release adds continuous HTTP monitoring, service-bound collector
credentials, retry-safe telemetry, correlated alerts, a durable PostgreSQL
background ML worker, opt-in automated incident creation and refreshing
dashboard lists. See [live operations setup and demo](docs/live-operations.md).
For the proposed AWS architecture and remaining production release gates, see
[production deployment plan](docs/production-aws.md).

## Notification and delivery release

A live workspace inbox provides durable incident activity and private read
receipts. New incident creation and status changes can be delivered by a
separate notification worker to operator-approved Slack/email destinations.
See [notification setup and verification](docs/notifications.md).
