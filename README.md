# IncidentIQ

Enterprise-Grade Intelligent Incident Management Platform

![Python](https://img.shields.io/badge/Python-3.12-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791)
![Docker](https://img.shields.io/badge/Docker-Enabled-2496ED)
![Tests](https://img.shields.io/badge/Tests-11%20Passed-brightgreen)
![Coverage](https://img.shields.io/badge/Coverage-78%25-green)
![Status](https://img.shields.io/badge/Status-In%20Development-orange)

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
- Initial organization database model.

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

## Testing

Run from the backend directory:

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
instance with the latest migrations applied.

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

Authentication, authorization, and production security
hardening are planned for subsequent development phases.

## Documentation

- [System Architecture](docs/architecture.md)
- [API Reference](docs/api.md)
- [Database Design](docs/database.md)
- [Testing Strategy](docs/testing.md)
- [Development Roadmap](docs/roadmap.md)
- [Database](docs/database.md)
- [Testing](docs/testing.md)
- [Password Security](docs/password-security.md)
- [Token Security](docs/token-security.md)
- [Refresh Token Security](docs/refresh-token-security.md)
- [User Repository](docs/user-repository.md)
- [Authentication Service](docs/authentication-service.md)
- [Registration API](docs/registration-api.md)
## Development Status

Phase 1: Backend Foundation

The project is under active development. Incident management,
authentication, monitoring, alerting, and intelligent anomaly
detection are planned capabilities and are not yet implemented.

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
