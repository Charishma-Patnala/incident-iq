# System Architecture

## 1. Architecture Overview

IncidentIQ follows a modular monolith architecture.

The application is deployed as a single backend service,
while its internal components are separated into modules
with clearly defined responsibilities.

## 2. Architecture Goals

- Maintainability
- Separation of concerns
- Testability
- Asynchronous I/O
- Extensibility
- Operational visibility
- Reliable database access

## 3. System Context

```mermaid
flowchart TD
    Client[API Client] --> FastAPI[FastAPI Backend]
    FastAPI --> PostgreSQL[(PostgreSQL)]
    FastAPI --> Logging[Structured JSON Logging]
    Alembic[Migration Management] --> PostgreSQL
```

## 4. Backend Layers

| Layer | Responsibility |
|-------|----------------|
| API | HTTP endpoints and routing |
| Core | Configuration and logging |
| Middleware | Cross-cutting request processing |
| Database | Engine and session management |
| Models | ORM database entities |
| Schemas | Planned request and response validation models |
| Repositories | Planned database access abstraction |
| Services | Planned business logic |
| Workers | Planned background processing |

## 5. Request Lifecycle

```mermaid
sequenceDiagram
    participant C as Client
    participant M as Middleware
    participant A as API Endpoint
    participant D as Database

    C->>M: HTTP Request
    M->>M: Generate Request ID
    M->>A: Forward Request
    A->>D: Database Check if Required
    D-->>A: Database Result
    A-->>M: HTTP Response
    M->>M: Log Request Details
    M-->>C: Response with Request ID
```

## 6. Application Configuration

Application settings are managed using Pydantic Settings.

Configuration is loaded from environment variables
and the local environment file.

Secrets are excluded from version control.

## 7. Database Architecture

PostgreSQL is used as the relational database.

SQLAlchemy provides asynchronous database connectivity,
connection pooling, and ORM capabilities.

Alembic manages version-controlled schema migrations.

## 8. Observability

Current observability capabilities include:

- Structured JSON logs.
- Unique request identifiers.
- HTTP request duration logging.
- HTTP response status logging.
- Application liveness checks.
- Database readiness checks.

Metrics, dashboards, centralized logging, and distributed
tracing are planned for future phases.

## 9. Failure Handling

The readiness endpoint verifies database connectivity.

If the database is unavailable:

- Readiness returns HTTP 503.
- Liveness remains available.
- The database failure is logged.

This allows external monitoring systems to distinguish
application availability from dependency availability.

## 10. Architecture Decision Record

### ADR-001: Modular Monolith

Status: Accepted

Context:
The initial platform requires maintainable boundaries
without unnecessary distributed system complexity.

Decision:
Use a modular monolith instead of microservices.

Benefits:

- Simpler deployment.
- Easier local development.
- Reduced operational overhead.
- Easier debugging and testing.
- Clear internal module boundaries.

Trade-offs:

- Modules share a deployment lifecycle.
- Independent scaling is limited.
- Strong module boundaries require engineering discipline.

### ADR-002: Asynchronous Backend

Status: Accepted

Decision:
Use FastAPI, asynchronous SQLAlchemy, and asyncpg.

Rationale:
Support concurrent I/O-bound operations without blocking
the application event loop during database operations.

### ADR-003: PostgreSQL

Status: Accepted

Decision:
Use PostgreSQL as the primary relational database.

Rationale:
Provide transactional consistency, relational integrity,
constraints, and mature database capabilities.

## 11. Future Architecture

Planned capabilities include:

- Authentication and role-based authorization.
- Organization management.
- Incident lifecycle management.
- Background task processing.
- Event ingestion.
- Centralized logging.
- Metrics and dashboards.
- Intelligent anomaly detection.
- Frontend dashboard.

These capabilities are not part of the current implementation.