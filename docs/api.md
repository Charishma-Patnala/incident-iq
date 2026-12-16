# API Reference

## Base URL

http://127.0.0.1:8000

Versioned API prefix:

/api/v1

## Authentication

Authentication is not implemented in Phase 1.

JWT-based authentication and role-based authorization
are planned for subsequent development phases.

## 1. Application Information

Method: GET

Endpoint: /

Success status: 200 OK

Example request:

```bash
curl http://127.0.0.1:8000/
```

Example response:

```json
{
  "application": "IncidentIQ",
  "version": "1.0.0",
  "environment": "development",
  "message": "IncidentIQ API is running"
}
```

## 2. Liveness Check

Method: GET

Endpoint: /api/v1/health/live

Success status: 200 OK

Purpose:
Determine whether the application is running.

Example request:

```bash
curl -i http://127.0.0.1:8000/api/v1/health/live
```

Example response:

```json
{
  "status": "alive",
  "service": "IncidentIQ",
  "version": "1.0.0"
}
```

## 3. Readiness Check

Method: GET

Endpoint: /api/v1/health/ready

Purpose:
Determine whether the application can connect to PostgreSQL.

Example request:

```bash
curl -i http://127.0.0.1:8000/api/v1/health/ready
```

Successful response: HTTP 200

```json
{
  "status": "ready",
  "database": "connected"
}
```

Failure response: HTTP 503

```json
{
  "status": "not_ready",
  "database": "unavailable"
}
```

## 4. Request Correlation

Responses processed by the request ID middleware
include an X-Request-ID header.

Example:

```text
X-Request-ID: 550e8400-e29b-41d4-a716-446655440000
```

Request identifiers help correlate API requests
with application logs.

## 5. HTTP Status Codes

| Status | Description |
|--------|-------------|
| 200 | Successful request |
| 404 | Resource not found |
| 405 | HTTP method not allowed |
| 422 | Request validation failure |
| 500 | Internal server error |
| 503 | Service dependency unavailable |

## 6. Interactive Documentation

FastAPI automatically generates OpenAPI documentation.

Swagger UI:

http://127.0.0.1:8000/docs

ReDoc:

http://127.0.0.1:8000/redoc

OpenAPI JSON:

http://127.0.0.1:8000/openapi.json