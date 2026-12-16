# Testing Strategy

## 1. Overview

IncidentIQ uses automated testing to validate application
behavior, database connectivity, and failure handling.

## 2. Testing Tools

| Tool | Purpose |
|------|---------|
| Pytest | Test execution |
| Pytest Asyncio | Asynchronous testing |
| HTTPX | ASGI application testing |
| unittest.mock | Dependency mocking |
| Pytest Cov | Statement coverage |

## 3. Testing Categories

### Unit Tests

Unit tests validate isolated application behavior.

Current unit tests:

- Liveness function.
- Database failure handling using mocking.

### Integration Tests

Integration tests validate interactions between
application components.

Current integration tests:

- Root endpoint.
- Liveness endpoint.
- Request ID header.
- Unique request IDs.
- Invalid endpoint handling.
- Invalid HTTP method handling.
- PostgreSQL connectivity.
- Readiness endpoint.
- Organizations table existence.

## 4. Test Execution

Run commands from the backend directory.

Run all tests:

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

Run database tests:

```bash
python -m pytest -m database
```

Run tests without database-dependent tests:

```bash
python -m pytest -m "not database"
```

Run previously failed tests:

```bash
python -m pytest --lf
```

Stop after the first failure:

```bash
python -m pytest -x
```

## 5. Coverage Reporting

Terminal coverage:

```bash
python -m pytest --cov=app --cov-report=term-missing
```

HTML coverage:

```bash
python -m pytest --cov=app --cov-report=html
```

On macOS:

```bash
open htmlcov/index.html
```

## 6. Phase 1 Testing Baseline

| Metric | Result |
|--------|--------|
| Total tests | 11 |
| Unit tests | 2 |
| Integration tests | 9 |
| Passed tests | 11 |
| Failed tests | 0 |
| Statements | 123 |
| Uncovered statements | 27 |
| Statement coverage | 78% |

These metrics represent the initial successful test run.

## 7. Coverage Improvement Areas

- Organization ORM model.
- Database session dependency.
- Middleware exception handling.
- Remaining readiness execution paths.

Future coverage improvements should prioritize
meaningful behavior rather than artificial coverage.

## 8. Test Isolation

HTTPX ASGITransport allows API tests to execute
without starting a separate Uvicorn server.

Mocking is used to simulate database connection failures.

Current database integration tests perform read-only
checks against the local development database.

A dedicated test database will be introduced before
implementing database-mutating integration tests.

## 9. Quality Gates

Before committing code:

- All existing tests must pass.
- Ruff linting must pass.
- Ruff formatting checks must pass.
- New functionality should include meaningful tests.
- Database migrations must be reviewed.

## 10. Future Testing Improvements

- Dedicated test database.
- Database transaction isolation.
- Authentication and authorization tests.
- Repository and service tests.
- End-to-end tests.
- Performance testing.
- Automated CI/CD validation.