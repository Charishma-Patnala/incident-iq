# IncidentIQ — Login API

## 1. Overview

The Login API authenticates existing active users using email and password.

Successful authentication issues a short-lived JWT access token and an opaque refresh token belonging to an independent session family.

## 2. Endpoint

| Property | Value |
|---|---|
| HTTP method | POST |
| Endpoint | /api/v1/auth/login |
| Content type | application/json |
| Authentication required | No |
| Success status | 200 OK |
| Request schema | LoginRequest |
| Response schema | AuthResponse |

## 3. Request

```json
{
  "email": "engineer@example.com",
  "password": "<your-password>"
}
```

### Validation rules

- Email must be valid.
- Email is normalized before authentication.
- Password must contain between 1 and 128 characters.
- Password whitespace is preserved.
- Unexpected request fields are rejected.
- Clients cannot assign roles, permissions or organization memberships.

## 4. Successful response

HTTP 200 OK

```json
{
  "user": {
    "id": "<user-uuid>",
    "email": "engineer@example.com",
    "full_name": "Incident Engineer",
    "is_active": true,
    "created_at": "<timestamp>",
    "updated_at": "<timestamp>"
  },
  "tokens": {
    "access_token": "<access-token>",
    "refresh_token": "<refresh-token>",
    "token_type": "bearer",
    "expires_in": 900
  }
}
```

The default access token lifetime is 15 minutes.

The default refresh token family lifetime is seven days.

Token lifetimes are configurable through application settings.

## 5. Response headers

Authentication responses prevent caching using:

```http
Cache-Control: no-store
Pragma: no-cache
```

Normal login responses also include a request correlation identifier through the X-Request-ID header.

## 6. Error responses

### Invalid credentials — HTTP 401

```json
{
  "detail": {
    "code": "INVALID_CREDENTIALS",
    "message": "Invalid email or password"
  }
}
```

The response includes:

```http
WWW-Authenticate: Bearer
```

Incorrect passwords, unknown accounts and inactive accounts return the same public credential error.

### Invalid request — HTTP 422

```json
{
  "detail": {
    "code": "VALIDATION_ERROR",
    "message": "Request validation failed"
  }
}
```

Validation errors do not echo submitted credentials or unexpected field names.

### Unexpected server error — HTTP 500

```json
{
  "detail": {
    "code": "INTERNAL_SERVER_ERROR",
    "message": "An unexpected error occurred"
  }
}
```

Internal exception details are excluded from the public response.

## 7. Architecture

The authentication flow follows a layered architecture:

```text
HTTP Client
    |
FastAPI Login Endpoint
    |
Pydantic Request Validation
    |
Authentication Service
    |
    +-- User Repository
    +-- Argon2id Password Service
    +-- JWT Service
    +-- Refresh Token Service
    |
PostgreSQL
```

The HTTP endpoint delegates authentication business logic to the service layer.

Repositories manage database persistence.

Security services handle password verification and token generation.

## 8. Authentication workflow

1. Validate the submitted request.
2. Normalize the email address.
3. Retrieve the user credential snapshot.
4. Verify the password using Argon2id.
5. Acquire a PostgreSQL user-row lock.
6. Revalidate account status and credential state.
7. Upgrade the password hash when necessary.
8. Create an independent refresh token family.
9. Generate the access token.
10. Commit the authentication transaction.
11. Return the authenticated user and token pair.

## 9. Security controls

### Password security

Passwords are verified using Argon2id.

Expensive password operations execute in worker threads with bounded concurrent execution.

Dummy password verification reduces timing differences for unknown and inactive accounts.

### Transactional integrity

User state is revalidated under a PostgreSQL row lock before session issuance.

Password hash upgrades and refresh token creation are committed together.

Authentication transaction failures roll back pending changes.

### Session isolation

Each successful login creates an independent refresh token family.

Multiple devices can maintain independent authentication sessions.

### Token storage

Access tokens are signed JWTs.

Refresh tokens are generated using cryptographically secure randomness.

Only SHA-256 refresh token digests are stored in PostgreSQL.

### Information disclosure

Passwords and password hashes are excluded from user responses.

Public errors do not disclose internal exception details.

Credentials must not be included in application logs or committed to version control.

### Authorization separation

Authentication does not assign organization memberships or privileged roles.

Organization-level authorization is handled separately.

## 10. Automated testing

Step 16 introduces 58 automated tests.

| Category | Tests |
|---|---:|
| Unit | 6 |
| Integration | 11 |
| Security | 34 |
| PostgreSQL concurrency | 7 |
| Total | 58 |

Verified results:

- All 58 login tests passed.
- All 1,208 project tests passed.
- Overall application statement coverage: 98%.
- Authentication endpoint statement coverage: 100%.
- Exception handler statement coverage: 100%.
- Five repeated concurrency runs passed.
- All 35 database isolation and migration tests passed.
- Test authentication tables contained no residual records.

## 11. Running login tests

Execute from the project root:

```bash
python -m pytest \
  backend/tests/unit/api/test_login_endpoint.py \
  backend/tests/integration/auth/test_login_api.py \
  backend/tests/integration/auth/test_login_security.py \
  backend/tests/integration/auth/test_login_concurrency.py \
  -v
```

## 12. Running the full regression suite

```bash
python -m pytest \
  --cov=app \
  --cov-report=term-missing \
  --cov-report=html \
  -q
```

## 13. Database compatibility

No additional database tables or migrations are required for the Login API.

Existing authentication tables are reused.

Current Alembic revision:

```text
6f87249c68bf
```

## 14. Known limitations

- Rate limiting and brute-force protection require further implementation.
- Dummy password verification mitigates but does not eliminate timing-based account enumeration.
- Access tokens remain valid until expiration unless additional revocation controls are implemented.
- Refresh and logout HTTP endpoints are implemented in the next development step.
- Production-scale load testing has not yet been performed.
- HTTPS must be enforced in production.
- Public error sanitization does not guarantee that every infrastructure-level log is free of sensitive information.
- Test fixtures and authentication dependency guards protect existing tested database access paths, but application-wide test database isolation requires continued review.
- Statement coverage does not establish complete security or correctness.

## 15. Implementation status

Phase 2 — Step 16: Enterprise Login API.

Implementation, automated testing and database verification completed.