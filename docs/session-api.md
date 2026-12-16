# Refresh Token and Logout APIs

## 1. Overview

IncidentIQ provides secure authentication session management through refresh token rotation, token reuse detection, session family revocation and idempotent logout.

The session APIs extend the registration and login capabilities implemented during Phase 2 of IncidentIQ development.

The implementation follows a layered architecture and reuses the existing authentication service, refresh token service, PostgreSQL repositories and security utilities.

## 2. Objectives

- Renew short-lived access tokens without requiring password authentication.
- Rotate refresh tokens after successful use.
- Detect replay of previously rotated refresh tokens.
- Revoke compromised session families.
- Support independent authentication sessions.
- Provide idempotent logout.
- Prevent sensitive credential disclosure.
- Preserve transactional consistency under concurrent requests.

## 3. API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/v1/auth/register` | Register a user and create a session |
| POST | `/api/v1/auth/login` | Authenticate and create an independent session |
| POST | `/api/v1/auth/refresh` | Rotate refresh credentials and issue new tokens |
| POST | `/api/v1/auth/logout` | Revoke an authentication session family |

## 4. Architecture

The request processing flow is:

```text
HTTP Client
    |
    v
FastAPI Authentication Router
    |
    v
Authentication Service
    |
    v
Refresh Token Service
    |
    +----------------------+
    |                      |
    v                      v
JWT Service         Refresh Token Repository
                           |
                           v
                       PostgreSQL
```

### API Layer

Responsible for:

- HTTP request handling.
- Request schema validation.
- Authentication service dependency injection.
- HTTP status code mapping.
- Response serialization.
- Sensitive response cache prevention.

### Authentication Service

Responsible for:

- Authentication workflow orchestration.
- Refresh token rotation delegation.
- Access token issuance.
- Token response construction.
- Mapping refresh token failures to generic authentication errors.

### Refresh Token Service

Responsible for:

- Secure token generation.
- Token expiration checks.
- Token rotation.
- Token reuse detection.
- Session family revocation.
- Transaction management.
- Concurrent session operation coordination.

### Repository Layer

Responsible for:

- PostgreSQL queries.
- User row locking.
- Refresh token persistence.
- Token lookup.
- Rotation history updates.
- Session revocation updates.

## 5. Refresh Token API

### Endpoint

```http
POST /api/v1/auth/refresh
Content-Type: application/json
```

### Request Body

```json
{
  "refresh_token": "REPLACE_WITH_VALID_REFRESH_TOKEN"
}
```

The example value is a placeholder and must be replaced with an actual valid refresh credential.

An access token is not required for this operation.

### Successful Response

HTTP 200 OK

```json
{
  "access_token": "NEW_ACCESS_TOKEN",
  "refresh_token": "NEW_REFRESH_TOKEN",
  "token_type": "bearer",
  "expires_in": 900
}
```

The client must replace its previous refresh token with the newly returned refresh token.

### Response Status Codes

| Status | Description |
|---|---|
| 200 | Refresh token rotation completed |
| 401 | Invalid authentication session |
| 422 | Request validation failed |
| 500 | Unexpected application error |

### Refresh Processing

1. Validate the incoming request.
2. Validate the refresh token format.
3. Calculate its SHA-256 digest.
4. Identify the token owner.
5. Acquire the user row lock.
6. Retrieve the current token state.
7. Validate the user and session.
8. Generate a replacement refresh token.
9. Preserve the existing session family and expiration.
10. Revoke the original refresh token.
11. Store the replacement relationship.
12. Construct the new token response.
13. Commit the transaction.
14. Return the new credentials.

The replacement credentials are returned only after the transaction completes successfully.

## 6. Logout API

### Endpoint

```http
POST /api/v1/auth/logout
Content-Type: application/json
```

### Request Body

```json
{
  "refresh_token": "REPLACE_WITH_VALID_REFRESH_TOKEN"
}
```

### Successful Response

HTTP 200 OK

```json
{
  "message": "Successfully logged out"
}
```

### Response Status Codes

| Status | Description |
|---|---|
| 200 | Logout request completed |
| 422 | Request validation failed |
| 500 | Unexpected application error |

### Logout Behavior

Logout revokes the associated session family when an eligible refresh credential identifies that family.

Repeated logout requests return the same successful response.

Unknown refresh credentials that pass request schema validation also receive a generic successful response.

Malformed requests that fail schema validation receive HTTP 422.

Logout does not revoke unrelated authentication session families.

## 7. Refresh Token Security

### Token Generation

Refresh credentials are generated using Python's cryptographically secure `secrets` module.

Each refresh token contains 32 bytes of random entropy and is encoded as a URL-safe string.

The generated credential has a length of 43 characters.

### Token Storage

Raw refresh tokens are not stored in PostgreSQL.

The application calculates a SHA-256 digest of the raw token and stores its hexadecimal representation.

The digest is used for token lookup.

Database records contain:

- Token identifier.
- User identifier.
- Token digest.
- Session family identifier.
- Creation timestamp.
- Expiration timestamp.
- Revocation timestamp.
- Replacement token identifier.

### Token Expiration

Default configuration:

| Credential | Lifetime |
|---|---|
| Access JWT | 15 minutes |
| Refresh session | 7 days |

Refresh token rotation preserves the original session expiration.

It does not extend the absolute session lifetime.

## 8. Refresh Token Rotation

A refresh token can be successfully rotated only once.

```text
Original Token
      |
      | Successful Refresh
      v
Original Token Revoked
      |
      v
Replacement Token Issued
```

The original and replacement records share the same session family identifier.

The original record retains a reference to its replacement.

Historical token records are retained to support reuse detection.

## 9. Token Reuse Detection

A previously rotated refresh credential may indicate that a token has been copied or compromised.

When reuse of an eligible rotated token is detected, the application revokes the affected session family.

```text
R1: Original Token
 |
 | Refresh
 v
R2: Replacement Token
 |
 | Replay of R1 detected
 v
Entire Family Revoked
```

The refresh request is rejected with HTTP 401.

The revocation transaction is committed before the authentication failure is returned.

This prevents the revocation from being accidentally rolled back when the authentication exception is raised.

Independent session families remain unaffected by family-specific replay detection.

## 10. Independent Authentication Sessions

Every successful registration or login creates a new session family.

For example:

```text
User
 |
 +-- Session Family A
 |       |
 |       +-- Original Token
 |       +-- Replacement Token
 |
 +-- Session Family B
         |
         +-- Original Token
         +-- Replacement Token
```

Revoking Family A does not automatically revoke Family B.

Account-wide revocation is a separate service-level operation.

## 11. Transaction Management

Refresh and logout operations use PostgreSQL transactions.

The refresh operation groups the following changes into a single transaction:

- Replacement token creation.
- Original token revocation.
- Rotation history update.
- Token response construction.

If token response construction fails, the database changes are rolled back.

Replay-triggered revocation is committed before returning the corresponding authentication failure.

## 12. Concurrency Management

Concurrent session operations use PostgreSQL user row locks.

This coordinates operations involving the same user across application workers sharing the database.

Tested scenarios include:

- Concurrent refresh using the same credential.
- Concurrent refresh reuse detection.
- Concurrent logout.
- Concurrent refresh and logout.
- Concurrent refresh across independent session families.

When multiple requests attempt to rotate the same refresh token, at most one rotation succeeds.

Subsequent reuse detection can revoke the newly issued replacement.

Clients should coordinate refresh requests to avoid accidentally triggering replay protection.

## 13. Error Handling

Authentication failures use generic error responses.

The API does not expose whether a particular refresh credential:

- Exists in the database.
- Has expired.
- Has been revoked.
- Has already been rotated.
- Belongs to an inactive account.

Request validation errors do not echo submitted credential values.

Unexpected application errors are returned as sanitized HTTP 500 responses.

## 14. Response Security

Authentication responses use the following cache-control headers:

```http
Cache-Control: no-store
Pragma: no-cache
```

Authentication credentials must not be included in application logs.

Clients must treat access tokens and refresh tokens as sensitive credentials.

Production deployments must use HTTPS.

The current API returns credentials through JSON response bodies. Browser-specific credential storage and cookie-based authentication require additional security design.

## 15. Automated Testing

Step 17 introduces the following test files:

```text
backend/tests/unit/api/test_session_endpoints.py

backend/tests/integration/auth/test_session_api.py

backend/tests/integration/auth/test_session_security.py

backend/tests/integration/auth/test_session_concurrency.py
```

### Test Results

| Metric | Result |
|---|---:|
| New Step 17 tests | 88 passed |
| Full project regression | 1,296 passed |
| Overall statement coverage | 98% |
| Concurrency cases | 8 passed |
| Repeated concurrency runs | 5/5 passed |
| Repeated concurrency executions | 40/40 passed |
| Database verification tests | 35 passed |
| Ruff formatting | 109 files compliant |

### Execute Step 17 Tests

From the project root:

```bash
python -m pytest \
  backend/tests/unit/api/test_session_endpoints.py \
  backend/tests/integration/auth/test_session_api.py \
  backend/tests/integration/auth/test_session_security.py \
  backend/tests/integration/auth/test_session_concurrency.py \
  -v
```

### Execute Full Regression

```bash
python -m pytest \
  --cov=app \
  --cov-report=term-missing \
  --cov-report=html
```

## 16. Database Verification

Development database:

- Database: `incidentiq`
- Role: `incident_admin`

Dedicated test database:

- Database: `incidentiq_test`
- Role: `incident_test`

Both databases use Alembic revision:

```text
6f87249c68bf
```

No new migration was required for Step 17.

Schema inspection, migration consistency checks and database isolation tests passed.

The dedicated test database contained zero residual application records after testing.

## 17. Manual Lifecycle Verification

The manual API smoke test verified:

- Registration.
- Independent login.
- Refresh token rotation.
- Rejection of a replayed token.
- Revocation of the compromised session family.
- Continued usability of an independent session.
- Successful logout.
- Repeated logout.
- Rejection of refresh after logout.
- Generic handling of unknown logout credentials.
- Invalid request validation.

The final database inspection confirmed:

| Metric | Result |
|---|---:|
| Token records | 4 |
| Session families | 2 |
| Revoked refresh tokens | 4 |
| Active refresh tokens | 0 |

Each session family retained one rotation relationship and one shared expiration timestamp.

## 18. Known Limitations

The current implementation does not provide:

- Immediate revocation of previously issued access JWTs.
- Distributed authentication rate limiting.
- Device-bound refresh credentials.
- Refresh token revocation reason tracking.
- Automated expired token retention and cleanup policies.
- Signing key rotation infrastructure.
- Production-scale load testing.

Logout and refresh token revocation prevent future refresh operations but do not immediately invalidate existing stateless access JWTs.

Statement coverage and repeated concurrency tests provide implementation confidence but do not guarantee the absence of security vulnerabilities or race conditions.

## 19. Future Improvements

Planned improvements include:

- Authenticated current-user endpoints.
- Role-based access control enforcement.
- Tenant isolation enforcement.
- Authentication rate limiting.
- Security event auditing.
- Session management interfaces.
- Token retention and cleanup policies.
- Production monitoring and alerting.

## 20. Implementation Status

Step 17 implements and verifies the Refresh Token and Logout APIs as part of IncidentIQ Phase 2: Authentication and Authorization.

The implementation reuses the existing database schema and authentication infrastructure without introducing additional dependencies or migrations.
