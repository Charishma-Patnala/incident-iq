# Current User and Profile API

## 1. Overview

IncidentIQ provides a protected current-user endpoint that allows authenticated clients to retrieve the profile associated with a valid access JWT.

This endpoint establishes a reusable authentication dependency for future protected resources, organization-scoped authorization, and role-based access control.

Implemented in Phase 2, Step 18.

## 2. Objectives

- Authenticate requests using HTTP Bearer access tokens.
- Validate JWT signatures and required claims.
- Resolve the authenticated identity from the JWT subject.
- Verify that the associated user exists and is active.
- Return only explicitly permitted profile fields.
- Prevent unauthorized identity selection.
- Provide sanitized authentication errors.
- Prevent caching of sensitive authentication responses.
- Maintain independent database sessions across concurrent requests.

## 3. API contract

| Property | Value |
|---|---|
| HTTP method | GET |
| Endpoint | `/api/v1/auth/me` |
| Authentication | Required |
| Authentication scheme | HTTP Bearer |
| Credential | Access JWT |
| Request body | None |
| Success status | 200 OK |
| Authentication failure | 401 Unauthorized |
| Unexpected failure | 500 Internal Server Error |

The endpoint does not require a user ID, organization ID, role, or permission in the request.

The authenticated identity is derived exclusively from the validated access token.

## 4. Example request

```http
GET /api/v1/auth/me HTTP/1.1
Host: localhost:8000
Authorization: Bearer <ACCESS_TOKEN>
Accept: application/json
```

Example curl request:

```bash
curl --request GET \
  http://localhost:8000/api/v1/auth/me \
  --header "Authorization: Bearer ${ACCESS_TOKEN}" \
  --header "Accept: application/json"
```

The access token must be obtained from a successful registration, login, or refresh operation.

Never commit real credentials or tokens to source control.

## 5. Successful response

HTTP status: `200 OK`

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "email": "engineer@example.com",
  "full_name": "Incident Engineer",
  "is_active": true,
  "created_at": "2026-12-17T06:00:00Z",
  "updated_at": "2026-12-17T06:00:00Z"
}
```

The values above are illustrative.

### Response fields

| Field | Type | Description |
|---|---|---|
| id | UUID | Authenticated user identifier |
| email | String | User email address |
| full_name | String | User display name |
| is_active | Boolean | Current account status |
| created_at | Datetime | Account creation timestamp |
| updated_at | Datetime | Account modification timestamp |

Timestamps are timezone-aware.

The response excludes password hashes, refresh token records, internal ORM relationships, global roles, and organization memberships.

## 6. Response headers

Successful profile responses include:

```http
Cache-Control: no-store
Pragma: no-cache
X-Request-ID: <REQUEST_ID>
```

Authentication failures additionally include:

```http
WWW-Authenticate: Bearer
```

The no-store directive instructs compliant caches not to retain the response.

Request identifiers support operational tracing without requiring authentication credentials to be logged.

## 7. Authentication failure

HTTP status: `401 Unauthorized`

```json
{
  "detail": {
    "code": "INVALID_ACCESS_TOKEN",
    "message": "Invalid or missing access token"
  }
}
```

The same response is used for:

- Missing authorization headers.
- Unsupported authentication schemes.
- Duplicate authorization headers.
- Malformed access tokens.
- Invalid JWT signatures.
- Expired access tokens.
- Invalid issuer or audience.
- Invalid or missing required claims.
- Refresh tokens submitted as access credentials.
- Nonexistent users.
- Deleted users.
- Inactive users.

Generic authentication failures reduce unnecessary disclosure of internal authentication state.

## 8. Unexpected server errors

HTTP status: `500 Internal Server Error`

```json
{
  "detail": {
    "code": "INTERNAL_SERVER_ERROR",
    "message": "An unexpected error occurred"
  }
}
```

Unexpected database and application failures are not incorrectly classified as invalid credentials.

Internal exception details, SQL parameters, and authentication credentials must not be returned to clients.

## 9. Authentication architecture

```mermaid
flowchart TD
    A[Client request] --> B[HTTP Bearer extraction]
    B --> C[Authorization header validation]
    C --> D[JWT signature and claim validation]
    D --> E[Request-scoped database session]
    E --> F[UserRepository.get_active_by_id]
    F --> G{Active user exists?}
    G -->|Yes| H[UserResponse serialization]
    G -->|No| I[Sanitized 401 response]
    H --> J[200 OK]
    C -->|Invalid| I
    D -->|Invalid| I
```

Authentication is performed before the protected endpoint receives the current-user profile.

Invalid JWTs are rejected before opening the profile database session.

## 10. Dependency components

### HTTP Bearer scheme

The `access_token_scheme` component extracts HTTP Bearer credentials and publishes the authentication scheme in OpenAPI.

Automatic framework-generated authentication errors are disabled so IncidentIQ can return a consistent error contract.

### Access token claims dependency

The `get_access_token_claims` dependency:

1. Requires exactly one Authorization header.
2. Requires the Bearer authentication scheme.
3. Delegates JWT validation to JWTService.
4. Converts expected token errors into sanitized authentication errors.
5. Returns validated AccessTokenClaims.

### Current-user database dependency

The `get_current_user_db` dependency creates a request-scoped asynchronous SQLAlchemy session.

During automated testing, the default dependency fails closed unless explicitly overridden.

The profile test fixture supplies sessions connected to the verified dedicated test database.

### Current-user dependency

The `get_current_user` dependency retrieves an active user using the validated JWT subject.

The repository lookup does not trust user identifiers supplied through query parameters.

The ORM user is converted into UserResponse before being returned to the endpoint.

### Reusable dependency alias

```python
CurrentUserDependency = Annotated[
    UserResponse,
    Depends(get_current_user),
]
```

Future protected endpoints can use this dependency to obtain an authenticated user profile.

Organization-specific authorization must be enforced separately.

## 11. JWT validation

IncidentIQ uses the existing JWTService implementation.

The access token validation process checks:

- HS256 signature.
- Expected issuer.
- Expected audience.
- Access token type.
- Expiration timestamp.
- Issued-at timestamp.
- Required claims.
- Valid user UUID.
- Valid token identifier.
- Configured maximum token lifetime.

The default access token lifetime is 15 minutes.

A valid signature alone is not sufficient to authenticate a protected request. The associated account must also exist and be active.

## 12. Database behavior

The profile endpoint uses the existing users table.

No new database tables, columns, indexes, or migrations are required.

The profile lookup:

- Retrieves the current database representation of the user.
- Does not modify the user record.
- Does not create refresh tokens.
- Does not issue new access tokens.
- Does not explicitly commit database changes.
- Releases the request-scoped database session after use.

Concurrent requests use independent SQLAlchemy sessions.

## 13. Session lifecycle behavior

Logout revokes the associated refresh token family.

Previously issued access JWTs may remain valid until their expiration, provided the associated account remains active.

An inactive or deleted account is rejected
