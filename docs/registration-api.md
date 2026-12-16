# IncidentIQ Registration API

## Overview

The registration API exposes the transactional authentication service through a versioned FastAPI endpoint.

## Endpoint

`POST /api/v1/auth/register`

Authentication is not required to register a new account.

## Request

The request must contain:

| Field | Description |
|---|---|
| email | Valid email address |
| full_name | Nonblank name, maximum 150 characters |
| password | Password containing 15–128 characters |

Additional fields are forbidden.

Email addresses are normalized using the existing application normalization rules. Password whitespace is preserved.

## Successful response

HTTP 201 Created.

The response contains a user profile and authentication tokens.

The user profile excludes password hashes and internal credential information.

The token response includes a JWT access token, an opaque refresh token, token type and access token lifetime.

The default access token lifetime is 900 seconds.

## Error responses

| Status | Error code |
|---|---|
| 409 | REGISTRATION_CONFLICT |
| 422 | VALIDATION_ERROR |
| 422 | INVALID_REGISTRATION |
| 500 | INTERNAL_SERVER_ERROR |

Error responses use a detail object containing a stable code and a public message.

Validation errors do not include original request inputs, exception context or attacker-controlled field names.

## Architecture

The endpoint delegates registration to AuthenticationService.

The service owns the transaction that creates the user and initial refresh token family.

Repositories handle persistence without independently committing the registration transaction.

## Security

- Passwords are hashed using Argon2id.
- Refresh tokens are stored as SHA-256 digests.
- PostgreSQL uniqueness constraints prevent duplicate email registration.
- Registration does not create organization memberships.
- Clients cannot assign roles through additional request fields.
- Successful registration and handled error responses include Cache-Control: no-store.
- HTTP debug traceback responses are disabled.
- Unexpected HTTP errors use a generic public message.

## Concurrency

Concurrent requests registering the same normalized email are resolved by PostgreSQL uniqueness enforcement.

Exactly one registration can succeed for the same email.

A failed registration must not leave a partially created user or refresh session.

## Testing

API integration tests inject the authentication service backed by the verified incidentiq_test database.

The default authentication dependency refuses to construct the application service in the testing environment.

Committed test users are removed through test-specific fixture cleanup.

Tests cover request validation, response serialization, persisted credentials, duplicate registration, mass assignment, transaction rollback and concurrent registration.

## Known limitations

Registration conflict responses may reveal whether an email address is registered.

Email ownership verification, CAPTCHA, distributed rate limiting and password breach screening are not implemented.

Generic validation errors intentionally provide limited field-level feedback.

The registration endpoint returns bearer credentials in JSON. Secure browser storage and transport policies require further design.

The API dependency guard protects authentication routes but does not prevent every possible direct use of the global development database session factory.

External server logs and monitoring systems require independent secret-redaction policies.

HTTPS and request-size limits must be enforced before production deployment.

## Local testing

Start the application from the backend directory:

`python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000`

Open the Swagger UI at `http://127.0.0.1:8000/docs`.

Manual registration uses the development database. Use disposable demonstration identities and never publish generated authentication credentials.