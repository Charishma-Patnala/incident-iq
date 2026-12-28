
# IncidentIQ Token Security

## Overview

IncidentIQ uses signed JSON Web Tokens for access
token generation and validation.

JWT security operations are implemented in:

`backend/app/security/jwt.py`

Application-level security exceptions are implemented in:

`backend/app/security/exceptions.py`

## Signing Algorithm

IncidentIQ uses HS256 through the PyJWT library.

HS256 uses HMAC with SHA-256 and a shared secret key.

The configured hexadecimal JWT secret is decoded into
32 bytes of signing-key material.

Signing secrets must never be committed to Git,
included in API responses, or written to logs.

## Configuration

JWT configuration is provided by the existing
validated application settings.

| Setting | Default |
|---------|---------|
| JWT_ALGORITHM | HS256 |
| JWT_ISSUER | incidentiq |
| JWT_AUDIENCE | incidentiq-api |
| ACCESS_TOKEN_EXPIRE_MINUTES | 15 |
| REFRESH_TOKEN_EXPIRE_DAYS | 7 |

Access tokens have a default lifetime of 900 seconds.

Refresh tokens are implemented separately.

## Access Token Claims

All access tokens require the following claims:

| Claim | Purpose |
|-------|---------|
| sub | User UUID |
| iss | Token issuer |
| aud | Intended audience |
| iat | Issued-at timestamp |
| exp | Expiration timestamp |
| jti | Unique token UUID4 |
| type | Access token type |

The token type must be access.

The subject identifies the user independently of
their email address or organization memberships.

The JWT ID uniquely identifies the token but does
not independently prevent token replay.

## Token Generation

JWTService creates signed access tokens using
the configured issuer, audience, signing key,
and access token lifetime.

All timestamps use UTC and integer NumericDate
representations.

Each generated token receives a random UUID4
identifier.

## Token Validation

Access token validation includes:

- Input type validation.
- Maximum token length of 4096 characters.
- ASCII and compact JWT structure validation.
- HS256 algorithm restriction.
- Signature verification.
- Required claim validation.
- Issuer validation.
- Strict audience validation.
- Expiration validation.
- Issued-at validation.
- Optional not-before validation.
- JWT header type validation.
- Unsupported critical header rejection.
- Access token type validation.
- Canonical UUID validation.
- UUID4 token identifier validation.
- Maximum token lifetime enforcement.

The initial clock skew allowance is zero seconds.

Application servers must maintain synchronized clocks.

Validated claims are returned through an immutable
AccessTokenClaims object.

## Security Exceptions

The JWT service exposes application-level exceptions:

- SecurityError
- TokenError
- InvalidTokenError
- ExpiredTokenError

The future API layer will translate authentication
failures into appropriate HTTP responses.

Exception messages must not include raw access
tokens or signing secrets.

## Authentication and Authorization

A valid JWT establishes a verified token identity.

It does not establish that the user account is still
active or that the user has permission to access
a particular organization.

Organization memberships and permissions must be
resolved separately.

IncidentIQ does not use JWT role claims as an
authorization source.

## Token Confidentiality

Signed JWTs are not encrypted.

Clients and other token holders can decode the
header and payload.

Never include passwords, password hashes, refresh
tokens, signing secrets, or confidential incident
information in access token claims.

Access tokens are bearer credentials and must be
protected from disclosure.

## Key Rotation

The current implementation uses one signing key.

Replacing the configured signing key and restarting
the application invalidates tokens signed with
the previous key.

Graceful multi-key rotation is not implemented yet.

Production key management requires an appropriate
secret management system and rotation procedure.

## Token Revocation

Access tokens are not persisted individually.

An otherwise valid access token may remain usable
until its expiration unless additional account,
session, or revocation checks are implemented.

Refresh token rotation and revocation are implemented
in the next authentication security step.

## Automated Testing

JWT tests are located in:

- backend/tests/unit/security/test_jwt.py
- backend/tests/unit/security/test_jwt_security.py

Tests cover valid token generation, claim validation,
signature tampering, unsupported algorithms, missing
claims, malformed tokens, expiration, token type,
identity validation, and signing key replacement.

Real cryptographic verification tests are supplemented
with controlled defensive validation tests.

## Implementation Status

Phase 2 Step 11 implements the JWT access token
security layer.

Refresh token rotation, authentication service
integration, protected API endpoints, account status
checks, tenant isolation, and production security
hardening are implemented in subsequent steps.
