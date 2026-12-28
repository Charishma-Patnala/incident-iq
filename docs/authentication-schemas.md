
# Authentication Schemas

## Overview

IncidentIQ uses Pydantic V2 schemas to validate untrusted
authentication requests and serialize public API responses.

The schema layer is independent of database persistence and
authentication business logic.

## Architecture

Client -> Request Schema -> Authentication Service
-> Repository -> PostgreSQL -> Response Schema -> Client

## Request Schemas

| Schema | Responsibility |
|---|---|
| RegisterRequest | Validate new user registration |
| LoginRequest | Validate existing user credentials |
| RefreshRequest | Validate refresh token input |
| LogoutRequest | Validate logout token input |

## Response Schemas

| Schema | Responsibility |
|---|---|
| UserResponse | Public user representation |
| OrganizationResponse | Public organization representation |
| MembershipResponse | Organization-specific membership |
| TokenResponse | Access and refresh token pair |
| AuthResponse | User and authentication tokens |
| LogoutResponse | Successful logout confirmation |

## Email Policy

- Email addresses are validated using EmailStr.
- Surrounding whitespace is removed.
- Email addresses are normalized to lowercase.
- Maximum length is 254 characters.
- Email uniqueness is enforced by the database.

## Password Policy

Registration passwords must contain between 15 and 128
characters and cannot consist entirely of whitespace.

Login passwords must contain between 1 and 128 characters.

Passwords are never automatically trimmed, lowercased,
or otherwise transformed.

Password hashing is implemented separately using Argon2id.

Password blocklist checking and authentication rate limiting
are future security hardening requirements.

## Refresh Token Policy

Refresh token inputs must contain between 32 and 512
characters using URL-safe letters, digits, underscores,
and hyphens.

Schema validation does not authenticate a refresh token.

Token authenticity, expiration, revocation, rotation,
and reuse detection are service-layer responsibilities.

## Sensitive Data Protection

- Request passwords use SecretStr.
- Refresh token requests use SecretStr.
- UserResponse excludes password_hash.
- Request schemas reject unexpected fields.
- UserResponse does not expose a global role.
- TokenResponse explicitly serializes tokens in JSON mode.
- Serialized token responses must never be logged.

SecretStr provides representation masking, not encryption.

## Multi-Tenant Authorization

Roles belong to organization memberships rather than
global user identities.

MembershipResponse reuses the centralized Role enum.

Registration requests cannot assign roles or memberships.

## ORM Serialization

Response schemas use from_attributes=True to support
conversion from SQLAlchemy model objects.

Only explicitly declared public fields are serialized.

Timezone-aware timestamps are required.

## Testing

Run schema unit tests:

    python -m pytest tests/unit/schemas -v

Run schema coverage:

    python -m pytest tests/unit/schemas \
      --cov=app.schemas --cov-report=term-missing

Schema tests do not require PostgreSQL.

## Current Limitations

- Authentication endpoints are not implemented yet.
- Password hashing is implemented in Step 10.
- JWT generation and validation are implemented in Step 11.
- Refresh token lifecycle services are implemented in Step 12.
- Validation error responses require sensitive input redaction.
- Custom validator constraints may require explicit OpenAPI
  metadata.
- Browser token storage and transport policies require
  additional security design.
