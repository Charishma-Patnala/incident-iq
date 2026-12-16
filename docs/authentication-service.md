# IncidentIQ Authentication Service

## Overview

The authentication service coordinates user persistence, password verification, JWT issuance and refresh token lifecycle management.

It is independent of FastAPI HTTP handlers and provides reusable authentication business operations.

## Components

| Component | Responsibility |
|---|---|
| AuthenticationService | Authentication orchestration |
| UserRepository | User persistence and credential updates |
| PasswordService | Argon2id password hashing and verification |
| JWTService | Signed access token issuance |
| RefreshTokenService | Refresh credential lifecycle |
| PostgreSQL | Transactional consistency and concurrency control |

## Public operations

- `register(RegisterRequest) -> AuthResponse`
- `login(LoginRequest) -> AuthResponse`
- `refresh(RefreshRequest) -> TokenResponse`
- `logout(LogoutRequest) -> LogoutResponse`

## Registration

Registration hashes the supplied password before opening a database transaction.

User creation, initial refresh token issuance and authentication response preparation occur in one transaction.

Duplicate email conflicts are enforced by the PostgreSQL unique constraint and translated into a registration domain exception.

Registration does not create organization memberships or assign roles.

## Login

Login reads an immutable credential snapshot and closes the database transaction before password verification.

Unknown and inactive accounts use dummy password verification.

After successful password verification, the service acquires the user row lock and revalidates account status, email and password hash.

If the password hash changed concurrently, the service releases the transaction and retries credential verification using fresh state.

Credential retries are bounded to three attempts.

Password hash upgrades use compare-and-swap persistence.

Password rehashing, refresh token issuance and response preparation commit atomically.

## Refresh token lifecycle

Refresh token rotation delegates to the existing refresh token service.

Refresh tokens are opaque credentials. Only their SHA-256 digests are stored in PostgreSQL.

Rotated credentials retain their original family and absolute expiration.

A synchronous response factory prepares the JWT response before a successful rotation commits.

Reuse detection revokes the affected session family. Security revocations commit before authentication failures are raised.

## Logout

Logout revokes the session family represented by the presented refresh credential.

Repeated logout requests are idempotent.

Logout does not immediately invalidate previously issued stateless access tokens.

## Transaction ownership

The authentication service owns registration and login transactions.

The refresh token service owns rotation and logout transactions.

Repositories do not commit outer transactions.

The transaction-aware refresh issuance method requires an existing transaction and must not expose credentials before commit.

## PostgreSQL concurrency

Credential and refresh session mutations synchronize through the user row.

Cooperating writers acquire the user row lock before modifying credentials or refresh token state.

Expensive password hashing and verification occur outside database locks.

The implementation assumes PostgreSQL READ COMMITTED isolation.

## Error handling

Authentication domain exceptions are independent of HTTP status codes.

Login failures use a generic invalid-credentials message.

Refresh authentication failures use a generic invalid-session message.

Unexpected database and infrastructure failures are not converted into invalid credentials.

## Testing

Unit tests validate orchestration, exception mapping and secret-safe representations.

Integration tests verify persisted credentials, JWT claims, refresh rotation and logout.

Security tests verify rollback behavior and committed token reuse revocation.

Concurrency tests use independent PostgreSQL sessions and synchronization primitives.

Committed test records are cleaned up using test-specific identities.

## Limitations and future hardening

- API validation errors must be sanitized before public endpoint exposure.
- Rate limiting and credential abuse prevention remain necessary.
- Password changes and account deactivation must eventually revoke existing sessions atomically.
- Previously issued access tokens are not immediately revoked.
- Registration conflict responses may reveal account existence.
- Dummy verification reduces timing differences but does not eliminate them.
- Production lock timeouts and transaction retry policies require operational configuration.
- Token delivery failures after a successful commit cannot be rolled back.
- Email ownership verification and MFA are not implemented.
- Authorization and tenant isolation are enforced separately.