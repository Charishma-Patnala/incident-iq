# IncidentIQ — Refresh Token Security

## 1. Overview

IncidentIQ uses short-lived JWT access tokens and stateful opaque refresh tokens to support secure authentication sessions.

The refresh token subsystem manages credential issuance, rotation, expiration, reuse detection and revocation through PostgreSQL transactions.

## 2. Token configuration

| Property | Configuration |
|---|---|
| Token format | Opaque URL-safe random string |
| Randomness | 256 bits |
| Raw token length | 43 characters |
| Hashing algorithm | SHA-256 |
| Digest length | 64 hexadecimal characters |
| Default lifetime | Seven days |
| Expiration policy | Absolute |
| Rotation policy | Replace on every successful refresh |
| Persistence | PostgreSQL |

Raw refresh credentials are never intentionally persisted in the database.

## 3. Architecture

The refresh token implementation consists of three layers:

- `app/security/refresh_token.py`: cryptographic generation, hashing and format validation.
- `app/repositories/refresh_token.py`: PostgreSQL persistence and locking operations.
- `app/services/refresh_token.py`: transactional refresh token lifecycle management.

Repositories do not commit transactions. The service owns its session and transaction boundaries.

## 4. Token families

Every initial issuance creates an independent token family.

A successful rotation preserves the original user identifier, family identifier and expiration timestamp.

The original credential is revoked and linked to its replacement using `replaced_by_id`.

Revoked token records must be retained until their family can no longer be refreshed. Premature deletion can interfere with reuse detection.

## 5. Refresh token rotation

The rotation operation performs the following actions:

1. Validate the presented token format.
2. Compute its SHA-256 digest.
3. Identify the token owner.
4. Acquire a PostgreSQL user-row lock.
5. Reload the token state.
6. Validate account status, expiration and revocation.
7. Generate and persist a replacement credential.
8. Revoke the original credential.
9. Commit the transaction.
10. Return the replacement credential.

The original and replacement changes are atomic.

## 6. Concurrency protection

All refresh token mutation operations acquire a lock on the owning user row using `SELECT FOR UPDATE`.

This serializes refresh token operations for the same user, including operations across multiple session families.

Different users may execute operations concurrently.

The implementation assumes PostgreSQL READ COMMITTED transaction isolation and requires all refresh token writers to follow the same locking protocol.

Each concurrent operation uses an independent SQLAlchemy AsyncSession.

## 7. Reuse detection

Submitting a previously rotated, unexpired refresh token is treated as a potential credential compromise.

IncidentIQ revokes all unrevoked credentials in the affected token family.

The revocation transaction is committed before a RefreshTokenReuseError is raised.

Other session families remain unaffected.

Strict reuse detection may terminate a legitimate session if a client retries an already-consumed token. Clients should coordinate refresh operations using a single-flight mechanism.

## 8. Revocation

The service supports family-wide logout and user-wide refresh token revocation.

Logout is idempotent.

User-wide revocation is a trusted internal operation intended for logout-all, account security changes and administrative workflows.

Authorization must be enforced by the calling application service.

## 9. Expiration

Refresh token rotation does not extend the original session expiration.

A credential is expired when the current UTC timestamp is greater than or equal to its expiration timestamp.

Expired credentials cannot be rotated.

Expiration tests use an injected clock rather than waiting for real time to pass.

## 10. Security considerations

Refresh tokens must not be included in application logs, exception messages, tracing attributes or analytics events.

Database records contain only SHA-256 token digests.

Generic authentication failure messages are used to avoid exposing unnecessary credential state.

The service checks whether the owning user is active before issuing or rotating credentials.

Refresh token revocation does not immediately invalidate previously issued JWT access tokens.

## 11. Testing

Unit tests cover token generation, format validation, hashing, secret representation and exception behavior.

PostgreSQL integration tests cover issuance, rotation, expiration, revocation, reuse detection and transaction rollback.

Concurrency tests use separate database transactions and verify that simultaneous operations cannot leave unauthorized active refresh credentials.

Committed integration fixtures use the dedicated test database and remove temporary user records through foreign-key cascade cleanup.

## 12. Known limitations and future work

The current design relies on application-level locking rather than a dedicated session-family table or a database constraint enforcing one active token per family.

All future refresh token writers must preserve the locking protocol.

Password changes, account deactivation and authentication service orchestration must coordinate with refresh session creation.

The system does not yet provide immediate access-token revocation, sender-constrained credentials, device metadata, distributed rate limiting or production session cleanup jobs.

HTTP transport security, credential redaction, browser storage policy, authentication auditing and API error handling will be completed in subsequent phases.

Database lock timeouts, clock synchronization, connection failures and uncertain commit outcomes require production operational policies.

## 13. Implementation status

Phase 2 — Step 12 implements the refresh token service layer.

HTTP registration, login, refresh and logout endpoints are outside the scope of this step.