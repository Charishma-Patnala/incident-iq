# User Repository

## Overview

The IncidentIQ user repository provides asynchronous persistence
operations for users and organization memberships.

It separates database access from authentication business logic.

## Location

- `backend/app/repositories/user.py`
- `backend/app/repositories/exceptions.py`

## Responsibilities

The repository supports:

- User creation.
- User lookup by UUID.
- Normalized email lookup.
- Email existence checks.
- Active user lookup.
- User-row locking.
- Account activation and deactivation.
- Password hash replacement.
- Atomic compare-and-set password hash updates.
- Organization-scoped membership lookup.
- User membership listing.

## Transaction Ownership

The repository receives an SQLAlchemy AsyncSession through
dependency injection.

The calling service owns the outer transaction.

Repository methods may flush database changes but do not commit
or roll back the caller's outer transaction.

Example:

```python
async with session_factory.begin() as session:
    repository = UserRepository(session)

    user = await repository.create(
        email="engineer@example.com",
        full_name="Incident Engineer",
        password_hash=encoded_password,
    )
```

The user is committed only when the outer transaction completes
successfully.

Callers must flush pending changes before invoking methods that
refresh ORM objects using populate_existing.

An AsyncSession must not be shared across concurrent tasks.

## Email Normalization

Emails are stripped and converted to lowercase before
persistence and lookup.

The existing users.email unique constraint provides the final
database-level uniqueness guarantee.

Email existence checks are advisory and must not be used as the
only duplicate registration protection.

The repository does not perform complete email syntax validation.
That responsibility belongs to the application validation layer.

## Duplicate Registration

PostgreSQL unique constraint violations use SQLSTATE 23505.

Only violations of the uq_users_email constraint are translated
into DuplicateEmailError.

User insertion is performed inside a nested transaction
(savepoint).

A duplicate insert rolls back the savepoint without automatically
rolling back the caller's outer transaction.

Unrelated database integrity errors are propagated.

## Row-Level Locking

User mutation operations use PostgreSQL SELECT FOR UPDATE or
atomic UPDATE statements.

Authentication operations that acquire multiple locks must
follow a consistent lock order:

1. User row.
2. Refresh token rows.
3. Other authentication-related rows.

Locks are released when the owning transaction ends.

Transactions should remain short.

## Password Hash Persistence

Password hashing and verification belong to the password service.

The repository receives encoded password hashes from trusted
application code.

Password hash validation checks basic storage requirements.
It does not establish cryptographic validity.

Password hashes must not be exposed through API responses or logs.

## Atomic Password Rehashing

Password rehashing uses compare-and-set semantics.

The update succeeds only when:

- The user exists.
- The existing password hash matches the expected hash.
- The user is active.

This prevents a stale password rehash from overwriting a newer
password change.

A failed compare-and-set must be handled by the authentication
service before issuing credentials.

## Account Status

Account activation and deactivation are persistence operations.

Deactivating a user does not automatically revoke refresh tokens
or previously issued access tokens.

The authentication service must coordinate account status changes,
credential issuance and session revocation.

## Organization Memberships

Membership lookup is scoped to both user ID and organization ID.

Membership listing returns only memberships belonging to the
specified user.

These methods retrieve authorization data but do not independently
authorize a request.

Tenant isolation and RBAC enforcement are implemented in the
authorization layer.

## Testing

Unit tests:

```bash
cd backend

python -m pytest tests/unit/repositories -v
```

Integration tests:

```bash
python -m pytest \
  tests/integration/auth/test_user_repository.py \
  -v
```

Concurrency tests:

```bash
python -m pytest \
  tests/integration/auth/test_user_repository_concurrency.py \
  -v
```

Concurrency tests use independent database sessions and committed
transactions against the dedicated PostgreSQL test database.

Test records are identified using unique email prefixes and
removed during fixture cleanup.

PostgreSQL pg_blocking_pids is used to verify actual row-lock
contention.

## Current Limitations

- The repository does not implement public authentication APIs.
- Password replacement does not independently revoke sessions.
- Account deactivation does not independently revoke sessions.
- Lock timeouts and retry policies require production hardening.
- Membership retrieval is not a substitute for authorization.
- Email normalization follows the current IncidentIQ model policy.
- Repository operations assume trusted application callers.
- The concurrency design assumes PostgreSQL READ COMMITTED
  transaction isolation.
- Membership listing is currently unpaginated.

These concerns are addressed through authentication service
integration, authorization enforcement and security hardening.