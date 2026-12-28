
# IncidentIQ Password Security

## Overview

IncidentIQ uses Argon2id for secure password hashing
and verification.

Password security operations are implemented in:

`backend/app/security/password.py`

Plaintext passwords must never be persisted in the
database or written to application logs.

## Hashing Algorithm

The application uses pwdlib with Argon2Hasher.

The configured parameters are:

| Parameter | Value |
|-----------|-------|
| Algorithm | Argon2id |
| Memory cost | 65536 KiB |
| Time cost | 3 |
| Parallelism | 4 |
| Salt length | 16 bytes |
| Hash length | 32 bytes |

These parameters are initial application defaults.
Production parameters must be benchmarked against
deployment hardware and authentication load.

## Salt Generation

The hashing library automatically generates a
cryptographically secure random salt for each hash.

Identical passwords produce different encoded hashes.

Salts and algorithm parameters are included in the
encoded password hash.

## Password Storage

Encoded hashes are stored in:

`users.password_hash`

The database column supports 255 characters.

Plaintext passwords are never stored.

## Password Service

The PasswordService provides:

- Password hashing.
- Password verification.
- Password verification with hash upgrading.
- Dummy password verification.
- Asynchronous equivalents of all password operations.

The get_password_service function provides a cached
service instance.

## Password Validation

The password security layer rejects:

- Non-string password inputs.
- Empty passwords.
- Invalid Unicode encoding.
- Passwords exceeding 1024 UTF-8 bytes.

Password strength requirements are enforced separately
by authentication request schemas.

Passwords are not trimmed, lowercased, or normalized.

## Password Hash Upgrading

Existing hashes can be upgraded after successful
password verification.

The password service returns a replacement hash when
the configured hashing parameters differ.

The authentication service is responsible for safely
persisting the replacement hash.

Failed verification must never trigger a hash upgrade.

## Dummy Password Verification

A reusable dummy hash is generated when the password
service is initialized.

Dummy verification can be performed when an account
does not exist to reduce account-enumeration timing
differences.

This does not guarantee identical response times.

## Asynchronous Execution

Password hashing and verification are offloaded to
AnyIO worker threads.

A shared CapacityLimiter bounds asynchronous password
operations to two concurrent operations per service
instance.

Synchronous methods do not use this limiter.

Each application process has an independent limit.

API rate limiting and overload protection are required
in addition to this concurrency limit.

## Security Requirements

- Never log plaintext passwords.
- Never expose stored password hashes through APIs.
- Never accept encoded password hashes from clients.
- Never reuse passwords as cryptographic keys.
- Never use SHA-256 alone for password storage.
- Use generic authentication failure responses.
- Initialize the password service during application
  startup before handling authentication requests.
- Benchmark production memory and CPU requirements.
- Review password hashing parameters periodically.

## Performance Benchmarking

Run from the project root:

    python scripts/benchmark_password_hashing.py

For a larger sample:

    python scripts/benchmark_password_hashing.py \
      --iterations 20 \
      --concurrent-operations 20

The benchmark reports hashing latency, verification
latency, dummy verification latency, and concurrent
hashing throughput.

## Automated Testing

Tests are located in:

- backend/tests/unit/security/test_password.py
- backend/tests/unit/security/test_password_async.py

Most tests use reduced-cost Argon2id parameters for
efficient regression testing.

Dedicated tests verify production hashing parameters.

Tests cover password verification, random salts,
Unicode handling, malformed hashes, hash upgrading,
dummy verification, worker-thread execution, and
bounded concurrency.

## Implementation Status

Phase 2 Step 10 implements the password security layer.

Registration, login, password hash persistence,
authentication rate limiting, and API-level security
integration are implemented in subsequent steps.
