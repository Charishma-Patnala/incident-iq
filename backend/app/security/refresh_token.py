"""Cryptographically secure opaque refresh token utilities."""

import hashlib
import re
import secrets
from dataclasses import dataclass, field

REFRESH_TOKEN_BYTES = 32
REFRESH_TOKEN_LENGTH = 43
REFRESH_TOKEN_HASH_LENGTH = 64

REFRESH_TOKEN_PATTERN = re.compile(
    r"[A-Za-z0-9_-]{43}",
    flags=re.ASCII,
)


@dataclass(frozen=True, slots=True)
class GeneratedRefreshToken:
    """A generated credential and its persistence-safe digest."""

    raw_token: str = field(repr=False)
    token_hash: str = field(repr=False)


def is_valid_refresh_token(token: object) -> bool:
    """Validate the format of an IncidentIQ refresh token."""
    return (
        isinstance(token, str)
        and len(token) == REFRESH_TOKEN_LENGTH
        and REFRESH_TOKEN_PATTERN.fullmatch(token) is not None
    )


def hash_refresh_token(token: str) -> str:
    """Return the SHA-256 digest of a valid refresh token."""
    if not is_valid_refresh_token(token):
        raise ValueError("Invalid refresh token format")

    return hashlib.sha256(token.encode("ascii")).hexdigest()


def generate_refresh_token() -> GeneratedRefreshToken:
    """Generate a refresh token using a secure random source."""
    raw_token = secrets.token_urlsafe(REFRESH_TOKEN_BYTES)

    return GeneratedRefreshToken(
        raw_token=raw_token,
        token_hash=hash_refresh_token(raw_token),
    )
