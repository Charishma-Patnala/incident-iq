"""Secure password hashing and verification for IncidentIQ."""

from dataclasses import dataclass
from functools import lru_cache
from secrets import token_urlsafe

from anyio import CapacityLimiter, to_thread
from pwdlib import PasswordHash
from pwdlib.exceptions import HashVerificationError, UnknownHashError
from pwdlib.hashers.argon2 import Argon2Hasher

ARGON2_MEMORY_COST = 65_536
ARGON2_TIME_COST = 3
ARGON2_PARALLELISM = 4
ARGON2_HASH_LENGTH = 32
ARGON2_SALT_LENGTH = 16

MAX_PASSWORD_BYTES = 1_024
MAX_CONCURRENT_HASH_OPERATIONS = 2


@dataclass(frozen=True, slots=True)
class PasswordVerificationResult:
    """Result of password verification and optional hash upgrading."""

    verified: bool
    updated_hash: str | None = None


class PasswordService:
    """Provide synchronous and asynchronous password operations."""

    def __init__(
        self,
        *,
        password_hasher: PasswordHash | None = None,
        max_concurrent_operations: int = MAX_CONCURRENT_HASH_OPERATIONS,
    ) -> None:
        if max_concurrent_operations < 1:
            raise ValueError("Maximum concurrent operations must be positive")

        self._password_hasher = (
            password_hasher
            if password_hasher is not None
            else PasswordHash(
                (
                    Argon2Hasher(
                        time_cost=ARGON2_TIME_COST,
                        memory_cost=ARGON2_MEMORY_COST,
                        parallelism=ARGON2_PARALLELISM,
                        hash_len=ARGON2_HASH_LENGTH,
                        salt_len=ARGON2_SALT_LENGTH,
                    ),
                )
            )
        )

        self._limiter = CapacityLimiter(max_concurrent_operations)

        self._dummy_hash = self._password_hasher.hash(token_urlsafe(32))

    @staticmethod
    def _validate_password(password: str) -> None:
        """Validate the input before expensive cryptographic work."""

        if not isinstance(password, str):
            raise TypeError("Password must be a string")

        if not password:
            raise ValueError("Password cannot be empty")

        try:
            password_size = len(password.encode("utf-8"))
        except UnicodeEncodeError:
            raise ValueError("Password must contain valid Unicode") from None

        if password_size > MAX_PASSWORD_BYTES:
            raise ValueError("Password exceeds maximum size")

    def hash_password(self, password: str) -> str:
        """Generate an encoded password hash with a random salt."""

        self._validate_password(password)

        return self._password_hasher.hash(password)

    def verify_password(
        self,
        password: str,
        password_hash: str,
    ) -> bool:
        """Verify a password against a previously stored hash."""

        self._validate_password(password)

        if not isinstance(password_hash, str) or not password_hash:
            return False

        try:
            return self._password_hasher.verify(
                password,
                password_hash,
            )
        # except UnknownHashError:
        # return False
        except (
            HashVerificationError,
            UnknownHashError,
            ValueError,
            TypeError,
        ):
            return False

    def verify_and_update(
        self,
        password: str,
        password_hash: str,
    ) -> PasswordVerificationResult:
        """Verify a password and generate an upgraded hash if needed."""

        self._validate_password(password)

        if not isinstance(password_hash, str) or not password_hash:
            return PasswordVerificationResult(verified=False)

        try:
            verified, updated_hash = self._password_hasher.verify_and_update(
                password,
                password_hash,
            )
        except UnknownHashError:
            return PasswordVerificationResult(verified=False)

        return PasswordVerificationResult(
            verified=verified,
            updated_hash=updated_hash if verified else None,
        )

    def verify_dummy_password(self, password: str) -> None:
        """Perform password verification without a real user account."""

        self._validate_password(password)

        self._password_hasher.verify(
            password,
            self._dummy_hash,
        )

    async def hash_password_async(self, password: str) -> str:
        """Hash a password without blocking the event loop."""

        return await to_thread.run_sync(
            self.hash_password,
            password,
            limiter=self._limiter,
        )

    async def verify_password_async(
        self,
        password: str,
        password_hash: str,
    ) -> bool:
        """Verify a password in a bounded worker thread."""

        return await to_thread.run_sync(
            self.verify_password,
            password,
            password_hash,
            limiter=self._limiter,
        )

    async def verify_and_update_async(
        self,
        password: str,
        password_hash: str,
    ) -> PasswordVerificationResult:
        """Verify and upgrade a password hash asynchronously."""

        return await to_thread.run_sync(
            self.verify_and_update,
            password,
            password_hash,
            limiter=self._limiter,
        )

    async def verify_dummy_password_async(
        self,
        password: str,
    ) -> None:
        """Perform dummy password verification asynchronously."""

        await to_thread.run_sync(
            self.verify_dummy_password,
            password,
            limiter=self._limiter,
        )


@lru_cache(maxsize=1)
def get_password_service() -> PasswordService:
    """Return the shared password service for this process."""

    return PasswordService()
