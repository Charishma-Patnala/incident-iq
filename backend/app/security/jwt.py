"""JWT access token generation and validation for IncidentIQ."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from uuid import UUID, uuid4

import jwt
from app.core.config import Settings, get_settings
from app.security.exceptions import ExpiredTokenError, InvalidTokenError
from jwt.exceptions import ExpiredSignatureError
from jwt.exceptions import InvalidTokenError as PyJWTInvalidTokenError

ACCESS_TOKEN_TYPE = "access"
JWT_HEADER_TYPE = "JWT"

MAX_TOKEN_LENGTH = 4_096

REQUIRED_ACCESS_TOKEN_CLAIMS = (
    "sub",
    "iss",
    "aud",
    "iat",
    "exp",
    "jti",
    "type",
)


@dataclass(frozen=True, slots=True)
class AccessTokenClaims:
    """Validated claims extracted from an access token."""

    user_id: UUID
    token_id: UUID
    issuer: str
    audience: str
    issued_at: datetime
    expires_at: datetime
    token_type: str


class JWTService:
    """Generate and validate signed JWT access tokens."""

    def __init__(
        self,
        config: Settings,
    ) -> None:
        if config.jwt_algorithm != "HS256":
            raise ValueError("Unsupported JWT algorithm")

        self._algorithm = config.jwt_algorithm

        self._secret_key = bytes.fromhex(config.jwt_secret_key.get_secret_value())

        if len(self._secret_key) != 32:
            raise ValueError("Invalid JWT signing key length")

        self._issuer = config.jwt_issuer
        self._audience = config.jwt_audience

        self._access_token_lifetime = timedelta(
            minutes=config.access_token_expire_minutes
        )

    @property
    def access_token_expires_in(self) -> int:
        """Return the configured access token lifetime in seconds."""

        return int(self._access_token_lifetime.total_seconds())

    def create_access_token(
        self,
        user_id: UUID,
    ) -> str:
        """Create a signed access token for a user identity."""

        if not isinstance(user_id, UUID):
            raise TypeError("User ID must be a UUID")

        issued_at = datetime.now(UTC).replace(microsecond=0)

        expires_at = issued_at + self._access_token_lifetime

        payload = {
            "sub": str(user_id),
            "iss": self._issuer,
            "aud": self._audience,
            "iat": int(issued_at.timestamp()),
            "exp": int(expires_at.timestamp()),
            "jti": str(uuid4()),
            "type": ACCESS_TOKEN_TYPE,
        }

        return jwt.encode(
            payload,
            self._secret_key,
            algorithm=self._algorithm,
            headers={
                "typ": JWT_HEADER_TYPE,
            },
        )

    @staticmethod
    def _validate_token_input(token: str) -> None:
        """Reject invalid token input before cryptographic work."""

        if not isinstance(token, str):
            raise InvalidTokenError()

        if not token or len(token) > MAX_TOKEN_LENGTH:
            raise InvalidTokenError()

        if not token.isascii():
            raise InvalidTokenError()

        if any(character.isspace() for character in token):
            raise InvalidTokenError()

        if token.count(".") != 2:
            raise InvalidTokenError()

        if not all(token.split(".")):
            raise InvalidTokenError()

    @staticmethod
    def _parse_uuid(value: object) -> UUID:
        """Parse a canonical UUID claim."""

        if not isinstance(value, str):
            raise InvalidTokenError()

        try:
            parsed_uuid = UUID(value)
        except ValueError:
            raise InvalidTokenError() from None

        if str(parsed_uuid) != value:
            raise InvalidTokenError()

        return parsed_uuid

    def _parse_claims(
        self,
        payload: dict,
    ) -> AccessTokenClaims:
        """Convert verified JWT claims into a typed result."""

        if payload["type"] != ACCESS_TOKEN_TYPE:
            raise InvalidTokenError()

        if payload["iss"] != self._issuer:
            raise InvalidTokenError()

        if payload["aud"] != self._audience:
            raise InvalidTokenError()

        issued_at = payload["iat"]
        expires_at = payload["exp"]

        if type(issued_at) is not int:
            raise InvalidTokenError()

        if type(expires_at) is not int:
            raise InvalidTokenError()

        if issued_at < 0 or expires_at <= issued_at:
            raise InvalidTokenError()

        if expires_at - issued_at > self.access_token_expires_in:
            raise InvalidTokenError()

        user_id = self._parse_uuid(payload["sub"])

        token_id = self._parse_uuid(payload["jti"])

        if token_id.version != 4:
            raise InvalidTokenError()

        try:
            issued_at_datetime = datetime.fromtimestamp(
                issued_at,
                tz=UTC,
            )

            expires_at_datetime = datetime.fromtimestamp(
                expires_at,
                tz=UTC,
            )
        except (OverflowError, OSError, ValueError):
            raise InvalidTokenError() from None

        return AccessTokenClaims(
            user_id=user_id,
            token_id=token_id,
            issuer=self._issuer,
            audience=self._audience,
            issued_at=issued_at_datetime,
            expires_at=expires_at_datetime,
            token_type=ACCESS_TOKEN_TYPE,
        )

    def decode_access_token(
        self,
        token: str,
    ) -> AccessTokenClaims:
        """Validate a signed access token and return typed claims."""

        self._validate_token_input(token)

        try:
            decoded = jwt.decode_complete(
                token,
                self._secret_key,
                algorithms=[self._algorithm],
                issuer=self._issuer,
                audience=self._audience,
                leeway=0,
                options={
                    "require": list(REQUIRED_ACCESS_TOKEN_CLAIMS),
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iat": True,
                    "verify_nbf": True,
                    "verify_iss": True,
                    "verify_aud": True,
                    "verify_sub": True,
                    "verify_jti": True,
                    "strict_aud": True,
                },
            )
        except ExpiredSignatureError:
            raise ExpiredTokenError() from None
        except (
            PyJWTInvalidTokenError,
            TypeError,
            ValueError,
            OverflowError,
            RecursionError,
        ):
            raise InvalidTokenError() from None

        header = decoded["header"]

        if header.get("typ") != JWT_HEADER_TYPE:
            raise InvalidTokenError()

        if "crit" in header:
            raise InvalidTokenError()

        return self._parse_claims(decoded["payload"])


@lru_cache(maxsize=1)
def get_jwt_service() -> JWTService:
    """Return the shared JWT service for this process."""

    return JWTService(get_settings())
