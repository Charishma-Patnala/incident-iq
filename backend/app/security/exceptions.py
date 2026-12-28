"""Application-level security exceptions."""


class SecurityError(Exception):
    """Base exception for application security failures."""


class TokenError(SecurityError):
    """Base exception for token-related failures."""


class InvalidTokenError(TokenError):
    """Raised when an access token is invalid."""

    def __init__(self) -> None:
        super().__init__("Invalid access token")


class ExpiredTokenError(TokenError):
    """Raised when an access token has expired."""

    def __init__(self) -> None:
        super().__init__("Access token has expired")


class RefreshTokenError(Exception):
    """Base exception for refresh token authentication failures."""

    def __init__(self) -> None:
        super().__init__("Invalid refresh token")


class InvalidRefreshTokenError(RefreshTokenError):
    """The refresh token is malformed, unknown, or revoked."""


class ExpiredRefreshTokenError(RefreshTokenError):
    """The refresh token has expired."""


class RefreshTokenReuseError(RefreshTokenError):
    """A previously rotated refresh token has been reused."""


class InactiveRefreshUserError(RefreshTokenError):
    """The refresh token belongs to an unavailable user."""


class TenantIsolationError(SecurityError):
    """Raised when a tenant security boundary cannot be enforced."""

    def __init__(self) -> None:
        super().__init__("Tenant isolation validation failed")
