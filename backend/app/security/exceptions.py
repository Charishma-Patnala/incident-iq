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
