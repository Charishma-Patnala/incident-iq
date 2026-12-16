"""Domain exceptions for authentication operations."""


class AuthenticationError(Exception):
    """Base exception for authentication failures."""


class InvalidCredentialsError(AuthenticationError):
    """The supplied login credentials cannot authenticate a user."""

    def __init__(self) -> None:
        super().__init__("Invalid email or password")


class RegistrationConflictError(AuthenticationError):
    """Registration conflicts with an existing identity."""

    def __init__(self) -> None:
        super().__init__("Unable to register with this email")


class InvalidRegistrationError(AuthenticationError):
    """Registration input cannot be processed safely."""

    def __init__(self) -> None:
        super().__init__("Invalid registration details")


class InvalidSessionError(AuthenticationError):
    """The supplied refresh credential cannot authenticate a session."""

    def __init__(self) -> None:
        super().__init__("Invalid authentication session")
