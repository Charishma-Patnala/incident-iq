class RepositoryError(Exception):
    """Base exception for repository operations."""


class DuplicateEmailError(RepositoryError):
    """Raised when a user email already exists."""

    def __init__(self) -> None:
        super().__init__("A user with this email already exists")


class InvalidTokenReplacementError(RepositoryError):
    """Invalid refresh token rotation target."""

    def __init__(self) -> None:
        super().__init__("Invalid refresh token replacement")
