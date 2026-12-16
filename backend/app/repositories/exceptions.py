class RepositoryError(Exception):
    """Base exception for repository operations."""


class DuplicateEmailError(RepositoryError):
    """Raised when a user email already exists."""

    def __init__(self) -> None:
        super().__init__("A user with this email already exists")
