from enum import StrEnum


class Role(StrEnum):
    """Supported organization membership roles."""

    ADMIN = "admin"
    MANAGER = "manager"
    ENGINEER = "engineer"
    VIEWER = "viewer"


DEFAULT_ROLE = Role.VIEWER


def normalize_role(value: str) -> Role:
    """Convert a role string into a supported Role."""

    if not isinstance(value, str):
        raise ValueError("Invalid organization role")

    normalized_value = value.strip().lower()

    try:
        return Role(normalized_value)
    except ValueError:
        raise ValueError("Invalid organization role") from None
