"""Reusable adversarial tenant security testing helpers."""

from dataclasses import dataclass, field
from uuid import UUID

from app.security.jwt import get_jwt_service


@dataclass(frozen=True, slots=True)
class SecurityIdentity:
    """Synthetic authenticated identity used by security tests."""

    user_id: UUID
    access_token: str = field(repr=False)

    def authorization_headers(self) -> dict[str, str]:
        """Return a fresh authorization header dictionary."""
        return {
            "Authorization": f"Bearer {self.access_token}",
        }


@dataclass(frozen=True, slots=True)
class AdversarialTenantData:
    """Security identities and organization identifiers."""

    user_a: SecurityIdentity
    user_b: SecurityIdentity
    user_c: SecurityIdentity
    user_d: SecurityIdentity
    user_e: SecurityIdentity
    user_f: SecurityIdentity

    organization_a_id: UUID
    organization_b_id: UUID
    organization_c_id: UUID
    unknown_organization_id: UUID

    @property
    def identities(self) -> tuple[SecurityIdentity, ...]:
        """Return all synthetic authenticated identities."""
        return (
            self.user_a,
            self.user_b,
            self.user_c,
            self.user_d,
            self.user_e,
            self.user_f,
        )

    @property
    def organization_ids(self) -> tuple[UUID, ...]:
        """Return all persisted organization identifiers."""
        return (
            self.organization_a_id,
            self.organization_b_id,
            self.organization_c_id,
        )


def create_security_identity(user_id: UUID) -> SecurityIdentity:
    """Create a valid access token for a synthetic user."""
    jwt_service = get_jwt_service()

    return SecurityIdentity(
        user_id=user_id,
        access_token=jwt_service.create_access_token(user_id),
    )


def organization_url(organization_id: UUID | str) -> str:
    """Build the protected organization endpoint URL."""
    return f"/api/v1/organizations/{organization_id}"
