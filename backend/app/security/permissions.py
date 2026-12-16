from enum import StrEnum


class Permission(StrEnum):
    """Supported organization-scoped permissions."""

    ORGANIZATION_READ = "organization:read"
    ORGANIZATION_MANAGE_SETTINGS = "organization:manage_settings"

    INCIDENT_READ = "incidents:read"
    INCIDENT_CREATE = "incidents:create"
    INCIDENT_RESOLVE = "incidents:resolve"
    INCIDENT_ASSIGN = "incidents:assign"

    MEMBER_READ = "members:read"
    MEMBER_MANAGE = "members:manage"
    MEMBER_ASSIGN_ROLE = "members:assign_role"
