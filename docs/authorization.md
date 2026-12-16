# IncidentIQ Authorization Architecture

## Status

Phase 2, Step 6: centralized RBAC policy implemented.

API-level authorization enforcement and tenant isolation
are planned for Phase 2, Steps 19 and 20.

## Overview

IncidentIQ uses organization-scoped Role-Based Access
Control (RBAC).

Users represent global identities. Organization memberships
associate users with organizations and roles.

A user's role in one organization does not grant permissions
in another organization.

## Architecture

```mermaid
flowchart TD
    U[User] --> M[Organization Membership]
    O[Organization] --> M
    M --> R[Role]
    R --> P[Permission Set]
    P --> A[Authorization Decision]
```

## Supported Roles

| Role | Description |
|---|---|
| admin | Organization administration |
| manager | Incident operations management |
| engineer | Incident investigation and resolution |
| viewer | Read-only organization access |

The default membership role is viewer.

## Permission Matrix

| Permission | Admin | Manager | Engineer | Viewer |
|---|---|---|---|---|
| organization:read | Yes | Yes | Yes | Yes |
| organization:manage_settings | Yes | No | No | No |
| incidents:read | Yes | Yes | Yes | Yes |
| incidents:create | Yes | Yes | Yes | No |
| incidents:resolve | Yes | Yes | Yes | No |
| incidents:assign | Yes | Yes | No | No |
| members:read | Yes | Yes | No | No |
| members:manage | Yes | No | No | No |
| members:assign_role | Yes | No | No | No |

## Implementation

The authorization policy is implemented in:

- app/security/roles.py
- app/security/permissions.py
- app/security/rbac.py

Roles and permissions use Python StrEnum.

Permission sets use frozenset.

The role-permission mapping uses MappingProxyType
to prevent accidental mutation through the public mapping.

## Authorization Functions

### get_role_permissions

Returns the immutable permission set for a supported role.

Unknown roles receive an empty permission set.

### has_permission

Checks whether a role grants a specific permission.

Unknown roles and unknown permissions are denied.

### has_all_permissions

Requires every requested permission.

Empty permission requirements are denied.

### has_any_permission

Requires at least one requested permission.

Empty permission requirements are denied.

## Security Principles

- Least privilege
- Deny by default
- Explicit permission grants
- Organization-scoped authorization
- Separation of concerns
- Defense in depth

## Database Consistency

Organization memberships store role values as strings.

The PostgreSQL check constraint restricts the supported
role values.

Consistency tests verify alignment between the Python role
enum, database metadata and authorization policy.

Role changes that affect the database schema require
an explicit migration review.

## Testing

Security policy tests cover:

- Role definitions and normalization
- Permission definitions
- Every role-permission combination
- Unknown role and permission rejection
- Multiple permission checks
- Policy immutability
- Membership integration
- Database role consistency

Run security policy tests:

```bash
cd backend
python -m pytest tests/unit/security -v
```

## Limitations

The RBAC policy evaluates permissions for a supplied role.

It does not independently authenticate users, verify
account status, retrieve organization memberships,
verify resource ownership or enforce API access.

These responsibilities will be implemented in the
authentication and authorization service layers.

Future authorization work must also address role assignment
restrictions, last-administrator protection, tenant-scoped
resource queries and audit logging.