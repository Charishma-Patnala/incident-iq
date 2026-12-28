# Organization-Scoped RBAC Authorization

Phase 2 — Step 19

## 1. Overview

IncidentIQ implements organization-scoped role-based access control (RBAC). Authentication establishes the identity of an active user; authorization determines what that user may do in a particular organization. A user may be an administrator in one organization and a viewer in another. Registration alone does not grant organization membership.

## 2. Request architecture

```mermaid
flowchart TD
    A[HTTP request] --> B[Bearer JWT validation]
    B --> C[Active user lookup]
    C --> D[Membership lookup by user and organization]
    D --> E[Immutable authorization context]
    E --> F[Role or permission policy]
    F --> G[Organization-scoped resource query]
    G --> H[Public response schema]
```

The JWT establishes identity, not organization privileges. The requested organization UUID selects a scope but does not establish access. The persisted membership is authoritative. Client-provided role, permission and tenant claims do not grant privileges.

## 3. Roles and permissions

| Permission | Viewer | Engineer | Manager | Admin |
|---|---|---|---|---|
| `organization:read` | Yes | Yes | Yes | Yes |
| `incidents:read` | Yes | Yes | Yes | Yes |
| `incidents:create` | No | Yes | Yes | Yes |
| `incidents:resolve` | No | Yes | Yes | Yes |
| `incidents:assign` | No | No | Yes | Yes |
| `members:read` | No | No | Yes | Yes |
| `organization:manage_settings` | No | No | No | Yes |
| `members:manage` | No | No | No | Yes |
| `members:assign_role` | No | No | No | Yes |

Permissions are cumulative (2, 4, 6 and 9 respectively). Exact-role policies are not hierarchical: an admin does not satisfy an engineer-only policy. Incident and member management permissions define future capabilities, not currently available business endpoints.

## 4. Persistence model

`organization_memberships` associates a user and organization with a role. Its UUID primary key identifies the membership. The composite unique constraint prevents duplicate user/organization memberships. Foreign keys cascade on parent deletion. The role check constraint limits persisted roles to admin, manager, engineer and viewer. The composite unique index supports membership lookup, and an organization index supports organization-based access patterns.

`UserRepository.get_membership` queries both user ID and organization ID and uses `populate_existing=True`. The authorization dependency also verifies both returned identifiers and rejects unsupported persisted roles. Missing membership never falls back to a default role.

## 5. Authorization context

`app.security.authorization.AuthorizationContext` is a frozen, slotted dataclass containing user ID, organization ID, membership ID, role and a derived `frozenset` of permissions. Identifiers must be UUID instances and the role must be a Role enum. Permissions cannot be supplied through the constructor. The context derives permissions from the read-only RBAC policy mapping.

Immutability reduces accidental mutation; it is not a security boundary against arbitrary trusted Python code. Only construct authorization contexts from verified membership data.

## 6. Dependency factories

| Dependency | Behavior |
|---|---|
| `get_organization_context` | Authenticate and resolve current membership |
| `require_roles(*roles)` | Require one explicitly allowed role |
| `require_permission(permission)` | Require one permission |
| `require_all_permissions(*permissions)` | Require every supplied permission |
| `require_any_permission(*permissions)` | Require at least one supplied permission |

Factories validate configuration when constructed. Empty role or permission collections raise ValueError; non-enum inputs raise TypeError. Duplicate configured values are deduplicated. A failed runtime policy raises AuthorizationError. The context's ALL and ANY methods deny empty inputs; ANY also rejects mixed invalid inputs.

### Developer example

```python
from typing import Annotated

from fastapi import Depends

from app.api.dependencies.authorization import require_permission
from app.security.authorization import AuthorizationContext
from app.security.permissions import Permission

OrganizationReadDependency = Annotated[
    AuthorizationContext,
    Depends(require_permission(Permission.ORGANIZATION_READ)),
]
```

Use this alias as an endpoint parameter on a route containing `{organization_id}`. Use the returned context's organization ID for resource queries. For example, a future incident query must constrain both the incident identifier and its organization identifier. Do not expose a new route solely by adding a permission to the enum.

Other policy examples (illustrative, not additional routes):

```python
from app.api.dependencies.authorization import (
    require_all_permissions,
    require_any_permission,
    require_roles,
)
from app.security.permissions import Permission
from app.security.roles import Role

admin_only = require_roles(Role.ADMIN)
management = require_roles(Role.ADMIN, Role.MANAGER)
create_and_assign = require_all_permissions(
    Permission.INCIDENT_CREATE, Permission.INCIDENT_ASSIGN
)
create_or_manage = require_any_permission(
    Permission.INCIDENT_CREATE, Permission.MEMBER_MANAGE
)
```

## 7. Protected organization API

| Property | Value |
|---|---|
| Method | GET |
| Path | `/api/v1/organizations/{organization_id}` |
| Path parameter | UUID |
| Authentication | HTTP Bearer access JWT |
| Permission | `organization:read` |
| Request body | None |
| Success | 200 OK |

```bash
curl --request GET \
  "http://127.0.0.1:8000/api/v1/organizations/${ORGANIZATION_ID}" \
  --header "Authorization: Bearer ${ACCESS_TOKEN}"
```

Use a valid access token and an existing organization for which the user has a membership. The current API does not expose membership provisioning endpoints. Never commit or share actual tokens.

Illustrative response:

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "name": "Example Operations",
  "slug": "example-operations",
  "created_at": "2026-12-17T06:00:00Z",
  "updated_at": "2026-12-17T06:00:00Z"
}
```

The endpoint queries the organization using `context.organization_id`, returns OrganizationResponse, and does not modify records. If the organization disappears before retrieval, access is denied.

## 8. HTTP errors and response headers

| Status | Code | Message |
|---|---|---|
| 401 | INVALID_ACCESS_TOKEN | Invalid or missing access token |
| 403 | INSUFFICIENT_PERMISSIONS | You do not have permission to perform this action |
| 422 | VALIDATION_ERROR | Request validation failed |
| 500 | INTERNAL_SERVER_ERROR | An unexpected error occurred |

Example 403:

```json
{
  "detail": {
    "code": "INSUFFICIENT_PERMISSIONS",
    "message": "You do not have permission to perform this action"
  }
}
```

Missing membership and nonexistent organizations produce the same 403 contract for an authenticated user. Invalid or inactive identities produce 401. Malformed UUIDs with valid authentication produce 422. Unexpected repository failures produce 500 rather than being disguised as permission denials. Do not assume a universal error precedence when multiple request inputs are invalid.

Successful organization responses and the documented error handlers set `Cache-Control: no-store` and `Pragma: no-cache`. Authentication failures additionally set `WWW-Authenticate: Bearer`; authorization failures do not. These headers instruct compliant caches and do not replace HTTPS or secure client storage.

## 9. OpenAPI

Swagger UI is available at `/docs`. The organization endpoint declares the AccessToken HTTP Bearer scheme, UUID path parameter, OrganizationResponse schema and 401, 403, 422 and 500 error schemas. The OpenAPI description documents the required permission. OpenAPI metadata is not the enforcement mechanism; dependencies enforce access at runtime.

## 10. Security and membership lifecycle

The implementation rejects missing, malformed, expired or invalidly signed access tokens, duplicate Authorization headers and inactive or nonexistent users. Authorization rejects cross-organization access, unsupported roles and insufficient permissions. Forged role headers, query parameters and additional JWT claims do not override persisted membership.

Committed role upgrades, downgrades and membership creation or deletion affect subsequent membership resolutions without requiring a new JWT. Account deactivation affects subsequent active-user lookups. Parent deletion cascades to memberships. An already resolved context is a snapshot: a concurrent change does not necessarily invalidate that request.

## 11. Concurrency and session ownership

FastAPI reuses the request-scoped CurrentUserDatabaseDependency for authentication, membership resolution and organization retrieval. Independent requests receive independent sessions. No global user-specific authorization context is cached. The read path does not acquire a membership write lock or provide transaction-level revocation guarantees.

Concurrency tests cover simultaneous organization reads, mixed authentication results, cross-tenant attempts, independent sessions, concurrent policy checks, committed role changes, membership deletion, account deactivation, in-flight snapshots and isolated repository failures. Tests coordinate concurrent operations; passing these cases is not a proof of all possible schedules.

## 12. Database integrity and isolation

Both development and dedicated test databases use Alembic revision `6f87249c68bf`. No migration or dependency addition is required for Step 19. The test role is restricted from connecting to the development database. Test authentication dependencies require explicit overrides. The test database migration downgrade/upgrade cycle, constraints, indexes and schema checks passed. Four application tables were empty after cleanup.

## 13. Verification results

Recorded Step 19 verification snapshot:

| Metric | Result |
|---|---:|
| New unit tests | 239 |
| New functional integration tests | 79 |
| New security tests | 119 |
| New concurrency test cases (including parametrization) | 22 |
| Total new tests | 459 |
| Authorization integration tests | 220 |
| Full project tests | 1,868 passed |
| Overall statement coverage | 98.25% |
| Targeted authorization and handler coverage | 100% |
| Isolation and migration tests | 35 passed |
| Database model integrity tests | 66 passed |
| Residual test records | 0 |

From the project root, with the virtual environment active and the dedicated test database configured and migrated:

```bash
python -m pytest backend/tests/unit/security/test_authorization.py \
  backend/tests/unit/api/test_authorization_dependency.py \
  backend/tests/unit/api/test_organization_endpoint.py \
  backend/tests/integration/authorization -q -W error

python -m pytest --cov=app --cov-report=term-missing --cov-fail-under=95 -W error
python -m ruff check backend
python -m ruff format --check backend
```

Higher-privilege policy routes used by integration tests belong to an isolated test application, not the production router.

## 14. Known limitations and next steps

- Step 20 must extend resource-level tenant isolation to tenant-owned business data. RBAC alone does not prevent unscoped queries.
- PostgreSQL row-level security is not implemented.
- Authorization and active-account checks are request-time observations, not atomic revocation guarantees for in-flight operations.
- Logout revokes refresh sessions, not already issued access JWTs immediately.
- Membership management and incident business APIs are not implemented yet.
- Production rate limiting, auditing, deployment security and load testing require further work.
- Sanitized HTTP errors do not by themselves guarantee that infrastructure logs contain no sensitive data.
- Test coverage is evidence of exercised code, not proof of security.

## 15. Related documentation

- [Current user and profile API](current-user-api.md)
- [Refresh token and logout APIs](session-api.md)
- [User repository](user-repository.md)
- [Token security](token-security.md)
