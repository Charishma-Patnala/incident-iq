# Database Design

## 1. Database Technology

IncidentIQ uses PostgreSQL 16 as its primary
relational database.

Database connectivity is implemented using:

- SQLAlchemy asynchronous engine.
- asyncpg database driver.
- SQLAlchemy asynchronous sessions.
- Alembic database migrations.

## 2. Current Database Schema

### Organizations

The organizations table provides the initial foundation
for organization-based data management.

| Column | Data Type | Constraints |
|--------|-----------|-------------|
| id | UUID | Primary key |
| name | VARCHAR(150) | Not null |
| slug | VARCHAR(100) | Unique, not null |
| created_at | TIMESTAMPTZ | Not null |
| updated_at | TIMESTAMPTZ | Not null |

Timestamp columns have database defaults using now().

The organization model is intended to support future
organization-scoped resources.

Organization CRUD operations and tenant isolation
are not yet implemented.

## 3. Entity Relationship Diagram

```mermaid
erDiagram
    ORGANIZATIONS {
        uuid id PK
        varchar name
        varchar slug UK
        timestamptz created_at
        timestamptz updated_at
    }
```

## 4. Migration Management

Alembic provides version-controlled database migrations.

Initial migration:

dd916ab61a37_create_organizations_table

### View current migration

From the backend directory:

```bash
alembic current
```

### View migration history

```bash
alembic history
```

### Apply pending migrations

```bash
alembic upgrade head
```

### Generate a migration

After intentionally modifying an ORM model:

```bash
alembic revision --autogenerate -m "describe schema change"
```

Generated migrations must be reviewed before execution.

## 5. Database Verification

From the project root:

```bash
docker compose ps
```

List database tables:

```bash
docker compose exec postgres psql -U incident_admin -d incidentiq -c "\dt"
```

Inspect the organizations table:

```bash
docker compose exec postgres psql -U incident_admin -d incidentiq -c "\d organizations"
```

## 6. Database Engineering Practices

- Use version-controlled migrations.
- Review generated migration scripts.
- Use asynchronous database connections.
- Avoid hardcoded production credentials.
- Use database constraints for data integrity.
- Avoid destructive schema changes without review.
- Maintain separate database environments for production.

## 7. Future Database Entities

Planned entities include:

- Users
- Roles
- Organization memberships
- Services
- Incidents
- Incident events
- Alerts
- Audit logs

These entities will be introduced through future migrations.