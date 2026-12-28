# Development Roadmap

## Phase 1: Backend Foundation

Status: Completed 

- [x] Development environment setup
- [x] Modular backend structure
- [x] FastAPI application
- [x] PostgreSQL infrastructure
- [x] Async database connectivity
- [x] SQLAlchemy ORM foundation
- [x] Alembic migrations
- [x] Organization model
- [x] Environment configuration
- [x] Structured logging
- [x] Request ID middleware
- [x] Health endpoints
- [x] Manual API testing
- [x] Automated testing
- [x] Coverage reporting
- [x] Code linting and formatting
- [x] Documentation verification
- [x] Initial Git commit

## Phase 2: Authentication and Authorization

- [x] User model
- [x] Password hashing
- [x] User registration
- [x] User authentication
- [x] JWT access tokens
- [x] Refresh token management
- [x] Role-based access control
- [x] Organization memberships
- [x] Authentication testing

## Phase 3: Incident Management

- [x] Service registration
- [x] Incident database models
- [x] Incident creation
- [x] Incident assignment
- [x] Severity management
- [x] Incident status transitions
- [x] Incident timeline
- [x] Incident resolution
- [x] Incident timeline audit events (full platform auditing pending)

## Phase 4: Background Processing

- [ ] Redis integration
- [ ] Message broker integration
- [ ] Celery workers
- [ ] Background tasks
- [ ] Task retries
- [ ] Notification processing

## Phase 5: Observability

- [ ] Centralized log ingestion
- [ ] OpenSearch integration
- [ ] Prometheus metrics
- [ ] Grafana dashboards
- [x] Anomaly alerts and promotion (external alert delivery pending)
- [x] Manual authenticated metric observation and anomaly monitoring (automated collection pending)

## Phase 6: Intelligent Incident Detection

- [x] Historical metric baseline analysis
- [x] Statistical anomaly detection (trained model pending)
- [ ] Alert correlation
- [ ] Incident prioritization
- [x] Rule-based incident recommendations

## Phase 7: Frontend Dashboard

- [x] React application
- [x] Authentication interface
- [x] Incident dashboard
- [x] Manual authenticated metric observation and anomaly monitoring (automated collection pending) dashboard
- [x] Incident timeline
- [x] Incident counts and metric history visualization

## Phase 8: Deployment and Production Readiness

- [ ] Dedicated test infrastructure
- [ ] GitHub Actions workflow supplied; remote execution and deployment pending
- [ ] Dockerfile supplied; container build verification pending
- [ ] Local Compose overlay supplied; production deployment pending
- [ ] Security hardening
- [ ] Performance testing
- [ ] Production monitoring
- [ ] Operational documentation

## Roadmap Policy

Features are marked as completed only after implementation,
testing, and verification.

Future technology selections and implementation details
may change as the platform evolves.

## MVP release increment

This release implements organization onboarding, membership addition, service
registration, incident lifecycle/assignment/timeline, React dashboard,
metric observation ingestion, historical statistical anomaly detection,
rule-based triage recommendations and alert promotion. The original extended
roadmap remains the plan for production hardening and integration; see
[mvp.md](mvp.md) for the implementation boundaries and setup commands.
