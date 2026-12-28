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
- [x] Durable PostgreSQL-backed background ML evaluation tasks
- [x] Crash-safe pending ML jobs and database retry backoff
- [x] Durable in-app notification inbox and external delivery worker
- [ ] Production provider verification, delivery replay and queue retention

## Phase 5: Observability

- [ ] Centralized log ingestion
- [ ] OpenSearch integration
- [ ] Prometheus metrics
- [ ] Grafana dashboards
- [x] Anomaly alerts and promotion (operator-configured notification worker implemented; real provider verification pending)
- [x] Manual and collector-authenticated metric observation and anomaly monitoring

## Phase 6: Intelligent Incident Detection

- [x] Historical metric baseline analysis
- [x] Statistical anomaly detection and advisory Isolation Forest evaluation
- [x] Service/metric five-minute alert correlation and automated incident deduplication
- [x] Configurable service-level automated incident creation (high severity default)
- [ ] Evidence-based incident prioritization and root-cause correlation
- [x] Rule-based incident recommendations

## Phase 7: Frontend Dashboard

- [x] React application
- [x] Authentication interface
- [x] Incident dashboard
- [x] Manual and collector-authenticated metric observation and anomaly monitoring dashboard
- [x] Incident timeline
- [x] Incident counts and metric history visualization

## Phase 8: Deployment and Production Readiness

- [ ] Dedicated test infrastructure
- [x] GitHub Actions CI passed for merged MVP (this upgrade requires new CI pass)
- [x] MVP Docker build verified; updated ML image requires new build verification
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

## Live operations increment

See [live operations](live-operations.md) for setup and boundaries, and
[production AWS plan](production-aws.md) for remaining launch gates.

## Notification increment

See [notifications](notifications.md) for inbox, delivery routing, retries and remaining launch gates.
