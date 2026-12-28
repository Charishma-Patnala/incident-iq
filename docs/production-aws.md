# IncidentIQ — AWS production architecture and release gates

Target: production service for real users. This document is a design and
acceptance checklist, not a deployed environment or a claim of security
certification. No AWS resources or charges are created by the local release.

## Proposed architecture

```mermaid
flowchart LR
    Client[Browser and service collectors] --> Edge[HTTPS ALB and AWS WAF]
    Edge --> API[ECS Fargate API tasks]
    API --> DB[(Private RDS PostgreSQL)]
    Worker[ECS Fargate ML / notification worker tasks] --> DB
    API --> Logs[CloudWatch logs and metrics]
    Worker --> Logs
    CI[GitHub Actions OIDC] --> ECR[Amazon ECR]
    ECR --> API
    ECR --> Worker
    Secrets[AWS Secrets Manager] --> API
    Secrets --> Worker
    DB --> Backups[Encrypted backups and restore drills]
```

Proposed primary environment: separate staging and production VPCs/accounts
(or appropriately isolated environments), ALB with ACM certificate, ECS
Fargate tasks in private subnets without public IP addresses, private RDS
PostgreSQL with controlled network access, encryption at rest and validated
TLS, a separately scoped worker service, Amazon ECR and CloudWatch.
Use scoped IAM roles; CI should use short-lived OIDC credentials rather than
long-lived AWS keys committed to GitHub. Provide separate migration,
application and read-only operational database identities. Parameterize
the AWS region, domain and sizing in infrastructure as code once the cloud
account, budget and deployment requirements are confirmed.

AWS references:
- ECS load balancing: https://docs.aws.amazon.com/AmazonECS/latest/developerguide/service-load-balancing.html
- RDS automated backups: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_WorkingWithAutomatedBackups.html
- WAF rate-based rules: https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-rate-based.html

## Incremental delivery plan and production acceptance

| Increment | Feature target | Evidence required |
|---|---|---|
| Live operations (this release) | Automated collectors, correlation, ML worker, automatic incidents, live lists | Isolated migration, backend suite, browser demo, sustained tests |
| Notifications | In-app inbox, durable per-workspace Slack/email delivery, retries and terminal failure history | Tenant isolation, bounded retries, approved-provider staging test; external delivery is at least once |
| Observability and reliability | Instrumentation, logs, queue backlog alarms and operator recovery | Redacted telemetry, bounded queues, tested alerts |
| Collaboration and intelligence | Incident ownership, escalation, on-call schedules, postmortems and evidence-based correlation | Role and tenant tests, verified recipient routing, explainable scores |
| Security | Email verification, password recovery, MFA or SSO, global rate limits, audit trails, dependency/security review | Abuse and negative tests, no secrets in logs, external review |
| Capacity | Performance and retention, paging, backups, monitoring and runbooks | Staging load/failure test, measured latency/throughput, recovery exercise |
| Cloud staging | IaC, ECS and RDS, ALB TLS, Secrets Manager, migration task, CI OIDC, alarms | Reproducible deployment, migration/rollback rehearsal, staging smoke test |
| Production | Controlled launch, alert routing, backups, disaster recovery, cost budget and operational ownership | Release sign-off, tested restoration, monitoring and rollback plan |

## Launch gate checklist

- Define expected concurrent users, number of services, collector interval and
  retention policy. Choose measurable SLOs and capacity from benchmarks, not guesses.
- Verify no cross-tenant data exposure across all APIs, worker queries,
  exports, logging, notifications and database access; consider database RLS.
- Verify TLS for app and DB, bounded request sizes, verified account recovery
  and MFA, token/session management, tenant authorization and global abuse controls.
- Rotate secrets; enforce least privilege; separate migration role; scan image,
  dependencies and source for vulnerabilities and credentials.
- Deploy migrations once via a separate task; exercise compatibility and
  backup/restore before migration. Never run migrations on every API replica.
- Confirm worker backlog alerts, application and DB metrics, request error rates,
  incident/notification delivery alarms, operator ownership and response runbooks.
- Test automated incident deduplication under concurrent collectors and retry,
  including while an engineer resolves or reopens a case.
- Use backups and point-in-time restore; perform a real restore drill in staging.
- Confirm resource budget/alerts, region, data handling requirements, domain,
  support owner and incident-response responsibilities before public launch.

Never expose the loopback development server, demo fault controls or local
PostgreSQL database to public traffic. Do not reuse local development or CI
credentials in AWS. Provision production only after explicit authorization
and review of projected charges.
