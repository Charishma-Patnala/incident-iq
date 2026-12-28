"""Add opt-in automatic incidents with explicit system attribution.

Revision ID: 12f08aa36d95
Revises: 12f08aa36d94
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "12f08aa36d95"
down_revision: str | Sequence[str] | None = "12f08aa36d94"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "services",
        sa.Column(
            "auto_incidents",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
    )
    op.add_column("incidents", sa.Column("automation_metric", sa.String(30)))
    op.alter_column("incidents", "created_by", existing_type=sa.Uuid(), nullable=True)
    op.alter_column(
        "incident_events", "actor_id", existing_type=sa.Uuid(), nullable=True
    )
    op.create_check_constraint(
        "ck_incident_actor_source",
        "incidents",
        "(created_by IS NULL) = (automation_metric IS NOT NULL)",
    )
    op.create_check_constraint(
        "ck_incident_automation_metric",
        "incidents",
        "automation_metric IS NULL OR automation_metric IN "
        "('latency_ms', 'error_rate_percent', 'cpu_percent')",
    )
    op.create_index(
        "uq_active_automated_incident",
        "incidents",
        ["organization_id", "service_id", "automation_metric"],
        unique=True,
        postgresql_where=sa.text(
            "automation_metric IS NOT NULL AND status <> 'resolved'"
        ),
    )
    op.add_column("alert_groups", sa.Column("incident_id", sa.Uuid()))
    op.create_foreign_key(
        "fk_alert_group_tenant_incident",
        "alert_groups",
        "incidents",
        ["organization_id", "incident_id"],
        ["organization_id", "id"],
    )


def downgrade() -> None:
    # Do not silently impersonate a user or destroy system-authored records.
    op.alter_column("incidents", "created_by", existing_type=sa.Uuid(), nullable=False)
    op.alter_column(
        "incident_events", "actor_id", existing_type=sa.Uuid(), nullable=False
    )
    op.drop_constraint(
        "fk_alert_group_tenant_incident", "alert_groups", type_="foreignkey"
    )
    op.drop_column("alert_groups", "incident_id")
    op.drop_index("uq_active_automated_incident", table_name="incidents")
    op.drop_constraint("ck_incident_automation_metric", "incidents", type_="check")
    op.drop_constraint("ck_incident_actor_source", "incidents", type_="check")
    op.drop_column("incidents", "automation_metric")
    op.drop_column("services", "auto_incidents")
