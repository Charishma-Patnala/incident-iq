"""Add durable notification receipts and delivery outbox.

Revision ID: 12f08aa36d96
Revises: 12f08aa36d95
"""

import sqlalchemy as sa
from alembic import op

revision = "12f08aa36d96"
down_revision = "12f08aa36d95"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_event_tenant_id", "incident_events", ["organization_id", "id"]
    )
    op.create_index(
        "ix_events_tenant_created",
        "incident_events",
        ["organization_id", "created_at", "id"],
    )
    op.create_table(
        "notification_receipts",
        sa.Column("organization_id", sa.Uuid(), primary_key=True),
        sa.Column("event_id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), primary_key=True),
        sa.Column(
            "read_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "event_id"],
            ["incident_events.organization_id", "incident_events.id"],
            ondelete="CASCADE",
            name="fk_receipt_tenant_event",
        ),
        sa.ForeignKeyConstraint(
            ["user_id", "organization_id"],
            [
                "organization_memberships.user_id",
                "organization_memberships.organization_id",
            ],
            ondelete="CASCADE",
            name="fk_receipt_tenant_member",
        ),
    )
    op.create_table(
        "notification_deliveries",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("event_id", sa.Uuid(), nullable=False),
        sa.Column("channel", sa.String(10), nullable=False),
        sa.Column("route_fingerprint", sa.String(64), nullable=False),
        sa.Column("state", sa.String(12), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column(
            "next_attempt_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("error_code", sa.String(32)),
        sa.ForeignKeyConstraint(
            ["organization_id", "event_id"],
            ["incident_events.organization_id", "incident_events.id"],
            ondelete="CASCADE",
            name="fk_delivery_tenant_event",
        ),
        sa.UniqueConstraint(
            "event_id", "channel", name="uq_notification_event_channel"
        ),
        sa.CheckConstraint("channel IN ('slack', 'email')", name="ck_delivery_channel"),
        sa.CheckConstraint(
            "state IN ('pending', 'sent', 'failed', 'skipped')",
            name="ck_delivery_state",
        ),
        sa.CheckConstraint("attempts BETWEEN 0 AND 5", name="ck_delivery_attempts"),
    )
    op.create_index(
        "ix_delivery_due", "notification_deliveries", ["state", "next_attempt_at", "id"]
    )
    op.create_index(
        "ix_delivery_tenant",
        "notification_deliveries",
        ["organization_id", "created_at", "id"],
    )


def downgrade() -> None:
    op.drop_table("notification_deliveries")
    op.drop_table("notification_receipts")
    op.drop_index("ix_events_tenant_created", table_name="incident_events")
    op.drop_constraint("uq_event_tenant_id", "incident_events", type_="unique")
