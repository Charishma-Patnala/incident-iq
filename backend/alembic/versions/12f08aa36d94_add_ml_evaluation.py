"""add durable metric ML evaluation state

Revision ID: 12f08aa36d94
Revises: 12f08aa36d93
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "12f08aa36d94"
down_revision: str | Sequence[str] | None = "12f08aa36d93"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "metric_samples",
        sa.Column(
            "ml_state", sa.String(16), server_default="not_queued", nullable=False
        ),
    )
    op.add_column("metric_samples", sa.Column("ml_score", sa.Float(), nullable=True))
    op.add_column(
        "metric_samples", sa.Column("ml_history_count", sa.Integer(), nullable=True)
    )
    op.create_check_constraint(
        "ck_metric_ml_state",
        "metric_samples",
        "ml_state IN ('not_queued', 'pending', 'learning', "
        "'normal', 'outlier', 'failed')",
    )
    op.create_index(
        "ix_metric_ml_pending",
        "metric_samples",
        ["created_at", "id"],
        postgresql_where=sa.text("ml_state = 'pending'"),
    )


def downgrade() -> None:
    op.drop_index("ix_metric_ml_pending", table_name="metric_samples")
    op.drop_constraint("ck_metric_ml_state", "metric_samples", type_="check")
    op.drop_column("metric_samples", "ml_history_count")
    op.drop_column("metric_samples", "ml_score")
    op.drop_column("metric_samples", "ml_state")
