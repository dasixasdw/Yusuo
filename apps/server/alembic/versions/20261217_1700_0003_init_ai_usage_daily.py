"""init ai_usage_daily table

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-17 17:00:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | Sequence[str] | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """创建 Stage 3 单用户日级 AI 计量表 ai_usage_daily。"""
    op.create_table(
        "ai_usage_daily",
        sa.Column("user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("usage_date", sa.Date(), nullable=False),
        sa.Column("request_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("total_tokens", sa.BigInteger(), server_default="0", nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_ai_usage_daily_user_id",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("user_id", "usage_date", name="pk_ai_usage_daily"),
    )


def downgrade() -> None:
    """回退 Stage 3 ai_usage_daily 表。"""
    op.drop_table("ai_usage_daily")
