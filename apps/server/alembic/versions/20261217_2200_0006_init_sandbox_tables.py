"""init Stage 8 group sandbox tables

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-17 22:00:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | Sequence[str] | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_QUOTA_BYTES = 5 * 1024 * 1024 * 1024


def upgrade() -> None:
    """创建 group_sandboxes 与 sandbox_exec_logs 两张 Stage 8 核心表。"""
    op.create_table(
        "group_sandboxes",
        sa.Column("group_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="disabled"),
        sa.Column(
            "image_tag", sa.String(length=128), nullable=False, server_default="yusuo-sandbox:base"
        ),
        sa.Column("quota_bytes", sa.BigInteger(), nullable=False, server_default=str(_QUOTA_BYTES)),
        sa.Column("used_bytes", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("reserved_bytes", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("egress_policy", sa.String(length=16), nullable=False, server_default="public"),
        sa.Column("container_id", sa.String(length=128), nullable=True),
        sa.Column("snapshot_key", sa.Text(), nullable=True),
        sa.Column("last_active_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.CheckConstraint(
            "status IN ('disabled', 'sleeping', 'starting', 'running', 'suspended')",
            name="ck_group_sandboxes_group_sandbox_status_valid",
        ),
        sa.CheckConstraint(
            "egress_policy IN ('public', 'blocked')",
            name="ck_group_sandboxes_group_sandbox_egress_valid",
        ),
        sa.CheckConstraint(
            "quota_bytes >= 0 AND used_bytes >= 0 AND reserved_bytes >= 0",
            name="ck_group_sandboxes_group_sandbox_bytes_non_negative",
        ),
        sa.CheckConstraint(
            "used_bytes + reserved_bytes <= quota_bytes",
            name="ck_group_sandboxes_group_sandbox_quota_within_limit",
        ),
        sa.ForeignKeyConstraint(
            ["group_id"],
            ["conversations.id"],
            name="fk_group_sandboxes_group_id_conversations",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("group_id", name="pk_group_sandboxes"),
    )
    op.create_index("idx_group_sandboxes_status", "group_sandboxes", ["status"], unique=False)

    op.create_table(
        "sandbox_exec_logs",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("group_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("message_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("command", sa.Text(), nullable=False),
        sa.Column("exit_code", sa.Integer(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.ForeignKeyConstraint(
            ["group_id"],
            ["conversations.id"],
            name="fk_sandbox_exec_logs_group_id_conversations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name="fk_sandbox_exec_logs_actor_user_id_users",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["message_id"],
            ["messages.id"],
            name="fk_sandbox_exec_logs_message_id_messages",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_sandbox_exec_logs"),
    )
    op.create_index(
        "idx_sandbox_exec_logs_group_created",
        "sandbox_exec_logs",
        ["group_id", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    """回滚 Stage 8 沙箱表。"""
    op.drop_index("idx_sandbox_exec_logs_group_created", table_name="sandbox_exec_logs")
    op.drop_table("sandbox_exec_logs")
    op.drop_index("idx_group_sandboxes_status", table_name="group_sandboxes")
    op.drop_table("group_sandboxes")
