"""add sandbox upload sessions for resumable workspace files

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-18 12:00:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0007"
down_revision: str | Sequence[str] | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """创建工作区分片上传会话表（预占配额、保存 upload_id 与已完成分片）。"""
    op.create_table(
        "sandbox_uploads",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("group_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("target_path", sa.Text(), nullable=False),
        sa.Column("object_key", sa.Text(), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=True),
        sa.Column(
            "mime_type",
            sa.String(length=128),
            nullable=False,
            server_default="application/octet-stream",
        ),
        sa.Column("upload_strategy", sa.String(length=16), nullable=False),
        sa.Column("part_size_bytes", sa.Integer(), nullable=False),
        sa.Column("upload_id", sa.Text(), nullable=True),
        sa.Column(
            "uploaded_parts_json",
            postgresql.JSONB(astext_type=sa.Text()).with_variant(sa.JSON(), "sqlite"),
            nullable=False,
            server_default=sa.text("'{}'"),
        ),
        sa.Column("status", sa.String(length=16), nullable=False, server_default="pending"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'completed', 'failed', 'expired')",
            name="ck_sandbox_uploads_sandbox_upload_status_valid",
        ),
        sa.CheckConstraint(
            "upload_strategy IN ('single', 'multipart')",
            name="ck_sandbox_uploads_sandbox_upload_strategy_valid",
        ),
        sa.CheckConstraint(
            "size_bytes > 0", name="ck_sandbox_uploads_sandbox_upload_size_positive"
        ),
        sa.ForeignKeyConstraint(
            ["group_id"],
            ["conversations.id"],
            name="fk_sandbox_uploads_group_id_conversations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name="fk_sandbox_uploads_actor_user_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_sandbox_uploads"),
    )
    op.create_index(
        "idx_sandbox_uploads_group_created",
        "sandbox_uploads",
        ["group_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "idx_sandbox_uploads_actor_created",
        "sandbox_uploads",
        ["actor_user_id", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    """回滚工作区分片上传会话表。"""
    op.drop_index("idx_sandbox_uploads_actor_created", table_name="sandbox_uploads")
    op.drop_index("idx_sandbox_uploads_group_created", table_name="sandbox_uploads")
    op.drop_table("sandbox_uploads")
