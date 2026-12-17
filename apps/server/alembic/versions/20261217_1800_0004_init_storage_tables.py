"""init drive_files and chat_attachments tables

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-17 18:00:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004"
down_revision: str | Sequence[str] | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSONB_COMPAT = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    """创建 Stage 4 个人 5 GB 云盘表 (drive_files) 与聊天滚动附件表 (chat_attachments)。"""
    op.create_table(
        "drive_files",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("parent_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("is_folder", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("is_vault", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("status", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("object_key", sa.Text(), nullable=True),
        sa.Column("sha256", sa.String(length=64), nullable=True),
        sa.Column("mime_type", sa.String(length=128), nullable=True),
        sa.Column("size_bytes", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("upload_id", sa.Text(), nullable=True),
        sa.Column("uploaded_parts_json", _JSONB_COMPAT, nullable=False),
        sa.Column("vault_envelope", sa.LargeBinary(), nullable=True),
        sa.Column("trashed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('pending', 'active', 'trashed', 'purged')",
            name="ck_drive_files_drive_file_status_valid",
        ),
        sa.CheckConstraint("size_bytes >= 0", name="ck_drive_files_drive_file_size_non_negative"),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_drive_files_user_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["parent_id"],
            ["drive_files.id"],
            name="fk_drive_files_parent_id",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_drive_files"),
    )
    op.create_index("idx_drive_user_parent", "drive_files", ["user_id", "parent_id"])
    op.create_index("idx_drive_user_sha", "drive_files", ["user_id", "sha256"])
    op.create_index("idx_drive_trash_exp", "drive_files", ["trashed_at"])
    op.create_index("idx_drive_pending_created", "drive_files", ["status", "created_at"])

    op.create_table(
        "chat_attachments",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("uploader_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("conversation_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("file_name", sa.String(length=255), nullable=False),
        sa.Column("mime_type", sa.String(length=128), nullable=False),
        sa.Column("object_key", sa.Text(), nullable=False),
        sa.Column("thumb_object_key", sa.Text(), nullable=True),
        sa.Column("thumbhash", sa.String(length=128), nullable=True),
        sa.Column("width", sa.Integer(), nullable=True),
        sa.Column("height", sa.Integer(), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("size_bytes", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=True),
        sa.Column("upload_id", sa.Text(), nullable=True),
        sa.Column("uploaded_parts_json", _JSONB_COMPAT, nullable=False),
        sa.Column("ref_count", sa.Integer(), server_default="1", nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "kind IN ('image', 'file', 'voice', 'sticker')",
            name="ck_chat_attachments_chat_att_kind_valid",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'active', 'recalled', 'purged')",
            name="ck_chat_attachments_chat_att_status_valid",
        ),
        sa.CheckConstraint(
            "size_bytes >= 0", name="ck_chat_attachments_chat_att_size_non_negative"
        ),
        sa.CheckConstraint(
            "ref_count >= 0",
            name="ck_chat_attachments_chat_att_ref_count_non_negative",
        ),
        sa.ForeignKeyConstraint(
            ["uploader_id"],
            ["users.id"],
            name="fk_chat_attachments_uploader_id",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_chat_attachments"),
    )
    op.create_index("idx_chat_att_uploader", "chat_attachments", ["uploader_id", "created_at"])
    op.create_index("idx_chat_att_expires", "chat_attachments", ["status", "expires_at"])
    op.create_index("idx_chat_att_key", "chat_attachments", ["object_key"])


def downgrade() -> None:
    """回退 Stage 4 chat_attachments 与 drive_files 表。"""
    op.drop_index("idx_chat_att_key", table_name="chat_attachments")
    op.drop_index("idx_chat_att_expires", table_name="chat_attachments")
    op.drop_index("idx_chat_att_uploader", table_name="chat_attachments")
    op.drop_table("chat_attachments")

    op.drop_index("idx_drive_pending_created", table_name="drive_files")
    op.drop_index("idx_drive_trash_exp", table_name="drive_files")
    op.drop_index("idx_drive_user_sha", table_name="drive_files")
    op.drop_index("idx_drive_user_parent", table_name="drive_files")
    op.drop_table("drive_files")
