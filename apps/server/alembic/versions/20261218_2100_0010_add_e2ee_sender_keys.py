"""add e2ee sender keys table and conversation key epoch

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-18 21:00:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0010"
down_revision: str | Sequence[str] | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """为会话增加 E2EE 密钥纪元并创建群组 SenderKey 信封分发表。"""
    with op.batch_alter_table("conversations") as batch_op:
        batch_op.add_column(
            sa.Column(
                "e2ee_key_epoch",
                sa.Integer(),
                nullable=False,
                server_default="1",
            )
        )

    op.create_table(
        "e2ee_sender_keys",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("conversation_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("sender_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("sender_device_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("recipient_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("recipient_device_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("key_epoch", sa.Integer(), nullable=False),
        sa.Column("envelope_b64", sa.Text(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "key_epoch >= 1",
            name="ck_e2ee_sender_keys_epoch_positive",
        ),
        sa.ForeignKeyConstraint(
            ["conversation_id"],
            ["conversations.id"],
            name="fk_e2ee_sender_keys_conversation_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["sender_user_id"],
            ["users.id"],
            name="fk_e2ee_sender_keys_sender_user_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["recipient_user_id"],
            ["users.id"],
            name="fk_e2ee_sender_keys_recipient_user_id",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_e2ee_sender_keys"),
        sa.UniqueConstraint(
            "conversation_id",
            "sender_device_id",
            "recipient_device_id",
            "key_epoch",
            name="uq_e2ee_sender_keys_conv_pair_epoch",
        ),
    )
    op.create_index(
        "idx_e2ee_sender_keys_conv_recipient",
        "e2ee_sender_keys",
        ["conversation_id", "recipient_user_id", "revoked_at"],
        unique=False,
    )


def downgrade() -> None:
    """回滚 E2EE SenderKey 表与会话密钥纪元列。"""
    op.drop_index("idx_e2ee_sender_keys_conv_recipient", table_name="e2ee_sender_keys")
    op.drop_table("e2ee_sender_keys")
    with op.batch_alter_table("conversations") as batch_op:
        batch_op.drop_column("e2ee_key_epoch")
