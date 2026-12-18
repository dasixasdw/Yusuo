"""add recipient-wrapped vault share grants

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-18 18:00:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: str | Sequence[str] | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """创建量子保险箱接收方信封/临时分享授权表（服务端零知识，不保存 DEK）。"""
    op.create_table(
        "vault_share_grants",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("file_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("grantor_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("recipient_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("envelope", sa.LargeBinary(), nullable=False),
        sa.Column(
            "envelope_version",
            sa.String(length=32),
            nullable=False,
            server_default="x25519-mlkem768-v1",
        ),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "grantor_id <> recipient_id",
            name="ck_vault_share_grants_vault_grant_not_self",
        ),
        sa.CheckConstraint(
            "length(envelope) >= 64 AND length(envelope) <= 6144",
            name="ck_vault_share_grants_vault_grant_envelope_size",
        ),
        sa.CheckConstraint(
            "expires_at > created_at",
            name="ck_vault_share_grants_vault_grant_expiry_after_created",
        ),
        sa.ForeignKeyConstraint(
            ["file_id"],
            ["drive_files.id"],
            name="fk_vault_share_grants_file_id_drive_files",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["grantor_id"],
            ["users.id"],
            name="fk_vault_share_grants_grantor_id_users",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["recipient_id"],
            ["users.id"],
            name="fk_vault_share_grants_recipient_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_vault_share_grants"),
    )
    op.create_index(
        "idx_vault_grants_recipient_active",
        "vault_share_grants",
        ["recipient_id", "revoked_at", "expires_at"],
        unique=False,
    )
    op.create_index(
        "idx_vault_grants_file_active",
        "vault_share_grants",
        ["file_id", "revoked_at"],
        unique=False,
    )


def downgrade() -> None:
    """回滚保险箱分享授权表。"""
    op.drop_index("idx_vault_grants_file_active", table_name="vault_share_grants")
    op.drop_index("idx_vault_grants_recipient_active", table_name="vault_share_grants")
    op.drop_table("vault_share_grants")
