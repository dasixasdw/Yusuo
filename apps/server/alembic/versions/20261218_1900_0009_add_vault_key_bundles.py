"""add signed vault KEM public-key directory

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-18 19:00:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009"
down_revision: str | Sequence[str] | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSONB_COMPAT = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    """创建设备级已签名保险箱 KEM 公钥目录表（每设备仅存最新单调版本）。"""
    op.create_table(
        "vault_key_bundles",
        sa.Column("device_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("bundle_json", _JSONB_COMPAT, nullable=False),
        sa.Column("vault_fingerprint_sha256", sa.CHAR(length=64), nullable=False),
        sa.Column("signer_fingerprint_sha256", sa.CHAR(length=64), nullable=False),
        sa.Column("issued_at_ms", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "issued_at_ms > 0",
            name="ck_vault_key_bundles_vault_key_issued_positive",
        ),
        sa.ForeignKeyConstraint(
            ["device_id"],
            ["user_devices.device_id"],
            name="fk_vault_key_bundles_device_id_user_devices",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_vault_key_bundles_user_id_users",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("device_id", name="pk_vault_key_bundles"),
    )
    op.create_index(
        "idx_vault_key_bundles_user_id",
        "vault_key_bundles",
        ["user_id"],
        unique=False,
    )


def downgrade() -> None:
    """回滚保险箱 KEM 公钥目录表。"""
    op.drop_index("idx_vault_key_bundles_user_id", table_name="vault_key_bundles")
    op.drop_table("vault_key_bundles")
