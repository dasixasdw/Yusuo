"""init auth devices, sessions, challenges, qr_login, and security_audit_logs

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-17 16:00:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002"
down_revision: str | Sequence[str] | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """创建 Stage 2 认证与审计核心表：user_devices / device_sessions / auth_challenges / qr_login_sessions / security_audit_logs。"""
    op.create_table(
        "user_devices",
        sa.Column("device_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("platform", sa.String(length=16), nullable=False),
        sa.Column("device_name", sa.String(length=64), nullable=False),
        sa.Column("ed25519_pub", sa.LargeBinary(), nullable=False),
        sa.Column("mldsa65_pub", sa.LargeBinary(), nullable=False),
        sa.Column("kem_pub", sa.LargeBinary(), nullable=True),
        sa.Column("endorsement_sig", sa.LargeBinary(), nullable=True),
        sa.Column("endorsed_by_device_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("allow_p2p", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "platform IN ('windows', 'macos', 'ios', 'android')",
            name="ck_user_devices_platform_valid",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_user_devices_user_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["endorsed_by_device_id"],
            ["user_devices.device_id"],
            name="fk_user_devices_endorsed_by_device_id",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("device_id", name="pk_user_devices"),
    )
    op.create_index("idx_devices_user_active", "user_devices", ["user_id", "revoked_at"])

    op.create_table(
        "device_sessions",
        sa.Column("token_hash", sa.LargeBinary(length=32), nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("device_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tls_group", sa.String(length=32), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_device_sessions_user_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["device_id"],
            ["user_devices.device_id"],
            name="fk_device_sessions_device_id",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("token_hash", name="pk_device_sessions"),
    )
    op.create_index("idx_sessions_user_exp", "device_sessions", ["user_id", "expires_at"])
    op.create_index("idx_sessions_device_active", "device_sessions", ["device_id", "revoked_at"])

    op.create_table(
        "auth_challenges",
        sa.Column("nonce", sa.LargeBinary(length=32), nullable=False),
        sa.Column("device_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "purpose IN ('login', 'refresh', 'high_risk_action')",
            name="ck_auth_challenges_purpose_valid",
        ),
        sa.ForeignKeyConstraint(
            ["device_id"],
            ["user_devices.device_id"],
            name="fk_auth_challenges_device_id",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("nonce", name="pk_auth_challenges"),
    )
    op.create_index("idx_challenges_device_exp", "auth_challenges", ["device_id", "expires_at"])

    op.create_table(
        "qr_login_sessions",
        sa.Column("qr_session_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("pending_device_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("platform", sa.String(length=16), nullable=False),
        sa.Column("device_name", sa.String(length=64), nullable=False),
        sa.Column("ed25519_pub", sa.LargeBinary(), nullable=False),
        sa.Column("mldsa65_pub", sa.LargeBinary(), nullable=False),
        sa.Column("kem_pub", sa.LargeBinary(), nullable=True),
        sa.Column("status", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("endorsed_user_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("endorsed_by_device_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("endorsement_sig", sa.LargeBinary(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "platform IN ('windows', 'macos', 'ios', 'android')",
            name="ck_qr_login_sessions_qr_platform_valid",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'endorsed', 'consumed', 'expired')",
            name="ck_qr_login_sessions_qr_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["endorsed_user_id"],
            ["users.id"],
            name="fk_qr_login_sessions_endorsed_user_id",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["endorsed_by_device_id"],
            ["user_devices.device_id"],
            name="fk_qr_login_sessions_endorsed_by_device_id",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("qr_session_id", name="pk_qr_login_sessions"),
    )

    op.create_table(
        "security_audit_logs",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("actor_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("actor_device_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("target_id", sa.Text(), nullable=False),
        sa.Column(
            "target_digest",
            sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql"),
            nullable=False,
        ),
        sa.Column("signature", sa.LargeBinary(), nullable=True),
        sa.Column(
            "client_ip",
            sa.String(length=45).with_variant(postgresql.INET(), "postgresql"),
            nullable=True,
        ),
        sa.Column("tls_group", sa.String(length=32), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name="fk_security_audit_logs_actor_user_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["actor_device_id"],
            ["user_devices.device_id"],
            name="fk_security_audit_logs_actor_device_id",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_security_audit_logs"),
    )
    op.create_index("idx_audit_created", "security_audit_logs", ["created_at"])
    op.create_index(
        "idx_audit_actor_created",
        "security_audit_logs",
        ["actor_user_id", "created_at"],
    )


def downgrade() -> None:
    """回退 Stage 2 认证与审计核心表。"""
    op.drop_index("idx_audit_actor_created", table_name="security_audit_logs")
    op.drop_index("idx_audit_created", table_name="security_audit_logs")
    op.drop_table("security_audit_logs")
    op.drop_table("qr_login_sessions")
    op.drop_index("idx_challenges_device_exp", table_name="auth_challenges")
    op.drop_table("auth_challenges")
    op.drop_index("idx_sessions_device_active", table_name="device_sessions")
    op.drop_index("idx_sessions_user_exp", table_name="device_sessions")
    op.drop_table("device_sessions")
    op.drop_index("idx_devices_user_active", table_name="user_devices")
    op.drop_table("user_devices")
