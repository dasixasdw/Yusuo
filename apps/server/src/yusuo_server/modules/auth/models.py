"""
模块职责: 定义 Stage 2 认证与审计核心表 ORM 模型（设备公钥、对称会话、一次性挑战、扫码会话与安全审计日志）。
关键依赖: SQLAlchemy 2.0, UUIDv7 主键, users 外键。
安全不变量:
  1. device_sessions 仅保存 32 字节 SHA-256(access_token)，数据库泄露也无法还原活跃令牌。
  2. user_devices 仅保存公钥与背书签名，设备私钥永不离机。
运维关联: 对应 Alembic 迁移 0002_init_auth_devices_and_audit。
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    LargeBinary,
    String,
    Text,
    Uuid,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Mapped, mapped_column

from yusuo_server.core.db import Base
from yusuo_server.core.ids import new_uuid7


class DevicePlatform(StrEnum):
    """受支持的原生通信客户端平台（网页端不承载通信会话）。"""

    WINDOWS = "windows"
    MACOS = "macos"
    IOS = "ios"
    ANDROID = "android"


class ChallengePurpose(StrEnum):
    """一次性挑战 nonce 的用途域隔离枚举。"""

    LOGIN = "login"
    REFRESH = "refresh"
    HIGH_RISK_ACTION = "high_risk_action"


class QrSessionStatus(StrEnum):
    """移动端扫码背书桌面端登录的会话状态。"""

    PENDING = "pending"
    ENDORSED = "endorsed"
    CONSUMED = "consumed"
    EXPIRED = "expired"


def _utc_now() -> datetime:
    """返回 UTC 当前时间戳。"""
    return datetime.now(UTC)


class UserDevice(Base):
    """用户设备公钥与信任背书表。"""

    __tablename__ = "user_devices"
    __table_args__ = (
        CheckConstraint(
            "platform IN ('windows', 'macos', 'ios', 'android')",
            name="platform_valid",
        ),
        Index("idx_devices_user_active", "user_id", "revoked_at"),
    )

    device_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=new_uuid7,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    platform: Mapped[str] = mapped_column(String(16), nullable=False)
    device_name: Mapped[str] = mapped_column(String(64), nullable=False)
    # SECURITY: Ed25519 32B 公钥 + NIST FIPS 204 ML-DSA-65 1952B 公钥
    ed25519_pub: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    mldsa65_pub: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    kem_pub: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    endorsement_sig: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    endorsed_by_device_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("user_devices.device_id", ondelete="SET NULL"),
        nullable=True,
    )
    allow_p2p: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        server_default="true",
    )
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )


class DeviceSession(Base):
    """15 分钟短效 256-bit 抗量子对称会话令牌表（仅存 SHA-256 摘要）。"""

    __tablename__ = "device_sessions"
    __table_args__ = (
        Index("idx_sessions_user_exp", "user_id", "expires_at"),
        Index("idx_sessions_device_active", "device_id", "revoked_at"),
    )

    token_hash: Mapped[bytes] = mapped_column(LargeBinary(32), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    device_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("user_devices.device_id", ondelete="CASCADE"),
        nullable=False,
    )
    tls_group: Mapped[str] = mapped_column(String(32), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )


class AuthChallenge(Base):
    """60 秒一次性 32 字节随机挑战表（防止登录与高危操作重放攻击）。"""

    __tablename__ = "auth_challenges"
    __table_args__ = (
        CheckConstraint(
            "purpose IN ('login', 'refresh', 'high_risk_action')",
            name="purpose_valid",
        ),
        Index("idx_challenges_device_exp", "device_id", "expires_at"),
    )

    nonce: Mapped[bytes] = mapped_column(LargeBinary(32), primary_key=True)
    device_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("user_devices.device_id", ondelete="CASCADE"),
        nullable=False,
    )
    purpose: Mapped[str] = mapped_column(String(32), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class QrLoginSession(Base):
    """移动端扫码背书新桌面端登录的临时会话表（180 秒 TTL）。"""

    __tablename__ = "qr_login_sessions"
    __table_args__ = (
        CheckConstraint(
            "platform IN ('windows', 'macos', 'ios', 'android')",
            name="qr_platform_valid",
        ),
        CheckConstraint(
            "status IN ('pending', 'endorsed', 'consumed', 'expired')",
            name="qr_status_valid",
        ),
    )

    qr_session_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=new_uuid7,
    )
    pending_device_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
        default=new_uuid7,
    )
    platform: Mapped[str] = mapped_column(String(16), nullable=False)
    device_name: Mapped[str] = mapped_column(String(64), nullable=False)
    ed25519_pub: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    mldsa65_pub: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    kem_pub: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=QrSessionStatus.PENDING.value,
        server_default=QrSessionStatus.PENDING.value,
    )
    endorsed_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    endorsed_by_device_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("user_devices.device_id", ondelete="SET NULL"),
        nullable=True,
    )
    endorsement_sig: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )


class SecurityAuditLog(Base):
    """高危安全与管理操作不可抵赖审计表（存规范化摘要与混合签名）。"""

    __tablename__ = "security_audit_logs"
    __table_args__ = (
        Index("idx_audit_created", "created_at"),
        Index("idx_audit_actor_created", "actor_user_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=new_uuid7,
    )
    actor_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    actor_device_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("user_devices.device_id", ondelete="SET NULL"),
        nullable=True,
    )
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[str] = mapped_column(Text, nullable=False)
    target_digest: Mapped[dict[str, Any]] = mapped_column(
        JSON().with_variant(postgresql.JSONB(), "postgresql"),
        nullable=False,
        default=dict,
    )
    signature: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    client_ip: Mapped[str | None] = mapped_column(
        String(45).with_variant(postgresql.INET(), "postgresql"),
        nullable=True,
    )
    tls_group: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
