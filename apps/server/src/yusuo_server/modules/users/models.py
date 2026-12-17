"""
模块职责: 定义 users 核心主表 ORM 模型与角色/状态枚举。
关键依赖: SQLAlchemy 2.0, UUIDv7 主键。
安全不变量:
  1. password_hash 仅存储 Argon2id 摘要，绝不存储明文口令。
  2. role/status 受数据库 CHECK 约束强保护。
运维关联: 对应 Alembic 初始迁移 0001_init_users_and_settings。
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    String,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from yusuo_server.core.db import Base
from yusuo_server.core.ids import new_uuid7

DEFAULT_DRIVE_QUOTA_BYTES = 5 * 1024 * 1024 * 1024  # 5 GiB


class UserRole(StrEnum):
    """全站用户角色枚举。"""

    SUPER_ADMIN = "super_admin"
    ADMIN = "admin"
    USER = "user"


class UserStatus(StrEnum):
    """全站用户账号状态枚举。"""

    ACTIVE = "active"
    DISABLED = "disabled"


def _utc_now() -> datetime:
    """返回带 UTC 时区的当前时间。"""
    return datetime.now(UTC)


class User(Base):
    """用户主表（承载登录身份、角色治理与 5 GB 个人云盘配额）。"""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "role IN ('super_admin', 'admin', 'user')",
            name="role_valid",
        ),
        CheckConstraint(
            "status IN ('active', 'disabled')",
            name="status_valid",
        ),
        CheckConstraint("drive_quota_bytes >= 0", name="drive_quota_non_negative"),
        CheckConstraint("drive_used_bytes >= 0", name="drive_used_non_negative"),
        CheckConstraint("drive_reserved_bytes >= 0", name="drive_reserved_non_negative"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid7)
    username: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    email: Mapped[str | None] = mapped_column(String(255), nullable=True, unique=True)
    phone: Mapped[str | None] = mapped_column(String(32), nullable=True, unique=True)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    display_name: Mapped[str] = mapped_column(String(64), nullable=False)
    avatar_key: Mapped[str | None] = mapped_column(Text, nullable=True)

    role: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=UserRole.USER.value,
        server_default=UserRole.USER.value,
    )
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=UserStatus.ACTIVE.value,
        server_default=UserStatus.ACTIVE.value,
    )
    must_change_password: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="false",
    )

    drive_quota_bytes: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=DEFAULT_DRIVE_QUOTA_BYTES,
        server_default=str(DEFAULT_DRIVE_QUOTA_BYTES),
    )
    drive_used_bytes: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
        server_default="0",
    )
    drive_reserved_bytes: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
        server_default="0",
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
        onupdate=_utc_now,
    )
