"""
模块职责: 定义群组 5 GB 远程沙箱 (group_sandboxes) 与执行审计 (sandbox_exec_logs) ORM 模型。
关键依赖: SQLAlchemy 2.0, UUIDv7 主键。
安全不变量:
  1. 状态机与出网策略由数据库 CHECK 约束保护，禁止非法状态值。
  2. 配额字节数受非负与 used + reserved <= quota 约束保护，防止超卖。
运维关联: 对应 Alembic 迁移 0006_init_sandbox_tables 与 15 分钟空闲休眠巡检。
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    Uuid,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Mapped, mapped_column

from yusuo_server.core.db import Base
from yusuo_server.core.ids import new_uuid7

# WHY: 生产 PostgreSQL 使用原生 JSONB，SQLite 单元测试自动回退标准 JSON。
_JSONB_COMPAT = JSON().with_variant(postgresql.JSONB(), "postgresql")

#: 单群沙箱默认磁盘配额（5 GiB 稀疏 ext4 硬封顶）。
SANDBOX_QUOTA_BYTES: int = 5 * 1024 * 1024 * 1024
#: 默认沙箱基础镜像。
SANDBOX_BASE_IMAGE: str = "yusuo-sandbox:base"


def _utc_now() -> datetime:
    """返回带 UTC 时区的当前时间。"""
    return datetime.now(UTC)


class SandboxStatus(StrEnum):
    """群组沙箱生命周期状态机。"""

    DISABLED = "disabled"
    SLEEPING = "sleeping"
    STARTING = "starting"
    RUNNING = "running"
    SUSPENDED = "suspended"


class SandboxEgressPolicy(StrEnum):
    """群组沙箱出网策略（超管可一键切换为 blocked 止损）。"""

    PUBLIC = "public"
    BLOCKED = "blocked"


class SandboxUploadStatus(StrEnum):
    """工作区分片上传会话状态机。"""

    PENDING = "pending"
    COMPLETED = "completed"
    FAILED = "failed"
    EXPIRED = "expired"


class GroupSandbox(Base):
    """群组 5 GB 远程办公沙箱主表（group_id 与 conversations.id 一对一）。"""

    __tablename__ = "group_sandboxes"
    __table_args__ = (
        CheckConstraint(
            "status IN ('disabled', 'sleeping', 'starting', 'running', 'suspended')",
            name="group_sandbox_status_valid",
        ),
        CheckConstraint(
            "egress_policy IN ('public', 'blocked')",
            name="group_sandbox_egress_valid",
        ),
        CheckConstraint(
            "quota_bytes >= 0 AND used_bytes >= 0 AND reserved_bytes >= 0",
            name="group_sandbox_bytes_non_negative",
        ),
        CheckConstraint(
            "used_bytes + reserved_bytes <= quota_bytes",
            name="group_sandbox_quota_within_limit",
        ),
        Index("idx_group_sandboxes_status", "status"),
    )

    group_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("conversations.id", ondelete="CASCADE"),
        primary_key=True,
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=SandboxStatus.DISABLED.value
    )
    image_tag: Mapped[str] = mapped_column(String(128), nullable=False, default=SANDBOX_BASE_IMAGE)
    quota_bytes: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=SANDBOX_QUOTA_BYTES
    )
    used_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    reserved_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    egress_policy: Mapped[str] = mapped_column(
        String(16), nullable=False, default=SandboxEgressPolicy.PUBLIC.value
    )
    container_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    snapshot_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_active_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, onupdate=_utc_now
    )


class SandboxExecLog(Base):
    """`/terminal` 指令执行留痕（退出码、耗时与创建时间）。"""

    __tablename__ = "sandbox_exec_logs"
    __table_args__ = (Index("idx_sandbox_exec_logs_group_created", "group_id", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid7)
    group_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("conversations.id", ondelete="CASCADE"),
        nullable=False,
    )
    actor_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    message_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("messages.id", ondelete="SET NULL"), nullable=True
    )
    command: Mapped[str] = mapped_column(Text, nullable=False)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )


class SandboxUpload(Base):
    """工作区分片/单次上传会话（记录预占、已完成分片与 staging 对象 Key）。"""

    __tablename__ = "sandbox_uploads"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'completed', 'failed', 'expired')",
            name="sandbox_upload_status_valid",
        ),
        CheckConstraint(
            "upload_strategy IN ('single', 'multipart')",
            name="sandbox_upload_strategy_valid",
        ),
        CheckConstraint("size_bytes > 0", name="sandbox_upload_size_positive"),
        Index("idx_sandbox_uploads_group_created", "group_id", "created_at"),
        Index("idx_sandbox_uploads_actor_created", "actor_user_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid7)
    group_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("conversations.id", ondelete="CASCADE"),
        nullable=False,
    )
    actor_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    target_path: Mapped[str] = mapped_column(Text, nullable=False)
    object_key: Mapped[str] = mapped_column(Text, nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mime_type: Mapped[str] = mapped_column(
        String(128), nullable=False, default="application/octet-stream"
    )
    upload_strategy: Mapped[str] = mapped_column(String(16), nullable=False)
    part_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    upload_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    uploaded_parts_json: Mapped[dict[str, Any]] = mapped_column(
        _JSONB_COMPAT, nullable=False, default=dict
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default=SandboxUploadStatus.PENDING.value
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, onupdate=_utc_now
    )
