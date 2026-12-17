"""
模块职责: 定义 system_settings 全局配置表 ORM 模型（承载唯一云端 OpenAI 配置与全局沙箱参数）。
关键依赖: SQLAlchemy 2.0 (PG 原生 JSONB + BYTEA), users 外键。
安全不变量: encrypted_secret 仅保存经 AES-256-GCM(AAD=key) 加密的二进制密文，严禁写入明文 API Key。
运维关联: 对应 Alembic 初始迁移 0001_init_users_and_settings。
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, DateTime, ForeignKey, LargeBinary, String, Uuid
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Mapped, mapped_column

from yusuo_server.core.db import Base


def _utc_now() -> datetime:
    """返回带 UTC 时区的当前时间。"""
    return datetime.now(UTC)


class SystemSetting(Base):
    """全站键值配置表（支持非敏 JSONB 配置 + 高敏 AES-256-GCM 密文双列分离）。"""

    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    # WHY: 生产 PostgreSQL 使用原生 JSONB 便于检索与约束，轻量单测自动回退标准 JSON
    value_json: Mapped[dict[str, Any]] = mapped_column(
        JSON().with_variant(postgresql.JSONB(), "postgresql"),
        nullable=False,
        default=dict,
    )
    encrypted_secret: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
        onupdate=_utc_now,
    )
