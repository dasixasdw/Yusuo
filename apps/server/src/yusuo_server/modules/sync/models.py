"""
模块职责: 定义用户级 O(1) 统一增量同步游标表 (sync_events)。
关键依赖: SQLAlchemy 2.0, PostgreSQL BIGSERIAL / SQLite AUTOINCREMENT 兼容自增主键。
安全不变量: 所有多端可见写操作必须在同一事务内写入本表，保证消息与事件游标原子一致。
运维关联: 索引 idx_sync_events_user_cursor (user_id, event_id) 支撑客户端单次 O(1) 增量追平。
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, BigInteger, DateTime, ForeignKey, Index, Integer, String, Uuid
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Mapped, mapped_column

from yusuo_server.core.db import Base

_JSONB_COMPAT = JSON().with_variant(postgresql.JSONB(), "postgresql")
# WHY: PostgreSQL 使用 BIGSERIAL (BigInteger) 支撑百亿级全局游标；SQLite 仅 INTEGER PRIMARY KEY 才支持自增
_BIGINT_PK_COMPAT = BigInteger().with_variant(Integer(), "sqlite")


def _utc_now() -> datetime:
    """返回带 UTC 时区的当前时间。"""
    return datetime.now(UTC)


class SyncEvent(Base):
    """用户级全局单调增量同步事件表。"""

    __tablename__ = "sync_events"
    __table_args__ = (
        Index("idx_sync_events_user_cursor", "user_id", "event_id"),
        Index("idx_sync_events_created_at", "created_at"),
    )

    event_id: Mapped[int] = mapped_column(
        _BIGINT_PK_COMPAT,
        primary_key=True,
        autoincrement=True,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    conversation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(_JSONB_COMPAT, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
