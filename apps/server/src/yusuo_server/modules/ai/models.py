"""
模块职责: 定义 ai_usage_daily 用户日级 AI 用量计量表 ORM 模型。
关键依赖: SQLAlchemy 2.0, users 外键。
安全不变量: 用于单用户日请求数与 Token 上限硬控，防止单账号刷爆平台唯一 OpenAI API Key 账单。
运维关联: 对应 Alembic 迁移 0003_init_ai_usage_daily。
"""

from __future__ import annotations

import uuid
from datetime import date

from sqlalchemy import BigInteger, Date, ForeignKey, Integer, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from yusuo_server.core.db import Base


class AiUsageDaily(Base):
    """用户按自然日（UTC）累计的 AI 请求次数与 Token 消耗表。"""

    __tablename__ = "ai_usage_daily"

    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    usage_date: Mapped[date] = mapped_column(Date, primary_key=True)
    request_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )
    total_tokens: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
        server_default="0",
    )
