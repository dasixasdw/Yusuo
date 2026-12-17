"""
模块职责: 提供 system_settings(ai.openai_config) 与 ai_usage_daily 的异步仓储操作。
关键依赖: SQLAlchemy 2.0 AsyncSession, SystemSetting, AiUsageDaily。
安全不变量: 读取/写入密文均保持 BYTEA 原始类型，绝不将明文 API Key 存入 value_json。
运维关联: 支撑单用户日限额原子累计与超管配置持久化。
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.modules.admin.models import SystemSetting
from yusuo_server.modules.ai.models import AiUsageDaily

AI_CONFIG_SETTING_KEY = "ai.openai_config"


class AiRepository:
    """AI 配置与日用量异步仓储层。"""

    def __init__(self, session: AsyncSession) -> None:
        """绑定当前请求作用域异步数据库会话。"""
        self._session = session

    async def get_ai_setting_row(self) -> SystemSetting | None:
        """读取数据库中的唯一 AI 配置记录。"""
        stmt = select(SystemSetting).where(SystemSetting.key == AI_CONFIG_SETTING_KEY)
        return await self._session.scalar(stmt)

    async def upsert_ai_setting(
        self,
        *,
        value_json: dict[str, Any],
        encrypted_secret: bytes | None,
        updated_by: uuid.UUID,
    ) -> SystemSetting:
        """插入或更新唯一 AI 配置与 AES-256-GCM 密文密钥。"""
        now = datetime.now(UTC)
        row = await self.get_ai_setting_row()
        if row is None:
            row = SystemSetting(
                key=AI_CONFIG_SETTING_KEY,
                value_json=value_json,
                encrypted_secret=encrypted_secret,
                updated_by=updated_by,
                updated_at=now,
            )
            self._session.add(row)
        else:
            row.value_json = value_json
            row.encrypted_secret = encrypted_secret
            row.updated_by = updated_by
            row.updated_at = now
        await self._session.flush()
        return row

    async def get_daily_usage(self, *, user_id: uuid.UUID, usage_date: date) -> AiUsageDaily | None:
        """查询指定用户当日累计 AI 请求数与 Token 消耗。"""
        stmt = select(AiUsageDaily).where(
            AiUsageDaily.user_id == user_id,
            AiUsageDaily.usage_date == usage_date,
        )
        return await self._session.scalar(stmt)

    async def increment_daily_usage(
        self,
        *,
        user_id: uuid.UUID,
        usage_date: date,
        requests_delta: int,
        tokens_delta: int,
    ) -> AiUsageDaily:
        """累加用户当日 AI 使用量（不存在时自动初始化行）。"""
        row = await self.get_daily_usage(user_id=user_id, usage_date=usage_date)
        if row is None:
            row = AiUsageDaily(
                user_id=user_id,
                usage_date=usage_date,
                request_count=requests_delta,
                total_tokens=tokens_delta,
            )
            self._session.add(row)
        else:
            row.request_count += requests_delta
            row.total_tokens += tokens_delta
        await self._session.flush()
        return row
