"""
模块职责: 实现用户级 sync_events 事务内原子写入、O(1) 游标增量拉取与 30 天保留窗口水位线判定。
关键依赖: SQLAlchemy 2.0, SyncEvent, SystemSetting。
安全不变量:
  1. emit_events 必须在业务写事务内调用并 flush，绝不出现“消息落库但同步事件丢失”的分裂状态。
  2. get_delta 强制绑定当前鉴权 user_id，杜绝越权窥探他人事件。
运维关联: 每日 03:05 清理超 30 天 sync_events 时推进 sync.min_retained_event_id 水位线，
         离线超期客户端通过 full_resync_required=True 自动平滑重拉。
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.modules.admin.models import SystemSetting
from yusuo_server.modules.sync.models import SyncEvent
from yusuo_server.modules.sync.schemas import SyncDeltaResponse, SyncEventResponse

SYNC_RETENTION_WATERMARK_KEY = "sync.min_retained_event_id"
SYNC_EVENT_RETENTION_DAYS = 30


class SyncService:
    """用户级统一增量同步核心服务。"""

    def __init__(self, session: AsyncSession) -> None:
        """初始化同步服务。"""
        self._session = session

    async def emit_events(
        self,
        *,
        user_ids: Sequence[uuid.UUID],
        conversation_id: uuid.UUID | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> list[SyncEvent]:
        """在当前数据库事务内为去重后的目标用户批量写入同步事件并 flush 拿到 event_id。

        INVARIANT: 必须与主业务变更处于同一数据库事务内提交，确保事件游标与主表状态强一致。
        """
        unique_uids = list(dict.fromkeys(user_ids))
        if not unique_uids:
            return []
        created: list[SyncEvent] = []
        now = datetime.now(UTC)
        for uid in unique_uids:
            row = SyncEvent(
                user_id=uid,
                conversation_id=conversation_id,
                event_type=event_type,
                payload=dict(payload),
                created_at=now,
            )
            self._session.add(row)
            created.append(row)
        await self._session.flush()
        return created

    async def get_min_retained_event_id(self) -> int:
        """读取已被 30 天清理任务推进过的最小有效游标水位线。"""
        setting = await self._session.get(SystemSetting, SYNC_RETENTION_WATERMARK_KEY)
        if setting is None:
            return 0
        raw = setting.value_json.get("min_retained_event_id", 0)
        return int(raw) if isinstance(raw, int) else 0

    async def get_delta(
        self,
        *,
        user_id: uuid.UUID,
        cursor: int,
        limit: int = 200,
    ) -> SyncDeltaResponse:
        """按全局单调 event_id 游标 O(1) 拉取当前用户全会话增量变更。"""
        min_retained = await self.get_min_retained_event_id()
        if cursor > 0 and min_retained > 0 and cursor < min_retained:
            latest_stmt = select(func.coalesce(func.max(SyncEvent.event_id), min_retained)).where(
                SyncEvent.user_id == user_id
            )
            latest_cursor = int((await self._session.execute(latest_stmt)).scalar_one())
            return SyncDeltaResponse(
                items=[],
                next_cursor=max(latest_cursor, min_retained),
                has_more=False,
                full_resync_required=True,
            )

        stmt = (
            select(SyncEvent)
            .where(SyncEvent.user_id == user_id, SyncEvent.event_id > cursor)
            .order_by(SyncEvent.event_id.asc())
            .limit(limit + 1)
        )
        rows = list((await self._session.execute(stmt)).scalars().all())
        has_more = len(rows) > limit
        page = rows[:limit]
        next_cursor = page[-1].event_id if page else cursor
        return SyncDeltaResponse(
            items=[
                SyncEventResponse(
                    event_id=row.event_id,
                    conversation_id=row.conversation_id,
                    event_type=row.event_type,
                    payload=row.payload,
                    created_at=row.created_at,
                )
                for row in page
            ],
            next_cursor=next_cursor,
            has_more=has_more,
            full_resync_required=False,
        )

    async def purge_expired_events(
        self,
        *,
        now: datetime | None = None,
        retention_days: int = SYNC_EVENT_RETENTION_DAYS,
    ) -> int:
        """清理超过 30 天的历史同步事件并更新最小有效游标水位线。"""
        cutoff = (now or datetime.now(UTC)) - timedelta(days=retention_days)
        max_old_stmt = select(func.max(SyncEvent.event_id)).where(SyncEvent.created_at <= cutoff)
        max_old_id = (await self._session.execute(max_old_stmt)).scalar_one_or_none()
        if max_old_id is None:
            return 0

        del_result = await self._session.execute(
            delete(SyncEvent).where(SyncEvent.event_id <= int(max_old_id))
        )
        deleted_count = int(getattr(del_result, "rowcount", 0) or 0)

        setting = await self._session.get(SystemSetting, SYNC_RETENTION_WATERMARK_KEY)
        new_watermark = int(max_old_id)
        if setting is None:
            self._session.add(
                SystemSetting(
                    key=SYNC_RETENTION_WATERMARK_KEY,
                    value_json={"min_retained_event_id": new_watermark},
                )
            )
        else:
            prev = int(setting.value_json.get("min_retained_event_id", 0))
            setting.value_json = {"min_retained_event_id": max(prev, new_watermark)}
            setting.updated_at = datetime.now(UTC)
        await self._session.commit()
        return deleted_count
