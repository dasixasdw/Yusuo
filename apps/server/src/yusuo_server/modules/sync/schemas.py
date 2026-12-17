"""
模块职责: 定义 O(1) 统一增量同步响应契约 (/v1/sync/delta)。
关键依赖: Pydantic v2。
安全不变量: 事件载荷仅下发经过权限过滤与撤回擦除后的结构化字段。
运维关联: 客户端本地仅需维护唯一整数游标 local_sync_cursor，消灭重连 N+1 风暴。
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class SyncEventResponse(BaseModel):
    """单条增量同步事件。"""

    event_id: int
    conversation_id: uuid.UUID | None
    event_type: str
    payload: dict[str, Any]
    created_at: datetime


class SyncDeltaResponse(BaseModel):
    """O(1) 用户级增量同步分页响应。"""

    items: list[SyncEventResponse]
    next_cursor: int = Field(..., description="下次续拉游标（取本批最大 event_id 或原 cursor）")
    has_more: bool = Field(..., description="是否还有更多增量事件待继续拉取")
    full_resync_required: bool = Field(
        default=False,
        description="离线超过 30 天导致旧事件已被清理时为 true，客户端需重拉会话摘要",
    )
