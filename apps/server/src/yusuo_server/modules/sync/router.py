"""
模块职责: 暴露用户级 O(1) 统一增量同步端点 (GET /v1/sync/delta)。
关键依赖: SyncService, auth.dependencies.require_active_auth。
安全不变量: 强制校验活跃会话与完成初始改密，仅返回当前用户本人事件。
运维关联: 对应 docs/03-messaging-and-sync/01-chat-core-and-sync.md 第五节契约。
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.db import get_db_session
from yusuo_server.modules.auth.dependencies import AuthContext, require_active_auth
from yusuo_server.modules.sync.schemas import SyncDeltaResponse
from yusuo_server.modules.sync.service import SyncService

router = APIRouter(prefix="/v1/sync", tags=["sync"])


@router.get("/delta", response_model=SyncDeltaResponse)
async def get_sync_delta(
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    cursor: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 200,
) -> SyncDeltaResponse:
    """按唯一全局整数游标 O(1) 增量拉取全会话未同步事件。"""
    service = SyncService(session)
    return await service.get_delta(user_id=auth.user.id, cursor=cursor, limit=limit)
