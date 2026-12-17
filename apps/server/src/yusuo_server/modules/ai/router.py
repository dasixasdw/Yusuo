"""
模块职责: 暴露用户侧 AI SSE 对话与日配额查询路由（/v1/ai/*）。
关键依赖: AiService, auth.dependencies.require_active_auth。
安全不变量: 强制校验登录态与已完成初始改密；SSE 响应禁缓冲头 X-Accel-Buffering: no。
运维关联: 上游模型凭据完全由超级管理员在 /v1/admin/ai-config 统一管理，用户不可见。
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.db import get_db_session
from yusuo_server.modules.ai.schemas import AiChatRequest, AiQuotaResponse
from yusuo_server.modules.ai.service import AiService
from yusuo_server.modules.auth.dependencies import AuthContext, require_active_auth

router = APIRouter(prefix="/v1/ai", tags=["ai"])


def get_ai_service(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> AiService:
    """构建请求作用域的 AiService 实例。"""
    return AiService(
        session=session,
        session_factory=request.app.state.session_factory,
        settings=request.app.state.settings,
        cache=request.app.state.ai_config_cache,
        http_client=request.app.state.http_client,
        moderator=request.app.state.content_moderator,
    )


@router.get("/quota", response_model=AiQuotaResponse)
async def get_ai_quota(
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[AiService, Depends(get_ai_service)],
) -> AiQuotaResponse:
    """查询本人当日 AI 请求/Token 用量上限与当前启用模型名。"""
    return await service.get_user_quota(auth.user.id)


@router.post("/chat")
async def stream_ai_chat(
    payload: AiChatRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[AiService, Depends(get_ai_service)],
) -> StreamingResponse:
    """发起 SSE 流式 AI 对话（走唯一云端 OpenAI 兼容网关、日限额与内容安全）。"""
    stream_iter = await service.prepare_chat_stream(user_id=auth.user.id, payload=payload)
    return StreamingResponse(
        stream_iter,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )
