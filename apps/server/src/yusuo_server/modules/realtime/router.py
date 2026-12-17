"""
模块职责: 暴露 WebSocket 30 秒短期票据接口 (POST /v1/ws/ticket) 与实时通道 (WSS /v1/ws?ticket=...)。
关键依赖: WsTicketStore, RealtimeHub, ConversationMember, Friendship。
安全不变量:
  1. /v1/ws/ticket 强制要求活跃会话与完成首次改密；/v1/ws 仅接受 30 秒一次性票据。
  2. typing/presence 广播前必须校验发送者确实属于目标会话成员，防止向陌生群伪造状态帧。
运维关联: 客户端收到 4401/4408 断开后，重申票据重连并调用 /v1/sync/delta 无缝追平。
"""

from __future__ import annotations

import time
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, WebSocket, WebSocketDisconnect
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.modules.auth.dependencies import AuthContext, require_active_auth
from yusuo_server.modules.chat.models import ConversationMember, Friendship, FriendshipStatus
from yusuo_server.modules.realtime.schemas import WsTicketResponse
from yusuo_server.modules.realtime.ws_manager import (
    WS_TICKET_TTL_SECONDS,
    PresenceState,
    RealtimeHub,
    WsTicketStore,
)

router = APIRouter(prefix="/v1/ws", tags=["realtime"])


@router.post("/ticket", response_model=WsTicketResponse)
async def create_ws_ticket(
    request: Request,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
) -> WsTicketResponse:
    """换取 30 秒一次性 WebSocket 建连短期票据。"""
    store: WsTicketStore = request.app.state.ws_ticket_store
    ticket, expires_at = store.issue(user_id=auth.user.id, device_id=auth.device.device_id)
    return WsTicketResponse(
        ticket=ticket,
        expires_at=expires_at,
        expires_in_seconds=WS_TICKET_TTL_SECONDS,
        ws_path="/v1/ws",
    )


async def _get_active_member_ids(
    session: AsyncSession,
    conversation_id: uuid.UUID,
    requester_id: uuid.UUID,
) -> list[uuid.UUID]:
    """校验发送者为会话活跃成员并返回该会话所有活跃成员 ID 列表。"""
    stmt = select(ConversationMember.user_id).where(
        ConversationMember.conversation_id == conversation_id,
        ConversationMember.left_at.is_(None),
    )
    members = list((await session.execute(stmt)).scalars().all())
    if requester_id not in members:
        return []
    return members


async def _get_friend_ids(session: AsyncSession, user_id: uuid.UUID) -> list[uuid.UUID]:
    """查询已接受的好友 ID 列表，用于纯内存 presence 状态通知。"""
    stmt = select(Friendship).where(
        Friendship.status == FriendshipStatus.ACCEPTED.value,
        or_(Friendship.requester_id == user_id, Friendship.addressee_id == user_id),
    )
    rows = list((await session.execute(stmt)).scalars().all())
    return [r.addressee_id if r.requester_id == user_id else r.requester_id for r in rows]


@router.websocket("")
async def websocket_endpoint(
    websocket: WebSocket,
    ticket: Annotated[str, Query(min_length=8, max_length=128)],
) -> None:
    """长连接实时消息、撤回、群变更与纯内存 typing/presence 通道。"""
    ticket_store: WsTicketStore = websocket.app.state.ws_ticket_store
    hub: RealtimeHub = websocket.app.state.realtime_hub
    session_factory = websocket.app.state.session_factory

    record = ticket_store.consume(ticket)
    if record is None:
        await websocket.close(code=4401, reason="invalid_or_expired_ticket")
        return

    conn = await hub.register(
        websocket=websocket,
        user_id=record.user_id,
        device_id=record.device_id,
    )
    try:
        while not conn.closed:
            raw: Any = await websocket.receive_json()
            if not isinstance(raw, dict):
                continue
            msg_type = str(raw.get("type", "")).strip()

            if msg_type == "ping":
                conn.enqueue(
                    {
                        "type": "pong",
                        "event_id": None,
                        "ts_ms": int(time.time() * 1000),
                        "data": {},
                    }
                )
            elif msg_type == "typing":
                conv_raw = raw.get("conversation_id")
                try:
                    conv_id = uuid.UUID(str(conv_raw))
                except (ValueError, TypeError):
                    continue
                async with session_factory() as session:
                    recipients = await _get_active_member_ids(session, conv_id, record.user_id)
                if recipients:
                    await hub.broadcast_typing(
                        sender_id=record.user_id,
                        conversation_id=conv_id,
                        recipient_user_ids=recipients,
                    )
            elif msg_type == "presence.set":
                state_raw = str(raw.get("state", "online"))
                if state_raw not in {"online", "busy", "invisible"}:
                    continue
                state: PresenceState = state_raw  # type: ignore[assignment]
                async with session_factory() as session:
                    friend_ids = await _get_friend_ids(session, record.user_id)
                await hub.update_presence(
                    user_id=record.user_id,
                    state=state,
                    notify_user_ids=friend_ids,
                )
    except WebSocketDisconnect:
        pass
    finally:
        await hub.unregister(conn)
