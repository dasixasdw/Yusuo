"""
模块职责: 管理 30 秒一次性 WebSocket 建连票据、多端在线连接池、128 帧有界发送队列与纯内存 typing/presence。
关键依赖: FastAPI WebSocket, asyncio, secrets。
安全不变量:
  1. # SECURITY: 票据经原子 pop 一次性消费，超时或重放一律拒绝（Close 4401），杜绝主会话令牌暴露在访问日志。
  2. typing 与 presence 状态严格驻留内存且带 3 秒节流，绝不写库避免磁盘写放大。
运维关联:
  # OPS: 单连接有界队列上限 128 帧 + 单帧发送超时 5 秒；慢消费者触发满队列或超时即强制断连回收内存，
  客户端断线重连后通过 GET /v1/sync/delta?cursor=... 无缝补齐遗漏事件。
"""

from __future__ import annotations

import asyncio
import contextlib
import secrets
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import WebSocket

from yusuo_server.core.logging import get_logger
from yusuo_server.modules.sync.models import SyncEvent

_LOGGER = get_logger(__name__)

# OPS: 有界队列 128 帧 + 5 秒慢消费断连阈值，严防 2C4G 宿主机因弱网客户端堆积撑爆内存
WS_TICKET_TTL_SECONDS = 30
WS_SEND_QUEUE_MAXSIZE = 128
WS_SEND_TIMEOUT_SECONDS = 5.0
WS_TYPING_THROTTLE_SECONDS = 3.0

PresenceState = Literal["online", "busy", "invisible"]


@dataclass(frozen=True, slots=True)
class WsTicketRecord:
    """一次性 WebSocket 短期票据绑定主体。"""

    user_id: uuid.UUID
    device_id: uuid.UUID
    expires_at: datetime


class WsTicketStore:
    """内存级 30 秒一次性 WebSocket 票据存储（原子消费、惰性回收）。"""

    def __init__(self, ttl_seconds: int = WS_TICKET_TTL_SECONDS) -> None:
        self._ttl_seconds = ttl_seconds
        self._tickets: dict[str, WsTicketRecord] = {}

    def _evict_expired(self, now: datetime) -> None:
        expired = [k for k, rec in self._tickets.items() if rec.expires_at <= now]
        for key in expired:
            self._tickets.pop(key, None)

    def issue(
        self,
        *,
        user_id: uuid.UUID,
        device_id: uuid.UUID,
    ) -> tuple[str, datetime]:
        """签发 256-bit URL 安全一次性短票据（30 秒过期）。"""
        now = datetime.now(UTC)
        self._evict_expired(now)
        ticket = f"wst_{secrets.token_urlsafe(32)}"
        expires_at = now + timedelta(seconds=self._ttl_seconds)
        self._tickets[ticket] = WsTicketRecord(
            user_id=user_id,
            device_id=device_id,
            expires_at=expires_at,
        )
        return ticket, expires_at

    def consume(self, ticket: str) -> WsTicketRecord | None:
        """原子消费票据；不存在、已消费或已过期均返回 None。

        SECURITY: 严格单次使用，重放同一票据必失败。
        """
        now = datetime.now(UTC)
        self._evict_expired(now)
        record = self._tickets.pop(ticket, None)
        if record is None or record.expires_at <= now:
            return None
        return record


class ActiveWsConnection:
    """单个在线设备 WebSocket 连接包装器（自带 128 帧有界发送队列与 5 秒超时写协程）。"""

    def __init__(
        self,
        *,
        websocket: WebSocket,
        user_id: uuid.UUID,
        device_id: uuid.UUID,
        queue_maxsize: int = WS_SEND_QUEUE_MAXSIZE,
        send_timeout: float = WS_SEND_TIMEOUT_SECONDS,
    ) -> None:
        self.websocket = websocket
        self.user_id = user_id
        self.device_id = device_id
        self.send_timeout = send_timeout
        self.queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue(maxsize=queue_maxsize)
        self.closed = False
        self._writer_task: asyncio.Task[None] | None = None

    def start_writer(self) -> None:
        """启动独立的异步帧发送任务，实现读写解耦。"""
        if self._writer_task is None:
            self._writer_task = asyncio.create_task(self._write_loop())

    async def _write_loop(self) -> None:
        """循环排空有界队列，单帧发送超过 5 秒立刻断开慢消费者。"""
        try:
            while not self.closed:
                frame = await self.queue.get()
                if frame is None:
                    break
                try:
                    await asyncio.wait_for(
                        self.websocket.send_json(frame),
                        timeout=self.send_timeout,
                    )
                except TimeoutError:
                    _LOGGER.warning(
                        "ws_slow_consumer_timeout",
                        user_id=str(self.user_id),
                        device_id=str(self.device_id),
                    )
                    self.closed = True
                    with contextlib.suppress(Exception):
                        await self.websocket.close(code=4408, reason="slow_consumer_timeout")
                    break
                except Exception:
                    self.closed = True
                    break
        except asyncio.CancelledError:
            pass

    def enqueue(self, frame: dict[str, Any]) -> bool:
        """非阻塞向有界队列推入下行帧；若队列已满 128 帧则返回 False 触发慢消费断连。"""
        if self.closed:
            return False
        try:
            self.queue.put_nowait(frame)
            return True
        except asyncio.QueueFull:
            self.closed = True
            _LOGGER.warning(
                "ws_slow_consumer_queue_full",
                user_id=str(self.user_id),
                device_id=str(self.device_id),
                queue_maxsize=self.queue.maxsize,
            )
            return False

    async def close(self, *, code: int = 1000, reason: str = "closed") -> None:
        """优雅停止写协程并关闭底层 WebSocket。"""
        self.closed = True
        with contextlib.suppress(asyncio.QueueFull):
            self.queue.put_nowait(None)
        if self._writer_task is not None:
            self._writer_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._writer_task
            self._writer_task = None
        with contextlib.suppress(Exception):
            await self.websocket.close(code=code, reason=reason)


class RealtimeHub:
    """全站 WebSocket 在线连接路由中心与纯内存 typing/presence 广播器。"""

    def __init__(
        self,
        *,
        queue_maxsize: int = WS_SEND_QUEUE_MAXSIZE,
        send_timeout: float = WS_SEND_TIMEOUT_SECONDS,
    ) -> None:
        self._queue_maxsize = queue_maxsize
        self._send_timeout = send_timeout
        self._connections: dict[uuid.UUID, set[ActiveWsConnection]] = {}
        self._presence: dict[uuid.UUID, PresenceState] = {}
        self._typing_last_sent: dict[tuple[uuid.UUID, uuid.UUID], float] = {}

    @property
    def active_connection_count(self) -> int:
        """当前全站活跃 WebSocket 连接总数（供运维监控使用）。"""
        return sum(len(conns) for conns in self._connections.values())

    def get_presence(self, user_id: uuid.UUID) -> PresenceState | Literal["offline"]:
        """读取用户纯内存在线态（invisible 对外表现为 offline）。"""
        conns = self._connections.get(user_id)
        if not conns:
            return "offline"
        state = self._presence.get(user_id, "online")
        return "offline" if state == "invisible" else state

    async def register(
        self,
        *,
        websocket: WebSocket,
        user_id: uuid.UUID,
        device_id: uuid.UUID,
    ) -> ActiveWsConnection:
        """接管已通过票据鉴权的 WebSocket 连接并启动写协程。"""
        await websocket.accept()
        conn = ActiveWsConnection(
            websocket=websocket,
            user_id=user_id,
            device_id=device_id,
            queue_maxsize=self._queue_maxsize,
            send_timeout=self._send_timeout,
        )
        self._connections.setdefault(user_id, set()).add(conn)
        self._presence.setdefault(user_id, "online")
        conn.start_writer()
        _LOGGER.info(
            "ws_connected",
            user_id=str(user_id),
            device_id=str(device_id),
            total_connections=self.active_connection_count,
        )
        return conn

    async def unregister(self, conn: ActiveWsConnection) -> None:
        """注销连接并在该用户所有设备下线时回收其内存态。"""
        user_conns = self._connections.get(conn.user_id)
        if user_conns is not None:
            user_conns.discard(conn)
            if not user_conns:
                self._connections.pop(conn.user_id, None)
                self._presence.pop(conn.user_id, None)
        await conn.close()

    async def _send_to_user(self, user_id: uuid.UUID, frame: dict[str, Any]) -> None:
        """向指定用户的全部在线设备推入帧；队列爆满的慢连接立即异步断连回收。"""
        conns = list(self._connections.get(user_id, ()))
        if not conns:
            return
        slow_conns: list[ActiveWsConnection] = []
        for conn in conns:
            if not conn.enqueue(frame):
                slow_conns.append(conn)
        for slow in slow_conns:
            await self.unregister(slow)

    async def push_sync_events(self, events: Sequence[SyncEvent]) -> None:
        """将已提交事务的 sync_events 实时扇出推送给对应在线用户的所有设备。"""
        ts_ms = int(time.time() * 1000)
        for ev in events:
            frame: dict[str, Any] = {
                "type": ev.event_type,
                "event_id": ev.event_id,
                "ts_ms": ts_ms,
                "data": ev.payload,
            }
            await self._send_to_user(ev.user_id, frame)

    async def broadcast_sandbox_exec_chunk(
        self,
        *,
        recipient_user_ids: Sequence[uuid.UUID],
        conversation_id: uuid.UUID,
        message_id: uuid.UUID,
        stream: str,
        chunk: str,
        sequence: int,
        sandbox_status: str = "running",
    ) -> None:
        """向群成员所有在线设备推送 ``sandbox.exec_chunk`` 增量输出帧。"""
        if not recipient_user_ids or not chunk:
            return
        frame: dict[str, Any] = {
            "type": "sandbox.exec_chunk",
            "event_id": None,
            "ts_ms": int(time.time() * 1000),
            "data": {
                "conversation_id": str(conversation_id),
                "group_id": str(conversation_id),
                "message_id": str(message_id),
                "stream": stream,
                "chunk": chunk,
                "sequence": sequence,
                "sandbox_status": sandbox_status,
            },
        }
        for user_id in recipient_user_ids:
            await self._send_to_user(user_id, frame)

    async def broadcast_sandbox_exec_done(
        self,
        *,
        recipient_user_ids: Sequence[uuid.UUID],
        conversation_id: uuid.UUID,
        message_id: uuid.UUID,
        exit_code: int,
        duration_ms: int,
        truncated: bool,
        sandbox_status: str = "running",
        stdout: str = "",
        stderr: str = "",
        status: str = "completed",
        content: str | None = None,
        log_id: uuid.UUID | None = None,
    ) -> None:
        """推送 ``sandbox.exec_done`` 终态帧，供在线卡片收敛为最终退出码与耗时。"""
        if not recipient_user_ids:
            return
        frame: dict[str, Any] = {
            "type": "sandbox.exec_done",
            "event_id": None,
            "ts_ms": int(time.time() * 1000),
            "data": {
                "conversation_id": str(conversation_id),
                "group_id": str(conversation_id),
                "message_id": str(message_id),
                "exit_code": exit_code,
                "duration_ms": duration_ms,
                "truncated": truncated,
                "sandbox_status": sandbox_status,
                "stdout": stdout,
                "stderr": stderr,
                "status": status,
                "content": content,
                "log_id": str(log_id) if log_id is not None else None,
            },
        }
        for user_id in recipient_user_ids:
            await self._send_to_user(user_id, frame)

    async def broadcast_sandbox_state_changed(
        self,
        *,
        recipient_user_ids: Sequence[uuid.UUID],
        conversation_id: uuid.UUID,
        sandbox_status: str,
        used_bytes: int | None = None,
        reason: str | None = None,
    ) -> None:
        """推送沙箱生命周期变化（唤醒、休眠或出网治理），绝不落库。"""
        if not recipient_user_ids:
            return
        frame: dict[str, Any] = {
            "type": "sandbox.state_changed",
            "event_id": None,
            "ts_ms": int(time.time() * 1000),
            "data": {
                "conversation_id": str(conversation_id),
                "group_id": str(conversation_id),
                "sandbox_status": sandbox_status,
                "used_bytes": used_bytes,
                "reason": reason,
            },
        }
        for user_id in recipient_user_ids:
            await self._send_to_user(user_id, frame)

    async def broadcast_typing(
        self,
        *,
        sender_id: uuid.UUID,
        conversation_id: uuid.UUID,
        recipient_user_ids: Sequence[uuid.UUID],
    ) -> bool:
        """广播纯内存 typing 临时帧（每 3 秒节流一次，绝不落库）。"""
        now_mono = time.monotonic()
        key = (sender_id, conversation_id)
        last = self._typing_last_sent.get(key, 0.0)
        if now_mono - last < WS_TYPING_THROTTLE_SECONDS:
            return False
        self._typing_last_sent[key] = now_mono
        frame: dict[str, Any] = {
            "type": "typing",
            "event_id": None,
            "ts_ms": int(time.time() * 1000),
            "data": {
                "conversation_id": str(conversation_id),
                "user_id": str(sender_id),
                "state": "typing",
            },
        }
        for uid in recipient_user_ids:
            if uid != sender_id:
                await self._send_to_user(uid, frame)
        return True

    async def update_presence(
        self,
        *,
        user_id: uuid.UUID,
        state: PresenceState,
        notify_user_ids: Sequence[uuid.UUID],
    ) -> None:
        """更新纯内存用户在线状态并通知关注者（invisible 对他人推送 offline，绝不落库）。"""
        self._presence[user_id] = state
        public_state = "offline" if state == "invisible" else state
        frame: dict[str, Any] = {
            "type": "presence.updated",
            "event_id": None,
            "ts_ms": int(time.time() * 1000),
            "data": {
                "user_id": str(user_id),
                "state": public_state,
            },
        }
        for uid in notify_user_ids:
            if uid != user_id:
                await self._send_to_user(uid, frame)
