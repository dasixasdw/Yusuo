"""
模块职责: 沙箱 PTY/tmux 终端隧道的一次性短期票据存储（30 秒 TTL、原子消费）。
关键依赖: asyncio, secrets, time。
安全不变量: 票据随机 256-bit、仅可使用一次、30 秒过期；绑定 group_id / user_id / 模式 / 会话名。
运维关联: 对应 `POST /v1/groups/{id}/sandbox/pty-ticket` 与 `WSS .../sandbox/pty?ticket=...`。
"""

from __future__ import annotations

import asyncio
import re
import secrets
import time
import uuid
from dataclasses import dataclass

PTY_TICKET_TTL_SECONDS = 30
ALLOWED_PTY_MODES = ("shell", "pair", "watch")


def build_pty_docker_args(container_id: str, mode: str, session: str) -> list[str]:
    """构造真实 PTY 的 Docker exec 参数，使用容器内 ``script`` 分配终端。

    WHY: API 进程由 systemd/uvicorn 启动时 stdin 不是 TTY，``docker exec -t`` 会直接
    返回 "the input device is not a TTY" 并关闭 WebSocket。改为不带 ``-t`` 的
    ``docker exec -i``，由容器内 util-linux ``script`` 创建真正的 PTY 并全双工桥接。

    SECURITY: 会话名仅允许字母数字下划线连字符；避免将用户输入注入 shell 命令。
    """
    if not container_id.strip():
        raise ValueError("container_id 不能为空")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", session):
        raise ValueError("无效的 tmux 会话名")
    if mode == "shell":
        inner = "exec bash -l"
    elif mode == "pair":
        inner = f"exec tmux new-session -A -s {session}"
    elif mode == "watch":
        inner = f"exec tmux attach -r -t {session}"
    else:
        raise ValueError("不支持的 PTY 模式")
    return [
        "exec",
        "-i",
        "-e",
        "TERM=xterm-256color",
        "--user",
        "1000:1000",
        "--workdir",
        "/workspace",
        container_id,
        "/usr/bin/script",
        "-qefc",
        inner,
        "/dev/null",
    ]


@dataclass(frozen=True)
class SandboxPtyTicket:
    """一次性 PTY 隧道票据绑定上下文。"""

    ticket: str
    group_id: uuid.UUID
    user_id: uuid.UUID
    mode: str
    session: str
    expires_at_monotonic: float


class SandboxPtyTicketStore:
    """进程内一次性 PTY 票据存储（与 WsTicketStore 同构）。"""

    def __init__(self, ttl_seconds: int = PTY_TICKET_TTL_SECONDS) -> None:
        self._ttl = ttl_seconds
        self._items: dict[str, SandboxPtyTicket] = {}
        self._lock = asyncio.Lock()

    def _evict_expired(self, now: float) -> None:
        for key in [k for k, v in self._items.items() if v.expires_at_monotonic <= now]:
            self._items.pop(key, None)

    async def issue(
        self,
        *,
        group_id: uuid.UUID,
        user_id: uuid.UUID,
        mode: str,
        session: str,
    ) -> tuple[str, int]:
        """签发票据并返回 (ticket, expires_in_seconds)。"""
        if mode not in ALLOWED_PTY_MODES:
            raise ValueError("不支持的 PTY 模式")
        ticket = secrets.token_urlsafe(32)
        now = time.monotonic()
        async with self._lock:
            self._evict_expired(now)
            self._items[ticket] = SandboxPtyTicket(
                ticket=ticket,
                group_id=group_id,
                user_id=user_id,
                mode=mode,
                session=session,
                expires_at_monotonic=now + self._ttl,
            )
        return ticket, self._ttl

    async def consume(self, ticket: str) -> SandboxPtyTicket | None:
        """原子消费票据；过期、不存在或已使用均返回 None。"""
        now = time.monotonic()
        async with self._lock:
            self._evict_expired(now)
            record = self._items.pop(ticket, None)
        if record is None or record.expires_at_monotonic <= now:
            return None
        return record
