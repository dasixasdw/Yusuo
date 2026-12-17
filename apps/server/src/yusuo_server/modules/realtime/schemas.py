"""
模块职责: 定义 WebSocket 短期票据签发响应 Schema。
关键依赖: Pydantic v2。
安全不变量: 票据仅 30 秒有效且单次消费即毁，不落库也不写入访问日志凭据。
运维关联: 对应 POST /v1/ws/ticket 契约。
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class WsTicketResponse(BaseModel):
    """30 秒一次性 WebSocket 建连票据响应。"""

    ticket: str = Field(..., description="单次有效的 30 秒短票据，仅用于 WSS /v1/ws?ticket=...")
    expires_at: datetime
    expires_in_seconds: int = Field(default=30)
    ws_path: str = Field(default="/v1/ws")
