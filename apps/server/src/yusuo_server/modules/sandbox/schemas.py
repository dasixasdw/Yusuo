"""
模块职责: 定义群组远程沙箱 REST API 的 Pydantic v2 请求/响应 Schema。
关键依赖: Pydantic v2。
安全不变量: 只暴露沙箱元数据与执行摘要，绝不返回 Docker Socket、宿主机路径或任何云端凭据。
运维关联: 字段与 docs/05-sandbox-ai-and-admin/01-group-remote-sandbox.md 第七节契约一致。
"""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field

from yusuo_server.modules.auth.schemas import ActionProofSchema


class SandboxPreflightMetrics(BaseModel):
    """三维容量预检的只读数值指标。"""

    group_quota_gb: float
    bucket_total_gb: float
    bucket_used_gb: float
    bucket_usage_pct: float
    host_disk_free_gb: float
    active_sandboxes: int
    max_active_sandboxes: int
    available_memory_mb: float


class SandboxPreflightResponse(BaseModel):
    """群组沙箱准入预检响应。"""

    allowed: bool
    level: str = Field(..., description="ok / warning / rejected")
    reason_code: str
    message: str
    metrics: SandboxPreflightMetrics


class SandboxStatusResponse(BaseModel):
    """群组沙箱状态、5 GB 配额与运行容器摘要。"""

    group_id: uuid.UUID
    enabled: bool
    status: str
    image_tag: str
    quota_bytes: int
    used_bytes: int
    reserved_bytes: int
    egress_policy: str
    container_id: str | None = None
    snapshot_key: str | None = None
    last_active_at: datetime | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    runner_available: bool = False


class SandboxExecRequest(BaseModel):
    """`/terminal` 指令执行请求体。"""

    command: str = Field(..., min_length=1, max_length=4096)


class SandboxExecResponse(BaseModel):
    """`/terminal` 单次执行结果（同时写入 sandbox_exec_logs 审计）。"""

    log_id: uuid.UUID
    group_id: uuid.UUID
    command: str
    exit_code: int
    duration_ms: int
    stdout: str
    stderr: str
    truncated: bool
    status: str = "completed"


class SandboxFileEntryResponse(BaseModel):
    """工作区目录项元数据。"""

    name: str
    path: str
    is_dir: bool
    size_bytes: int


class SandboxFileListResponse(BaseModel):
    """工作区目录浏览响应。"""

    path: str
    items: list[SandboxFileEntryResponse]


class SandboxFileUploadRequest(BaseModel):
    """工作区文件上传请求（Base64 内容，上限 8 MiB）。"""

    path: str = Field(..., min_length=1, max_length=512)
    content_base64: str = Field(..., max_length=12 * 1024 * 1024)


class SandboxFileUploadResponse(BaseModel):
    """工作区文件上传成功响应。"""

    path: str
    size_bytes: int


class SandboxEgressPolicyRequest(BaseModel):
    """超管一键切换群组沙箱出网策略（public 公网 / blocked 禁止出网）。"""

    policy: str = Field(..., pattern="^(public|blocked)$")
    reason: str | None = Field(default=None, max_length=200)


class SandboxAdminListResponse(BaseModel):
    """超管沙箱列表响应。"""

    items: list[SandboxStatusResponse]


class SandboxPtyTicketRequest(BaseModel):
    """申请 30 秒一次性 PTY/tmux 终端隧道票据。"""

    mode: str = Field(default="shell", pattern="^(shell|pair|watch)$")
    session: str = Field(default="main", pattern="^[A-Za-z0-9_-]{1,32}$")


class SandboxPtyTicketResponse(BaseModel):
    """PTY 票据响应（客户端据 websocket_path 连接 WSS）。"""

    ticket: str
    expires_in_seconds: int
    websocket_path: str
    mode: str
    session: str


class SandboxResetPayload(BaseModel):
    """重置工作区业务参数。"""

    reason: str = Field(default="group_owner_reset", max_length=128)


class SandboxResetRequest(BaseModel):
    """群主重置沙箱工作区高危请求体（必须附带 Ed25519 + ML-DSA-65 二次签名）。"""

    payload: SandboxResetPayload = Field(default_factory=SandboxResetPayload)
    action_proof: ActionProofSchema
