"""
模块职责: 定义群组远程沙箱 REST API 的 Pydantic v2 请求/响应 Schema。
关键依赖: Pydantic v2。
安全不变量: 只暴露沙箱元数据与执行摘要，绝不返回 Docker Socket、宿主机路径或任何云端凭据。
运维关联: 字段与 docs/05-sandbox-ai-and-admin/01-group-remote-sandbox.md 第七节契约一致。
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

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
    file_id: uuid.UUID | None = None


def _normalize_optional_sha256(value: str | None) -> str | None:
    """校验可选 64 位十六进制 SHA-256（空值表示只做 HEAD 字节验真）。"""
    if value is None:
        return None
    normalized = value.strip().lower()
    if len(normalized) != 64 or any(ch not in "0123456789abcdef" for ch in normalized):
        raise ValueError("sha256 必须为 64 位十六进制字符串")
    return normalized


class SandboxFilePresignRequest(BaseModel):
    """申请工作区文件单次/分片上传会话并事务预占 5 GB 配额。"""

    path: str = Field(..., min_length=1, max_length=512)
    size_bytes: int = Field(..., ge=1, le=2 * 1024 * 1024 * 1024, description="单文件上限 2 GiB")
    sha256: str | None = Field(default=None, min_length=64, max_length=64)
    mime_type: str = Field(default="application/octet-stream", max_length=128)
    use_multipart: bool | None = Field(
        default=None, description="留空则超过 8 MiB 自动启用分片上传"
    )

    @field_validator("sha256")
    @classmethod
    def _clean_sha256(cls, value: str | None) -> str | None:
        return _normalize_optional_sha256(value)


class SandboxUploadPartUrl(BaseModel):
    """单个分片的预签名/服务端代传 URL。"""

    part_number: int
    url: str
    method: str = "PUT"
    headers: dict[str, str] = Field(default_factory=dict)


class SandboxFilePresignResponse(BaseModel):
    """工作区上传预占会话响应（server_proxy 模式只返回同源相对 API 路径）。"""

    file_id: uuid.UUID
    fid: uuid.UUID
    group_id: uuid.UUID
    path: str
    status: str = "pending"
    size_bytes: int
    sha256: str | None = None
    access_mode: str
    upload_strategy: Literal["single", "multipart"]
    part_size_bytes: int
    upload_url: str | None = None
    parts: list[SandboxUploadPartUrl] = Field(default_factory=list)
    complete_endpoint: str
    expires_in_seconds: int
    expires_at: datetime


class SandboxUploadedPart(BaseModel):
    """客户端直传成功后回报的分片序号与 ETag。"""

    part_number: int = Field(..., ge=1, le=10000)
    etag: str = Field(..., min_length=1, max_length=256)


class SandboxFileCompleteRequest(BaseModel):
    """完成工作区上传；直传模式下必须携带已上传分片 ETag 列表。"""

    parts: list[SandboxUploadedPart] | None = Field(default=None, max_length=10000)


class SandboxUploadPartResponse(BaseModel):
    """服务端代理分片上传成功响应。"""

    file_id: uuid.UUID
    part_number: int
    size_bytes: int
    etag: str
    uploaded_parts: list[int]
    total_uploaded_bytes: int


class SandboxUploadStatusResponse(BaseModel):
    """工作区分片断点续传进度。"""

    file_id: uuid.UUID
    status: str
    path: str
    upload_strategy: str
    size_bytes: int
    uploaded_parts: list[int]
    total_uploaded_bytes: int
    expires_at: datetime


class SandboxDownloadUrlResponse(BaseModel):
    """15 分钟短效签名下载地址（不暴露 COS 桶名、端点或凭据）。"""

    url: str
    download_url: str
    expires_in_seconds: int
    expires_at: datetime
    path: str
    filename: str


class SaveAttachmentToSandboxRequest(BaseModel):
    """将群聊附件经内网 CopyObject 转存进当前群工作区。"""

    path: str | None = Field(
        default=None,
        max_length=512,
        description="目标工作区相对文件路径；留空使用附件原名放在工作区根目录",
    )
    name: str | None = Field(default=None, min_length=1, max_length=255)


class SaveAttachmentToSandboxResponse(BaseModel):
    """聊天附件转存工作区成功响应。"""

    path: str
    size_bytes: int
    attachment_id: uuid.UUID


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
