"""
模块职责: 定义 5 GB 个人云盘、聊天附件流式代理与运维定时清理的 Pydantic v2 请求/响应契约。
关键依赖: Pydantic v2, modules.storage.models。
安全不变量: 所有对客户端返回的契约绝不包含私有桶名称、COS 内外网域名、对象存储物理 Key 或任何凭据。
运维关联: 直接对应 /v1/storage/*, /v1/files/*, /v1/chat/attachments/* 与 /v1/admin/system/cleanup-now。
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from yusuo_server.modules.storage.models import AttachmentKind

UploadStrategy = Literal["single", "multipart"]
VaultEnvelopeVersion = Literal["x25519-mlkem768-v1"]
VaultShareDirection = Literal["received", "sent"]
WatermarkLevel = Literal[
    "normal",
    "warning_70",
    "sandbox_warning_75",
    "critical_85",
    "freeze_95",
]


def _validate_sha256_hex(value: str) -> str:
    """规范化并严格校验 64 位小写十六进制 SHA-256 摘要。"""
    normalized = value.strip().lower()
    if len(normalized) != 64 or any(c not in "0123456789abcdef" for c in normalized):
        raise ValueError("sha256 必须为 64 位十六进制字符串")
    return normalized


def _validate_clean_filename(value: str) -> str:
    """校验文件名不含路径穿越分隔符与控制字符。"""
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("文件名不能为空")
    if "/" in cleaned or "\\" in cleaned or "\x00" in cleaned or cleaned in {".", ".."}:
        raise ValueError("文件名不得包含路径分隔符、空字节或相对目录标识")
    return cleaned


class StorageQuotaResponse(BaseModel):
    """当前用户 5 GB 个人云盘配额状态视图。"""

    quota_bytes: int = Field(..., description="个人云盘总配额字节数（默认 5 GiB）")
    used_bytes: int = Field(..., description="已占用配额字节数（含回收站 14 天内文件）")
    reserved_bytes: int = Field(..., description="上传中已预占但尚未转正的配额字节数")
    available_bytes: int = Field(..., description="当前可用剩余配额字节数")
    access_mode: str = Field(..., description="服务端存储访问模式（默认 server_proxy）")


class CreateFolderRequest(BaseModel):
    """创建云盘虚拟目录请求。"""

    name: str = Field(..., min_length=1, max_length=255)
    parent_id: uuid.UUID | None = Field(default=None, description="父目录 ID；根目录为 null")

    @field_validator("name")
    @classmethod
    def _clean_name(cls, value: str) -> str:
        return _validate_clean_filename(value)


class DriveFileItemResponse(BaseModel):
    """云盘文件或目录元数据响应（零私有桶物理路径暴露）。"""

    id: uuid.UUID
    parent_id: uuid.UUID | None
    name: str
    is_folder: bool
    is_vault: bool
    status: str
    sha256: str | None
    mime_type: str | None
    size_bytes: int
    content_endpoint: str | None = Field(
        default=None,
        description="服务端代理下载相对路径（仅 active 非目录文件提供）",
    )
    trashed_at: datetime | None
    created_at: datetime
    updated_at: datetime


class DriveFileListResponse(BaseModel):
    """云盘目录或回收站文件列表响应。"""

    items: list[DriveFileItemResponse]
    quota: StorageQuotaResponse


class DriveUploadInitRequest(BaseModel):
    """发起 5 GB 云盘上传预占请求（同用户同 SHA-256 自动秒传）。"""

    name: str = Field(..., min_length=1, max_length=255)
    parent_id: uuid.UUID | None = Field(default=None)
    size_bytes: int = Field(..., ge=1, le=2 * 1024 * 1024 * 1024, description="单文件上限 2 GiB")
    sha256: str = Field(..., min_length=64, max_length=64, description="文件完整 SHA-256 摘要")
    mime_type: str = Field(default="application/octet-stream", max_length=128)
    is_vault: bool = Field(default=False, description="是否为量子保险箱零知识密文")
    vault_envelope_b64: str | None = Field(
        default=None,
        max_length=8192,
        description="可选 Base64 编码的 X25519+ML-KEM-768 封装 DEK 信封",
    )
    use_multipart: bool | None = Field(
        default=None,
        description="是否强制分片上传；留空则超过 8 MiB 自动分片",
    )

    @field_validator("name")
    @classmethod
    def _clean_name(cls, value: str) -> str:
        return _validate_clean_filename(value)

    @field_validator("sha256")
    @classmethod
    def _clean_sha256(cls, value: str) -> str:
        return _validate_sha256_hex(value)


class DriveUploadInitResponse(BaseModel):
    """云盘上传预占成功响应（仅返回服务端相对 API 端点，绝不泄露桶信息）。"""

    file: DriveFileItemResponse
    instant_dedup: bool = Field(..., description="是否命中同用户 SHA-256 秒传（无需再传字节流）")
    access_mode: str = Field(..., description="当前访问模式（默认 server_proxy）")
    upload_strategy: UploadStrategy
    part_size_bytes: int = Field(..., description="建议分片字节大小")
    upload_endpoint: str | None = Field(
        default=None,
        description="单次流式上传端点或分片上传模板端点（秒传时为 null）",
    )
    complete_endpoint: str | None = Field(
        default=None,
        description="分片合并完成端点（仅 multipart 模式返回）",
    )


class UploadPartResponse(BaseModel):
    """单个分片接收成功响应。"""

    file_id: uuid.UUID
    part_number: int
    size_bytes: int
    etag: str
    uploaded_parts: list[int]
    total_uploaded_bytes: int


class UploadStatusResponse(BaseModel):
    """断点续传进度查询响应。"""

    file_id: uuid.UUID
    status: str
    expected_size_bytes: int
    uploaded_parts: list[int]
    total_uploaded_bytes: int


class DeleteDriveFileResponse(BaseModel):
    """删除或移入回收站操作响应。"""

    file_id: uuid.UUID
    status: str
    physically_deleted: bool
    freed_quota_bytes: int


class VaultOwnerEnvelopeResponse(BaseModel):
    """仅返回给保险箱文件所有者的本地解封信封（绝不由通用文件列表暴露）。"""

    file_id: uuid.UUID
    envelope_version: VaultEnvelopeVersion
    envelope_b64: str


class VaultShareCreateRequest(BaseModel):
    """为指定好友重新封装 DEK 并创建临时免口令分享授权。"""

    recipient_user_id: uuid.UUID
    envelope_b64: str = Field(
        ...,
        min_length=86,
        max_length=8192,
        description="客户端用好友混合 KEM 公钥重新封装的 DEK 信封（标准 Base64）",
    )
    envelope_version: VaultEnvelopeVersion = "x25519-mlkem768-v1"
    ttl_seconds: int = Field(
        default=86_400,
        ge=3_600,
        le=604_800,
        description="授权有效期（1 小时至 7 天）",
    )


class VaultShareItemResponse(BaseModel):
    """保险箱分享授权元数据与接收方专属信封（不暴露任何对象存储物理 Key）。"""

    id: uuid.UUID
    file_id: uuid.UUID
    file_name: str
    file_size_bytes: int
    grantor_id: uuid.UUID
    recipient_id: uuid.UUID
    envelope_version: str
    envelope_b64: str | None = Field(
        default=None,
        description="仅接收方响应返回；用它配合自身 KEM 私钥解封 DEK",
    )
    download_endpoint: str | None = Field(
        default=None,
        description="仅接收方有效授权返回原密文的零拷贝流式下载端点",
    )
    created_at: datetime
    expires_at: datetime


class VaultShareListResponse(BaseModel):
    """当前用户有效保险箱分享授权列表。"""

    direction: VaultShareDirection
    items: list[VaultShareItemResponse]


class VaultShareRevokedResponse(BaseModel):
    """撤销分享授权后的最小响应。"""

    id: uuid.UUID
    revoked_at: datetime


class ChatAttachmentInitRequest(BaseModel):
    """初始化聊天媒体附件上传会话请求（不占个人 5 GB 配额，7–14 天滚动回收）。"""

    kind: AttachmentKind
    file_name: str = Field(..., min_length=1, max_length=255)
    mime_type: str = Field(default="application/octet-stream", max_length=128)
    size_bytes: int = Field(..., ge=1, le=100 * 1024 * 1024, description="聊天单文件上限 100 MiB")
    sha256: str = Field(..., min_length=64, max_length=64)
    conversation_id: uuid.UUID | None = Field(default=None)
    thumbhash: str | None = Field(default=None, max_length=128)
    width: int | None = Field(default=None, ge=1, le=32768)
    height: int | None = Field(default=None, ge=1, le=32768)
    duration_ms: int | None = Field(default=None, ge=0, le=300_000)
    ttl_days: int = Field(default=14, ge=7, le=14, description="滚动保留天数（7–14 天）")

    @field_validator("file_name")
    @classmethod
    def _clean_name(cls, value: str) -> str:
        return _validate_clean_filename(value)

    @field_validator("sha256")
    @classmethod
    def _clean_sha256(cls, value: str) -> str:
        return _validate_sha256_hex(value)


class ChatAttachmentResponse(BaseModel):
    """聊天附件公开元数据响应（零私有桶物理路径暴露）。"""

    id: uuid.UUID
    uploader_id: uuid.UUID
    conversation_id: uuid.UUID | None
    kind: str
    status: str
    file_name: str
    mime_type: str
    size_bytes: int
    sha256: str | None
    thumbhash: str | None
    width: int | None
    height: int | None
    duration_ms: int | None
    ref_count: int
    has_thumb: bool
    content_endpoint: str | None
    thumb_endpoint: str | None
    expires_at: datetime
    created_at: datetime


class ChatAttachmentInitResponse(BaseModel):
    """聊天附件上传会话初始化响应。"""

    attachment: ChatAttachmentResponse
    access_mode: str
    upload_endpoint: str
    thumb_upload_endpoint: str


class ForwardAttachmentResponse(BaseModel):
    """零流量转发聊天附件响应。"""

    attachment_id: uuid.UUID
    ref_count: int


class SaveAttachmentToDriveRequest(BaseModel):
    """经同地域免费内网 CopyObject 将聊天附件一键转存至个人 5 GB 云盘请求。"""

    parent_id: uuid.UUID | None = Field(default=None)
    name: str | None = Field(default=None, max_length=255)

    @field_validator("name")
    @classmethod
    def _clean_optional_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_clean_filename(value)


class StorageCleanupReportResponse(BaseModel):
    """双层定时清理与水位巡检执行报告。"""

    host_cache_deleted_files: int = 0
    host_cache_freed_bytes: int = 0
    orphan_drive_aborted: int = 0
    orphan_drive_released_bytes: int = 0
    orphan_attachments_aborted: int = 0
    expired_chat_media_purged: int = 0
    expired_trash_purged: int = 0
    reconciled_users: int = 0
    bucket_used_bytes: int = 0
    bucket_capacity_bytes: int = 0
    bucket_usage_ratio: float = 0.0
    watermark_level: WatermarkLevel = "normal"
    emergency_cleanup_triggered: bool = False
