"""
模块职责: 定义超级管理员后台（/v1/admin/*）系统健康、AI 配置、用户治理与审计查询 Schema。
关键依赖: Pydantic v2, auth.schemas.ActionProofSchema, ai.schemas。
安全不变量: 所有管理写请求均强制携带 action_proof 二次混合签名；所有响应严禁返回口令哈希或明文 API Key。
运维关联: 契约与 docs/05-sandbox-ai-and-admin/02-ai-gateway-and-super-admin.md 严格一致。
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from yusuo_server.modules.ai.schemas import AiConfigUpdatePayload
from yusuo_server.modules.auth.schemas import ActionProofSchema, UserSummaryResponse
from yusuo_server.modules.storage.schemas import StorageCleanupReportResponse, WatermarkLevel
from yusuo_server.modules.users.models import UserRole, UserStatus


class AdminSystemHealthResponse(BaseModel):
    """超级管理员系统健康与存储水位概览。"""

    database_ready: bool
    storage_ready: bool
    storage_backend: str
    storage_access_mode: str
    storage_bucket_used_bytes: int
    storage_bucket_capacity_bytes: int
    storage_bucket_usage_ratio: float
    storage_watermark_level: WatermarkLevel
    storage_prefix_breakdown: dict[str, int]
    scheduler_running: bool
    ai_enabled: bool
    ai_default_model: str
    total_users: int
    active_users: int
    active_super_admins: int
    active_devices: int
    audit_log_count: int
    host_disk_total_gb: float
    host_disk_free_gb: float


class AdminUpdateAiConfigRequest(BaseModel):
    """超级管理员更新唯一 OpenAI 兼容配置的高危请求（强校验二次签名）。"""

    payload: AiConfigUpdatePayload
    action_proof: ActionProofSchema


class AdminCreateUserPayload(BaseModel):
    """超级管理员手动创建用户的业务参数。"""

    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    display_name: str = Field(..., min_length=1, max_length=64)
    role: UserRole = Field(default=UserRole.USER)
    drive_quota_bytes: int = Field(default=5 * 1024 * 1024 * 1024, ge=0)
    email: str | None = Field(default=None, max_length=255)
    phone: str | None = Field(default=None, max_length=32)


class AdminCreateUserRequest(BaseModel):
    """超级管理员创建用户高危请求体（自动生成临时密码并置 must_change_password=True）。"""

    payload: AdminCreateUserPayload
    action_proof: ActionProofSchema


class AdminCreateUserResponse(BaseModel):
    """创建用户结果（仅本次单次返回随机初始密码供管理员安全转交）。"""

    user: UserSummaryResponse
    temporary_password: str


class AdminUpdateUserPayload(BaseModel):
    """超级管理员更新目标用户状态、角色或个人云盘配额参数。"""

    status: UserStatus | None = None
    role: UserRole | None = None
    drive_quota_bytes: int | None = Field(default=None, ge=0)


class AdminUpdateUserRequest(BaseModel):
    """超级管理员修改目标用户高危请求体。"""

    payload: AdminUpdateUserPayload
    action_proof: ActionProofSchema


class AdminReasonPayload(BaseModel):
    """携带操作原因的通用高危管理参数。"""

    reason: str = Field(default="admin_action", min_length=1, max_length=128)


class AdminCleanupNowRequest(BaseModel):
    """超管一键触发对象存储与宿主机双层清理的高危请求（强校验二次签名）。"""

    payload: AdminReasonPayload
    action_proof: ActionProofSchema


class AdminCleanupNowResponse(BaseModel):
    """一键触发清理执行报告。"""

    report: StorageCleanupReportResponse


class AdminRevokeUserDevicesRequest(BaseModel):
    """超级管理员强制吊销目标用户全部设备与活跃会话请求。"""

    payload: AdminReasonPayload
    action_proof: ActionProofSchema


class AdminRevokeUserDevicesResponse(BaseModel):
    """强制吊销设备汇总结果。"""

    user_id: uuid.UUID
    revoked_devices: int
    revoked_sessions: int


class AdminResetPasswordRequest(BaseModel):
    """超级管理员重置目标用户密码请求。"""

    payload: AdminReasonPayload
    action_proof: ActionProofSchema


class AdminResetPasswordResponse(BaseModel):
    """密码重置结果（已强制吊销旧会话并要求下次登录修改密码）。"""

    user_id: uuid.UUID
    temporary_password: str
    revoked_sessions: int


class AdminUserListResponse(BaseModel):
    """分页用户列表响应。"""

    items: list[UserSummaryResponse]
    total: int
    has_more: bool


class AuditLogItemResponse(BaseModel):
    """安全审计日志单条展示模型。"""

    id: uuid.UUID
    actor_user_id: uuid.UUID
    actor_device_id: uuid.UUID | None
    action: str
    target_type: str
    target_id: str
    target_digest: dict[str, Any]
    has_hybrid_signature: bool
    client_ip: str | None
    tls_group: str | None
    created_at: datetime


class AdminAuditLogListResponse(BaseModel):
    """分页安全审计日志响应。"""

    items: list[AuditLogItemResponse]
    has_more: bool
