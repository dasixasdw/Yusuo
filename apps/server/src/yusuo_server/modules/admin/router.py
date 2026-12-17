"""
模块职责: 暴露超级管理员控制台 REST API 路由（/v1/admin/*）。
关键依赖: AdminService, AiService, auth.dependencies.require_super_admin。
安全不变量: 路由级统一绑定 require_super_admin，非超管或未改初始密码一律 403 拒绝。
运维关联: 对应 docs/05-sandbox-ai-and-admin/02-ai-gateway-and-super-admin.md 完整接口清单。
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.db import get_db_session
from yusuo_server.modules.admin.schemas import (
    AdminAuditLogListResponse,
    AdminCleanupNowRequest,
    AdminCleanupNowResponse,
    AdminCreateUserRequest,
    AdminCreateUserResponse,
    AdminResetPasswordRequest,
    AdminResetPasswordResponse,
    AdminRevokeUserDevicesRequest,
    AdminRevokeUserDevicesResponse,
    AdminSystemHealthResponse,
    AdminUpdateAiConfigRequest,
    AdminUpdateUserRequest,
    AdminUserListResponse,
)
from yusuo_server.modules.admin.service import AdminService
from yusuo_server.modules.ai.router import get_ai_service
from yusuo_server.modules.ai.schemas import (
    AiConfigPublicResponse,
    AiConfigTestRequest,
    AiConfigTestResponse,
)
from yusuo_server.modules.ai.service import AiService
from yusuo_server.modules.auth.dependencies import (
    AuthContext,
    get_auth_service,
    require_super_admin,
)
from yusuo_server.modules.auth.schemas import UserSummaryResponse
from yusuo_server.modules.auth.service import AuthService
from yusuo_server.modules.users.models import UserRole, UserStatus

router = APIRouter(prefix="/v1/admin", tags=["admin"])


def get_admin_service(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db_session)],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
    ai_service: Annotated[AiService, Depends(get_ai_service)],
) -> AdminService:
    """构造请求作用域的 AdminService 实例。"""
    return AdminService(
        session=session,
        engine=request.app.state.engine,
        auth_service=auth_service,
        ai_service=ai_service,
        storage_gateway=request.app.state.storage_gateway,
        cleanup_manager=request.app.state.cleanup_manager,
    )


@router.get("/system/health", response_model=AdminSystemHealthResponse)
async def get_system_health(
    _admin: Annotated[AuthContext, Depends(require_super_admin)],
    service: Annotated[AdminService, Depends(get_admin_service)],
) -> AdminSystemHealthResponse:
    """查看数据库、私有对象存储四级水位、唯一 AI 网关、用户设备总量与宿主机磁盘水位概览。"""
    return await service.get_system_health()


@router.post("/system/cleanup-now", response_model=AdminCleanupNowResponse)
async def trigger_system_cleanup_now(
    request_body: AdminCleanupNowRequest,
    admin: Annotated[AuthContext, Depends(require_super_admin)],
    service: Annotated[AdminService, Depends(get_admin_service)],
) -> AdminCleanupNowResponse:
    """超管应急运维 SOP 2：一键立即清理缓存、超时孤儿分片、过期聊天媒体与到期回收站（强校验二次签名）。"""
    return await service.trigger_cleanup_now(auth=admin, request_body=request_body)


@router.get("/ai-config", response_model=AiConfigPublicResponse)
async def get_ai_config(
    _admin: Annotated[AuthContext, Depends(require_super_admin)],
    ai_service: Annotated[AiService, Depends(get_ai_service)],
) -> AiConfigPublicResponse:
    """读取唯一云端 OpenAI 兼容配置（API Key 仅返回脱敏掩码）。"""
    return await ai_service.get_public_config()


@router.put("/ai-config", response_model=AiConfigPublicResponse)
async def update_ai_config(
    request_body: AdminUpdateAiConfigRequest,
    admin: Annotated[AuthContext, Depends(require_super_admin)],
    service: Annotated[AdminService, Depends(get_admin_service)],
) -> AiConfigPublicResponse:
    """热更新唯一云端 OpenAI 提供商、base_url、加密 API Key 与日配额（强校验二次签名）。"""
    return await service.update_ai_config(auth=admin, request_body=request_body)


@router.post("/ai-config/test", response_model=AiConfigTestResponse)
async def test_ai_config(
    payload: AiConfigTestRequest,
    _admin: Annotated[AuthContext, Depends(require_super_admin)],
    ai_service: Annotated[AiService, Depends(get_ai_service)],
) -> AiConfigTestResponse:
    """一键测试当前或候选 OpenAI 兼容接口连通性与延迟。"""
    return await ai_service.test_connectivity(payload)


@router.get("/users", response_model=AdminUserListResponse)
async def list_users(
    _admin: Annotated[AuthContext, Depends(require_super_admin)],
    service: Annotated[AdminService, Depends(get_admin_service)],
    q: Annotated[str | None, Query(max_length=64)] = None,
    role: UserRole | None = None,
    user_status: Annotated[UserStatus | None, Query(alias="status")] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> AdminUserListResponse:
    """按关键字/角色/状态分页检索全站用户。"""
    return await service.list_users(
        query=q,
        role=role,
        status=user_status,
        offset=offset,
        limit=limit,
    )


@router.post(
    "/users",
    response_model=AdminCreateUserResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_user(
    request_body: AdminCreateUserRequest,
    admin: Annotated[AuthContext, Depends(require_super_admin)],
    service: Annotated[AdminService, Depends(get_admin_service)],
) -> AdminCreateUserResponse:
    """超管手动创建新用户账号并返回一次性随机初始密码（强校验二次签名）。"""
    return await service.create_user(auth=admin, request_body=request_body)


@router.patch("/users/{uid}", response_model=UserSummaryResponse)
async def update_user(
    uid: uuid.UUID,
    request_body: AdminUpdateUserRequest,
    admin: Annotated[AuthContext, Depends(require_super_admin)],
    service: Annotated[AdminService, Depends(get_admin_service)],
) -> UserSummaryResponse:
    """超管冻结/解封账号、修改角色或调整个人云盘配额（强校验二次签名）。"""
    return await service.update_user(auth=admin, target_user_id=uid, request_body=request_body)


@router.post("/users/{uid}/revoke-devices", response_model=AdminRevokeUserDevicesResponse)
async def revoke_user_devices(
    uid: uuid.UUID,
    request_body: AdminRevokeUserDevicesRequest,
    admin: Annotated[AuthContext, Depends(require_super_admin)],
    service: Annotated[AdminService, Depends(get_admin_service)],
) -> AdminRevokeUserDevicesResponse:
    """强制踢下线并吊销目标用户全部设备公钥（强校验二次签名）。"""
    return await service.revoke_user_devices(
        auth=admin,
        target_user_id=uid,
        request_body=request_body,
    )


@router.post("/users/{uid}/reset-password", response_model=AdminResetPasswordResponse)
async def reset_user_password(
    uid: uuid.UUID,
    request_body: AdminResetPasswordRequest,
    admin: Annotated[AuthContext, Depends(require_super_admin)],
    service: Annotated[AdminService, Depends(get_admin_service)],
) -> AdminResetPasswordResponse:
    """强制重置目标用户密码、吊销现有会话并要求下次登录修改密码（强校验二次签名）。"""
    return await service.reset_user_password(
        auth=admin,
        target_user_id=uid,
        request_body=request_body,
    )


@router.get("/audit-logs", response_model=AdminAuditLogListResponse)
async def list_audit_logs(
    _admin: Annotated[AuthContext, Depends(require_super_admin)],
    service: Annotated[AdminService, Depends(get_admin_service)],
    action: Annotated[str | None, Query(max_length=64)] = None,
    actor_user_id: uuid.UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> AdminAuditLogListResponse:
    """分页检索全站安全与管理审计日志。"""
    return await service.list_audit_logs(
        action=action,
        actor_user_id=actor_user_id,
        limit=limit,
    )
