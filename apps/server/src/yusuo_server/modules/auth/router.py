"""
模块职责: 暴露 Stage 2 认证、设备管理、扫码背书与高危吊销 REST API 路由（/v1/auth/*）。
关键依赖: AuthService, auth.dependencies, auth.schemas。
安全不变量:
  1. 所有高危写接口强制经过二次混合签名校验并写入 security_audit_logs。
  2. 尚未修改初始密码的账号仅允许访问 /password/change 与 /logout。
运维关联: 路由契约与 docs/02-security-and-pqc/02-identity-auth-and-mldsa.md 严格一致。
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status

from yusuo_server.modules.auth.dependencies import (
    AuthContext,
    get_auth_service,
    get_current_auth_allow_password_reset,
    get_request_client_ip,
    get_request_tls_group,
    require_active_auth,
)
from yusuo_server.modules.auth.schemas import (
    AuthTokenResponse,
    ChallengeRequest,
    ChallengeResponse,
    ChangePasswordRequest,
    DeviceChallengeLoginRequest,
    DeviceEndorseRequest,
    DeviceListResponse,
    DeviceSummaryResponse,
    PasswordLoginRequest,
    QrCreateRequest,
    QrCreateResponse,
    RegisterRequest,
    RevokeDeviceRequest,
    UserSummaryResponse,
)
from yusuo_server.modules.auth.service import AuthService

router = APIRouter(prefix="/v1/auth", tags=["auth"])


@router.post("/register", response_model=UserSummaryResponse, status_code=status.HTTP_201_CREATED)
async def register(
    payload: RegisterRequest,
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> UserSummaryResponse:
    """注册普通用户账号并初始化 5 GiB 个人云盘配额。"""
    return await service.register_user(payload)


@router.post("/password/login", response_model=AuthTokenResponse)
async def password_login(
    request: Request,
    payload: PasswordLoginRequest,
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> AuthTokenResponse:
    """使用主账号密码登录并绑定设备公钥，签发 15 分钟抗量子对称会话令牌。"""
    return await service.password_login(
        payload,
        tls_group=get_request_tls_group(request),
        client_ip=get_request_client_ip(request),
    )


@router.post("/password/change", response_model=UserSummaryResponse)
async def change_password(
    payload: ChangePasswordRequest,
    auth: Annotated[AuthContext, Depends(get_current_auth_allow_password_reset)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> UserSummaryResponse:
    """修改主账号密码并解除首次强制改密限制。"""
    return await service.change_password(
        user=auth.user,
        device=auth.device,
        payload=payload,
        tls_group=auth.tls_group,
        client_ip=auth.client_ip,
    )


@router.post("/challenge", response_model=ChallengeResponse)
async def create_challenge(
    payload: ChallengeRequest,
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> ChallengeResponse:
    """为已注册活跃设备申请 32 字节 60 秒一次性挑战 nonce。"""
    return await service.issue_challenge(payload)


@router.post("/device/login", response_model=AuthTokenResponse)
async def device_login(
    request: Request,
    payload: DeviceChallengeLoginRequest,
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> AuthTokenResponse:
    """提交 Ed25519 + ML-DSA-65 设备挑战签名，换取新的 15 分钟抗量子对称令牌。"""
    return await service.device_challenge_login(
        payload,
        tls_group=get_request_tls_group(request),
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    auth: Annotated[AuthContext, Depends(get_current_auth_allow_password_reset)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> Response:
    """立即吊销当前 15 分钟对称会话令牌（登出或切换 TLS 算法时调用）。"""
    await service.logout(
        token_hash=auth.token_hash,
        user_id=auth.user.id,
        device_id=auth.device.device_id,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/qr/create", response_model=QrCreateResponse, status_code=status.HTTP_201_CREATED)
async def create_qr_session(
    payload: QrCreateRequest,
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> QrCreateResponse:
    """桌面端创建扫码登录待背书临时会话（180 秒有效）。"""
    return await service.create_qr_session(payload)


@router.post("/device/endorse", response_model=DeviceSummaryResponse)
async def endorse_device(
    payload: DeviceEndorseRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> DeviceSummaryResponse:
    """已登录移动端扫码为新桌面端公钥提交跨设备 ML-DSA 背书签名。"""
    return await service.endorse_qr_device(
        actor_user=auth.user,
        actor_device=auth.device,
        payload=payload,
        tls_group=auth.tls_group,
        client_ip=auth.client_ip,
    )


@router.get("/devices", response_model=DeviceListResponse)
async def list_devices(
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> DeviceListResponse:
    """查看当前账号全部设备列表、背书来源与吊销状态。"""
    items = await service.list_devices(auth.user.id)
    return DeviceListResponse(items=items)


@router.delete("/devices/{device_id}", response_model=DeviceSummaryResponse)
async def revoke_device(
    device_id: uuid.UUID,
    payload: RevokeDeviceRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[AuthService, Depends(get_auth_service)],
) -> DeviceSummaryResponse:
    """高危操作：经二次混合签名校验后吊销目标设备并立即作废其全部会话。"""
    return await service.revoke_device(
        actor_user=auth.user,
        actor_device=auth.device,
        target_device_id=device_id,
        payload=payload,
        tls_group=auth.tls_group,
        client_ip=auth.client_ip,
    )
