"""
模块职责: 提供 FastAPI 认证与权限依赖注入（解析 Bearer 对称令牌、强校验首次改密与超管角色）。
关键依赖: AuthRepository, UserRepository, structlog contextvars。
安全不变量:
  1. 校验通过后立即把 user_id / device_id 绑定到 structlog 上下文供全链路审计。
  2. 处于 must_change_password=True 的账号除改密与登出外一律拦截返回 403 AUTH_PASSWORD_CHANGE_REQUIRED。
  3. 仅依赖 SHA-256(token) 查库校验未过期、未吊销且所属设备与账号均处于活跃状态。
运维关联: 供所有 /v1/* 业务路由与 /v1/admin/* 超级管理员路由统一复用。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated

import structlog
from fastapi import Depends, Header, Request
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.db import get_db_session
from yusuo_server.core.errors import AppError, ErrorCode
from yusuo_server.modules.auth.models import DeviceSession, UserDevice
from yusuo_server.modules.auth.repo import AuthRepository
from yusuo_server.modules.auth.service import AuthService, hash_access_token
from yusuo_server.modules.auth.verifier import HybridSignatureVerifier
from yusuo_server.modules.users.models import User, UserRole, UserStatus
from yusuo_server.modules.users.repo import UserRepository


@dataclass(frozen=True, slots=True)
class AuthContext:
    """单次已鉴权请求的安全主体上下文。"""

    user: User
    device: UserDevice
    session: DeviceSession
    token_hash: bytes
    tls_group: str
    client_ip: str | None


def _as_utc(dt: datetime) -> datetime:
    """兼容 aware 与 naive UTC 时间比较。"""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def get_signature_verifier(request: Request) -> HybridSignatureVerifier:
    """从应用状态获取当前混合签名校验器实例。"""
    verifier: HybridSignatureVerifier = request.app.state.signature_verifier
    return verifier


def get_auth_service(
    session: Annotated[AsyncSession, Depends(get_db_session)],
    verifier: Annotated[HybridSignatureVerifier, Depends(get_signature_verifier)],
) -> AuthService:
    """构造请求作用域的 AuthService 实例。"""
    return AuthService(session=session, verifier=verifier)


def get_request_tls_group(request: Request) -> str:
    """读取中间件已解析的可信网关 TLS 协商组标识。"""
    value = getattr(request.state, "tls_group", "unknown")
    return str(value) if value else "unknown"


def get_request_client_ip(request: Request) -> str | None:
    """提取客户端来源 IP（用于审计记录）。"""
    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()[:45]
    return request.client.host[:45] if request.client else None


async def get_current_auth_allow_password_reset(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db_session)],
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> AuthContext:
    """校验 Bearer 15 分钟对称令牌（允许 must_change_password=True 访问改密与登出）。"""
    if not authorization or not authorization.startswith("Bearer "):
        raise AppError(
            code=ErrorCode.UNAUTHORIZED,
            message="缺少有效的认证令牌。",
            status_code=401,
        )
    raw_token = authorization[len("Bearer ") :].strip()
    if not raw_token:
        raise AppError(
            code=ErrorCode.UNAUTHORIZED,
            message="认证令牌为空。",
            status_code=401,
        )

    token_hash = hash_access_token(raw_token)
    auth_repo = AuthRepository(session)
    user_repo = UserRepository(session)

    session_row = await auth_repo.get_session_by_token_hash(token_hash)
    now = datetime.now(UTC)
    if (
        session_row is None
        or session_row.revoked_at is not None
        or _as_utc(session_row.expires_at) <= now
    ):
        raise AppError(
            code=ErrorCode.UNAUTHORIZED,
            message="会话令牌已过期或已被吊销，请重新认证。",
            status_code=401,
        )

    device = await auth_repo.get_device_by_id(session_row.device_id)
    if device is None or device.revoked_at is not None:
        raise AppError(
            code=ErrorCode.DEVICE_REVOKED,
            message="当前设备已被吊销，请重新登录授权。",
            status_code=401,
        )

    user = await user_repo.get_by_id(session_row.user_id)
    if user is None or user.status != UserStatus.ACTIVE.value:
        raise AppError(
            code=ErrorCode.FORBIDDEN,
            message="账号不存在或已被冻结。",
            status_code=403,
        )

    structlog.contextvars.bind_contextvars(
        user_id=str(user.id),
        device_id=str(device.device_id),
    )
    return AuthContext(
        user=user,
        device=device,
        session=session_row,
        token_hash=token_hash,
        tls_group=get_request_tls_group(request),
        client_ip=get_request_client_ip(request),
    )


async def require_active_auth(
    auth: Annotated[AuthContext, Depends(get_current_auth_allow_password_reset)],
) -> AuthContext:
    """通用业务鉴权依赖：拦截尚未完成首次强制改密的账号。"""
    if auth.user.must_change_password:
        raise AppError(
            code=ErrorCode.PASSWORD_CHANGE_REQUIRED,
            message="首次登录必须先调用 /v1/auth/password/change 修改初始密码。",
            status_code=403,
        )
    return auth


async def require_super_admin(
    auth: Annotated[AuthContext, Depends(require_active_auth)],
) -> AuthContext:
    """超级管理员专属鉴权依赖（供 /v1/admin/* 全部接口使用）。"""
    if auth.user.role != UserRole.SUPER_ADMIN.value:
        raise AppError(
            code=ErrorCode.FORBIDDEN,
            message="该操作仅限超级管理员执行。",
            status_code=403,
        )
    return auth
