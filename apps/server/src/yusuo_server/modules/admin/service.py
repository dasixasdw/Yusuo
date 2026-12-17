"""
模块职责: 实现超级管理员后台核心治理业务（AI 唯一配置热更新、全站用户治理、设备强制吊销、健康水位与审计查询）。
关键依赖: AdminRepository, UserRepository, AuthService, AiService, core.crypto。
安全不变量:
  1. 全部写操作强制调用 AuthService.verify_and_audit_high_risk_action 校验 Ed25519 + ML-DSA-65 二次签名。
  2. 系统严禁冻结或降权全站最后 1 个启用状态的 super_admin。
  3. AI 配置审计摘要仅记录 api_key_sha256，绝不落盘任何明文 API Key。
运维关联: 冻结用户、吊销设备或重置密码时在同一事务内立刻作废目标用户全部活跃 15min 令牌。
"""

from __future__ import annotations

import asyncio
import hashlib
import shutil
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from yusuo_server.core.crypto import generate_bootstrap_password, hash_password
from yusuo_server.core.db import check_db_ready
from yusuo_server.core.errors import AppError, ErrorCode
from yusuo_server.core.logging import get_logger
from yusuo_server.modules.admin.repo import AdminRepository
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
    AuditLogItemResponse,
)
from yusuo_server.modules.ai.schemas import AiConfigPublicResponse
from yusuo_server.modules.ai.service import AiService
from yusuo_server.modules.auth.dependencies import AuthContext
from yusuo_server.modules.auth.repo import AuthRepository
from yusuo_server.modules.auth.schemas import UserSummaryResponse
from yusuo_server.modules.auth.service import AuthService
from yusuo_server.modules.storage.cleanup_jobs import StorageCleanupManager
from yusuo_server.modules.storage.cos_client import StorageGateway
from yusuo_server.modules.users.models import User, UserRole, UserStatus
from yusuo_server.modules.users.repo import UserRepository

_LOGGER = get_logger(__name__)


def _to_user_summary(user: User) -> UserSummaryResponse:
    """将 User ORM 安全投影为管理端摘要视图。"""
    return UserSummaryResponse(
        id=user.id,
        username=user.username,
        display_name=user.display_name,
        role=user.role,
        status=user.status,
        must_change_password=user.must_change_password,
        drive_quota_bytes=user.drive_quota_bytes,
        drive_used_bytes=user.drive_used_bytes,
    )


def _disk_usage_gb_sync() -> tuple[float, float]:
    """读取宿主机当前工作盘总容量与可用容量（GiB）。"""
    usage = shutil.disk_usage(".")
    gb = 1024**3
    return round(usage.total / gb, 2), round(usage.free / gb, 2)


class AdminService:
    """超级管理员全站治理业务服务。"""

    def __init__(
        self,
        *,
        session: AsyncSession,
        engine: AsyncEngine,
        auth_service: AuthService,
        ai_service: AiService,
        storage_gateway: StorageGateway,
        cleanup_manager: StorageCleanupManager,
    ) -> None:
        """初始化超管治理服务。"""
        self._session = session
        self._engine = engine
        self._admin_repo = AdminRepository(session)
        self._user_repo = UserRepository(session)
        self._auth_repo = AuthRepository(session)
        self._auth_service = auth_service
        self._ai_service = ai_service
        self._storage_gateway = storage_gateway
        self._cleanup_manager = cleanup_manager

    async def get_system_health(self) -> AdminSystemHealthResponse:
        """汇总数据库、私有对象存储四级水位、唯一 AI 网关、全站账号/设备数与宿主机磁盘水位。"""
        db_ok = await check_db_ready(self._engine)
        storage_ok = await self._storage_gateway.is_ready()
        wm = await self._cleanup_manager.refresh_bucket_watermark()
        counts = await self._admin_repo.get_system_counts()
        ai_cfg = await self._ai_service.get_public_config()
        total_gb, free_gb = await asyncio.to_thread(_disk_usage_gb_sync)
        return AdminSystemHealthResponse(
            database_ready=db_ok,
            storage_ready=storage_ok,
            storage_backend=self._storage_gateway.backend_name,
            storage_access_mode=self._storage_gateway.access_mode,
            storage_bucket_used_bytes=wm.total_bytes,
            storage_bucket_capacity_bytes=wm.capacity_bytes,
            storage_bucket_usage_ratio=wm.usage_ratio,
            storage_watermark_level=wm.level,
            storage_prefix_breakdown=wm.prefix_bytes,
            scheduler_running=self._cleanup_manager.is_running,
            ai_enabled=ai_cfg.enabled and ai_cfg.has_api_key,
            ai_default_model=ai_cfg.default_model,
            total_users=counts["total_users"],
            active_users=counts["active_users"],
            active_super_admins=counts["active_super_admins"],
            active_devices=counts["active_devices"],
            audit_log_count=counts["audit_log_count"],
            host_disk_total_gb=total_gb,
            host_disk_free_gb=free_gb,
        )

    async def trigger_cleanup_now(
        self,
        *,
        auth: AuthContext,
        request_body: AdminCleanupNowRequest,
    ) -> AdminCleanupNowResponse:
        """经二次混合签名校验后立刻执行双层存储清理与配额/水位复核（SOP 2）。"""
        await self._auth_service.verify_and_audit_high_risk_action(
            actor_user=auth.user,
            actor_device=auth.device,
            action="admin_system_cleanup_now",
            target_type="system",
            target_id="storage_cleanup",
            params={"reason": request_body.payload.reason},
            action_proof=request_body.action_proof,
            tls_group=auth.tls_group,
            client_ip=auth.client_ip,
        )
        await self._session.commit()
        report = await self._cleanup_manager.run_cleanup_now()
        return AdminCleanupNowResponse(report=report)

    async def update_ai_config(
        self,
        *,
        auth: AuthContext,
        request_body: AdminUpdateAiConfigRequest,
    ) -> AiConfigPublicResponse:
        """经二次混合签名校验后加密落库并热生效唯一云端 OpenAI 配置。"""
        # SECURITY: 规范签名参数与审计摘要绝不包含明文 api_key，仅绑定其 SHA-256 指纹
        signed_params: dict[str, Any] = request_body.payload.model_dump(
            mode="json",
            exclude={"api_key"},
        )
        raw_key = request_body.payload.api_key.strip() if request_body.payload.api_key else None
        signed_params["api_key_sha256"] = (
            hashlib.sha256(raw_key.encode("utf-8")).hexdigest() if raw_key else None
        )

        await self._auth_service.verify_and_audit_high_risk_action(
            actor_user=auth.user,
            actor_device=auth.device,
            action="admin_update_ai_config",
            target_type="system_setting",
            target_id="ai.openai_config",
            params=signed_params,
            action_proof=request_body.action_proof,
            tls_group=auth.tls_group,
            client_ip=auth.client_ip,
        )

        public_resp, key_rotated = await self._ai_service.update_config(
            payload=request_body.payload,
            actor_user_id=auth.user.id,
        )
        await self._session.commit()

        _LOGGER.warning(
            "admin_ai_config_updated",
            provider_preset=public_resp.provider_preset.value,
            default_model=public_resp.default_model,
            enabled=public_resp.enabled,
            key_rotated=key_rotated,
        )
        return public_resp

    async def list_users(
        self,
        *,
        query: str | None,
        role: UserRole | None,
        status: UserStatus | None,
        offset: int,
        limit: int,
    ) -> AdminUserListResponse:
        """分页检索全站用户列表。"""
        rows, total = await self._admin_repo.search_users(
            query=query,
            role=role,
            status=status,
            offset=offset,
            limit=limit,
        )
        return AdminUserListResponse(
            items=[_to_user_summary(u) for u in rows],
            total=total,
            has_more=(offset + len(rows)) < total,
        )

    async def create_user(
        self,
        *,
        auth: AuthContext,
        request_body: AdminCreateUserRequest,
    ) -> AdminCreateUserResponse:
        """超管手动创建账号（自动生成 24 位临时密码并强制首次登录修改密码）。"""
        payload = request_body.payload
        await self._auth_service.verify_and_audit_high_risk_action(
            actor_user=auth.user,
            actor_device=auth.device,
            action="admin_create_user",
            target_type="user",
            target_id=payload.username.strip(),
            params=payload.model_dump(mode="json"),
            action_proof=request_body.action_proof,
            tls_group=auth.tls_group,
            client_ip=auth.client_ip,
        )

        temp_password = generate_bootstrap_password()
        password_hash = await hash_password(temp_password)
        try:
            user = await self._user_repo.create(
                username=payload.username.strip(),
                password_hash=password_hash,
                display_name=payload.display_name.strip(),
                role=payload.role,
                must_change_password=True,
                email=payload.email.strip() if payload.email else None,
                phone=payload.phone.strip() if payload.phone else None,
            )
            user.drive_quota_bytes = payload.drive_quota_bytes
            await self._session.commit()
        except IntegrityError as exc:
            await self._session.rollback()
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="用户名、邮箱或手机号已存在。",
                status_code=409,
            ) from exc

        _LOGGER.info("admin_user_created", target_user_id=str(user.id), role=user.role)
        return AdminCreateUserResponse(
            user=_to_user_summary(user),
            temporary_password=temp_password,
        )

    async def update_user(
        self,
        *,
        auth: AuthContext,
        target_user_id: uuid.UUID,
        request_body: AdminUpdateUserRequest,
    ) -> UserSummaryResponse:
        """超管冻结/解封账号、修改角色或调整个人 5 GB 云盘配额。"""
        target = await self._user_repo.get_by_id(target_user_id)
        if target is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="目标用户不存在。", status_code=404)

        payload = request_body.payload
        # INVARIANT: 禁止冻结或降权全站最后 1 个启用状态的超级管理员，避免系统失控锁死
        removing_super_admin = (
            target.role == UserRole.SUPER_ADMIN.value
            and target.status == UserStatus.ACTIVE.value
            and (
                (payload.status is not None and payload.status != UserStatus.ACTIVE)
                or (payload.role is not None and payload.role != UserRole.SUPER_ADMIN)
            )
        )
        if removing_super_admin and await self._user_repo.count_active_super_admins() <= 1:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="系统必须至少保留 1 个启用状态的超级管理员，禁止自我降权或冻结。",
                status_code=409,
            )

        await self._auth_service.verify_and_audit_high_risk_action(
            actor_user=auth.user,
            actor_device=auth.device,
            action="admin_update_user",
            target_type="user",
            target_id=str(target_user_id),
            params=payload.model_dump(mode="json", exclude_none=True),
            action_proof=request_body.action_proof,
            tls_group=auth.tls_group,
            client_ip=auth.client_ip,
        )

        now = datetime.now(UTC)
        if payload.status is not None:
            target.status = payload.status.value
            if payload.status == UserStatus.DISABLED:
                # SECURITY: 冻结账号同时立刻踢下线全部活跃会话
                await self._auth_repo.revoke_all_user_sessions(target.id, revoked_at=now)
        if payload.role is not None:
            target.role = payload.role.value
        if payload.drive_quota_bytes is not None:
            target.drive_quota_bytes = payload.drive_quota_bytes
        target.updated_at = now

        await self._session.commit()
        _LOGGER.warning(
            "admin_user_updated",
            target_user_id=str(target.id),
            status=target.status,
            role=target.role,
            drive_quota_bytes=target.drive_quota_bytes,
        )
        return _to_user_summary(target)

    async def revoke_user_devices(
        self,
        *,
        auth: AuthContext,
        target_user_id: uuid.UUID,
        request_body: AdminRevokeUserDevicesRequest,
    ) -> AdminRevokeUserDevicesResponse:
        """强制吊销目标用户全部设备公钥并立即踢下线所有会话。"""
        target = await self._user_repo.get_by_id(target_user_id)
        if target is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="目标用户不存在。", status_code=404)

        await self._auth_service.verify_and_audit_high_risk_action(
            actor_user=auth.user,
            actor_device=auth.device,
            action="admin_revoke_user_devices",
            target_type="user",
            target_id=str(target_user_id),
            params=request_body.payload.model_dump(mode="json"),
            action_proof=request_body.action_proof,
            tls_group=auth.tls_group,
            client_ip=auth.client_ip,
        )

        now = datetime.now(UTC)
        revoked_devices = await self._admin_repo.revoke_all_user_devices(
            user_id=target.id,
            revoked_at=now,
        )
        revoked_sessions = await self._auth_repo.revoke_all_user_sessions(
            target.id,
            revoked_at=now,
        )
        await self._session.commit()
        _LOGGER.warning(
            "admin_user_devices_revoked",
            target_user_id=str(target.id),
            revoked_devices=revoked_devices,
            revoked_sessions=revoked_sessions,
        )
        return AdminRevokeUserDevicesResponse(
            user_id=target.id,
            revoked_devices=revoked_devices,
            revoked_sessions=revoked_sessions,
        )

    async def reset_user_password(
        self,
        *,
        auth: AuthContext,
        target_user_id: uuid.UUID,
        request_body: AdminResetPasswordRequest,
    ) -> AdminResetPasswordResponse:
        """为目标用户生成 24 位临时重置密码、强制下次改密并吊销现有活跃会话。"""
        target = await self._user_repo.get_by_id(target_user_id)
        if target is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="目标用户不存在。", status_code=404)

        await self._auth_service.verify_and_audit_high_risk_action(
            actor_user=auth.user,
            actor_device=auth.device,
            action="admin_reset_user_password",
            target_type="user",
            target_id=str(target_user_id),
            params=request_body.payload.model_dump(mode="json"),
            action_proof=request_body.action_proof,
            tls_group=auth.tls_group,
            client_ip=auth.client_ip,
        )

        temp_password = generate_bootstrap_password()
        now = datetime.now(UTC)
        target.password_hash = await hash_password(temp_password)
        target.must_change_password = True
        target.updated_at = now
        revoked_sessions = await self._auth_repo.revoke_all_user_sessions(
            target.id,
            revoked_at=now,
        )
        await self._session.commit()
        _LOGGER.warning(
            "admin_user_password_reset",
            target_user_id=str(target.id),
            revoked_sessions=revoked_sessions,
        )
        return AdminResetPasswordResponse(
            user_id=target.id,
            temporary_password=temp_password,
            revoked_sessions=revoked_sessions,
        )

    async def list_audit_logs(
        self,
        *,
        action: str | None,
        actor_user_id: uuid.UUID | None,
        limit: int,
    ) -> AdminAuditLogListResponse:
        """查询全站安全审计日志。"""
        rows, has_more = await self._admin_repo.list_audit_logs(
            action=action,
            actor_user_id=actor_user_id,
            limit=limit,
        )
        return AdminAuditLogListResponse(
            items=[
                AuditLogItemResponse(
                    id=row.id,
                    actor_user_id=row.actor_user_id,
                    actor_device_id=row.actor_device_id,
                    action=row.action,
                    target_type=row.target_type,
                    target_id=row.target_id,
                    target_digest=row.target_digest,
                    has_hybrid_signature=row.signature is not None,
                    client_ip=row.client_ip,
                    tls_group=row.tls_group,
                    created_at=row.created_at,
                )
                for row in rows
            ],
            has_more=has_more,
        )
