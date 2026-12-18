"""
模块职责: 群组 5 GB 远程沙箱业务服务（预检、群主开启、状态查询、休眠与 `/terminal` 执行留痕）。
关键依赖: AsyncSession、StorageGateway、SandboxRunner、chat 模型与 auth.dependencies。
安全不变量:
  1. 仅活跃群成员可访问；开启与停止需群主/管理员权限，执行命令需 sandbox_perms = exec；
  2. E2EE 群与沙箱严格互斥；容量预检拒绝时以 SANDBOX_CAPACITY_REJECTED 返回结构化反馈；
  3. 所有 `/terminal` 执行写入 sandbox_exec_logs，交互式命令引导至本地 PTY 终端。
运维关联: 后续由 15 分钟空闲巡检调用 stop 并回传对象存储快照（Stage 8 迭代）。
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import posixpath
import shutil
import uuid
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from yusuo_server.core.config import Settings
from yusuo_server.core.errors import AppError, ErrorCode
from yusuo_server.core.ids import new_uuid7
from yusuo_server.modules.auth.dependencies import AuthContext
from yusuo_server.modules.auth.service import AuthService
from yusuo_server.modules.chat.models import (
    Conversation,
    ConversationMember,
    ConversationType,
    MemberRole,
)
from yusuo_server.modules.sandbox.models import (
    SANDBOX_BASE_IMAGE,
    SANDBOX_QUOTA_BYTES,
    GroupSandbox,
    SandboxExecLog,
    SandboxStatus,
)
from yusuo_server.modules.sandbox.preflight import (
    MAX_ACTIVE_SANDBOXES,
    PreflightInputs,
    PreflightResult,
    evaluate_sandbox_preflight,
)
from yusuo_server.modules.sandbox.runner import (
    SANDBOX_DEFAULT_EXEC_TIMEOUT_SECONDS,
    SANDBOX_WORKSPACE_ROOT,
    SandboxRunner,
    SandboxRunnerError,
    is_interactive_command,
    sanitize_workspace_path,
)
from yusuo_server.modules.sandbox.schemas import (
    SandboxAdminListResponse,
    SandboxExecResponse,
    SandboxFileEntryResponse,
    SandboxFileListResponse,
    SandboxFileUploadResponse,
    SandboxPreflightMetrics,
    SandboxPreflightResponse,
    SandboxStatusResponse,
)
from yusuo_server.modules.storage.cos_client import StorageGateway

#: TODO(P2): 宿主可用内存探测在轻量 Linux 上接入 /proc/meminfo；无探测能力时按 4 GiB 保守放行。
DEFAULT_AVAILABLE_MEMORY_MB = 4096.0
#: 单次通过 REST 上传的工作区文件大小上限（8 MiB，超限建议使用分片预签名直传）。
MAX_SANDBOX_FILE_BYTES = 8 * 1024 * 1024
#: 群组沙箱空闲自动休眠阈值（分钟）。
SANDBOX_IDLE_TIMEOUT_MINUTES = 15


def _utc_now() -> datetime:
    """返回带 UTC 时区的当前时间。"""
    return datetime.now(UTC)


def _disk_free_gb_sync() -> float:
    """读取宿主机当前工作盘可用容量（GiB）。"""
    return round(shutil.disk_usage(".").free / 1024**3, 2)


class SandboxService:
    """请求作用域的群组沙箱业务门面。"""

    def __init__(
        self,
        *,
        session: AsyncSession,
        settings: Settings,
        storage_gateway: StorageGateway,
        runner: SandboxRunner,
        auth_service: AuthService | None = None,
    ) -> None:
        self._session = session
        self._settings = settings
        self._storage = storage_gateway
        self._runner = runner
        self._auth_service = auth_service

    async def _load_group_and_member(
        self, group_id: uuid.UUID, user_id: uuid.UUID
    ) -> tuple[Conversation, ConversationMember]:
        """校验目标为未解散群组且调用者为活跃成员。"""
        conv = await self._session.get(Conversation, group_id)
        if conv is None or conv.type != ConversationType.GROUP.value:
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="目标群组不存在", status_code=404
            )
        if conv.dissolved_at is not None:
            raise AppError(code=ErrorCode.CONFLICT, message="该群组已解散", status_code=409)
        member = (
            await self._session.execute(
                select(ConversationMember).where(
                    ConversationMember.conversation_id == group_id,
                    ConversationMember.user_id == user_id,
                    ConversationMember.left_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if member is None:
            raise AppError(
                code=ErrorCode.FORBIDDEN, message="你不是该群组的活跃成员", status_code=403
            )
        return conv, member

    async def _build_preflight(self, conv: Conversation) -> PreflightResult:
        """实时采集三维容量指标并运行纯函数预检评估器。"""
        bucket_capacity = int(self._settings.cos_bucket_capacity_gb) * 1024**3
        snapshot = await self._storage.compute_bucket_usage(bucket_capacity)
        disk_free_gb = await asyncio.to_thread(_disk_free_gb_sync)
        active = int(
            (
                await self._session.execute(
                    select(func.count())
                    .select_from(GroupSandbox)
                    .where(
                        GroupSandbox.status.in_(
                            (SandboxStatus.RUNNING.value, SandboxStatus.STARTING.value)
                        )
                    )
                )
            ).scalar_one()
        )
        record = await self._session.get(GroupSandbox, conv.id)
        inputs = PreflightInputs(
            e2ee_enabled=bool(conv.e2ee_enabled),
            bucket_used_bytes=int(snapshot.total_bytes),
            bucket_capacity_bytes=int(snapshot.capacity_bytes or bucket_capacity),
            host_disk_free_gb=disk_free_gb,
            active_sandboxes=active,
            max_active_sandboxes=MAX_ACTIVE_SANDBOXES,
            available_memory_mb=DEFAULT_AVAILABLE_MEMORY_MB,
            group_quota_bytes=record.quota_bytes if record is not None else SANDBOX_QUOTA_BYTES,
        )
        return evaluate_sandbox_preflight(inputs)

    async def get_preflight(self, group_id: uuid.UUID, auth: AuthContext) -> SandboxPreflightResponse:
        """返回群组沙箱三维容量准入预检结果。"""
        conv, _ = await self._load_group_and_member(group_id, auth.user.id)
        result = await self._build_preflight(conv)
        return SandboxPreflightResponse(
            allowed=result.allowed,
            level=result.level,
            reason_code=result.reason_code,
            message=result.message,
            metrics=SandboxPreflightMetrics(**result.metrics),
        )

    async def _to_status_response(self, record: GroupSandbox | None) -> SandboxStatusResponse:
        """把 ORM 记录（或 None）映射为状态响应，并附带 Runner 可用性。"""
        try:
            runner_available = await self._runner.is_available()
        except SandboxRunnerError:
            runner_available = False
        if record is None:
            return SandboxStatusResponse(
                group_id=uuid.UUID(int=0),
                enabled=False,
                status=SandboxStatus.DISABLED.value,
                image_tag=SANDBOX_BASE_IMAGE,
                quota_bytes=SANDBOX_QUOTA_BYTES,
                used_bytes=0,
                reserved_bytes=0,
                egress_policy="public",
                runner_available=runner_available,
            )
        return SandboxStatusResponse(
            group_id=record.group_id,
            enabled=record.status != SandboxStatus.DISABLED.value,
            status=record.status,
            image_tag=record.image_tag,
            quota_bytes=record.quota_bytes,
            used_bytes=record.used_bytes,
            reserved_bytes=record.reserved_bytes,
            egress_policy=record.egress_policy,
            container_id=record.container_id,
            snapshot_key=record.snapshot_key,
            last_active_at=record.last_active_at,
            created_at=record.created_at,
            updated_at=record.updated_at,
            runner_available=runner_available,
        )

    @staticmethod
    def _record_to_status(record: GroupSandbox, *, runner_available: bool) -> SandboxStatusResponse:
        """纯同步映射（供批量列表避免 N 次 Runner 探测）。"""
        return SandboxStatusResponse(
            group_id=record.group_id,
            enabled=record.status != SandboxStatus.DISABLED.value,
            status=record.status,
            image_tag=record.image_tag,
            quota_bytes=record.quota_bytes,
            used_bytes=record.used_bytes,
            reserved_bytes=record.reserved_bytes,
            egress_policy=record.egress_policy,
            container_id=record.container_id,
            snapshot_key=record.snapshot_key,
            last_active_at=record.last_active_at,
            created_at=record.created_at,
            updated_at=record.updated_at,
            runner_available=runner_available,
        )

    async def get_status(self, group_id: uuid.UUID, auth: AuthContext) -> SandboxStatusResponse:
        """查询群组沙箱状态；未开启时返回 disabled 默认视图。"""
        _, _ = await self._load_group_and_member(group_id, auth.user.id)
        record = await self._session.get(GroupSandbox, group_id)
        response = await self._to_status_response(record)
        if record is None:
            response.group_id = group_id
        return response

    async def enable(self, group_id: uuid.UUID, auth: AuthContext) -> SandboxStatusResponse:
        """群主自助开启该群 5 GB 沙箱（幂等；开启后进入 sleeping 待唤醒状态）。"""
        conv, member = await self._load_group_and_member(group_id, auth.user.id)
        if member.role != MemberRole.OWNER.value:
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="仅群主可为群组开启 5 GB 远程沙箱",
                status_code=403,
            )
        # SECURITY: E2EE 群与云端沙箱严格互斥，先于任何数据库写入直接拒绝。
        if conv.e2ee_enabled:
            raise AppError(
                code=ErrorCode.SANDBOX_E2EE_CONFLICT,
                message="该群已开启端到端加密（E2EE），无法同时开启群组远程沙箱",
                status_code=409,
            )
        preflight = await self._build_preflight(conv)
        if not preflight.allowed:
            raise AppError(
                code=ErrorCode.SANDBOX_CAPACITY_REJECTED,
                message=preflight.message,
                status_code=409,
                details={"reason_code": preflight.reason_code, **preflight.metrics},
            )
        record = await self._session.get(GroupSandbox, group_id)
        now = _utc_now()
        if record is None:
            record = GroupSandbox(
                group_id=group_id,
                status=SandboxStatus.SLEEPING.value,
                image_tag=SANDBOX_BASE_IMAGE,
                quota_bytes=SANDBOX_QUOTA_BYTES,
                used_bytes=0,
                reserved_bytes=0,
                egress_policy="public",
                created_at=now,
                updated_at=now,
            )
            self._session.add(record)
            await self._session.commit()
        elif record.status == SandboxStatus.DISABLED.value:
            record.status = SandboxStatus.SLEEPING.value
            record.updated_at = now
            await self._session.commit()
        return await self._to_status_response(record)

    async def stop(self, group_id: uuid.UUID, auth: AuthContext) -> SandboxStatusResponse:
        """群主/管理员手动休眠沙箱：停止本地容器并保留 5 GB 数据卷。"""
        _, member = await self._load_group_and_member(group_id, auth.user.id)
        if member.role not in (MemberRole.OWNER.value, MemberRole.ADMIN.value):
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="仅群主或管理员可停止群组沙箱",
                status_code=403,
            )
        record = await self._session.get(GroupSandbox, group_id)
        if record is None:
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="该群尚未开启远程沙箱", status_code=404
            )
        if record.container_id:
            # OPS: 容器可能已被宿主机回收，仍允许将状态收敛为 sleeping 以便下次冷启。
            with suppress(SandboxRunnerError):
                await self._runner.stop(record.container_id)
        record.container_id = None
        record.status = SandboxStatus.SLEEPING.value
        record.updated_at = _utc_now()
        await self._session.commit()
        return await self._to_status_response(record)

    async def exec_command(
        self, group_id: uuid.UUID, auth: AuthContext, command: str
    ) -> SandboxExecResponse:
        """以非交互方式在沙箱工作区执行 `/terminal` 命令并记录审计日志。"""
        _, member = await self._load_group_and_member(group_id, auth.user.id)
        is_manager = member.role in (MemberRole.OWNER.value, MemberRole.ADMIN.value)
        if not is_manager and member.sandbox_perms != "exec":
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="需要该群的沙箱 exec 权限才能执行 /terminal 命令",
                status_code=403,
            )
        record = await self._session.get(GroupSandbox, group_id)
        if record is None or record.status == SandboxStatus.DISABLED.value:
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="该群尚未开启远程沙箱", status_code=404
            )
        if record.status == SandboxStatus.SUSPENDED.value:
            raise AppError(
                code=ErrorCode.FORBIDDEN, message="该群沙箱已被管理员暂停，请联系超级管理员。", status_code=403
            )
        if is_interactive_command(command):
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="检测到交互式命令（vim/htop/tmux 等），请使用本地终端 `yusuo sandbox shell <group_id>`。",
                status_code=400,
            )
        now = _utc_now()
        if record.status != SandboxStatus.RUNNING.value or not record.container_id:
            try:
                container_id = await self._runner.run(
                    group_id=str(group_id), image_tag=record.image_tag
                )
            except SandboxRunnerError as exc:
                raise AppError(
                    code=ErrorCode.SERVICE_UNAVAILABLE,
                    message=f"沙箱容器启动失败：{exc}",
                    status_code=503,
                ) from exc
            record.container_id = container_id
            record.status = SandboxStatus.RUNNING.value
            record.last_active_at = now
            record.updated_at = now
            await self._session.commit()
        try:
            result = await self._runner.exec(
                record.container_id,
                command,
                timeout_seconds=SANDBOX_DEFAULT_EXEC_TIMEOUT_SECONDS,
            )
        except SandboxRunnerError as exc:
            raise AppError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message="沙箱命令执行失败，请稍后重试。",
                status_code=503,
            ) from exc
        log_id = new_uuid7()
        log = SandboxExecLog(
            id=log_id,
            group_id=group_id,
            actor_user_id=auth.user.id,
            command=command,
            exit_code=result.exit_code,
            duration_ms=result.duration_ms,
            created_at=now,
        )
        self._session.add(log)
        record.last_active_at = now
        record.updated_at = now
        await self._session.commit()
        return SandboxExecResponse(
            log_id=log_id,
            group_id=group_id,
            command=command,
            exit_code=result.exit_code,
            duration_ms=result.duration_ms,
            stdout=result.stdout,
            stderr=result.stderr,
            truncated=result.truncated,
        )

    @staticmethod
    def _default_public_status_note() -> dict[str, Any]:
        """保留运维扩展字段占位（当前无附加说明）。"""
        return {}

    async def _load_enabled_sandbox(
        self, group_id: uuid.UUID, user_id: uuid.UUID
    ) -> tuple[ConversationMember, GroupSandbox]:
        """校验调用者为活跃群成员且该群沙箱已开启（非 disabled）。"""
        _, member = await self._load_group_and_member(group_id, user_id)
        record = await self._session.get(GroupSandbox, group_id)
        if record is None or record.status == SandboxStatus.DISABLED.value:
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="该群尚未开启远程沙箱", status_code=404
            )
        return member, record

    async def _ensure_running(self, record: GroupSandbox) -> str:
        """返回运行中的容器 ID；sleeping 状态先经 Runner 冷启动。"""
        if record.status == SandboxStatus.RUNNING.value and record.container_id:
            return record.container_id
        if record.status == SandboxStatus.SUSPENDED.value:
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="该群沙箱已被管理员暂停，请联系超级管理员。",
                status_code=403,
            )
        now = _utc_now()
        try:
            container_id = await self._runner.run(
                group_id=str(record.group_id), image_tag=record.image_tag
            )
        except SandboxRunnerError as exc:
            raise AppError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message=f"沙箱容器启动失败：{exc}",
                status_code=503,
            ) from exc
        record.container_id = container_id
        record.status = SandboxStatus.RUNNING.value
        record.last_active_at = now
        record.updated_at = now
        await self._session.commit()
        return container_id

    @staticmethod
    def _has_workspace_write_permission(member: ConversationMember) -> bool:
        """群主/管理员或 sandbox_perms 为 write/exec 的成员可写工作区。"""
        return member.role in (MemberRole.OWNER.value, MemberRole.ADMIN.value) or (
            member.sandbox_perms in ("write", "exec")
        )

    async def list_files(
        self, group_id: uuid.UUID, auth: AuthContext, path: str = "/"
    ) -> SandboxFileListResponse:
        """浏览工作区目录（仅活跃群成员，read 即可）。"""
        _, record = await self._load_enabled_sandbox(group_id, auth.user.id)
        try:
            target = sanitize_workspace_path(path)
        except ValueError as exc:
            raise AppError(
                code=ErrorCode.BAD_REQUEST, message=str(exc), status_code=400
            ) from exc
        container_id = await self._ensure_running(record)
        try:
            entries = await self._runner.list_files(container_id, target)
        except SandboxRunnerError as exc:
            raise AppError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message=f"浏览工作区失败：{exc}",
                status_code=503,
            ) from exc
        return SandboxFileListResponse(
            path=target,
            items=[
                SandboxFileEntryResponse(
                    name=entry.name, path=entry.path, is_dir=entry.is_dir, size_bytes=entry.size_bytes
                )
                for entry in entries
            ],
        )

    async def upload_file(
        self, group_id: uuid.UUID, auth: AuthContext, path: str, content_base64: str
    ) -> SandboxFileUploadResponse:
        """上传 BASE64 文件到工作区指定路径（需 write/exec 权限，≤8 MiB）。"""
        member, record = await self._load_enabled_sandbox(group_id, auth.user.id)
        if not self._has_workspace_write_permission(member):
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="需要该群沙箱 write 或 exec 权限才能上传文件",
                status_code=403,
            )
        try:
            target = sanitize_workspace_path(path)
        except ValueError as exc:
            raise AppError(
                code=ErrorCode.BAD_REQUEST, message=str(exc), status_code=400
            ) from exc
        if target == SANDBOX_WORKSPACE_ROOT:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="上传目标必须为工作区内的文件路径",
                status_code=400,
            )
        try:
            data = base64.b64decode(content_base64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise AppError(
                code=ErrorCode.BAD_REQUEST, message="文件内容必须为合法 Base64", status_code=400
            ) from exc
        if len(data) > MAX_SANDBOX_FILE_BYTES:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="单次上传文件不能超过 8 MiB",
                status_code=400,
            )
        container_id = await self._ensure_running(record)
        try:
            await self._runner.put_file(container_id, target, data)
        except SandboxRunnerError as exc:
            raise AppError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message=f"上传工作区文件失败：{exc}",
                status_code=503,
            ) from exc
        record.last_active_at = _utc_now()
        record.updated_at = _utc_now()
        await self._session.commit()
        return SandboxFileUploadResponse(path=target, size_bytes=len(data))

    async def download_file(
        self, group_id: uuid.UUID, auth: AuthContext, path: str
    ) -> tuple[str, bytes]:
        """下载工作区文件原始字节，返回 (文件名, 内容)。"""
        _, record = await self._load_enabled_sandbox(group_id, auth.user.id)
        try:
            target = sanitize_workspace_path(path)
        except ValueError as exc:
            raise AppError(
                code=ErrorCode.BAD_REQUEST, message=str(exc), status_code=400
            ) from exc
        if target == SANDBOX_WORKSPACE_ROOT:
            raise AppError(
                code=ErrorCode.BAD_REQUEST, message="不能下载工作区根目录", status_code=400
            )
        container_id = await self._ensure_running(record)
        try:
            data = await self._runner.read_file(container_id, target)
        except SandboxRunnerError as exc:
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="工作区文件不存在或无法读取",
                status_code=404,
            ) from exc
        return posixpath.basename(target), data

    async def delete_file(self, group_id: uuid.UUID, auth: AuthContext, path: str) -> None:
        """删除工作区文件或目录（需 write/exec 权限；根目录受保护）。"""
        member, record = await self._load_enabled_sandbox(group_id, auth.user.id)
        if not self._has_workspace_write_permission(member):
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="需要该群沙箱 write 或 exec 权限才能删除文件",
                status_code=403,
            )
        try:
            target = sanitize_workspace_path(path)
        except ValueError as exc:
            raise AppError(
                code=ErrorCode.BAD_REQUEST, message=str(exc), status_code=400
            ) from exc
        if target == SANDBOX_WORKSPACE_ROOT:
            raise AppError(
                code=ErrorCode.BAD_REQUEST, message="受保护的工作区根目录不可删除", status_code=400
            )
        container_id = await self._ensure_running(record)
        try:
            await self._runner.delete_file(container_id, target)
        except SandboxRunnerError as exc:
            raise AppError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message=f"删除工作区文件失败：{exc}",
                status_code=503,
            ) from exc
        record.last_active_at = _utc_now()
        record.updated_at = _utc_now()
        await self._session.commit()

    # -------------------- 超级管理员沙箱治理 --------------------

    async def authorize_pty(self, group_id: uuid.UUID, user_id: uuid.UUID, mode: str) -> None:
        """校验 PTY 模式权限：shell/pair 需要 exec 权限，watch 仅需群成员且沙箱已开启。"""
        _, member = await self._load_group_and_member(group_id, user_id)
        if mode in ("shell", "pair"):
            is_manager = member.role in (MemberRole.OWNER.value, MemberRole.ADMIN.value)
            if not is_manager and member.sandbox_perms != "exec":
                raise AppError(
                    code=ErrorCode.FORBIDDEN,
                    message="需要该群的沙箱 exec 权限才能使用交互式终端",
                    status_code=403,
                )
        record = await self._session.get(GroupSandbox, group_id)
        if record is None or record.status == SandboxStatus.DISABLED.value:
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="该群尚未开启远程沙箱", status_code=404
            )

    async def reset_workspace(
        self,
        group_id: uuid.UUID,
        auth: AuthContext,
        *,
        action_proof: Any,
        reason: str = "group_owner_reset",
    ) -> SandboxStatusResponse:
        """群主经 ML-DSA-65 二次签名后清空工作区并休眠沙箱。"""
        _, member = await self._load_group_and_member(group_id, auth.user.id)
        if member.role != MemberRole.OWNER.value:
            raise AppError(
                code=ErrorCode.FORBIDDEN, message="仅群主可重置群组沙箱工作区", status_code=403
            )
        if self._auth_service is None:
            raise AppError(
                code=ErrorCode.INTERNAL_ERROR, message="二次签名校验服务不可用", status_code=500
            )
        await self._auth_service.verify_and_audit_high_risk_action(
            actor_user=auth.user,
            actor_device=auth.device,
            action="sandbox_reset",
            target_type="group_sandbox",
            target_id=str(group_id),
            params={"reason": reason},
            action_proof=action_proof,
            tls_group=auth.tls_group,
            client_ip=auth.client_ip,
        )
        record = await self._session.get(GroupSandbox, group_id)
        if record is None:
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="该群尚未开启远程沙箱", status_code=404
            )
        if record.status == SandboxStatus.RUNNING.value or record.container_id:
            container_id = await self._ensure_running(record)
            with suppress(SandboxRunnerError):
                await self._runner.exec(
                    container_id,
                    "find /workspace -mindepth 1 -maxdepth 1 ! -name lost+found "
                    "-exec rm -rf -- {} +",
                    timeout_seconds=30,
                )
        if record.container_id:
            with suppress(SandboxRunnerError):
                await self._runner.stop(record.container_id)
        now = _utc_now()
        record.container_id = None
        record.status = SandboxStatus.SLEEPING.value
        record.snapshot_key = None
        record.used_bytes = 0
        record.reserved_bytes = 0
        record.updated_at = now
        await self._session.commit()
        return self._record_to_status(
            record, runner_available=await self._runner.is_available()
        )

    async def admin_list(self) -> SandboxAdminListResponse:
        """超管列出全部群组沙箱状态。"""
        records = (
            await self._session.execute(
                select(GroupSandbox).order_by(GroupSandbox.updated_at.desc())
            )
        ).scalars().all()
        runner_available = await self._runner.is_available()
        return SandboxAdminListResponse(
            items=[
                self._record_to_status(record, runner_available=runner_available)
                for record in records
            ]
        )

    async def admin_set_egress_policy(
        self, group_id: uuid.UUID, policy: str, reason: str | None = None
    ) -> SandboxStatusResponse:
        """超管一键切换群组出网策略（public / blocked）用于止损。"""
        if policy not in ("public", "blocked"):
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="出网策略只能是 public 或 blocked",
                status_code=400,
            )
        record = await self._session.get(GroupSandbox, group_id)
        if record is None:
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="目标群组尚未开启沙箱", status_code=404
            )
        record.egress_policy = policy
        record.updated_at = _utc_now()
        await self._session.commit()
        _ = reason  # 审计原因后续写入 security_audit_logs；当前仅作为可选上下文接收
        return self._record_to_status(record, runner_available=await self._runner.is_available())

    async def admin_force_stop(self, group_id: uuid.UUID) -> SandboxStatusResponse:
        """超管立即强制停止并暂停该群沙箱（suspended，阻止普通成员再次唤醒）。"""
        record = await self._session.get(GroupSandbox, group_id)
        if record is None:
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="目标群组尚未开启沙箱", status_code=404
            )
        if record.container_id:
            with suppress(SandboxRunnerError):
                await self._runner.stop(record.container_id)
        record.container_id = None
        record.status = SandboxStatus.SUSPENDED.value
        record.updated_at = _utc_now()
        await self._session.commit()
        return self._record_to_status(record, runner_available=await self._runner.is_available())


async def hibernate_idle_sandboxes(
    session_factory: async_sessionmaker[AsyncSession],
    runner: SandboxRunner,
    *,
    idle_minutes: int = SANDBOX_IDLE_TIMEOUT_MINUTES,
) -> int:
    """休眠超过 ``idle_minutes`` 无活动的 running 沙箱，返回休眠数量。

    OPS: 由 APScheduler 周期任务（或 `yusuo serve` 的生命周期钩子）调用；容器停止后释放内存与
    本地运行态，工作区数据卷/快照保留，下次 `/terminal` 或文件访问时自动冷启。
    """
    cutoff = _utc_now() - timedelta(minutes=idle_minutes)
    hibernated = 0
    async with session_factory() as session:
        records = (
            await session.execute(
                select(GroupSandbox).where(GroupSandbox.status == SandboxStatus.RUNNING.value)
            )
        ).scalars().all()
        for record in records:
            last = record.last_active_at
            if last is not None and last.tzinfo is None:
                last = last.replace(tzinfo=UTC)
            if last is not None and last > cutoff:
                continue
            if record.container_id:
                with suppress(SandboxRunnerError):
                    await runner.stop(record.container_id)
            record.container_id = None
            record.status = SandboxStatus.SLEEPING.value
            record.updated_at = _utc_now()
            hibernated += 1
        await session.commit()
    return hibernated
