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
import hashlib
import hmac
import json
import posixpath
import shutil
import uuid
from collections.abc import AsyncIterator
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from yusuo_server.core.config import Settings
from yusuo_server.core.errors import AppError, ErrorCode
from yusuo_server.core.ids import new_uuid7
from yusuo_server.core.logging import get_logger
from yusuo_server.modules.auth.dependencies import AuthContext
from yusuo_server.modules.auth.service import AuthService
from yusuo_server.modules.chat.models import (
    Conversation,
    ConversationMember,
    ConversationType,
    MemberRole,
    Message,
    MessageType,
)
from yusuo_server.modules.chat.schemas import MessageResponse
from yusuo_server.modules.realtime.ws_manager import RealtimeHub
from yusuo_server.modules.sandbox.models import (
    SANDBOX_BASE_IMAGE,
    SANDBOX_QUOTA_BYTES,
    GroupSandbox,
    SandboxExecLog,
    SandboxStatus,
    SandboxUpload,
    SandboxUploadStatus,
)
from yusuo_server.modules.sandbox.preflight import (
    MAX_ACTIVE_SANDBOXES,
    PreflightInputs,
    PreflightResult,
    evaluate_sandbox_preflight,
)
from yusuo_server.modules.sandbox.runner import (
    SANDBOX_DEFAULT_EXEC_TIMEOUT_SECONDS,
    SANDBOX_NETWORK,
    SANDBOX_WORKSPACE_ROOT,
    SandboxExecResult,
    SandboxRunner,
    SandboxRunnerError,
    is_interactive_command,
    sanitize_workspace_path,
)
from yusuo_server.modules.sandbox.schemas import (
    SandboxAdminListResponse,
    SandboxDownloadUrlResponse,
    SandboxExecResponse,
    SandboxFileCompleteRequest,
    SandboxFileEntryResponse,
    SandboxFileListResponse,
    SandboxFilePresignRequest,
    SandboxFilePresignResponse,
    SandboxFileUploadResponse,
    SandboxPreflightMetrics,
    SandboxPreflightResponse,
    SandboxStatusResponse,
    SandboxUploadPartResponse,
    SandboxUploadPartUrl,
    SandboxUploadStatusResponse,
    SaveAttachmentToSandboxRequest,
    SaveAttachmentToSandboxResponse,
)
from yusuo_server.modules.storage.cos_client import CompletedPart, StorageGateway
from yusuo_server.modules.storage.models import AttachmentStatus, ChatAttachment
from yusuo_server.modules.sync.service import SyncService

if TYPE_CHECKING:
    from yusuo_server.modules.chat.service import ConversationSeqLockRegistry

_LOGGER = get_logger(__name__)

#: 无法读取宿主内存（如非 Linux 开发机）时的保守回退值。
DEFAULT_AVAILABLE_MEMORY_MB = 4096.0
#: 单次通过 REST 上传的工作区文件大小上限（8 MiB，超限建议使用分片预签名直传）。
MAX_SANDBOX_FILE_BYTES = 8 * 1024 * 1024
#: 群组沙箱空闲自动休眠阈值（分钟）。
SANDBOX_IDLE_TIMEOUT_MINUTES = 15
#: 群工作区单次上传/分片大小与短效签名 URL 常量。
SANDBOX_UPLOAD_MAX_BYTES = 2 * 1024 * 1024 * 1024
SANDBOX_UPLOAD_PART_SIZE_BYTES = 8 * 1024 * 1024
SANDBOX_UPLOAD_THRESHOLD_BYTES = 8 * 1024 * 1024
SANDBOX_UPLOAD_URL_TTL_SECONDS = 15 * 60
SANDBOX_UPLOAD_SESSION_TTL_SECONDS = 60 * 60
SANDBOX_DOWNLOAD_URL_TTL_SECONDS = 15 * 60
SANDBOX_SNAPSHOT_CONTENT_TYPE = "application/zstd"
SANDBOX_SNAPSHOT_FILENAME = "snapshot.tar.zst"
SANDBOX_UPLOAD_SHA_VERIFY_LIMIT_BYTES = 64 * 1024 * 1024
SANDBOX_TERMINAL_CARD_STATUSES = ("running", "completed", "failed", "timeout", "rejected")


def sandbox_snapshot_key(group_id: uuid.UUID) -> str:
    """返回群快照在私有 COS 桶中的固定逻辑 Key（不对外暴露）。"""
    return f"sandboxes/{group_id}/{SANDBOX_SNAPSHOT_FILENAME}"


def split_terminal_command(text: str | None) -> str | None:
    """识别 ``/terminal`` / ``/term`` 斜杠指令并返回其后的命令文本。

    Returns:
        非斜杠消息返回 ``None``；裸指令返回空字符串；普通命令返回去除首尾空白的命令。
    """
    if not text:
        return None
    stripped = text.strip()
    for prefix in ("/terminal", "/term"):
        if stripped == prefix:
            return ""
        if (
            stripped.startswith(prefix)
            and len(stripped) > len(prefix)
            and stripped[len(prefix)].isspace()
        ):
            return stripped[len(prefix) :].strip()
    return None


def terminal_card_json(
    *,
    command: str,
    status: str = "running",
    stdout: str = "",
    stderr: str = "",
    exit_code: int | None = None,
    duration_ms: int | None = None,
    truncated: bool = False,
    log_id: uuid.UUID | None = None,
    hint: str | None = None,
) -> str:
    """构造终端消息卡片持久化的稳定 JSON 文本。"""
    payload: dict[str, Any] = {
        "command": command,
        "status": status,
        "stdout": stdout,
        "stderr": stderr,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "truncated": truncated,
        "log_id": str(log_id) if log_id is not None else None,
    }
    if hint:
        payload["hint"] = hint
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def _as_utc(dt: datetime) -> datetime:
    """兼容 SQLite naive UTC 时间，便于过期时间比较。"""
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _utc_now() -> datetime:
    """返回带 UTC 时区的当前时间。"""
    return datetime.now(UTC)


def read_available_memory_mb_sync(meminfo_path: Path = Path("/proc/meminfo")) -> float:
    """读取 Linux ``MemAvailable`` 作为真实可用内存，失败时回退固定值。"""
    try:
        raw = meminfo_path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError):
        return DEFAULT_AVAILABLE_MEMORY_MB
    for line in raw.splitlines():
        if not line.startswith("MemAvailable:"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            try:
                return float(parts[1]) / 1024.0
            except ValueError:
                break
    return DEFAULT_AVAILABLE_MEMORY_MB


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
        realtime_hub: RealtimeHub | None = None,
        seq_locks: ConversationSeqLockRegistry | None = None,
    ) -> None:
        self._session = session
        self._settings = settings
        self._storage = storage_gateway
        self._runner = runner
        self._auth_service = auth_service
        self._hub = realtime_hub
        self._seq_locks = seq_locks

    async def _load_group_and_member(
        self, group_id: uuid.UUID, user_id: uuid.UUID
    ) -> tuple[Conversation, ConversationMember]:
        """校验目标为未解散群组且调用者为活跃成员。"""
        conv = await self._session.get(Conversation, group_id)
        if conv is None or conv.type != ConversationType.GROUP.value:
            raise AppError(code=ErrorCode.NOT_FOUND, message="目标群组不存在", status_code=404)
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
        available_memory_mb = await asyncio.to_thread(read_available_memory_mb_sync)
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
            available_memory_mb=available_memory_mb,
            group_quota_bytes=record.quota_bytes if record is not None else SANDBOX_QUOTA_BYTES,
        )
        return evaluate_sandbox_preflight(inputs)

    async def get_preflight(
        self, group_id: uuid.UUID, auth: AuthContext
    ) -> SandboxPreflightResponse:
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
        # SECURITY: 在 PostgreSQL 上锁定会话行，再以锁定后最新 E2EE 状态执行准入，
        # 避免未来 E2EE 切换接口与 enable 并发造成“已加密群仍创建明文沙箱”的竞态。
        await self._session.rollback()
        conv = (
            await self._session.execute(
                select(Conversation)
                .where(Conversation.id == group_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if conv is None or conv.type != ConversationType.GROUP.value:
            raise AppError(code=ErrorCode.NOT_FOUND, message="目标群组不存在", status_code=404)
        if conv.dissolved_at is not None:
            raise AppError(code=ErrorCode.CONFLICT, message="该群组已解散", status_code=409)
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

    async def _cache_dir(self) -> Path:
        """确保宿主机临时缓存目录存在并返回绝对路径。"""
        cache_dir = await asyncio.to_thread(Path(self._settings.host_cache_dir).resolve)
        await asyncio.to_thread(cache_dir.mkdir, parents=True, exist_ok=True)
        return cache_dir

    async def _remove_temp(self, path: Path | None) -> None:
        """删除宿主机临时文件（不存在时忽略）。"""
        if path is not None:
            with suppress(OSError):
                await asyncio.to_thread(path.unlink, True)

    async def _active_member_ids(self, group_id: uuid.UUID) -> list[uuid.UUID]:
        """查询群当前活跃成员，用于实时事件扇出。"""
        rows = (
            (
                await self._session.execute(
                    select(ConversationMember.user_id).where(
                        ConversationMember.conversation_id == group_id,
                        ConversationMember.left_at.is_(None),
                    )
                )
            )
            .scalars()
            .all()
        )
        return list(rows)

    async def _broadcast_state(
        self,
        group_id: uuid.UUID,
        *,
        sandbox_status: str,
        used_bytes: int | None = None,
        reason: str | None = None,
    ) -> None:
        """向在线群成员推送沙箱状态变化；未配置 Hub 或推送失败时不影响主流程。"""
        if self._hub is None:
            return
        recipients = await self._active_member_ids(group_id)
        with suppress(Exception):
            await self._hub.broadcast_sandbox_state_changed(
                recipient_user_ids=recipients,
                conversation_id=group_id,
                sandbox_status=sandbox_status,
                used_bytes=used_bytes,
                reason=reason,
            )

    async def snapshot_record(self, record: GroupSandbox) -> None:
        """将运行中容器的 /workspace 导出为 tar.zst 并回传私有 COS，更新快照 Key 与用量。"""
        if not record.container_id:
            return
        exporter = getattr(self._runner, "export_snapshot", None)
        if exporter is None:
            return
        key = sandbox_snapshot_key(record.group_id)
        temp_path = (
            await self._cache_dir()
            / f"sandbox_snapshot_{record.group_id.hex}_{uuid.uuid4().hex}.tar.zst"
        )
        try:
            size = int(await exporter(record.container_id, temp_path))
            if size <= 0:
                raise SandboxRunnerError("导出工作区快照失败：归档为空")
            meta = await self._storage.put_object_file(
                key,
                temp_path,
                content_type=SANDBOX_SNAPSHOT_CONTENT_TYPE,
            )
            head = await self._storage.head_object(key)
            if head is None or head.size_bytes != size or meta.size_bytes != size:
                raise AppError(
                    code=ErrorCode.STORAGE_BACKEND_ERROR,
                    message="快照回传私有对象存储后的 HEAD 字节验真失败",
                    status_code=503,
                )
            record.snapshot_key = key
            record.used_bytes = head.size_bytes
            record.updated_at = _utc_now()
        finally:
            await self._remove_temp(temp_path)

    async def _download_snapshot(self, record: GroupSandbox) -> tuple[str | None, Path | None]:
        """将最近一次快照经内网流式下载到宿主机临时文件，返回 (snapshot_key, temp_path)。"""
        key = record.snapshot_key or sandbox_snapshot_key(record.group_id)
        meta = await self._storage.head_object(key)
        if meta is None:
            if record.snapshot_key:
                raise AppError(
                    code=ErrorCode.SERVICE_UNAVAILABLE,
                    message="沙箱快照元数据存在但对象缺失，暂时无法冷启动",
                    status_code=503,
                )
            return None, None
        temp_path = (
            await self._cache_dir()
            / f"sandbox_restore_{record.group_id.hex}_{uuid.uuid4().hex}.tar.zst"
        )
        try:
            fp = await asyncio.to_thread(temp_path.open, "wb")
            written = 0
            try:
                async for chunk in self._storage.open_object_stream(key):
                    written += len(chunk)
                    if written > meta.size_bytes:
                        raise AppError(
                            code=ErrorCode.SIZE_MISMATCH,
                            message="快照下载字节数超过元数据声明，已拒绝恢复",
                            status_code=503,
                        )
                    await asyncio.to_thread(fp.write, chunk)
            finally:
                await asyncio.to_thread(fp.close)
            if written != meta.size_bytes:
                raise AppError(
                    code=ErrorCode.SIZE_MISMATCH,
                    message="快照下载字节数与元数据不符，已拒绝恢复",
                    status_code=503,
                )
            return key, temp_path
        except Exception:
            await self._remove_temp(temp_path)
            raise

    async def _stop_owned_record(self, record: GroupSandbox) -> None:
        """先快照回传 COS，再停止并卸载本地容器（快照失败时保留容器防止丢数据）。"""
        if record.container_id:
            try:
                await self.snapshot_record(record)
                await self._runner.stop(record.container_id)
            except SandboxRunnerError as exc:
                raise AppError(
                    code=ErrorCode.SERVICE_UNAVAILABLE,
                    message=f"保存沙箱快照并休眠失败：{exc}",
                    status_code=503,
                ) from exc
        record.container_id = None
        record.status = SandboxStatus.SLEEPING.value
        record.updated_at = _utc_now()

    async def stop(self, group_id: uuid.UUID, auth: AuthContext) -> SandboxStatusResponse:
        """群主/管理员手动休眠沙箱：先快照回传私有 COS，再停止本地容器。"""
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
        await self._stop_owned_record(record)
        await self._session.commit()
        await self._broadcast_state(
            group_id,
            sandbox_status=record.status,
            used_bytes=record.used_bytes,
            reason="manual_stop",
        )
        return await self._to_status_response(record)

    async def _validate_terminal_exec(
        self, group_id: uuid.UUID, user_id: uuid.UUID, command: str
    ) -> GroupSandbox:
        """校验 /terminal 执行权限、运行状态及交互式命令红线。"""
        _, member = await self._load_group_and_member(group_id, user_id)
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
                code=ErrorCode.FORBIDDEN,
                message="该群沙箱已被管理员暂停，请联系超级管理员。",
                status_code=403,
            )
        if is_interactive_command(command):
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="检测到交互式命令（vim/htop/tmux 等），请使用本地终端 `yusuo sandbox shell <group_id>`。",
                status_code=400,
            )
        return record

    def _message_to_response(self, msg: Message) -> MessageResponse:
        """将终态 terminal_exec 消息投影为与 ChatService 一致的响应契约。"""
        created_at = _as_utc(msg.created_at)
        recalled = msg.recalled_at is not None
        return MessageResponse(
            id=msg.id,
            conversation_id=msg.conversation_id,
            seq=msg.seq,
            client_msg_id=msg.client_msg_id,
            sender_id=msg.sender_id,
            msg_type=msg.msg_type,
            delivery_origin=msg.delivery_origin,
            hlc_ts=msg.hlc_ts,
            content=None if recalled else msg.content,
            mentions=dict(msg.mentions or {}),
            link_preview=None if recalled else msg.link_preview,
            attachment_id=None if recalled else msg.attachment_id,
            reply_to_msg_id=msg.reply_to_msg_id,
            created_at=created_at,
            recalled_at=_as_utc(msg.recalled_at) if msg.recalled_at else None,
            recalled_by=msg.recalled_by,
            is_pinned=False,
            reactions=[],
        )

    async def _create_terminal_message(
        self,
        *,
        group_id: uuid.UUID,
        sender_id: uuid.UUID,
        command: str,
        client_msg_id: str | None,
        mentions: dict[str, Any] | None = None,
        reply_to_msg_id: uuid.UUID | None = None,
    ) -> tuple[Message, list[uuid.UUID], bool]:
        """用会话行锁分配 seq 并写入初始 running 终端卡片；返回 (消息, 活跃成员, 是否新建)。"""
        lock_ctx = (
            self._seq_locks.for_conversation(group_id)
            if self._seq_locks is not None
            else asyncio.Lock()
        )
        async with lock_ctx:
            await self._session.rollback()
            conv = (
                await self._session.execute(
                    select(Conversation)
                    .where(Conversation.id == group_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            ).scalar_one_or_none()
            if conv is None or conv.dissolved_at is not None:
                raise AppError(
                    code=ErrorCode.NOT_FOUND,
                    message="目标群组不存在或已解散",
                    status_code=404,
                )
            active_members = list(
                (
                    await self._session.execute(
                        select(ConversationMember).where(
                            ConversationMember.conversation_id == group_id,
                            ConversationMember.left_at.is_(None),
                        )
                    )
                )
                .scalars()
                .all()
            )
            active_uids = [m.user_id for m in active_members]
            sender_member = next((m for m in active_members if m.user_id == sender_id), None)
            if sender_member is None:
                raise AppError(
                    code=ErrorCode.FORBIDDEN,
                    message="你不是该群组的活跃成员",
                    status_code=403,
                )
            if conv.e2ee_enabled:
                raise AppError(
                    code=ErrorCode.SANDBOX_E2EE_CONFLICT,
                    message="E2EE 群组不能使用云端沙箱终端",
                    status_code=409,
                )
            resolved_client_id = client_msg_id or f"term-{uuid.uuid4().hex}"
            existing = (
                await self._session.execute(
                    select(Message).where(
                        Message.conversation_id == group_id,
                        Message.sender_id == sender_id,
                        Message.client_msg_id == resolved_client_id,
                    )
                )
            ).scalar_one_or_none()
            if existing is not None:
                return existing, active_uids, False
            if reply_to_msg_id is not None:
                replied = await self._session.get(Message, reply_to_msg_id)
                if replied is None or replied.conversation_id != group_id:
                    raise AppError(
                        code=ErrorCode.NOT_FOUND,
                        message="引用的原消息不存在或不属于当前会话",
                        status_code=404,
                    )
            now = _utc_now()
            next_seq = conv.last_seq + 1
            conv.last_seq = next_seq
            conv.last_message_at = now
            conv.updated_at = now
            for mem in active_members:
                if mem.hidden_at is not None:
                    mem.hidden_at = None
                if mem.user_id == sender_id:
                    mem.last_read_seq = max(mem.last_read_seq, next_seq)
            msg = Message(
                conversation_id=group_id,
                seq=next_seq,
                client_msg_id=resolved_client_id,
                sender_id=sender_id,
                msg_type=MessageType.TERMINAL_EXEC.value,
                delivery_origin="server",
                hlc_ts=None,
                content=terminal_card_json(command=command, status="running"),
                mentions=mentions or {"user_ids": [], "mention_all": False},
                link_preview=None,
                attachment_id=None,
                reply_to_msg_id=reply_to_msg_id,
                created_at=now,
            )
            self._session.add(msg)
            await self._session.flush()
            events = await SyncService(self._session).emit_events(
                user_ids=active_uids,
                conversation_id=group_id,
                event_type="message.new",
                payload=self._message_to_response(msg).model_dump(mode="json"),
            )
            await self._session.commit()
        if self._hub is not None:
            await self._hub.push_sync_events(events)
        return msg, active_uids, True

    async def send_terminal_command(
        self,
        *,
        group_id: uuid.UUID,
        sender_id: uuid.UUID,
        command: str,
        client_msg_id: str | None = None,
        mentions: dict[str, Any] | None = None,
        reply_to_msg_id: uuid.UUID | None = None,
    ) -> MessageResponse:
        """聊天 /terminal 与 REST /sandbox/exec 共用的流式终端卡片执行入口。"""
        normalized = command.strip()
        if not normalized:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="用法：/terminal <命令>；查看状态请发送 /terminal status。",
                status_code=400,
            )
        if normalized == "reset":
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="重置沙箱必须由群主在确认后通过 Ed25519 + ML-DSA-65 二次签名调用 /sandbox/reset。",
                status_code=403,
            )
        if normalized in {"status", "stop"}:
            _, member = await self._load_group_and_member(group_id, sender_id)
            if normalized == "stop" and member.role not in (
                MemberRole.OWNER.value,
                MemberRole.ADMIN.value,
            ):
                raise AppError(
                    code=ErrorCode.FORBIDDEN,
                    message="仅群主或管理员可通过 /terminal stop 休眠沙箱",
                    status_code=403,
                )
            record = await self._session.get(GroupSandbox, group_id)
            if record is None or record.status == SandboxStatus.DISABLED.value:
                raise AppError(
                    code=ErrorCode.NOT_FOUND, message="该群尚未开启远程沙箱", status_code=404
                )
            msg, recipients, created = await self._create_terminal_message(
                group_id=group_id,
                sender_id=sender_id,
                command=f"/terminal {normalized}",
                client_msg_id=client_msg_id,
                mentions=mentions,
                reply_to_msg_id=reply_to_msg_id,
            )
            if not created:
                return self._message_to_response(msg)
            record = await self._session.get(GroupSandbox, group_id)
            assert record is not None  # noqa: S101
            output: str
            if normalized == "status":
                output = (
                    f"status={record.status} used={record.used_bytes}/{record.quota_bytes} bytes "
                    f"reserved={record.reserved_bytes} egress={record.egress_policy}"
                )
            else:
                await self._stop_owned_record(record)
                await self._session.commit()
                output = f"sandbox {record.status}; snapshot={record.snapshot_key or 'none'}"
            fresh = await self._session.get(Message, msg.id)
            assert fresh is not None  # noqa: S101
            fresh.content = terminal_card_json(
                command=f"/terminal {normalized}",
                status="completed",
                stdout=output,
                exit_code=0,
                duration_ms=0,
                truncated=False,
            )
            await self._session.commit()
            if self._hub is not None:
                await self._hub.broadcast_sandbox_exec_done(
                    recipient_user_ids=recipients,
                    conversation_id=group_id,
                    message_id=msg.id,
                    exit_code=0,
                    duration_ms=0,
                    truncated=False,
                    sandbox_status=record.status,
                    stdout=output,
                    stderr="",
                    status="completed",
                    content=fresh.content,
                    log_id=None,
                )
                if normalized == "stop":
                    await self._hub.broadcast_sandbox_state_changed(
                        recipient_user_ids=recipients,
                        conversation_id=group_id,
                        sandbox_status=record.status,
                        used_bytes=record.used_bytes,
                        reason="terminal_stop",
                    )
            return self._message_to_response(fresh)

        await self._validate_terminal_exec(group_id, sender_id, normalized)
        msg, recipients, created = await self._create_terminal_message(
            group_id=group_id,
            sender_id=sender_id,
            command=normalized,
            client_msg_id=client_msg_id,
            mentions=mentions,
            reply_to_msg_id=reply_to_msg_id,
        )
        if not created:
            return self._message_to_response(msg)
        started_at = _utc_now()
        log_id = new_uuid7()
        chunk_sequence = 0

        async def _on_chunk(stream: str, chunk: str) -> None:
            nonlocal chunk_sequence
            if not chunk or self._hub is None:
                return
            chunk_sequence += 1
            await self._hub.broadcast_sandbox_exec_chunk(
                recipient_user_ids=recipients,
                conversation_id=group_id,
                message_id=msg.id,
                stream=stream,
                chunk=chunk,
                sequence=chunk_sequence,
            )

        result: SandboxExecResult
        status = "completed"
        try:
            record = await self._session.get(GroupSandbox, group_id)
            assert record is not None  # noqa: S101
            container_id = await self.ensure_running(record)
            result = await self._runner.exec_stream(
                container_id,
                normalized,
                timeout_seconds=SANDBOX_DEFAULT_EXEC_TIMEOUT_SECONDS,
                on_chunk=_on_chunk if self._hub is not None else None,
            )
            if result.exit_code == 124:
                status = "timeout"
            elif result.exit_code != 0:
                status = "failed"
        except AppError as exc:
            status = "failed"
            result = SandboxExecResult(
                exit_code=1,
                stdout="",
                stderr=exc.message,
                duration_ms=0,
                truncated=False,
            )
        except SandboxRunnerError as exc:
            status = "failed"
            result = SandboxExecResult(
                exit_code=1,
                stdout="",
                stderr=f"沙箱命令执行失败：{exc}",
                duration_ms=0,
                truncated=False,
            )
        done_at = _utc_now()
        content = terminal_card_json(
            command=normalized,
            status=status,
            stdout=result.stdout,
            stderr=result.stderr,
            exit_code=result.exit_code,
            duration_ms=result.duration_ms,
            truncated=result.truncated,
            log_id=log_id,
        )
        self._session.add(
            SandboxExecLog(
                id=log_id,
                group_id=group_id,
                actor_user_id=sender_id,
                message_id=msg.id,
                command=normalized,
                exit_code=result.exit_code,
                duration_ms=result.duration_ms,
                created_at=started_at,
            )
        )
        fresh = await self._session.get(Message, msg.id)
        assert fresh is not None  # noqa: S101
        fresh.content = content
        record = await self._session.get(GroupSandbox, group_id)
        if record is not None:
            record.last_active_at = done_at
            record.updated_at = done_at
        await self._session.commit()
        if self._hub is not None:
            await self._hub.broadcast_sandbox_exec_done(
                recipient_user_ids=recipients,
                conversation_id=group_id,
                message_id=msg.id,
                exit_code=result.exit_code,
                duration_ms=result.duration_ms,
                truncated=result.truncated,
                sandbox_status=record.status if record is not None else "running",
                stdout=result.stdout,
                stderr=result.stderr,
                status=status,
                content=content,
                log_id=log_id,
            )
        return self._message_to_response(fresh)

    async def exec_command(
        self, group_id: uuid.UUID, auth: AuthContext, command: str
    ) -> SandboxExecResponse:
        """以非交互方式执行 `/terminal`，同时写入 terminal_exec 卡片、WS 流与审计日志。"""
        message = await self.send_terminal_command(
            group_id=group_id,
            sender_id=auth.user.id,
            command=command,
            client_msg_id=f"term-{uuid.uuid4().hex}",
        )
        card: dict[str, Any] = {}
        with suppress(Exception):
            card = json.loads(message.content or "{}")
        log_raw = card.get("log_id")
        log_id = uuid.UUID(log_raw) if isinstance(log_raw, str) else new_uuid7()
        return SandboxExecResponse(
            log_id=log_id,
            group_id=group_id,
            command=command,
            exit_code=int(card.get("exit_code") or 0),
            duration_ms=int(card.get("duration_ms") or 0),
            stdout=str(card.get("stdout") or ""),
            stderr=str(card.get("stderr") or ""),
            truncated=bool(card.get("truncated", False)),
            status=str(card.get("status") or "completed"),
        )

    @staticmethod
    def _default_public_status_note() -> dict[str, Any]:
        """保留运维扩展字段占位（当前无附加说明）。"""
        return {}

    async def _load_enabled_sandbox(
        self, group_id: uuid.UUID, user_id: uuid.UUID
    ) -> tuple[ConversationMember, GroupSandbox]:
        """校验调用者为活跃群成员且该群沙箱已开启（非 disabled）。"""
        conv, member = await self._load_group_and_member(group_id, user_id)
        if conv.e2ee_enabled:
            raise AppError(
                code=ErrorCode.SANDBOX_E2EE_CONFLICT,
                message="E2EE 群组不能访问云端沙箱或明文工作区快照",
                status_code=409,
            )
        record = await self._session.get(GroupSandbox, group_id)
        if record is None or record.status == SandboxStatus.DISABLED.value:
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="该群尚未开启远程沙箱", status_code=404
            )
        return member, record

    async def ensure_running(self, record: GroupSandbox) -> str:
        """返回运行中的容器 ID；冷启动前实时预检并从 COS 流式恢复快照。"""
        if record.status == SandboxStatus.DISABLED.value:
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="该群尚未开启远程沙箱", status_code=404
            )
        if record.status == SandboxStatus.SUSPENDED.value:
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="该群沙箱已被管理员暂停，请联系超级管理员。",
                status_code=403,
            )
        conv = await self._session.get(Conversation, record.group_id)
        if conv is not None and conv.e2ee_enabled:
            raise AppError(
                code=ErrorCode.SANDBOX_E2EE_CONFLICT,
                message="E2EE 群组不能启动或访问云端沙箱",
                status_code=409,
            )
        if record.status == SandboxStatus.RUNNING.value and record.container_id:
            return record.container_id
        if conv is not None:
            preflight = await self._build_preflight(conv)
            if not preflight.allowed:
                raise AppError(
                    code=ErrorCode.SANDBOX_CAPACITY_REJECTED,
                    message=preflight.message,
                    status_code=409,
                    details={"reason_code": preflight.reason_code, **preflight.metrics},
                )
        snapshot_key: str | None = None
        snapshot_path: Path | None = None
        now = _utc_now()
        try:
            snapshot_key, snapshot_path = await self._download_snapshot(record)
            if snapshot_path is not None:
                restore = getattr(self._runner, "restore_snapshot", None)
                if restore is None:
                    raise SandboxRunnerError("当前沙箱运行时未实现快照恢复")
                await restore(
                    group_id=str(record.group_id),
                    image_tag=record.image_tag,
                    source_path=snapshot_path,
                )
            # SECURITY: blocked 策略必须在创建容器时就生效；仅靠宿主机默认防火墙
            # 仍可访问公网，不能把数据库标记误当作已断网。
            sandbox_network = "none" if record.egress_policy == "blocked" else SANDBOX_NETWORK
            container_id = await self._runner.run(
                group_id=str(record.group_id),
                image_tag=record.image_tag,
                network=sandbox_network,
            )
        except SandboxRunnerError as exc:
            raise AppError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message=f"沙箱容器启动失败：{exc}",
                status_code=503,
            ) from exc
        finally:
            await self._remove_temp(snapshot_path)
        if snapshot_key is not None:
            record.snapshot_key = snapshot_key
        record.container_id = container_id
        record.status = SandboxStatus.RUNNING.value
        record.last_active_at = now
        record.updated_at = now
        await self._session.commit()
        await self._broadcast_state(
            record.group_id,
            sandbox_status=record.status,
            used_bytes=record.used_bytes,
            reason="cold_start",
        )
        return container_id

    @staticmethod
    def _has_workspace_write_permission(member: ConversationMember) -> bool:
        """群主/管理员或 sandbox_perms 为 write/exec 的成员可写工作区。"""
        return member.role in (MemberRole.OWNER.value, MemberRole.ADMIN.value) or (
            member.sandbox_perms in ("write", "exec")
        )

    async def _refresh_used_bytes(self, record: GroupSandbox, container_id: str) -> None:
        """写入/删除落盘后刷新工作区真实占用，并严守 used + reserved <= quota。"""
        usage_reader = getattr(self._runner, "workspace_usage_bytes", None)
        if usage_reader is None:
            return
        try:
            used = int(await usage_reader(container_id))
        except SandboxRunnerError:
            return
        ceiling = max(record.quota_bytes - record.reserved_bytes, 0)
        record.used_bytes = max(0, min(used, ceiling))

    async def list_files(
        self, group_id: uuid.UUID, auth: AuthContext, path: str = "/"
    ) -> SandboxFileListResponse:
        """浏览工作区目录（仅活跃群成员，read 即可）。"""
        _, record = await self._load_enabled_sandbox(group_id, auth.user.id)
        try:
            target = sanitize_workspace_path(path)
        except ValueError as exc:
            raise AppError(code=ErrorCode.BAD_REQUEST, message=str(exc), status_code=400) from exc
        container_id = await self.ensure_running(record)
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
                    name=entry.name,
                    path=entry.path,
                    is_dir=entry.is_dir,
                    size_bytes=entry.size_bytes,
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
            raise AppError(code=ErrorCode.BAD_REQUEST, message=str(exc), status_code=400) from exc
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
        if record.used_bytes + record.reserved_bytes + len(data) > record.quota_bytes:
            raise AppError(
                code=ErrorCode.QUOTA_EXCEEDED,
                message="群组沙箱 5 GB 工作区配额不足，请清理文件后重试",
                status_code=403,
                details={
                    "quota_bytes": record.quota_bytes,
                    "used_bytes": record.used_bytes,
                    "reserved_bytes": record.reserved_bytes,
                    "requested_bytes": len(data),
                },
            )
        container_id = await self.ensure_running(record)
        try:
            await self._runner.put_file(container_id, target, data)
        except SandboxRunnerError as exc:
            raise AppError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message=f"上传工作区文件失败：{exc}",
                status_code=503,
            ) from exc
        await self._refresh_used_bytes(record, container_id)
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
            raise AppError(code=ErrorCode.BAD_REQUEST, message=str(exc), status_code=400) from exc
        if target == SANDBOX_WORKSPACE_ROOT:
            raise AppError(
                code=ErrorCode.BAD_REQUEST, message="不能下载工作区根目录", status_code=400
            )
        container_id = await self.ensure_running(record)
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
            raise AppError(code=ErrorCode.BAD_REQUEST, message=str(exc), status_code=400) from exc
        if target == SANDBOX_WORKSPACE_ROOT:
            raise AppError(
                code=ErrorCode.BAD_REQUEST, message="受保护的工作区根目录不可删除", status_code=400
            )
        container_id = await self.ensure_running(record)
        try:
            await self._runner.delete_file(container_id, target)
        except SandboxRunnerError as exc:
            raise AppError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message=f"删除工作区文件失败：{exc}",
                status_code=503,
            ) from exc
        await self._refresh_used_bytes(record, container_id)
        record.last_active_at = _utc_now()
        record.updated_at = _utc_now()
        await self._session.commit()

    # -------------------- 分片预签名、断点续传与短效签名下载 --------------------

    def _upload_uses_direct_cos(self) -> bool:
        """仅腾讯云 COS 且显式 presigned_direct 模式才返回真实预签名直链。"""
        return (
            self._storage.backend_name == "tencent_cos"
            and self._storage.access_mode == "presigned_direct"
        )

    @staticmethod
    def _uploaded_parts_map(upload: SandboxUpload) -> dict[str, dict[str, Any]]:
        """读取分片序号→元数据映射，过滤畸形条目。"""
        raw = upload.uploaded_parts_json or {}
        return {str(k): dict(v) for k, v in raw.items() if isinstance(v, dict)}

    async def _owned_upload(
        self, group_id: uuid.UUID, user_id: uuid.UUID, file_id: uuid.UUID
    ) -> SandboxUpload:
        """加载当前用户在该群创建的上传会话，拒绝跨群/跨用户越权。"""
        upload = await self._session.get(SandboxUpload, file_id)
        if upload is None or upload.group_id != group_id or upload.actor_user_id != user_id:
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="工作区上传会话不存在", status_code=404
            )
        return upload

    async def _release_upload_reservation(
        self, upload: SandboxUpload, *, new_status: SandboxUploadStatus
    ) -> bool:
        """原子终止 pending 上传并释放该会话在群沙箱上的配额预占。"""
        if upload.status != SandboxUploadStatus.PENDING.value:
            return False
        record = (
            await self._session.execute(
                select(GroupSandbox)
                .where(GroupSandbox.group_id == upload.group_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        fresh = (
            await self._session.execute(
                select(SandboxUpload)
                .where(SandboxUpload.id == upload.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if fresh is None or fresh.status != SandboxUploadStatus.PENDING.value:
            return False
        fresh.status = new_status.value
        fresh.updated_at = _utc_now()
        if record is not None:
            record.reserved_bytes = max(record.reserved_bytes - fresh.size_bytes, 0)
            record.updated_at = _utc_now()
        await self._session.commit()
        return True

    async def _discard_pending_upload(
        self,
        upload: SandboxUpload,
        *,
        delete_object: bool = True,
        abort_multipart: bool = True,
        new_status: SandboxUploadStatus = SandboxUploadStatus.FAILED,
    ) -> None:
        """取消 staging 对象/未合并分片并释放预占；用于校验失败与显式中止。"""
        upload_id = upload.upload_id
        object_key = upload.object_key
        released = await self._release_upload_reservation(upload, new_status=new_status)
        if not released:
            return
        if abort_multipart and upload_id:
            with suppress(Exception):
                await self._storage.abort_multipart_upload(object_key, upload_id)
        if delete_object:
            with suppress(Exception):
                await self._storage.delete_object(object_key)

    async def presign_file_upload(
        self, group_id: uuid.UUID, auth: AuthContext, payload: SandboxFilePresignRequest
    ) -> SandboxFilePresignResponse:
        """为工作区文件创建单次/分片上传会话并在群沙箱行锁上预占配额。"""
        member, record = await self._load_enabled_sandbox(group_id, auth.user.id)
        if not self._has_workspace_write_permission(member):
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="需要该群沙箱 write 或 exec 权限才能上传文件",
                status_code=403,
            )
        try:
            target = sanitize_workspace_path(payload.path)
        except ValueError as exc:
            raise AppError(code=ErrorCode.BAD_REQUEST, message=str(exc), status_code=400) from exc
        if target == SANDBOX_WORKSPACE_ROOT:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="上传目标必须为工作区内的文件路径",
                status_code=400,
            )
        record = (
            await self._session.execute(
                select(GroupSandbox)
                .where(GroupSandbox.group_id == group_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if record is None or record.status == SandboxStatus.DISABLED.value:
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="该群尚未开启远程沙箱", status_code=404
            )
        if record.status == SandboxStatus.SUSPENDED.value:
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="该群沙箱已被管理员暂停，请联系超级管理员。",
                status_code=403,
            )
        if record.used_bytes + record.reserved_bytes + payload.size_bytes > record.quota_bytes:
            raise AppError(
                code=ErrorCode.QUOTA_EXCEEDED,
                message="群组沙箱 5 GB 工作区配额不足，请清理工作区文件或等待上传会话过期",
                status_code=403,
                details={
                    "quota_bytes": record.quota_bytes,
                    "used_bytes": record.used_bytes,
                    "reserved_bytes": record.reserved_bytes,
                    "requested_bytes": payload.size_bytes,
                },
            )
        use_multipart = (
            payload.use_multipart
            if payload.use_multipart is not None
            else payload.size_bytes > SANDBOX_UPLOAD_THRESHOLD_BYTES
        )
        strategy: Literal["single", "multipart"] = "multipart" if use_multipart else "single"
        file_id = new_uuid7()
        object_key = f"sandboxes/{group_id}/uploads/{file_id.hex}/blob"
        upload_id: str | None = None
        if use_multipart:
            upload_id = await self._storage.create_multipart_upload(
                object_key, content_type=payload.mime_type
            )
        now = _utc_now()
        url_expires = now + timedelta(seconds=SANDBOX_UPLOAD_URL_TTL_SECONDS)
        session_expires = now + timedelta(seconds=SANDBOX_UPLOAD_SESSION_TTL_SECONDS)
        complete_endpoint = f"/v1/groups/{group_id}/sandbox/files/{file_id}/complete"
        upload_url: str | None = None
        part_urls: list[SandboxUploadPartUrl] = []
        try:
            total_parts = (
                (payload.size_bytes + SANDBOX_UPLOAD_PART_SIZE_BYTES - 1)
                // SANDBOX_UPLOAD_PART_SIZE_BYTES
                if use_multipart
                else 0
            )
            if self._upload_uses_direct_cos():
                if use_multipart:
                    upload_url = None
                    assert upload_id is not None  # noqa: S101
                    for part_number in range(1, total_parts + 1):
                        url = await self._storage.generate_presigned_url(
                            object_key,
                            method="PUT",
                            expires_seconds=SANDBOX_UPLOAD_URL_TTL_SECONDS,
                            params={
                                "partNumber": str(part_number),
                                "uploadId": upload_id,
                            },
                        )
                        part_urls.append(
                            SandboxUploadPartUrl(part_number=part_number, url=url, method="PUT")
                        )
                else:
                    upload_url = await self._storage.generate_presigned_url(
                        object_key,
                        method="PUT",
                        expires_seconds=SANDBOX_UPLOAD_URL_TTL_SECONDS,
                        headers={"Content-Type": payload.mime_type},
                    )
            else:
                if use_multipart:
                    for part_number in range(1, total_parts + 1):
                        part_urls.append(
                            SandboxUploadPartUrl(
                                part_number=part_number,
                                url=(
                                    f"/v1/groups/{group_id}/sandbox/files/"
                                    f"{file_id}/parts/{part_number}"
                                ),
                            )
                        )
                else:
                    upload_url = f"/v1/groups/{group_id}/sandbox/files/{file_id}/content"
        except Exception:
            if upload_id:
                with suppress(Exception):
                    await self._storage.abort_multipart_upload(object_key, upload_id)
            raise

        upload = SandboxUpload(
            id=file_id,
            group_id=group_id,
            actor_user_id=auth.user.id,
            target_path=target,
            object_key=object_key,
            size_bytes=payload.size_bytes,
            sha256=payload.sha256,
            mime_type=payload.mime_type,
            upload_strategy=strategy,
            part_size_bytes=SANDBOX_UPLOAD_PART_SIZE_BYTES,
            upload_id=upload_id,
            uploaded_parts_json={},
            status=SandboxUploadStatus.PENDING.value,
            expires_at=session_expires,
            created_at=now,
            updated_at=now,
        )
        record.reserved_bytes += payload.size_bytes
        record.updated_at = now
        self._session.add(upload)
        await self._session.commit()
        return SandboxFilePresignResponse(
            file_id=file_id,
            fid=file_id,
            group_id=group_id,
            path=target,
            status=upload.status,
            size_bytes=payload.size_bytes,
            sha256=payload.sha256,
            access_mode="presigned_direct" if self._upload_uses_direct_cos() else "server_proxy",
            upload_strategy=strategy,
            part_size_bytes=SANDBOX_UPLOAD_PART_SIZE_BYTES,
            upload_url=upload_url,
            parts=part_urls,
            complete_endpoint=complete_endpoint,
            expires_in_seconds=SANDBOX_UPLOAD_URL_TTL_SECONDS,
            expires_at=url_expires,
        )

    async def _ensure_upload_pending(self, upload: SandboxUpload) -> None:
        """检查上传会话仍为 pending 且未超过 1 小时有效期。"""
        if upload.status != SandboxUploadStatus.PENDING.value:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="该工作区上传会话已结束或被取消",
                status_code=409,
            )
        if _as_utc(upload.expires_at) <= _utc_now():
            await self._discard_pending_upload(upload, new_status=SandboxUploadStatus.EXPIRED)
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="工作区上传会话已过期，预占配额已释放",
                status_code=409,
            )

    async def upload_file_content_stream(
        self,
        group_id: uuid.UUID,
        auth: AuthContext,
        file_id: uuid.UUID,
        body_stream: AsyncIterator[bytes],
    ) -> SandboxFileUploadResponse:
        """服务端代理单次上传：边收边计字节/哈希，写入 staging 对象后原子落盘。"""
        upload = await self._owned_upload(group_id, auth.user.id, file_id)
        await self._ensure_upload_pending(upload)
        if upload.upload_strategy != "single":
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="该上传会话使用分片上传，请调用分片端点",
                status_code=409,
            )
        expected_size = upload.size_bytes
        expected_sha = upload.sha256
        spool_path = (
            await self._cache_dir() / f"sandbox_upload_{file_id.hex}_{uuid.uuid4().hex}.spool"
        )
        hasher = hashlib.sha256()
        actual_bytes = 0
        try:
            try:
                fp = await asyncio.to_thread(spool_path.open, "wb")
            except OSError as exc:
                raise AppError(
                    code=ErrorCode.SERVICE_UNAVAILABLE,
                    message="创建本地上传缓冲文件失败",
                    status_code=503,
                ) from exc
            try:
                async for chunk in body_stream:
                    if not chunk:
                        continue
                    actual_bytes += len(chunk)
                    if actual_bytes > expected_size:
                        await self._discard_pending_upload(upload)
                        raise AppError(
                            code=ErrorCode.SIZE_MISMATCH,
                            message="实际上传体积超出预占声明大小，已中止并释放预占配额",
                            status_code=400,
                            details={
                                "expected_bytes": expected_size,
                                "received_bytes": actual_bytes,
                            },
                        )
                    hasher.update(chunk)
                    await asyncio.to_thread(fp.write, chunk)
            finally:
                await asyncio.to_thread(fp.close)
            if actual_bytes != expected_size:
                await self._discard_pending_upload(upload)
                raise AppError(
                    code=ErrorCode.SIZE_MISMATCH,
                    message="实际上传体积与预占声明大小不符，已释放预占配额",
                    status_code=400,
                    details={
                        "expected_bytes": expected_size,
                        "received_bytes": actual_bytes,
                    },
                )
            if expected_sha and hasher.hexdigest() != expected_sha:
                await self._discard_pending_upload(upload)
                raise AppError(
                    code=ErrorCode.CHECKSUM_MISMATCH,
                    message="工作区文件 SHA-256 校验失败，已拒绝落盘",
                    status_code=400,
                )
            meta = await self._storage.put_object_file(
                upload.object_key, spool_path, content_type=upload.mime_type
            )
            if meta.size_bytes != expected_size:
                await self._discard_pending_upload(upload)
                raise AppError(
                    code=ErrorCode.SIZE_MISMATCH,
                    message="对象存储写入后的真实体积与声明不符，已释放预占配额",
                    status_code=400,
                )
        finally:
            await self._remove_temp(spool_path)
        head = await self._storage.head_object(upload.object_key)
        if head is None or head.size_bytes != expected_size:
            await self._discard_pending_upload(upload)
            raise AppError(
                code=ErrorCode.SIZE_MISMATCH,
                message="内网 HEAD 字节验真失败，已释放预占配额",
                status_code=400,
            )
        return await self._materialize_upload(group_id, auth.user.id, file_id)

    async def upload_file_part_stream(
        self,
        group_id: uuid.UUID,
        auth: AuthContext,
        file_id: uuid.UUID,
        part_number: int,
        body_stream: AsyncIterator[bytes],
    ) -> SandboxUploadPartResponse:
        """服务端代理上传单个分片并记入断点续传状态。"""
        upload = await self._owned_upload(group_id, auth.user.id, file_id)
        await self._ensure_upload_pending(upload)
        if upload.upload_strategy != "multipart" or not upload.upload_id:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="该上传会话不是分片上传状态",
                status_code=409,
            )
        total_parts = (upload.size_bytes + upload.part_size_bytes - 1) // upload.part_size_bytes
        if part_number < 1 or part_number > total_parts:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message=f"part_number 必须位于 1 到 {total_parts} 之间",
                status_code=400,
            )
        parts_map = self._uploaded_parts_map(upload)
        other_bytes = sum(
            int(info.get("size_bytes", 0))
            for key, info in parts_map.items()
            if key != str(part_number)
        )
        available = upload.size_bytes - other_bytes
        max_part_bytes = min(upload.part_size_bytes, available)
        if max_part_bytes <= 0:
            await self._discard_pending_upload(upload)
            raise AppError(
                code=ErrorCode.SIZE_MISMATCH,
                message="分片累计体积超出预占大小，已中止上传并释放预占配额",
                status_code=400,
            )
        buf = bytearray()
        async for chunk in body_stream:
            if not chunk:
                continue
            if len(buf) + len(chunk) > max_part_bytes:
                await self._discard_pending_upload(upload)
                raise AppError(
                    code=ErrorCode.SIZE_MISMATCH,
                    message="分片体积超过单文件预占大小，已中止并释放预占配额",
                    status_code=400,
                )
            buf.extend(chunk)
        if not buf:
            raise AppError(code=ErrorCode.BAD_REQUEST, message="分片内容不能为空", status_code=400)
        etag = await self._storage.upload_part(
            upload.object_key, upload.upload_id, part_number, bytes(buf)
        )
        locked = (
            await self._session.execute(
                select(SandboxUpload)
                .where(SandboxUpload.id == file_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if locked is None or locked.status != SandboxUploadStatus.PENDING.value:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="上传会话已结束或被取消",
                status_code=409,
            )
        updated = self._uploaded_parts_map(locked)
        updated[str(part_number)] = {"etag": etag, "size_bytes": len(buf)}
        locked.uploaded_parts_json = updated
        locked.updated_at = _utc_now()
        await self._session.commit()
        uploaded_nums = sorted(int(k) for k in updated)
        total_uploaded = sum(int(v.get("size_bytes", 0)) for v in updated.values())
        return SandboxUploadPartResponse(
            file_id=file_id,
            part_number=part_number,
            size_bytes=len(buf),
            etag=etag,
            uploaded_parts=uploaded_nums,
            total_uploaded_bytes=total_uploaded,
        )

    async def get_upload_status(
        self, group_id: uuid.UUID, auth: AuthContext, file_id: uuid.UUID
    ) -> SandboxUploadStatusResponse:
        """查询工作区分片上传断点状态。"""
        upload = await self._owned_upload(group_id, auth.user.id, file_id)
        parts_map = self._uploaded_parts_map(upload)
        return SandboxUploadStatusResponse(
            file_id=file_id,
            status=upload.status,
            path=upload.target_path,
            upload_strategy=upload.upload_strategy,
            size_bytes=upload.size_bytes,
            uploaded_parts=sorted(int(k) for k in parts_map),
            total_uploaded_bytes=sum(int(v.get("size_bytes", 0)) for v in parts_map.values()),
            expires_at=_as_utc(upload.expires_at),
        )

    async def complete_file_upload(
        self,
        group_id: uuid.UUID,
        auth: AuthContext,
        file_id: uuid.UUID,
        payload: SandboxFileCompleteRequest,
    ) -> SandboxFileUploadResponse:
        """合并/验真 staging 对象并原子写入运行中的工作区，随后释放预占。"""
        upload = await self._owned_upload(group_id, auth.user.id, file_id)
        await self._ensure_upload_pending(upload)
        upload_id = upload.upload_id
        if upload.upload_strategy == "multipart":
            total_parts = (upload.size_bytes + upload.part_size_bytes - 1) // upload.part_size_bytes
            parts_map = self._uploaded_parts_map(upload)
            if self._upload_uses_direct_cos():
                if not payload.parts:
                    raise AppError(
                        code=ErrorCode.BAD_REQUEST,
                        message="直传模式完成上传时必须提供 parts（part_number + etag）",
                        status_code=400,
                    )
                completed_parts = [
                    CompletedPart(part_number=p.part_number, etag=p.etag.strip('"'))
                    for p in payload.parts
                ]
            else:
                if len(parts_map) != total_parts:
                    raise AppError(
                        code=ErrorCode.BAD_REQUEST,
                        message=f"尚有分片未上传（已完成 {len(parts_map)}/{total_parts}）",
                        status_code=400,
                    )
                total_uploaded = sum(int(v.get("size_bytes", 0)) for v in parts_map.values())
                if total_uploaded != upload.size_bytes:
                    await self._discard_pending_upload(upload, abort_multipart=False)
                    raise AppError(
                        code=ErrorCode.SIZE_MISMATCH,
                        message="分片累计字节数与声明大小不符，已释放预占配额",
                        status_code=400,
                    )
                completed_parts = [
                    CompletedPart(part_number=int(k), etag=str(v["etag"]))
                    for k, v in parts_map.items()
                ]
            if sorted(p.part_number for p in completed_parts) != list(range(1, total_parts + 1)):
                raise AppError(
                    code=ErrorCode.BAD_REQUEST,
                    message="分片序号必须完整覆盖 1..N 且不得重复",
                    status_code=400,
                )
            assert upload_id is not None  # noqa: S101
            try:
                meta = await self._storage.complete_multipart_upload(
                    upload.object_key, upload_id, completed_parts
                )
            except Exception:
                await self._discard_pending_upload(upload, abort_multipart=True)
                raise
            upload.upload_id = None
            upload.uploaded_parts_json = {
                str(p.part_number): {"etag": p.etag} for p in completed_parts
            }
            await self._session.commit()
            if meta.size_bytes != upload.size_bytes:
                await self._discard_pending_upload(upload, abort_multipart=False)
                raise AppError(
                    code=ErrorCode.SIZE_MISMATCH,
                    message="分片合并后的真实字节数与声明不符，已回滚删除",
                    status_code=400,
                )
        head = await self._storage.head_object(upload.object_key)
        if head is None or head.size_bytes != upload.size_bytes:
            await self._discard_pending_upload(upload, abort_multipart=False)
            raise AppError(
                code=ErrorCode.SIZE_MISMATCH,
                message="内网 HEAD 字节验真失败，已释放预占配额",
                status_code=400,
            )
        if upload.sha256 and upload.size_bytes <= SANDBOX_UPLOAD_SHA_VERIFY_LIMIT_BYTES:
            hasher = hashlib.sha256()
            async for chunk in self._storage.open_object_stream(upload.object_key):
                hasher.update(chunk)
            if hasher.hexdigest() != upload.sha256:
                await self._discard_pending_upload(upload, abort_multipart=False)
                raise AppError(
                    code=ErrorCode.CHECKSUM_MISMATCH,
                    message="上传对象 SHA-256 校验失败，已回滚删除",
                    status_code=400,
                )
        return await self._materialize_upload(group_id, auth.user.id, file_id)

    async def _materialize_upload(
        self, group_id: uuid.UUID, user_id: uuid.UUID, file_id: uuid.UUID
    ) -> SandboxFileUploadResponse:
        """将已验真的 staging 对象流式下载到宿主机并原子落盘至容器 /workspace。"""
        upload = await self._owned_upload(group_id, user_id, file_id)
        if upload.status != SandboxUploadStatus.PENDING.value:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="上传会话已完成或已失效",
                status_code=409,
            )
        spool_path = (
            await self._cache_dir() / f"sandbox_materialize_{file_id.hex}_{uuid.uuid4().hex}.spool"
        )
        written = 0
        try:
            fp = await asyncio.to_thread(spool_path.open, "wb")
            try:
                async for chunk in self._storage.open_object_stream(upload.object_key):
                    written += len(chunk)
                    if written > upload.size_bytes:
                        raise AppError(
                            code=ErrorCode.SIZE_MISMATCH,
                            message="staging 对象体积超过声明大小",
                            status_code=400,
                        )
                    await asyncio.to_thread(fp.write, chunk)
            finally:
                await asyncio.to_thread(fp.close)
            if written != upload.size_bytes:
                await self._discard_pending_upload(upload, abort_multipart=False)
                raise AppError(
                    code=ErrorCode.SIZE_MISMATCH,
                    message="staging 对象实际体积与声明不符",
                    status_code=400,
                )
            record = await self._session.get(GroupSandbox, group_id)
            if record is None:
                raise AppError(
                    code=ErrorCode.NOT_FOUND, message="该群尚未开启远程沙箱", status_code=404
                )
            container_id = await self.ensure_running(record)
            putter = getattr(self._runner, "put_file_from_path", None)
            if putter is not None:
                await putter(container_id, upload.target_path, spool_path)
            else:
                data = await asyncio.to_thread(spool_path.read_bytes)
                await self._runner.put_file(container_id, upload.target_path, data)
            await self._refresh_used_bytes(record, container_id)
            record.last_active_at = _utc_now()
            record.updated_at = _utc_now()
        except SandboxRunnerError as exc:
            await self._discard_pending_upload(upload, abort_multipart=False)
            raise AppError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message=f"工作区文件原子落盘失败：{exc}",
                status_code=503,
            ) from exc
        finally:
            await self._remove_temp(spool_path)
        await self._session.flush()
        locked_record = (
            await self._session.execute(
                select(GroupSandbox)
                .where(GroupSandbox.group_id == group_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        fresh_upload = (
            await self._session.execute(
                select(SandboxUpload)
                .where(SandboxUpload.id == file_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if fresh_upload is None or fresh_upload.status != SandboxUploadStatus.PENDING.value:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="上传会话已被其他请求完成或中止",
                status_code=409,
            )
        fresh_upload.status = SandboxUploadStatus.COMPLETED.value
        fresh_upload.upload_id = None
        fresh_upload.updated_at = _utc_now()
        if locked_record is not None:
            locked_record.reserved_bytes = max(
                locked_record.reserved_bytes - fresh_upload.size_bytes, 0
            )
            locked_record.last_active_at = _utc_now()
            locked_record.updated_at = _utc_now()
        await self._session.commit()
        with suppress(Exception):
            await self._storage.delete_object(fresh_upload.object_key)
        return SandboxFileUploadResponse(
            path=fresh_upload.target_path,
            size_bytes=written,
            file_id=file_id,
        )

    @staticmethod
    def _download_signing_key(settings: Settings) -> bytes:
        """从主密钥派生沙箱短效下载签名专用子密钥。"""
        return hashlib.sha256(
            settings.get_master_key_bytes() + b":yusuo:sandbox:signed-download"
        ).digest()

    def _download_signature(self, group_id: uuid.UUID, path: str, expires: int) -> str:
        """计算绑定 group_id、规范化路径与过期时间的 HMAC-SHA256 签名。"""
        try:
            key = self._download_signing_key(self._settings)
        except ValueError as exc:
            raise AppError(
                code=ErrorCode.INTERNAL_ERROR,
                message="服务端签名主密钥未配置，无法签发下载地址",
                status_code=500,
            ) from exc
        message = f"{group_id}:{path}:{expires}".encode()
        return hmac.new(key, message, hashlib.sha256).hexdigest()

    async def create_download_url(
        self, group_id: uuid.UUID, auth: AuthContext, path: str
    ) -> SandboxDownloadUrlResponse:
        """签发 15 分钟短效、绑定单个工作区文件的服务端代理下载地址。"""
        await self._load_enabled_sandbox(group_id, auth.user.id)
        try:
            target = sanitize_workspace_path(path)
        except ValueError as exc:
            raise AppError(code=ErrorCode.BAD_REQUEST, message=str(exc), status_code=400) from exc
        if target == SANDBOX_WORKSPACE_ROOT:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="不能为工作区根目录签发下载地址",
                status_code=400,
            )
        now = _utc_now()
        expires_at = now + timedelta(seconds=SANDBOX_DOWNLOAD_URL_TTL_SECONDS)
        expires = int(expires_at.timestamp())
        signature = self._download_signature(group_id, target, expires)
        from urllib.parse import urlencode

        query = urlencode({"path": target, "expires": expires, "signature": signature})
        relative = f"/v1/groups/{group_id}/sandbox/files/signed-download?{query}"
        return SandboxDownloadUrlResponse(
            url=relative,
            download_url=relative,
            expires_in_seconds=SANDBOX_DOWNLOAD_URL_TTL_SECONDS,
            expires_at=expires_at,
            path=target,
            filename=posixpath.basename(target),
        )

    async def download_file_signed(
        self, group_id: uuid.UUID, path: str, expires: int, signature: str
    ) -> tuple[str, bytes]:
        """校验短效 HMAC 签名并在必要时冷启沙箱，返回 (文件名, 内容)。"""
        if expires < int(_utc_now().timestamp()):
            raise AppError(
                code=ErrorCode.FORBIDDEN, message="工作区下载地址已过期", status_code=403
            )
        try:
            target = sanitize_workspace_path(path)
        except ValueError as exc:
            raise AppError(code=ErrorCode.BAD_REQUEST, message=str(exc), status_code=400) from exc
        if target == SANDBOX_WORKSPACE_ROOT:
            raise AppError(
                code=ErrorCode.BAD_REQUEST, message="不能下载工作区根目录", status_code=400
            )
        expected = self._download_signature(group_id, target, expires)
        if not hmac.compare_digest(expected, signature):
            raise AppError(code=ErrorCode.FORBIDDEN, message="工作区下载签名无效", status_code=403)
        record = await self._session.get(GroupSandbox, group_id)
        if record is None or record.status == SandboxStatus.DISABLED.value:
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="该群尚未开启远程沙箱", status_code=404
            )
        container_id = await self.ensure_running(record)
        try:
            data = await self._runner.read_file(container_id, target)
        except SandboxRunnerError as exc:
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="工作区文件不存在或无法读取",
                status_code=404,
            ) from exc
        return posixpath.basename(target), data

    async def save_attachment_to_sandbox(
        self,
        auth: AuthContext,
        attachment_id: uuid.UUID,
        payload: SaveAttachmentToSandboxRequest,
        *,
        group_id: uuid.UUID | None = None,
    ) -> SaveAttachmentToSandboxResponse:
        """经同地域内网 CopyObject 将群聊附件转存至本群工作区。"""
        att = await self._session.get(ChatAttachment, attachment_id)
        if att is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="聊天附件不存在", status_code=404)
        if att.status != AttachmentStatus.ACTIVE.value:
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="该聊天附件不可用（可能已撤回、过期或尚未上传完成）",
                status_code=404,
            )
        if _as_utc(att.expires_at) <= _utc_now():
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="该聊天附件已过滚动保留期", status_code=404
            )
        if group_id is None:
            group_id = att.conversation_id
        if group_id is None:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="未绑定群聊的附件转存工作区时必须指定 group_id",
                status_code=400,
            )
        member, record = await self._load_enabled_sandbox(group_id, auth.user.id)
        if not self._has_workspace_write_permission(member):
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="需要该群沙箱 write 或 exec 权限才能转存附件",
                status_code=403,
            )
        same_group = att.conversation_id == group_id
        own_unbound = att.conversation_id is None and att.uploader_id == auth.user.id
        if not (same_group or own_unbound):
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="只能将本群聊天附件转存到本群工作区",
                status_code=403,
            )
        if record.used_bytes + record.reserved_bytes + att.size_bytes > record.quota_bytes:
            raise AppError(
                code=ErrorCode.QUOTA_EXCEEDED,
                message="群组沙箱 5 GB 工作区配额不足，无法转存该聊天附件",
                status_code=403,
                details={
                    "quota_bytes": record.quota_bytes,
                    "used_bytes": record.used_bytes,
                    "reserved_bytes": record.reserved_bytes,
                    "requested_bytes": att.size_bytes,
                },
            )
        clean_name = payload.name.strip() if payload.name else None
        if clean_name is not None and (
            not clean_name
            or "/" in clean_name
            or "\\" in clean_name
            or "\x00" in clean_name
            or clean_name in {".", ".."}
        ):
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="目标文件名不得包含路径分隔符或非法字符",
                status_code=400,
            )
        try:
            if payload.path:
                base = sanitize_workspace_path(payload.path)
                target = posixpath.join(base, clean_name) if clean_name is not None else base
            else:
                target = posixpath.join(SANDBOX_WORKSPACE_ROOT, clean_name or att.file_name)
        except ValueError as exc:
            raise AppError(code=ErrorCode.BAD_REQUEST, message=str(exc), status_code=400) from exc
        if target == SANDBOX_WORKSPACE_ROOT:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="转存目标必须为工作区内的文件路径",
                status_code=400,
            )
        dest_key = f"sandboxes/{group_id}/attachments/{uuid.uuid4().hex}"
        copied = await self._storage.copy_object(att.object_key, dest_key)
        if copied.size_bytes != att.size_bytes:
            with suppress(Exception):
                await self._storage.delete_object(dest_key)
            raise AppError(
                code=ErrorCode.SIZE_MISMATCH,
                message="内网转存对象的真实体积与聊天附件不一致",
                status_code=400,
            )
        spool_path = (
            await self._cache_dir()
            / f"sandbox_attachment_{attachment_id.hex}_{uuid.uuid4().hex}.spool"
        )
        written = 0
        try:
            fp = await asyncio.to_thread(spool_path.open, "wb")
            try:
                async for chunk in self._storage.open_object_stream(dest_key):
                    written += len(chunk)
                    await asyncio.to_thread(fp.write, chunk)
            finally:
                await asyncio.to_thread(fp.close)
            if written != att.size_bytes:
                raise AppError(
                    code=ErrorCode.SIZE_MISMATCH,
                    message="工作区转存文件字节数与附件元数据不符",
                    status_code=400,
                )
            record = await self._session.get(GroupSandbox, group_id)
            if record is None:
                raise AppError(
                    code=ErrorCode.NOT_FOUND, message="该群尚未开启远程沙箱", status_code=404
                )
            container_id = await self.ensure_running(record)
            putter = getattr(self._runner, "put_file_from_path", None)
            if putter is not None:
                await putter(container_id, target, spool_path)
            else:
                data = await asyncio.to_thread(spool_path.read_bytes)
                await self._runner.put_file(container_id, target, data)
            await self._refresh_used_bytes(record, container_id)
            record.last_active_at = _utc_now()
            record.updated_at = _utc_now()
            await self._session.commit()
        except SandboxRunnerError as exc:
            raise AppError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message=f"附件转存工作区失败：{exc}",
                status_code=503,
            ) from exc
        finally:
            await self._remove_temp(spool_path)
            with suppress(Exception):
                await self._storage.delete_object(dest_key)
        return SaveAttachmentToSandboxResponse(
            path=target, size_bytes=written, attachment_id=attachment_id
        )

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
            container_id = await self.ensure_running(record)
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
        # SECURITY: 重置后必须删除回传快照，否则下次冷启动会把旧工作区重新恢复。
        for snapshot_key in {
            record.snapshot_key,
            sandbox_snapshot_key(group_id),
        }:
            if snapshot_key:
                with suppress(Exception):
                    await self._storage.delete_object(snapshot_key)
        now = _utc_now()
        record.container_id = None
        record.status = SandboxStatus.SLEEPING.value
        record.snapshot_key = None
        record.used_bytes = 0
        record.reserved_bytes = 0
        record.updated_at = now
        await self._session.commit()
        await self._broadcast_state(
            group_id,
            sandbox_status=record.status,
            used_bytes=0,
            reason="workspace_reset",
        )
        return self._record_to_status(record, runner_available=await self._runner.is_available())

    async def admin_list(self) -> SandboxAdminListResponse:
        """超管列出全部群组沙箱状态。"""
        records = (
            (
                await self._session.execute(
                    select(GroupSandbox).order_by(GroupSandbox.updated_at.desc())
                )
            )
            .scalars()
            .all()
        )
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
        if record.container_id:
            try:
                await self._runner.set_egress_blocked(
                    record.container_id, blocked=policy == "blocked"
                )
            except SandboxRunnerError as exc:
                # SECURITY: 切换失败时不改写数据库状态，避免出现“界面已封禁、实际仍出网”
                # 的假安全状态；原策略保持不变，失败操作按 fail-closed 处理。
                raise AppError(
                    code=ErrorCode.SERVICE_UNAVAILABLE,
                    message=f"切换沙箱出网策略失败：{exc}",
                    status_code=503,
                ) from exc
        record.egress_policy = policy
        record.updated_at = _utc_now()
        await self._session.commit()
        _ = reason  # 审计原因后续写入 security_audit_logs；当前仅作为可选上下文接收
        await self._broadcast_state(
            group_id,
            sandbox_status=record.status,
            used_bytes=record.used_bytes,
            reason=f"egress_{policy}",
        )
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
        await self._broadcast_state(
            group_id,
            sandbox_status=record.status,
            used_bytes=record.used_bytes,
            reason="admin_force_stop",
        )
        return self._record_to_status(record, runner_available=await self._runner.is_available())


async def hibernate_idle_sandboxes(
    session_factory: async_sessionmaker[AsyncSession],
    runner: SandboxRunner,
    *,
    storage_gateway: StorageGateway | None = None,
    settings: Settings | None = None,
    idle_minutes: int = SANDBOX_IDLE_TIMEOUT_MINUTES,
) -> int:
    """休眠超过 ``idle_minutes`` 无活动的 running 沙箱，先把 /workspace 快照回传 COS。

    OPS: 由 `yusuo serve` 的生命周期钩子调用；快照失败时跳过该群并保留容器，防止未持久化数据丢失。
    """
    cutoff = _utc_now() - timedelta(minutes=idle_minutes)
    hibernated = 0
    async with session_factory() as session:
        records = (
            (
                await session.execute(
                    select(GroupSandbox).where(GroupSandbox.status == SandboxStatus.RUNNING.value)
                )
            )
            .scalars()
            .all()
        )
        for record in records:
            last = record.last_active_at
            if last is not None and last.tzinfo is None:
                last = last.replace(tzinfo=UTC)
            if last is not None and last > cutoff:
                continue
            if record.container_id:
                if storage_gateway is not None:
                    service = SandboxService(
                        session=session,
                        settings=settings or Settings(),
                        storage_gateway=storage_gateway,
                        runner=runner,
                    )
                    try:
                        await service.snapshot_record(record)
                    except Exception:
                        _LOGGER.warning(
                            "sandbox_idle_snapshot_failed",
                            group_id=str(record.group_id),
                            exc_info=True,
                        )
                        continue
                try:
                    await runner.stop(record.container_id)
                except SandboxRunnerError:
                    _LOGGER.warning(
                        "sandbox_idle_stop_failed",
                        group_id=str(record.group_id),
                        exc_info=True,
                    )
                    continue
            record.container_id = None
            record.status = SandboxStatus.SLEEPING.value
            record.updated_at = _utc_now()
            hibernated += 1
        await session.commit()
    return hibernated
