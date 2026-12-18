"""
模块职责: 实现 5 GB 个人云盘事务配额闭环、私有桶服务端流式代理上传/分片断点续传/下载与 14 天回收站。
关键依赖: SQLAlchemy 2.0 (SELECT ... FOR UPDATE), StorageGateway, core.config。
安全不变量:
  1. # INVARIANT: 任何配额预占、转正、回滚与彻底删除必须在用户行锁 (FOR UPDATE + 进程内用户锁) 内执行，严禁突破 5 GB。
  2. # SECURITY: 流式上传边读边计真实字节与 SHA-256，超出预占 size_bytes 瞬间立即中止并回滚预占，绝不耗尽磁盘或内存。
  3. # SECURITY: 代理下载强制附带 Content-Disposition: attachment 与 X-Content-Type-Options: nosniff，且绝不暴露私有桶信息。
运维关联: # OPS: 95% 总桶水位触发 freeze_95 拒收非关键上传，死守最后 5 GB 保障每日 pg_dump 备份不断链。
"""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.config import Settings
from yusuo_server.core.errors import AppError, ErrorCode
from yusuo_server.core.ids import new_uuid7
from yusuo_server.core.logging import get_logger
from yusuo_server.modules.storage.cos_client import (
    CompletedPart,
    StorageGateway,
    parse_http_range_header,
)
from yusuo_server.modules.storage.models import DriveFile, DriveFileStatus
from yusuo_server.modules.storage.schemas import (
    CreateFolderRequest,
    DeleteDriveFileResponse,
    DriveFileItemResponse,
    DriveFileListResponse,
    DriveUploadInitRequest,
    DriveUploadInitResponse,
    StorageQuotaResponse,
    UploadPartResponse,
    UploadStatusResponse,
    WatermarkLevel,
)
from yusuo_server.modules.storage.vault_service import (
    decode_vault_envelope_b64,
    revoke_grants_for_file,
)
from yusuo_server.modules.users.models import User

_LOGGER = get_logger(__name__)

DRIVE_MULTIPART_THRESHOLD_BYTES = 8 * 1024 * 1024  # 8 MiB 以上默认走分片断点续传
DRIVE_DEFAULT_PART_SIZE_BYTES = 4 * 1024 * 1024  # 4 MiB 单片建议大小
DRIVE_MAX_PART_NUMBER = 10_000
_MULTIPART_SHA256_VERIFY_LIMIT_BYTES = 64 * 1024 * 1024  # 64 MiB 以下合并后额外校验完整 SHA-256


class UserQuotaLockRegistry:
    """进程级每用户异步互斥锁注册表。

    WHY: 生产 PostgreSQL 通过 ``SELECT ... FOR UPDATE`` 保证跨进程/并发事务串行；
    同时叠加轻量级进程内锁可让 SQLite 单元测试与同进程高并发请求提前排队，减少锁竞争。
    """

    def __init__(self) -> None:
        self._locks: dict[uuid.UUID, asyncio.Lock] = {}

    def for_user(self, user_id: uuid.UUID) -> asyncio.Lock:
        """获取指定用户专属的异步互斥锁。"""
        lock = self._locks.get(user_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[user_id] = lock
        return lock


class BucketWatermarkState:
    """进程级 100 GB 私有桶四级水位缓存状态。

    OPS: 由定时巡检任务与超管手动清理刷新；达到 ``freeze_95`` 时拦截非关键云盘上传，
    死守最后 5 GB 保障每日 PostgreSQL 备份不断链。
    """

    def __init__(self, capacity_bytes: int) -> None:
        self.total_bytes: int = 0
        self.capacity_bytes: int = max(capacity_bytes, 1)
        self.usage_ratio: float = 0.0
        self.level: WatermarkLevel = "normal"
        self.object_count: int = 0
        self.prefix_bytes: dict[str, int] = {}
        self.updated_at: datetime | None = None

    def update(
        self,
        *,
        total_bytes: int,
        capacity_bytes: int,
        usage_ratio: float,
        level: WatermarkLevel,
        object_count: int,
        prefix_bytes: dict[str, int],
    ) -> None:
        """原子刷新当前桶占用与水位快照。"""
        self.total_bytes = total_bytes
        self.capacity_bytes = max(capacity_bytes, 1)
        self.usage_ratio = usage_ratio
        self.level = level
        self.object_count = object_count
        self.prefix_bytes = dict(prefix_bytes)
        self.updated_at = datetime.now(UTC)


def build_content_disposition(filename: str) -> str:
    """构造防 XSS 与中文兼容的 ``Content-Disposition: attachment`` 响应头。

    SECURITY: 强制浏览器以附件方式下载而非内联渲染（防御恶意 HTML/SVG 脚本执行）。
    """
    ascii_fallback = "".join(
        ch if 32 <= ord(ch) < 127 and ch not in {'"', "\\", ";"} else "_" for ch in filename
    )
    ascii_fallback = ascii_fallback.strip() or "download.bin"
    encoded_utf8 = quote(filename, safe="")
    return f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded_utf8}"


def _to_drive_item(record: DriveFile) -> DriveFileItemResponse:
    """将 DriveFile ORM 安全投影为对外响应，绝不暴露私有桶物理 object_key。"""
    content_endpoint = (
        f"/v1/files/{record.id}/content"
        if (not record.is_folder and record.status == DriveFileStatus.ACTIVE.value)
        else None
    )
    return DriveFileItemResponse(
        id=record.id,
        parent_id=record.parent_id,
        name=record.name,
        is_folder=record.is_folder,
        is_vault=record.is_vault,
        status=record.status,
        sha256=record.sha256,
        mime_type=record.mime_type,
        size_bytes=record.size_bytes,
        content_endpoint=content_endpoint,
        trashed_at=record.trashed_at,
        created_at=record.created_at,
        updated_at=record.updated_at,
    )


def _to_quota_response(user: User, access_mode: str) -> StorageQuotaResponse:
    """计算当前用户 5 GB 云盘配额可用字节数。"""
    available = max(user.drive_quota_bytes - user.drive_used_bytes - user.drive_reserved_bytes, 0)
    return StorageQuotaResponse(
        quota_bytes=user.drive_quota_bytes,
        used_bytes=user.drive_used_bytes,
        reserved_bytes=user.drive_reserved_bytes,
        available_bytes=available,
        access_mode=access_mode,
    )


class DriveService:
    """个人 5 GB 永久云盘核心服务（默认 server_proxy 私有桶流式代理架构）。"""

    def __init__(
        self,
        *,
        session: AsyncSession,
        storage: StorageGateway,
        settings: Settings,
        quota_locks: UserQuotaLockRegistry,
        proxy_semaphore: asyncio.Semaphore,
        watermark_state: BucketWatermarkState,
    ) -> None:
        """初始化云盘业务服务。"""
        self._session = session
        self._storage = storage
        self._settings = settings
        self._quota_locks = quota_locks
        self._proxy_semaphore = proxy_semaphore
        self._watermark_state = watermark_state

    async def _lock_user(self, user_id: uuid.UUID) -> User:
        """在全新事务内执行 ``SELECT ... FOR UPDATE`` 锁定用户最新配额行。

        INVARIANT: 先通过 ``rollback()`` 结束鉴权依赖开启的只读事务快照并清空 Identity Map，
        再叠加 ``populate_existing=True`` 读取最新已提交值，彻底杜绝并发竞态超卖 5 GB。
        """
        await self._session.rollback()
        stmt = (
            select(User)
            .where(User.id == user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        result = await self._session.execute(stmt)
        user = result.scalar_one_or_none()
        if user is None:
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="目标用户不存在",
                status_code=404,
            )
        return user

    async def _ensure_parent_folder(
        self,
        *,
        user_id: uuid.UUID,
        parent_id: uuid.UUID | None,
    ) -> None:
        """校验目标父目录归属当前用户且处于 active 文件夹状态。"""
        if parent_id is None:
            return
        stmt = select(DriveFile).where(
            DriveFile.id == parent_id,
            DriveFile.user_id == user_id,
            DriveFile.is_folder.is_(True),
            DriveFile.status == DriveFileStatus.ACTIVE.value,
        )
        parent = (await self._session.execute(stmt)).scalar_one_or_none()
        if parent is None:
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="指定的父目录不存在或无权访问",
                status_code=404,
            )

    async def _count_blob_references(
        self,
        *,
        user_id: uuid.UUID,
        object_key: str,
        exclude_file_id: uuid.UUID | None = None,
    ) -> int:
        """统计同一用户在 active/trashed 状态下引用同一 object_key 的文件数。"""
        stmt = select(func.count(DriveFile.id)).where(
            DriveFile.user_id == user_id,
            DriveFile.object_key == object_key,
            DriveFile.status.in_(
                [DriveFileStatus.ACTIVE.value, DriveFileStatus.TRASHED.value],
            ),
        )
        if exclude_file_id is not None:
            stmt = stmt.where(DriveFile.id != exclude_file_id)
        return int((await self._session.execute(stmt)).scalar_one())

    def _ensure_bucket_not_frozen(self) -> None:
        """OPS: 总桶占用 >= 95% 时暂停非关键大文件上传，死守最后 5 GB 给每日 PG 备份。"""
        if self._watermark_state.level == "freeze_95":
            raise AppError(
                code=ErrorCode.WATERMARK_CRITICAL,
                message="对象存储总容量已达 95% 保护红线，暂缓新文件上传以保障数据库备份安全",
                status_code=503,
                details={
                    "watermark_level": self._watermark_state.level,
                    "usage_ratio": self._watermark_state.usage_ratio,
                },
            )

    async def get_quota(self, user_id: uuid.UUID) -> StorageQuotaResponse:
        """读取指定用户的个人 5 GB 配额实时状态。"""
        user = await self._session.get(User, user_id)
        if user is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="用户不存在", status_code=404)
        return _to_quota_response(user, self._storage.access_mode)

    async def create_folder(
        self,
        *,
        user_id: uuid.UUID,
        payload: CreateFolderRequest,
    ) -> DriveFileItemResponse:
        """创建个人云盘虚拟目录。"""
        await self._ensure_parent_folder(user_id=user_id, parent_id=payload.parent_id)
        folder = DriveFile(
            user_id=user_id,
            parent_id=payload.parent_id,
            name=payload.name,
            is_folder=True,
            is_vault=False,
            status=DriveFileStatus.ACTIVE.value,
            size_bytes=0,
        )
        self._session.add(folder)
        await self._session.commit()
        await self._session.refresh(folder)
        return _to_drive_item(folder)

    async def list_files(
        self,
        *,
        user_id: uuid.UUID,
        parent_id: uuid.UUID | None = None,
        status_filter: str = DriveFileStatus.ACTIVE.value,
    ) -> DriveFileListResponse:
        """列举指定目录或回收站中的个人云盘条目。"""
        if status_filter not in {DriveFileStatus.ACTIVE.value, DriveFileStatus.TRASHED.value}:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="仅支持按 active 或 trashed 状态查询文件列表",
                status_code=400,
            )
        stmt = select(DriveFile).where(
            DriveFile.user_id == user_id,
            DriveFile.status == status_filter,
        )
        if status_filter == DriveFileStatus.ACTIVE.value:
            if parent_id is None:
                stmt = stmt.where(DriveFile.parent_id.is_(None))
            else:
                stmt = stmt.where(DriveFile.parent_id == parent_id)
        stmt = stmt.order_by(DriveFile.is_folder.desc(), DriveFile.created_at.desc())
        rows = list((await self._session.execute(stmt)).scalars().all())
        quota = await self.get_quota(user_id)
        return DriveFileListResponse(
            items=[_to_drive_item(r) for r in rows],
            quota=quota,
        )

    async def init_upload(
        self,
        *,
        user_id: uuid.UUID,
        payload: DriveUploadInitRequest,
    ) -> DriveUploadInitResponse:
        """初始化 5 GB 云盘上传预占会话（支持同用户 SHA-256 秒传与行锁防超配）。

        INVARIANT:
          1. 同用户已存在同 ``sha256`` 完整 blob 时直接创建元数据引用（0 额外落桶与配额增量）；
          2. 否则在 ``SELECT ... FOR UPDATE`` 行锁下校验 ``used + reserved + size <= quota`` 并预占。
        """
        self._ensure_bucket_not_frozen()
        vault_envelope_bytes: bytes | None = None
        if payload.is_vault:
            if payload.vault_envelope_b64 is None:
                raise AppError(
                    code=ErrorCode.BAD_REQUEST,
                    message="量子保险箱密文上传必须同时提交 vault_envelope_b64",
                    status_code=400,
                )
            vault_envelope_bytes = decode_vault_envelope_b64(payload.vault_envelope_b64)
        elif payload.vault_envelope_b64 is not None:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="非保险箱文件不得携带 vault_envelope_b64",
                status_code=400,
            )

        async with self._quota_locks.for_user(user_id):
            await self._ensure_parent_folder(user_id=user_id, parent_id=payload.parent_id)
            user = await self._lock_user(user_id)
            # SECURITY: 客户端保险箱密文 AAD 绑定客户端生成的 vault_id（信封内认证），
            # 因此服务端 file_id 不能充当 AAD；但保险箱仍禁止秒传复用旧密文，且每个
            # 保险箱文件必须使用独立对象 Key，避免同 SHA 覆盖已有密文。
            object_key = (
                f"users/{user_id}/vault/{new_uuid7()}/blobs/{payload.sha256}"
                if payload.is_vault
                else f"users/{user_id}/blobs/{payload.sha256}"
            )

            # 1) 同用户 SHA-256 秒传检测（验证物理对象确实仍在私有桶内）
            existing_stmt = (
                select(DriveFile)
                .where(
                    DriveFile.user_id == user_id,
                    DriveFile.sha256 == payload.sha256,
                    DriveFile.size_bytes == payload.size_bytes,
                    DriveFile.is_vault == payload.is_vault,
                    DriveFile.status == DriveFileStatus.ACTIVE.value,
                )
                .limit(1)
            )
            existing = (await self._session.execute(existing_stmt)).scalar_one_or_none()
            if existing is not None and existing.object_key and not payload.is_vault:
                head_meta = await self._storage.head_object(existing.object_key)
                if head_meta is not None and head_meta.size_bytes == payload.size_bytes:
                    dedup_record = DriveFile(
                        user_id=user_id,
                        parent_id=payload.parent_id,
                        name=payload.name,
                        is_folder=False,
                        is_vault=payload.is_vault,
                        status=DriveFileStatus.ACTIVE.value,
                        object_key=existing.object_key,
                        sha256=payload.sha256,
                        mime_type=payload.mime_type,
                        size_bytes=payload.size_bytes,
                        vault_envelope=vault_envelope_bytes,
                    )
                    self._session.add(dedup_record)
                    await self._session.commit()
                    await self._session.refresh(dedup_record)
                    _LOGGER.info(
                        "drive_upload_instant_dedup",
                        user_id=str(user_id),
                        file_id=str(dedup_record.id),
                        size_bytes=payload.size_bytes,
                    )
                    return DriveUploadInitResponse(
                        file=_to_drive_item(dedup_record),
                        instant_dedup=True,
                        access_mode=self._storage.access_mode,
                        upload_strategy="single",
                        part_size_bytes=DRIVE_DEFAULT_PART_SIZE_BYTES,
                        upload_endpoint=None,
                        complete_endpoint=None,
                    )

            # 2) 行锁严格配额校验：used + reserved + requested <= quota
            projected = user.drive_used_bytes + user.drive_reserved_bytes + payload.size_bytes
            if projected > user.drive_quota_bytes:
                raise AppError(
                    code=ErrorCode.QUOTA_EXCEEDED,
                    message="个人 5 GB 云盘剩余配额不足，请清理回收站或删除旧文件后重试",
                    status_code=403,
                    details={
                        "quota_bytes": user.drive_quota_bytes,
                        "used_bytes": user.drive_used_bytes,
                        "reserved_bytes": user.drive_reserved_bytes,
                        "requested_bytes": payload.size_bytes,
                    },
                )

            use_multipart = (
                payload.use_multipart
                if payload.use_multipart is not None
                else payload.size_bytes > DRIVE_MULTIPART_THRESHOLD_BYTES
            )
            upload_id: str | None = None
            if use_multipart:
                upload_id = await self._storage.create_multipart_upload(
                    object_key,
                    content_type=payload.mime_type,
                )

            user.drive_reserved_bytes += payload.size_bytes
            pending_file = DriveFile(
                user_id=user_id,
                parent_id=payload.parent_id,
                name=payload.name,
                is_folder=False,
                is_vault=payload.is_vault,
                status=DriveFileStatus.PENDING.value,
                object_key=object_key,
                sha256=payload.sha256,
                mime_type=payload.mime_type,
                size_bytes=payload.size_bytes,
                upload_id=upload_id,
                uploaded_parts_json={},
                vault_envelope=vault_envelope_bytes,
            )
            self._session.add(pending_file)
            await self._session.commit()
            await self._session.refresh(pending_file)

            if use_multipart:
                upload_endpoint = f"/v1/files/{pending_file.id}/parts/{{part_number}}"
                complete_endpoint = f"/v1/files/{pending_file.id}/complete"
                strategy = "multipart"
            else:
                upload_endpoint = f"/v1/files/{pending_file.id}/content"
                complete_endpoint = None
                strategy = "single"

            return DriveUploadInitResponse(
                file=_to_drive_item(pending_file),
                instant_dedup=False,
                access_mode=self._storage.access_mode,
                upload_strategy=strategy,
                part_size_bytes=DRIVE_DEFAULT_PART_SIZE_BYTES,
                upload_endpoint=upload_endpoint,
                complete_endpoint=complete_endpoint,
            )

    async def _abort_and_release_pending(
        self,
        *,
        user_id: uuid.UUID,
        file_id: uuid.UUID,
        delete_object_if_unreferenced: bool = False,
    ) -> None:
        """失败或篡改拦截后回滚预占配额、中止 COS 分片并标记记录为 purged。"""
        async with self._quota_locks.for_user(user_id):
            user = await self._lock_user(user_id)
            record = await self._session.get(DriveFile, file_id)
            if record is None or record.status != DriveFileStatus.PENDING.value:
                return
            upload_id = record.upload_id
            object_key = record.object_key
            reserved_size = record.size_bytes

            record.status = DriveFileStatus.PURGED.value
            record.upload_id = None
            user.drive_reserved_bytes = max(user.drive_reserved_bytes - reserved_size, 0)
            remaining_refs = (
                await self._count_blob_references(
                    user_id=user_id,
                    object_key=object_key,
                    exclude_file_id=record.id,
                )
                if object_key
                else 0
            )
            await self._session.commit()

        if upload_id and object_key:
            try:
                await self._storage.abort_multipart_upload(object_key, upload_id)
            except Exception:
                _LOGGER.warning("abort_multipart_cleanup_failed", file_id=str(file_id))
        if delete_object_if_unreferenced and object_key and remaining_refs == 0:
            try:
                await self._storage.delete_object(object_key)
            except Exception:
                _LOGGER.warning("delete_object_cleanup_failed", file_id=str(file_id))

    async def upload_single_stream(
        self,
        *,
        user_id: uuid.UUID,
        file_id: uuid.UUID,
        body_stream: AsyncIterator[bytes],
    ) -> DriveFileItemResponse:
        """单次流式代理上传至私有桶（边读边计字节与 SHA-256，超限瞬间截断回滚）。

        SECURITY: 内存中仅保留 64 KiB 流式块，实际字节超出预占 ``size_bytes`` 立即中止。
        """
        record = await self._session.get(DriveFile, file_id)
        if record is None or record.user_id != user_id:
            raise AppError(code=ErrorCode.NOT_FOUND, message="上传会话不存在", status_code=404)
        if record.status != DriveFileStatus.PENDING.value or record.upload_id is not None:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="该文件不处于单次待上传状态",
                status_code=409,
            )
        if not record.object_key or not record.sha256:
            raise AppError(
                code=ErrorCode.INTERNAL_ERROR,
                message="上传会话元数据不完整",
                status_code=500,
            )

        expected_size = record.size_bytes
        expected_sha = record.sha256
        object_key = record.object_key
        mime_type = record.mime_type or "application/octet-stream"

        cache_dir = await asyncio.to_thread(Path(self._settings.host_cache_dir).resolve)
        await asyncio.to_thread(cache_dir.mkdir, parents=True, exist_ok=True)
        spool_path = cache_dir / f"drive_upload_{file_id.hex}_{uuid.uuid4().hex}.spool"

        async with self._proxy_semaphore:
            hasher = hashlib.sha256()
            actual_bytes = 0
            try:
                fp = await asyncio.to_thread(spool_path.open, "wb")
                try:
                    async for chunk in body_stream:
                        if not chunk:
                            continue
                        actual_bytes += len(chunk)
                        # SECURITY: 谎报小体积却灌入大流时，超限瞬间立刻截断并释放预占
                        if actual_bytes > expected_size:
                            await self._abort_and_release_pending(user_id=user_id, file_id=file_id)
                            raise AppError(
                                code=ErrorCode.SIZE_MISMATCH,
                                message="实际上传体积超出预占声明大小，已拒绝并释放预占配额",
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
                    await self._abort_and_release_pending(user_id=user_id, file_id=file_id)
                    raise AppError(
                        code=ErrorCode.SIZE_MISMATCH,
                        message="实际上传体积与声明大小不一致，已释放预占配额",
                        status_code=400,
                        details={
                            "expected_bytes": expected_size,
                            "received_bytes": actual_bytes,
                        },
                    )

                computed_sha = hasher.hexdigest()
                if computed_sha != expected_sha:
                    await self._abort_and_release_pending(user_id=user_id, file_id=file_id)
                    raise AppError(
                        code=ErrorCode.CHECKSUM_MISMATCH,
                        message="文件 SHA-256 校验未通过，已拒绝落盘并释放预占配额",
                        status_code=400,
                    )

                await self._storage.put_object_file(
                    object_key,
                    spool_path,
                    content_type=mime_type,
                )
            finally:
                await asyncio.to_thread(spool_path.unlink, True)

        # INVARIANT: 私有桶内网 HEAD 验真真实字节数，再在用户行锁下把 reserved 转为 used
        head_meta = await self._storage.head_object(object_key)
        if head_meta is None or head_meta.size_bytes != expected_size:
            await self._abort_and_release_pending(
                user_id=user_id,
                file_id=file_id,
                delete_object_if_unreferenced=True,
            )
            raise AppError(
                code=ErrorCode.SIZE_MISMATCH,
                message="私有对象存储 HEAD 字节验真失败，已回滚预占",
                status_code=400,
            )

        async with self._quota_locks.for_user(user_id):
            user = await self._lock_user(user_id)
            fresh = await self._session.get(DriveFile, file_id)
            if fresh is None or fresh.status != DriveFileStatus.PENDING.value:
                raise AppError(
                    code=ErrorCode.CONFLICT,
                    message="上传会话已失效或被其他请求完成",
                    status_code=409,
                )
            existing_refs = await self._count_blob_references(
                user_id=user_id,
                object_key=object_key,
                exclude_file_id=fresh.id,
            )
            fresh.status = DriveFileStatus.ACTIVE.value
            fresh.size_bytes = head_meta.size_bytes
            user.drive_reserved_bytes = max(user.drive_reserved_bytes - expected_size, 0)
            if existing_refs == 0:
                user.drive_used_bytes += head_meta.size_bytes
            await self._session.commit()
            await self._session.refresh(fresh)
            return _to_drive_item(fresh)

    async def upload_part_stream(
        self,
        *,
        user_id: uuid.UUID,
        file_id: uuid.UUID,
        part_number: int,
        body_stream: AsyncIterator[bytes],
    ) -> UploadPartResponse:
        """上传单个分片至私有桶（支持任意顺序断点续传与实时防超限截断）。"""
        if part_number < 1 or part_number > DRIVE_MAX_PART_NUMBER:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message=f"part_number 必须位于 1 到 {DRIVE_MAX_PART_NUMBER} 之间",
                status_code=400,
            )
        record = await self._session.get(DriveFile, file_id)
        if record is None or record.user_id != user_id:
            raise AppError(code=ErrorCode.NOT_FOUND, message="分片上传会话不存在", status_code=404)
        if record.status != DriveFileStatus.PENDING.value or not record.upload_id:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="该文件不处于分片上传中状态",
                status_code=409,
            )
        if not record.object_key:
            raise AppError(code=ErrorCode.INTERNAL_ERROR, message="缺少存储路径", status_code=500)

        parts_map = dict(record.uploaded_parts_json or {})
        other_parts_bytes = sum(
            int(info.get("size_bytes", 0))
            for key, info in parts_map.items()
            if key != str(part_number)
        )
        max_allowed_for_part = record.size_bytes - other_parts_bytes
        if max_allowed_for_part <= 0:
            await self._abort_and_release_pending(user_id=user_id, file_id=file_id)
            raise AppError(
                code=ErrorCode.SIZE_MISMATCH,
                message="分片累计体积超出预占大小，已中止上传并释放预占",
                status_code=400,
            )

        async with self._proxy_semaphore:
            buf = bytearray()
            async for chunk in body_stream:
                if not chunk:
                    continue
                if len(buf) + len(chunk) > max_allowed_for_part:
                    await self._abort_and_release_pending(user_id=user_id, file_id=file_id)
                    raise AppError(
                        code=ErrorCode.SIZE_MISMATCH,
                        message="分片上传累计体积超过预占声明大小，已中止并释放预占配额",
                        status_code=400,
                        details={
                            "expected_bytes": record.size_bytes,
                            "received_bytes": other_parts_bytes + len(buf) + len(chunk),
                        },
                    )
                buf.extend(chunk)

            if not buf:
                raise AppError(
                    code=ErrorCode.BAD_REQUEST,
                    message="分片内容不能为空",
                    status_code=400,
                )

            etag = await self._storage.upload_part(
                record.object_key,
                record.upload_id,
                part_number,
                bytes(buf),
            )

        async with self._quota_locks.for_user(user_id):
            fresh = await self._session.get(DriveFile, file_id)
            if fresh is None or fresh.status != DriveFileStatus.PENDING.value:
                raise AppError(
                    code=ErrorCode.CONFLICT,
                    message="分片上传会话已结束或被中止",
                    status_code=409,
                )
            updated_parts = dict(fresh.uploaded_parts_json or {})
            updated_parts[str(part_number)] = {"etag": etag, "size_bytes": len(buf)}
            fresh.uploaded_parts_json = updated_parts
            await self._session.commit()

        uploaded_nums = sorted(int(k) for k in updated_parts)
        total_uploaded = sum(int(v.get("size_bytes", 0)) for v in updated_parts.values())
        return UploadPartResponse(
            file_id=file_id,
            part_number=part_number,
            size_bytes=len(buf),
            etag=etag,
            uploaded_parts=uploaded_nums,
            total_uploaded_bytes=total_uploaded,
        )

    async def get_upload_status(
        self,
        *,
        user_id: uuid.UUID,
        file_id: uuid.UUID,
    ) -> UploadStatusResponse:
        """查询断点续传当前已完成的分片列表与累计字节数。"""
        record = await self._session.get(DriveFile, file_id)
        if record is None or record.user_id != user_id:
            raise AppError(code=ErrorCode.NOT_FOUND, message="上传会话不存在", status_code=404)
        parts_map = dict(record.uploaded_parts_json or {})
        uploaded_nums = sorted(int(k) for k in parts_map)
        total_uploaded = sum(int(v.get("size_bytes", 0)) for v in parts_map.values())
        return UploadStatusResponse(
            file_id=record.id,
            status=record.status,
            expected_size_bytes=record.size_bytes,
            uploaded_parts=uploaded_nums,
            total_uploaded_bytes=total_uploaded,
        )

    async def complete_multipart_upload(
        self,
        *,
        user_id: uuid.UUID,
        file_id: uuid.UUID,
    ) -> DriveFileItemResponse:
        """合并私有桶所有分片、执行内网 HEAD 验真与 SHA-256 校验并转正扣减配额。"""
        record = await self._session.get(DriveFile, file_id)
        if record is None or record.user_id != user_id:
            raise AppError(code=ErrorCode.NOT_FOUND, message="分片上传会话不存在", status_code=404)
        if record.status != DriveFileStatus.PENDING.value or not record.upload_id:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="该文件不处于待合并的分片状态",
                status_code=409,
            )
        if not record.object_key:
            raise AppError(code=ErrorCode.INTERNAL_ERROR, message="缺少存储路径", status_code=500)

        parts_map = dict(record.uploaded_parts_json or {})
        if not parts_map:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="尚未上传任何分片，无法合并",
                status_code=400,
            )

        total_part_bytes = sum(int(v.get("size_bytes", 0)) for v in parts_map.values())
        if total_part_bytes != record.size_bytes:
            await self._abort_and_release_pending(user_id=user_id, file_id=file_id)
            raise AppError(
                code=ErrorCode.SIZE_MISMATCH,
                message="分片总字节数与预占声明不符，已中止分片并释放预占",
                status_code=400,
                details={
                    "expected_bytes": record.size_bytes,
                    "uploaded_bytes": total_part_bytes,
                },
            )

        completed_parts = [
            CompletedPart(part_number=int(k), etag=str(v["etag"])) for k, v in parts_map.items()
        ]
        meta = await self._storage.complete_multipart_upload(
            record.object_key,
            record.upload_id,
            completed_parts,
        )

        # INVARIANT: 合并后执行内网 HEAD 真实字节数校验；64 MiB 以下额外流式校验 SHA-256
        if meta.size_bytes != record.size_bytes:
            await self._abort_and_release_pending(
                user_id=user_id,
                file_id=file_id,
                delete_object_if_unreferenced=True,
            )
            raise AppError(
                code=ErrorCode.SIZE_MISMATCH,
                message="合并对象真实体积与声明大小不符，已回滚删除",
                status_code=400,
            )

        if record.sha256 and meta.size_bytes <= _MULTIPART_SHA256_VERIFY_LIMIT_BYTES:
            # WHY: 64 MiB 以下经同地域免费内网做一次端到端 SHA-256 复核，防止分片错序或篡改
            hasher = hashlib.sha256()
            async for chunk in self._storage.open_object_stream(record.object_key):
                hasher.update(chunk)
            if hasher.hexdigest() != record.sha256:
                await self._abort_and_release_pending(
                    user_id=user_id,
                    file_id=file_id,
                    delete_object_if_unreferenced=True,
                )
                raise AppError(
                    code=ErrorCode.CHECKSUM_MISMATCH,
                    message="合并文件 SHA-256 校验失败，已回滚删除",
                    status_code=400,
                )

        async with self._quota_locks.for_user(user_id):
            user = await self._lock_user(user_id)
            fresh = await self._session.get(DriveFile, file_id)
            if fresh is None or fresh.status != DriveFileStatus.PENDING.value:
                raise AppError(
                    code=ErrorCode.CONFLICT,
                    message="分片上传会话已失效",
                    status_code=409,
                )
            existing_refs = await self._count_blob_references(
                user_id=user_id,
                object_key=record.object_key,
                exclude_file_id=fresh.id,
            )
            fresh.status = DriveFileStatus.ACTIVE.value
            fresh.upload_id = None
            fresh.size_bytes = meta.size_bytes
            user.drive_reserved_bytes = max(user.drive_reserved_bytes - record.size_bytes, 0)
            if existing_refs == 0:
                user.drive_used_bytes += meta.size_bytes
            await self._session.commit()
            await self._session.refresh(fresh)
            return _to_drive_item(fresh)

    async def prepare_download(
        self,
        *,
        user_id: uuid.UUID,
        file_id: uuid.UUID,
        range_header: str | None,
    ) -> tuple[DriveFile, tuple[int, int] | None, int]:
        """校验归属权与文件状态并解析可选 Range 字节区间，供路由流式代理返回。"""
        record = await self._session.get(DriveFile, file_id)
        if record is None or record.user_id != user_id:
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="文件不存在或无权访问",
                status_code=404,
            )
        if (
            record.is_folder
            or record.status != DriveFileStatus.ACTIVE.value
            or not record.object_key
        ):
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="该条目不可下载（可能为目录、已移入回收站或尚未上传完成）",
                status_code=404,
            )
        head_meta = await self._storage.head_object(record.object_key)
        if head_meta is None:
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="私有桶内找不到对应文件内容",
                status_code=404,
            )
        byte_range: tuple[int, int] | None = None
        if range_header:
            byte_range = parse_http_range_header(range_header, head_meta.size_bytes)
        return record, byte_range, head_meta.size_bytes

    async def stream_download(
        self,
        *,
        object_key: str,
        byte_range: tuple[int, int] | None,
    ) -> AsyncIterator[bytes]:
        """在并发信号量保护下经同地域内网 64 KiB 块流式读出私有桶对象。"""
        async with self._proxy_semaphore:
            async for chunk in self._storage.open_object_stream(
                object_key,
                byte_range=byte_range,
            ):
                yield chunk

    async def delete_file(
        self,
        *,
        user_id: uuid.UUID,
        file_id: uuid.UUID,
        permanent: bool = False,
    ) -> DeleteDriveFileResponse:
        """删除文件：默认进入 14 天回收站；``permanent=True`` 时彻底删除并按引用计数释放配额。"""
        physically_deleted = False
        freed_bytes = 0
        key_to_delete: str | None = None

        async with self._quota_locks.for_user(user_id):
            user = await self._lock_user(user_id)
            record = await self._session.get(DriveFile, file_id)
            if record is None or record.user_id != user_id:
                raise AppError(code=ErrorCode.NOT_FOUND, message="文件不存在", status_code=404)
            if record.status == DriveFileStatus.PURGED.value:
                return DeleteDriveFileResponse(
                    file_id=record.id,
                    status=record.status,
                    physically_deleted=False,
                    freed_quota_bytes=0,
                )

            if not permanent and record.status == DriveFileStatus.ACTIVE.value:
                revoked_at = datetime.now(UTC)
                record.status = DriveFileStatus.TRASHED.value
                record.trashed_at = revoked_at
                await revoke_grants_for_file(
                    self._session,
                    file_id=record.id,
                    revoked_at=revoked_at,
                )
                await self._session.commit()
                return DeleteDriveFileResponse(
                    file_id=record.id,
                    status=record.status,
                    physically_deleted=False,
                    freed_quota_bytes=0,
                )

            # 彻底删除（允许从 pending/active/trashed 直接物理清除）
            was_pending = record.status == DriveFileStatus.PENDING.value
            upload_id = record.upload_id
            object_key = record.object_key
            size_bytes = record.size_bytes

            record.status = DriveFileStatus.PURGED.value
            record.upload_id = None
            record.trashed_at = None
            await revoke_grants_for_file(self._session, file_id=record.id)

            if was_pending:
                user.drive_reserved_bytes = max(user.drive_reserved_bytes - size_bytes, 0)
            elif not record.is_folder and object_key:
                remaining_refs = await self._count_blob_references(
                    user_id=user_id,
                    object_key=object_key,
                    exclude_file_id=record.id,
                )
                if remaining_refs == 0:
                    key_to_delete = object_key
                    freed_bytes = size_bytes
                    user.drive_used_bytes = max(user.drive_used_bytes - size_bytes, 0)
            await self._session.commit()

        if was_pending and upload_id and object_key:
            await self._storage.abort_multipart_upload(object_key, upload_id)
        if key_to_delete is not None:
            await self._storage.delete_object(key_to_delete)
            physically_deleted = True

        return DeleteDriveFileResponse(
            file_id=file_id,
            status=DriveFileStatus.PURGED.value,
            physically_deleted=physically_deleted,
            freed_quota_bytes=freed_bytes,
        )

    async def restore_file(
        self,
        *,
        user_id: uuid.UUID,
        file_id: uuid.UUID,
    ) -> DriveFileItemResponse:
        """从 14 天回收站恢复误删文件。"""
        record = await self._session.get(DriveFile, file_id)
        if record is None or record.user_id != user_id:
            raise AppError(code=ErrorCode.NOT_FOUND, message="文件不存在", status_code=404)
        if record.status != DriveFileStatus.TRASHED.value:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="仅回收站中的文件可执行恢复操作",
                status_code=409,
            )
        record.status = DriveFileStatus.ACTIVE.value
        record.trashed_at = None
        await self._session.commit()
        await self._session.refresh(record)
        return _to_drive_item(record)

    async def ingest_via_internal_copy(
        self,
        *,
        user_id: uuid.UUID,
        source_object_key: str,
        name: str,
        sha256: str,
        size_bytes: int,
        mime_type: str,
        parent_id: uuid.UUID | None = None,
    ) -> DriveFileItemResponse:
        """经同地域免费内网 ``CopyObject`` 将聊天附件零流量转存至个人 5 GB 云盘。

        INVARIANT: 同样遵循用户行锁配额校验与同用户 SHA-256 秒传去重不变量。
        """
        self._ensure_bucket_not_frozen()
        async with self._quota_locks.for_user(user_id):
            await self._ensure_parent_folder(user_id=user_id, parent_id=parent_id)
            user = await self._lock_user(user_id)
            dest_key = f"users/{user_id}/blobs/{sha256}"

            existing_refs = await self._count_blob_references(
                user_id=user_id,
                object_key=dest_key,
            )
            need_copy = True
            if existing_refs > 0:
                existing_meta = await self._storage.head_object(dest_key)
                if existing_meta is not None and existing_meta.size_bytes == size_bytes:
                    need_copy = False

            if need_copy:
                projected = user.drive_used_bytes + user.drive_reserved_bytes + size_bytes
                if projected > user.drive_quota_bytes:
                    raise AppError(
                        code=ErrorCode.QUOTA_EXCEEDED,
                        message="个人 5 GB 云盘剩余配额不足，无法转存该聊天附件",
                        status_code=403,
                        details={
                            "quota_bytes": user.drive_quota_bytes,
                            "used_bytes": user.drive_used_bytes,
                            "reserved_bytes": user.drive_reserved_bytes,
                            "requested_bytes": size_bytes,
                        },
                    )
                copied = await self._storage.copy_object(source_object_key, dest_key)
                actual_size = copied.size_bytes
                user.drive_used_bytes += actual_size
            else:
                actual_size = size_bytes

            new_file = DriveFile(
                user_id=user_id,
                parent_id=parent_id,
                name=name,
                is_folder=False,
                is_vault=False,
                status=DriveFileStatus.ACTIVE.value,
                object_key=dest_key,
                sha256=sha256,
                mime_type=mime_type,
                size_bytes=actual_size,
            )
            self._session.add(new_file)
            await self._session.commit()
            await self._session.refresh(new_file)
            return _to_drive_item(new_file)
