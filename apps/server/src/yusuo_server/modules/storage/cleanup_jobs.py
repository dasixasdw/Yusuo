"""
模块职责: 实现 APScheduler 双层定时清理调度与 100 GB 私有桶四级水位自愈巡检引擎。
关键依赖: APScheduler (AsyncIOScheduler), StorageGateway, SQLAlchemy 2.0。
安全不变量:
  1. 清理回收站到期文件或超时孤儿上传时，必须在用户行锁下精确扣减/退还配额，绝不产生负配额或错删共享引用。
  2. 每日 PostgreSQL 备份经同地域免费内网上传至私有桶 backups/postgres/，绝不向日志打印数据库连接密码。
运维关联:
  - host_cache_lru_clean (30m): 清理宿主机 /app/cache 超 2h 或超 2 GB 临时缓冲；
  - orphan_upload_abort (1h): 中止超 2h 未完成 pending 上传并退还 drive_reserved_bytes；
  - postgres_backup (每日 03:00): pg_dump + zstd 内网备份并轮转保留 14 天；
  - chat_media_and_events_purge (每日 03:05): 清理过期/撤回/零引用 chat-media/ 对象；
  - trash_and_quota_reconcile (每日 03:15): 物理清理 14 天回收站、校对全站配额、扫描 70%/75%/85%/95% 水位。
"""

from __future__ import annotations

import asyncio
import os
import shutil
import tempfile
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse

from apscheduler.schedulers.asyncio import AsyncIOScheduler  # type: ignore[import-untyped]
from apscheduler.triggers.cron import CronTrigger  # type: ignore[import-untyped]
from apscheduler.triggers.interval import IntervalTrigger  # type: ignore[import-untyped]
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from yusuo_server.core.config import Settings
from yusuo_server.core.logging import get_logger
from yusuo_server.modules.storage.cos_client import StorageGateway
from yusuo_server.modules.storage.drive_service import BucketWatermarkState, UserQuotaLockRegistry
from yusuo_server.modules.storage.models import (
    AttachmentStatus,
    ChatAttachment,
    DriveFile,
    DriveFileStatus,
)
from yusuo_server.modules.storage.schemas import StorageCleanupReportResponse
from yusuo_server.modules.storage.vault_service import revoke_grants_for_file
from yusuo_server.modules.sync.service import SyncService
from yusuo_server.modules.users.models import User

_LOGGER = get_logger(__name__)

ORPHAN_UPLOAD_TTL = timedelta(hours=2)
TRASH_RETENTION_TTL = timedelta(days=14)
PG_BACKUP_RETENTION_DAYS = 14


def _as_utc(dt: datetime) -> datetime:
    """将 SQLite 无时区时间统一补齐为 UTC 以便严格比较。"""
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _clean_host_cache_sync(
    cache_dir: Path,
    *,
    max_bytes: int,
    ttl_seconds: int,
    now_ts: float,
) -> tuple[int, int]:
    """同步扫描宿主机临时缓存目录：先清超 TTL 文件，再按最旧 mtime 执行 LRU 淘汰至 max_bytes 以内。"""
    if not cache_dir.exists():
        return 0, 0

    deleted_files = 0
    freed_bytes = 0
    remaining: list[tuple[float, int, Path]] = []

    for path in cache_dir.rglob("*"):
        if not path.is_file():
            continue
        try:
            stat = path.stat()
        except OSError:
            continue
        age = now_ts - stat.st_mtime
        if age >= ttl_seconds:
            try:
                path.unlink(missing_ok=True)
                deleted_files += 1
                freed_bytes += stat.st_size
            except OSError:
                continue
        else:
            remaining.append((stat.st_mtime, stat.st_size, path))

    total_remaining = sum(size for _, size, _ in remaining)
    if total_remaining > max_bytes:
        # 按最久未修改优先淘汰
        remaining.sort(key=lambda item: item[0])
        for _, size, path in remaining:
            if total_remaining <= max_bytes:
                break
            try:
                path.unlink(missing_ok=True)
                deleted_files += 1
                freed_bytes += size
                total_remaining -= size
            except OSError:
                continue

    return deleted_files, freed_bytes


class StorageCleanupManager:
    """封装全部双层定时清理任务与 APScheduler 生命周期管理器。"""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        storage: StorageGateway,
        settings: Settings,
        quota_locks: UserQuotaLockRegistry,
        watermark_state: BucketWatermarkState,
    ) -> None:
        """初始化定时清理管理器。"""
        self._session_factory = session_factory
        self._storage = storage
        self._settings = settings
        self._quota_locks = quota_locks
        self._watermark_state = watermark_state
        self._scheduler: AsyncIOScheduler | None = None

    @property
    def is_running(self) -> bool:
        """返回 APScheduler 后台调度器是否正在运行（供 /readyz 探针上报）。"""
        return bool(self._scheduler is not None and self._scheduler.running)

    def start(self) -> None:
        """注册 5 个分层清理任务并启动 AsyncIOScheduler。"""
        if not self._settings.storage_enable_scheduler:
            return
        if self._scheduler is not None and self._scheduler.running:
            return

        scheduler = AsyncIOScheduler(timezone="Asia/Shanghai")
        scheduler.add_job(
            self.run_host_cache_lru_clean,
            trigger=IntervalTrigger(minutes=30),
            id="host_cache_lru_clean",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
        scheduler.add_job(
            self.run_orphan_upload_abort,
            trigger=IntervalTrigger(hours=1),
            id="orphan_upload_abort",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
        scheduler.add_job(
            self.run_postgres_backup,
            trigger=CronTrigger(hour=3, minute=0),
            id="postgres_backup",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
        scheduler.add_job(
            self.run_chat_media_and_events_purge,
            trigger=CronTrigger(hour=3, minute=5),
            id="chat_media_and_events_purge",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
        scheduler.add_job(
            self.run_trash_and_quota_reconcile,
            trigger=CronTrigger(hour=3, minute=15),
            id="trash_and_quota_reconcile",
            replace_existing=True,
            max_instances=1,
            coalesce=True,
        )
        scheduler.start()
        self._scheduler = scheduler
        _LOGGER.info("storage_cleanup_scheduler_started", jobs=5)

    def stop(self) -> None:
        """优雅关闭 APScheduler 调度器。"""
        if self._scheduler is not None and self._scheduler.running:
            self._scheduler.shutdown(wait=False)
            _LOGGER.info("storage_cleanup_scheduler_stopped")
        self._scheduler = None

    async def run_host_cache_lru_clean(
        self,
        *,
        now: datetime | None = None,
    ) -> tuple[int, int]:
        """任务 1（每 30m）：清理宿主机临时流式缓冲目录中超 2h 或超 2 GiB 的旧文件。"""
        resolved_now = now or datetime.now(UTC)
        cache_dir = await asyncio.to_thread(Path(self._settings.host_cache_dir).resolve)
        deleted, freed = await asyncio.to_thread(
            _clean_host_cache_sync,
            cache_dir,
            max_bytes=self._settings.host_cache_max_bytes,
            ttl_seconds=self._settings.host_cache_ttl_seconds,
            now_ts=resolved_now.timestamp(),
        )
        if deleted > 0:
            _LOGGER.info(
                "host_cache_lru_cleaned",
                deleted_files=deleted,
                freed_bytes=freed,
            )
        return deleted, freed

    async def run_orphan_upload_abort(
        self,
        *,
        now: datetime | None = None,
        orphan_ttl: timedelta = ORPHAN_UPLOAD_TTL,
    ) -> tuple[int, int, int]:
        """任务 2（每 1h）：中止超时未完成的 pending 上传、回收私有桶碎片并精准退还预占配额。

        Returns:
            ``(aborted_drive_count, released_drive_bytes, aborted_attachment_count)``。
        """
        cutoff = (now or datetime.now(UTC)) - orphan_ttl
        aborted_drive = 0
        released_bytes = 0
        aborted_att = 0

        async with self._session_factory() as session:
            stale_drive_stmt = select(DriveFile).where(
                DriveFile.status == DriveFileStatus.PENDING.value,
                DriveFile.created_at <= cutoff,
            )
            stale_drive_rows = list((await session.execute(stale_drive_stmt)).scalars().all())
            user_groups: dict[uuid.UUID, list[uuid.UUID]] = {}
            for row in stale_drive_rows:
                user_groups.setdefault(row.user_id, []).append(row.id)

        # 按用户维度逐一加锁回收，防止与在线上传并发冲突
        for user_id, file_ids in user_groups.items():
            abort_targets: list[tuple[str, str]] = []
            async with self._quota_locks.for_user(user_id), self._session_factory() as session:
                user_stmt = select(User).where(User.id == user_id).with_for_update()
                user = (await session.execute(user_stmt)).scalar_one_or_none()
                if user is None:
                    continue
                for fid in file_ids:
                    record = await session.get(DriveFile, fid)
                    if (
                        record is None
                        or record.status != DriveFileStatus.PENDING.value
                        or _as_utc(record.created_at) > cutoff
                    ):
                        continue
                    if record.upload_id and record.object_key:
                        abort_targets.append((record.object_key, record.upload_id))
                    release = record.size_bytes
                    record.status = DriveFileStatus.PURGED.value
                    record.upload_id = None
                    user.drive_reserved_bytes = max(user.drive_reserved_bytes - release, 0)
                    aborted_drive += 1
                    released_bytes += release
                await session.commit()

            for object_key, upload_id in abort_targets:
                try:
                    await self._storage.abort_multipart_upload(object_key, upload_id)
                except Exception:
                    _LOGGER.warning("orphan_abort_multipart_failed", upload_id=upload_id)

        # 清理超时未完成的聊天附件 pending 记录
        async with self._session_factory() as session:
            stale_att_stmt = select(ChatAttachment).where(
                ChatAttachment.status == AttachmentStatus.PENDING.value,
                ChatAttachment.created_at <= cutoff,
            )
            stale_atts = list((await session.execute(stale_att_stmt)).scalars().all())
            att_abort_targets: list[tuple[str, str]] = []
            for att in stale_atts:
                if att.upload_id:
                    att_abort_targets.append((att.object_key, att.upload_id))
                att.status = AttachmentStatus.PURGED.value
                att.upload_id = None
                aborted_att += 1
            if stale_atts:
                await session.commit()

        for object_key, upload_id in att_abort_targets:
            try:
                await self._storage.abort_multipart_upload(object_key, upload_id)
            except Exception:
                _LOGGER.warning("orphan_att_abort_failed", upload_id=upload_id)

        if aborted_drive or aborted_att:
            _LOGGER.info(
                "orphan_uploads_aborted",
                aborted_drive=aborted_drive,
                released_bytes=released_bytes,
                aborted_attachments=aborted_att,
            )
        return aborted_drive, released_bytes, aborted_att

    async def run_postgres_backup(self, *, now: datetime | None = None) -> str | None:
        """任务 3（每日 03:00）：执行 ``pg_dump | zstd`` 经内网上传至私有桶 ``backups/postgres/``。

        OPS: 非 PostgreSQL 数据库（如本地 SQLite 单测）或缺少 pg_dump/zstd 时跳过并记录告警，
        不抛出未捕获异常影响调度器运行。
        """
        db_url = self._settings.database_url
        if not db_url.startswith("postgresql"):
            return None
        pg_dump_bin = shutil.which("pg_dump")
        zstd_bin = shutil.which("zstd")
        if not pg_dump_bin or not zstd_bin:
            _LOGGER.warning(
                "postgres_backup_tools_missing",
                has_pg_dump=bool(pg_dump_bin),
                has_zstd=bool(zstd_bin),
            )
            return None

        parsed = urlparse(db_url.replace("postgresql+asyncpg://", "postgresql://", 1))
        resolved_now = now or datetime.now(UTC)
        date_str = resolved_now.strftime("%Y-%m-%d")
        backup_key = f"backups/postgres/{date_str}.sql.zst"

        env = os.environ.copy()
        if parsed.password:
            env["PGPASSWORD"] = parsed.password
        pg_args = [
            pg_dump_bin,
            "-h",
            parsed.hostname or "127.0.0.1",
            "-p",
            str(parsed.port or 5432),
            "-U",
            parsed.username or "yusuo",
            parsed.path.lstrip("/") or "yusuo",
        ]

        with tempfile.TemporaryDirectory(prefix="yusuo_pg_backup_") as tmp_dir:
            sql_path = Path(tmp_dir) / f"{date_str}.sql"
            zst_path = Path(tmp_dir) / f"{date_str}.sql.zst"

            # 1) pg_dump 导出到临时文件
            proc = await asyncio.create_subprocess_exec(
                *pg_args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            stdout_bytes, stderr_bytes = await proc.communicate()
            if proc.returncode != 0:
                _LOGGER.error(
                    "postgres_backup_pg_dump_failed",
                    returncode=proc.returncode,
                    stderr_bytes=len(stderr_bytes),
                )
                return None
            await asyncio.to_thread(sql_path.write_bytes, stdout_bytes)

            # 2) zstd 高压缩比打包
            z_proc = await asyncio.create_subprocess_exec(
                zstd_bin,
                "-q",
                "-f",
                str(sql_path),
                "-o",
                str(zst_path),
            )
            await z_proc.wait()
            if z_proc.returncode != 0:
                _LOGGER.error("postgres_backup_zstd_failed", returncode=z_proc.returncode)
                return None

            await self._storage.put_object_file(
                backup_key,
                zst_path,
                content_type="application/zstd",
            )

        # 3) 轮转删除超过 14 天的历史备份
        existing_backups = await self._storage.list_objects(prefix="backups/postgres/")
        cutoff_date = (resolved_now - timedelta(days=PG_BACKUP_RETENTION_DAYS)).strftime("%Y-%m-%d")
        old_keys = [
            item.object_key
            for item in existing_backups
            if item.object_key.endswith(".sql.zst")
            and Path(item.object_key).name[:10] < cutoff_date
        ]
        if old_keys:
            await self._storage.delete_objects(old_keys)

        _LOGGER.info(
            "postgres_backup_completed",
            backup_key=backup_key,
            pruned_old_backups=len(old_keys),
        )
        return backup_key

    async def run_chat_media_and_events_purge(self, *, now: datetime | None = None) -> int:
        """任务 4（每日 03:05）：内网批量物理清理已过期、已撤回或引用归零的聊天媒体对象。"""
        resolved_now = now or datetime.now(UTC)
        keys_to_delete: list[str] = []
        purged_count = 0

        async with self._session_factory() as session:
            stmt = select(ChatAttachment).where(
                ChatAttachment.status != AttachmentStatus.PURGED.value,
                (
                    (ChatAttachment.expires_at <= resolved_now)
                    | (ChatAttachment.status == AttachmentStatus.RECALLED.value)
                    | (ChatAttachment.ref_count <= 0)
                ),
            )
            candidates = list((await session.execute(stmt)).scalars().all())
            for att in candidates:
                keys_to_delete.append(att.object_key)
                if att.thumb_object_key:
                    keys_to_delete.append(att.thumb_object_key)
                att.status = AttachmentStatus.PURGED.value
                purged_count += 1
            if candidates:
                await session.commit()

        if keys_to_delete:
            await self._storage.delete_objects(keys_to_delete)
            _LOGGER.info(
                "chat_media_purged",
                purged_attachments=purged_count,
                deleted_objects=len(keys_to_delete),
            )

        # 同步清理超过 30 天的 sync_events 旧游标并推进 full_resync 水位线
        async with self._session_factory() as session:
            purged_events = await SyncService(session).purge_expired_events(now=resolved_now)
            if purged_events > 0:
                _LOGGER.info("sync_events_purged", purged_events=purged_events)

        return purged_count

    async def refresh_bucket_watermark(self) -> BucketWatermarkState:
        """扫描 100 GB 私有桶并刷新进程内四级水位快照。"""
        capacity_bytes = self._settings.cos_bucket_capacity_gb * 1024 * 1024 * 1024
        snapshot = await self._storage.compute_bucket_usage(capacity_bytes)
        self._watermark_state.update(
            total_bytes=snapshot.total_bytes,
            capacity_bytes=snapshot.capacity_bytes,
            usage_ratio=snapshot.usage_ratio,
            level=snapshot.watermark_level,
            object_count=snapshot.object_count,
            prefix_bytes=snapshot.prefix_bytes,
        )
        return self._watermark_state

    async def run_trash_and_quota_reconcile(
        self,
        *,
        now: datetime | None = None,
    ) -> tuple[int, int, bool]:
        """任务 5（每日 03:15）：清理 14 天到期回收站、校对全站用户配额并评估 100 GB 水位防线。

        Returns:
            ``(purged_trash_count, reconciled_users_count, emergency_cleanup_triggered)``。
        """
        resolved_now = now or datetime.now(UTC)
        trash_cutoff = resolved_now - TRASH_RETENTION_TTL
        purged_trash = 0
        reconciled_users = 0

        async with self._session_factory() as session:
            expired_trash_stmt = select(DriveFile).where(
                DriveFile.status == DriveFileStatus.TRASHED.value,
                DriveFile.trashed_at.is_not(None),
                DriveFile.trashed_at <= trash_cutoff,
            )
            expired_rows = list((await session.execute(expired_trash_stmt)).scalars().all())
            trash_by_user: dict[uuid.UUID, list[uuid.UUID]] = {}
            for row in expired_rows:
                trash_by_user.setdefault(row.user_id, []).append(row.id)

        # 1) 逐用户加锁物理清理到期回收站文件
        for user_id, file_ids in trash_by_user.items():
            delete_keys: list[str] = []
            async with self._quota_locks.for_user(user_id), self._session_factory() as session:
                user_stmt = select(User).where(User.id == user_id).with_for_update()
                user = (await session.execute(user_stmt)).scalar_one_or_none()
                if user is None:
                    continue
                for fid in file_ids:
                    record = await session.get(DriveFile, fid)
                    if (
                        record is None
                        or record.status != DriveFileStatus.TRASHED.value
                        or record.trashed_at is None
                        or _as_utc(record.trashed_at) > trash_cutoff
                    ):
                        continue
                    object_key = record.object_key
                    size_bytes = record.size_bytes
                    await revoke_grants_for_file(
                        session,
                        file_id=record.id,
                        revoked_at=resolved_now,
                    )
                    record.status = DriveFileStatus.PURGED.value
                    record.trashed_at = None
                    purged_trash += 1

                    if not record.is_folder and object_key:
                        ref_stmt = select(func.count(DriveFile.id)).where(
                            DriveFile.user_id == user_id,
                            DriveFile.object_key == object_key,
                            DriveFile.id != record.id,
                            DriveFile.status.in_(
                                [DriveFileStatus.ACTIVE.value, DriveFileStatus.TRASHED.value],
                            ),
                        )
                        remaining = int((await session.execute(ref_stmt)).scalar_one())
                        if remaining == 0:
                            delete_keys.append(object_key)
                            user.drive_used_bytes = max(user.drive_used_bytes - size_bytes, 0)
                await session.commit()

            if delete_keys:
                await self._storage.delete_objects(delete_keys)

        # 2) 核对全站用户 drive_used_bytes（按去重 object_key 统计）与 drive_reserved_bytes
        async with self._session_factory() as session:
            all_user_ids = list((await session.execute(select(User.id))).scalars().all())

        for user_id in all_user_ids:
            async with self._quota_locks.for_user(user_id), self._session_factory() as session:
                user = (
                    await session.execute(select(User).where(User.id == user_id).with_for_update())
                ).scalar_one_or_none()
                if user is None:
                    continue

                active_files = list(
                    (
                        await session.execute(
                            select(DriveFile).where(
                                DriveFile.user_id == user_id,
                                DriveFile.is_folder.is_(False),
                                DriveFile.status.in_(
                                    [DriveFileStatus.ACTIVE.value, DriveFileStatus.TRASHED.value],
                                ),
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                unique_blobs: dict[str, int] = {}
                for f in active_files:
                    if f.object_key and f.object_key not in unique_blobs:
                        unique_blobs[f.object_key] = f.size_bytes
                expected_used = sum(unique_blobs.values())

                expected_reserved = int(
                    (
                        await session.execute(
                            select(func.coalesce(func.sum(DriveFile.size_bytes), 0)).where(
                                DriveFile.user_id == user_id,
                                DriveFile.status == DriveFileStatus.PENDING.value,
                            )
                        )
                    ).scalar_one()
                )

                if (
                    user.drive_used_bytes != expected_used
                    or user.drive_reserved_bytes != expected_reserved
                ):
                    _LOGGER.warning(
                        "user_quota_reconciled",
                        user_id=str(user_id),
                        old_used=user.drive_used_bytes,
                        new_used=expected_used,
                        old_reserved=user.drive_reserved_bytes,
                        new_reserved=expected_reserved,
                    )
                    user.drive_used_bytes = expected_used
                    user.drive_reserved_bytes = expected_reserved
                    reconciled_users += 1
                    await session.commit()

        # 3) 扫描 100 GB 总桶水位；达到 85% 触发紧急清理与告警
        wm = await self.refresh_bucket_watermark()
        emergency_triggered = False
        if wm.level in {"critical_85", "freeze_95"}:
            emergency_triggered = True
            _LOGGER.error(
                "storage_bucket_watermark_critical",
                level=wm.level,
                usage_ratio=wm.usage_ratio,
                used_bytes=wm.total_bytes,
                capacity_bytes=wm.capacity_bytes,
            )
            await self.run_host_cache_lru_clean(now=resolved_now)
            await self.run_chat_media_and_events_purge(now=resolved_now)
            await self.refresh_bucket_watermark()
        elif wm.level in {"warning_70", "sandbox_warning_75"}:
            _LOGGER.warning(
                "storage_bucket_watermark_warning",
                level=wm.level,
                usage_ratio=wm.usage_ratio,
                used_bytes=wm.total_bytes,
            )

        return purged_trash, reconciled_users, emergency_triggered

    async def run_cleanup_now(self, *, now: datetime | None = None) -> StorageCleanupReportResponse:
        """供超级管理员应急运维 SOP 2 一键触发的全量清理与配额/水位复核。"""
        resolved_now = now or datetime.now(UTC)
        cache_del, cache_freed = await self.run_host_cache_lru_clean(now=resolved_now)
        orphan_drive, released_bytes, orphan_att = await self.run_orphan_upload_abort(
            now=resolved_now
        )
        expired_media = await self.run_chat_media_and_events_purge(now=resolved_now)
        expired_trash, reconciled, emergency = await self.run_trash_and_quota_reconcile(
            now=resolved_now
        )
        wm = self._watermark_state
        return StorageCleanupReportResponse(
            host_cache_deleted_files=cache_del,
            host_cache_freed_bytes=cache_freed,
            orphan_drive_aborted=orphan_drive,
            orphan_drive_released_bytes=released_bytes,
            orphan_attachments_aborted=orphan_att,
            expired_chat_media_purged=expired_media,
            expired_trash_purged=expired_trash,
            reconciled_users=reconciled,
            bucket_used_bytes=wm.total_bytes,
            bucket_capacity_bytes=wm.capacity_bytes,
            bucket_usage_ratio=wm.usage_ratio,
            watermark_level=wm.level,
            emergency_cleanup_triggered=emergency,
        )
