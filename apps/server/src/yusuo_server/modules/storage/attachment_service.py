"""
模块职责: 实现聊天图片、文件与 Opus 语音附件的服务端流式代理读写、零流量转发与内网一键转存云盘。
关键依赖: StorageGateway, DriveService, core.config。
安全不变量:
  1. 私有桶 chat-media/ 前缀仅由服务端凭据访问，客户端下载必经权限校验、未撤回与未过期三重检查。
  2. 流式接收实时计数，实际体积超限立即中止拒绝并返回 400 STORAGE_SIZE_MISMATCH。
  3. 缩略图上传限制 <= 512 KiB，防止缩略图端点被滥用于绕过大文件限额。
运维关联: 附件自带 7–14 天 expires_at 滚动过期时间，不占用户个人 5 GB 配额，由每日 03:05 任务统一回收。
"""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.config import Settings
from yusuo_server.core.errors import AppError, ErrorCode
from yusuo_server.core.ids import new_uuid7
from yusuo_server.modules.chat.models import ConversationMember
from yusuo_server.modules.storage.cos_client import StorageGateway, parse_http_range_header
from yusuo_server.modules.storage.drive_service import BucketWatermarkState, DriveService
from yusuo_server.modules.storage.models import AttachmentStatus, ChatAttachment
from yusuo_server.modules.storage.schemas import (
    ChatAttachmentInitRequest,
    ChatAttachmentInitResponse,
    ChatAttachmentResponse,
    DriveFileItemResponse,
    ForwardAttachmentResponse,
    SaveAttachmentToDriveRequest,
)
from yusuo_server.modules.users.models import UserRole

MAX_THUMB_BYTES = 512 * 1024  # 512 KiB（规范建议 30–100 KB，留出安全冗余）


def _as_utc(dt: datetime) -> datetime:
    """将 SQLite 无时区时间统一补齐为 UTC 以便严格比较。"""
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _to_attachment_response(att: ChatAttachment) -> ChatAttachmentResponse:
    """将 ChatAttachment ORM 投影为对外契约，绝不泄露私有桶物理路径。"""
    is_active = att.status == AttachmentStatus.ACTIVE.value
    return ChatAttachmentResponse(
        id=att.id,
        uploader_id=att.uploader_id,
        conversation_id=att.conversation_id,
        kind=att.kind,
        status=att.status,
        file_name=att.file_name,
        mime_type=att.mime_type,
        size_bytes=att.size_bytes,
        sha256=att.sha256,
        thumbhash=att.thumbhash,
        width=att.width,
        height=att.height,
        duration_ms=att.duration_ms,
        ref_count=att.ref_count,
        has_thumb=att.thumb_object_key is not None,
        content_endpoint=f"/v1/chat/attachments/{att.id}/content" if is_active else None,
        thumb_endpoint=(
            f"/v1/chat/attachments/{att.id}/thumb"
            if (is_active and att.thumb_object_key is not None)
            else None
        ),
        expires_at=_as_utc(att.expires_at),
        created_at=_as_utc(att.created_at),
    )


class ChatAttachmentService:
    """聊天滚动媒体附件服务（不占个人 5 GB 配额，仅服务端流式代理私有桶）。"""

    def __init__(
        self,
        *,
        session: AsyncSession,
        storage: StorageGateway,
        settings: Settings,
        drive_service: DriveService,
        proxy_semaphore: asyncio.Semaphore,
        watermark_state: BucketWatermarkState,
    ) -> None:
        """初始化聊天附件业务服务。"""
        self._session = session
        self._storage = storage
        self._settings = settings
        self._drive_service = drive_service
        self._proxy_semaphore = proxy_semaphore
        self._watermark_state = watermark_state

    async def _assert_can_access(
        self,
        *,
        attachment: ChatAttachment,
        requester_id: uuid.UUID,
        requester_role: str,
    ) -> None:
        """校验访问者权限（上传者本人 / 同会话活跃成员 / 超管）、未撤回与未过期不变量。

        SECURITY: 附件一旦绑定到会话，仅允许该会话活跃成员访问；消息撤回后 status 立即变 recalled 禁止下载。
        """
        is_allowed = (
            attachment.uploader_id == requester_id or requester_role == UserRole.SUPER_ADMIN.value
        )
        if not is_allowed and attachment.conversation_id is not None:
            member_stmt = select(ConversationMember.user_id).where(
                ConversationMember.conversation_id == attachment.conversation_id,
                ConversationMember.user_id == requester_id,
                ConversationMember.left_at.is_(None),
            )
            is_allowed = (await self._session.execute(member_stmt)).scalar_one_or_none() is not None
        if not is_allowed:
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="无权访问该聊天附件",
                status_code=403,
            )
        if attachment.status != AttachmentStatus.ACTIVE.value:
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="该聊天附件不可用（可能已撤回、过期或尚未上传完成）",
                status_code=404,
            )
        if _as_utc(attachment.expires_at) <= datetime.now(UTC):
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="该聊天附件已过滚动保留期",
                status_code=404,
            )

    async def init_attachment(
        self,
        *,
        user_id: uuid.UUID,
        payload: ChatAttachmentInitRequest,
    ) -> ChatAttachmentInitResponse:
        """创建聊天附件待上传记录并返回服务端代理上传相对路径。"""
        if self._watermark_state.level == "freeze_95":
            raise AppError(
                code=ErrorCode.WATERMARK_CRITICAL,
                message="对象存储总容量已达 95% 保护红线，暂缓新媒体上传",
                status_code=503,
            )

        now = datetime.now(UTC)
        att_id = new_uuid7()
        date_prefix = now.strftime("%Y-%m-%d")
        object_key = f"chat-media/{date_prefix}/{att_id}/payload"

        attachment = ChatAttachment(
            id=att_id,
            uploader_id=user_id,
            conversation_id=payload.conversation_id,
            kind=payload.kind.value,
            status=AttachmentStatus.PENDING.value,
            file_name=payload.file_name,
            mime_type=payload.mime_type,
            object_key=object_key,
            thumbhash=payload.thumbhash,
            width=payload.width,
            height=payload.height,
            duration_ms=payload.duration_ms,
            size_bytes=payload.size_bytes,
            sha256=payload.sha256,
            ref_count=1,
            expires_at=now + timedelta(days=payload.ttl_days),
        )
        self._session.add(attachment)
        await self._session.commit()
        await self._session.refresh(attachment)

        return ChatAttachmentInitResponse(
            attachment=_to_attachment_response(attachment),
            access_mode=self._storage.access_mode,
            upload_endpoint=f"/v1/chat/attachments/{attachment.id}/content",
            thumb_upload_endpoint=f"/v1/chat/attachments/{attachment.id}/thumb",
        )

    async def upload_payload_stream(
        self,
        *,
        user_id: uuid.UUID,
        attachment_id: uuid.UUID,
        body_stream: AsyncIterator[bytes],
    ) -> ChatAttachmentResponse:
        """流式接收聊天附件原件并写入私有桶 chat-media/ 前缀。"""
        att = await self._session.get(ChatAttachment, attachment_id)
        if att is None or att.uploader_id != user_id:
            raise AppError(code=ErrorCode.NOT_FOUND, message="聊天附件会话不存在", status_code=404)
        if att.status != AttachmentStatus.PENDING.value:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="该聊天附件不处于待上传状态",
                status_code=409,
            )

        expected_size = att.size_bytes
        expected_sha = att.sha256
        cache_dir = await asyncio.to_thread(Path(self._settings.host_cache_dir).resolve)
        await asyncio.to_thread(cache_dir.mkdir, parents=True, exist_ok=True)
        spool_path = cache_dir / f"chat_att_{attachment_id.hex}_{uuid.uuid4().hex}.spool"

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
                        if actual_bytes > expected_size:
                            att.status = AttachmentStatus.PURGED.value
                            await self._session.commit()
                            raise AppError(
                                code=ErrorCode.SIZE_MISMATCH,
                                message="聊天附件实际上传体积超出声明大小，已拒绝",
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
                    att.status = AttachmentStatus.PURGED.value
                    await self._session.commit()
                    raise AppError(
                        code=ErrorCode.SIZE_MISMATCH,
                        message="聊天附件实际体积与声明不符，已拒绝",
                        status_code=400,
                    )

                if expected_sha and hasher.hexdigest() != expected_sha:
                    att.status = AttachmentStatus.PURGED.value
                    await self._session.commit()
                    raise AppError(
                        code=ErrorCode.CHECKSUM_MISMATCH,
                        message="聊天附件 SHA-256 校验失败，已拒绝",
                        status_code=400,
                    )

                await self._storage.put_object_file(
                    att.object_key,
                    spool_path,
                    content_type=att.mime_type,
                )
            finally:
                await asyncio.to_thread(spool_path.unlink, True)

        att.status = AttachmentStatus.ACTIVE.value
        att.size_bytes = actual_bytes
        await self._session.commit()
        await self._session.refresh(att)
        return _to_attachment_response(att)

    async def upload_thumb_stream(
        self,
        *,
        user_id: uuid.UUID,
        attachment_id: uuid.UUID,
        body_stream: AsyncIterator[bytes],
    ) -> ChatAttachmentResponse:
        """上传压缩预览图 thumb.webp（严格限制 <= 512 KiB）。"""
        att = await self._session.get(ChatAttachment, attachment_id)
        if att is None or att.uploader_id != user_id:
            raise AppError(code=ErrorCode.NOT_FOUND, message="聊天附件不存在", status_code=404)
        if att.status not in {AttachmentStatus.PENDING.value, AttachmentStatus.ACTIVE.value}:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="已失效附件不允许上传缩略图",
                status_code=409,
            )

        async with self._proxy_semaphore:
            buf = bytearray()
            async for chunk in body_stream:
                if not chunk:
                    continue
                if len(buf) + len(chunk) > MAX_THUMB_BYTES:
                    raise AppError(
                        code=ErrorCode.SIZE_MISMATCH,
                        message="缩略图体积超过 512 KiB 上限",
                        status_code=400,
                    )
                buf.extend(chunk)
            if not buf:
                raise AppError(
                    code=ErrorCode.BAD_REQUEST,
                    message="缩略图内容不能为空",
                    status_code=400,
                )
            thumb_key = att.object_key.rsplit("/", 1)[0] + "/thumb.webp"
            await self._storage.put_object(thumb_key, bytes(buf), content_type="image/webp")

        att.thumb_object_key = thumb_key
        await self._session.commit()
        await self._session.refresh(att)
        return _to_attachment_response(att)

    async def prepare_download(
        self,
        *,
        requester_id: uuid.UUID,
        requester_role: str,
        attachment_id: uuid.UUID,
        is_thumb: bool,
        range_header: str | None,
    ) -> tuple[ChatAttachment, str, str, tuple[int, int] | None, int]:
        """校验权限/有效态/过期时间并解析目标对象与 Range 区间。"""
        att = await self._session.get(ChatAttachment, attachment_id)
        if att is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="聊天附件不存在", status_code=404)
        await self._assert_can_access(
            attachment=att,
            requester_id=requester_id,
            requester_role=requester_role,
        )
        object_key = att.thumb_object_key if is_thumb else att.object_key
        if not object_key:
            raise AppError(code=ErrorCode.NOT_FOUND, message="缩略图不存在", status_code=404)
        head_meta = await self._storage.head_object(object_key)
        if head_meta is None:
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="私有桶内找不到该聊天附件内容",
                status_code=404,
            )
        byte_range = (
            parse_http_range_header(range_header, head_meta.size_bytes) if range_header else None
        )
        mime = "image/webp" if is_thumb else att.mime_type
        return att, object_key, mime, byte_range, head_meta.size_bytes

    async def stream_download(
        self,
        *,
        object_key: str,
        byte_range: tuple[int, int] | None,
    ) -> AsyncIterator[bytes]:
        """在并发信号量护栏下经内网流式代理读取聊天附件。"""
        async with self._proxy_semaphore:
            async for chunk in self._storage.open_object_stream(
                object_key,
                byte_range=byte_range,
            ):
                yield chunk

    async def forward_attachment(
        self,
        *,
        requester_id: uuid.UUID,
        requester_role: str,
        attachment_id: uuid.UUID,
    ) -> ForwardAttachmentResponse:
        """零上传流量秒转发：校验权限后原子递增 ``ref_count``。"""
        att = await self._session.get(ChatAttachment, attachment_id)
        if att is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="聊天附件不存在", status_code=404)
        await self._assert_can_access(
            attachment=att,
            requester_id=requester_id,
            requester_role=requester_role,
        )
        att.ref_count += 1
        await self._session.commit()
        return ForwardAttachmentResponse(attachment_id=att.id, ref_count=att.ref_count)

    async def save_to_drive(
        self,
        *,
        requester_id: uuid.UUID,
        requester_role: str,
        attachment_id: uuid.UUID,
        payload: SaveAttachmentToDriveRequest,
    ) -> DriveFileItemResponse:
        """经同地域免费内网 ``CopyObject`` 将聊天附件毫秒转存至用户个人 5 GB 云盘。"""
        att = await self._session.get(ChatAttachment, attachment_id)
        if att is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="聊天附件不存在", status_code=404)
        await self._assert_can_access(
            attachment=att,
            requester_id=requester_id,
            requester_role=requester_role,
        )
        if not att.sha256:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="该附件缺少内容摘要，无法转存至个人云盘",
                status_code=400,
            )
        target_name = payload.name or att.file_name
        return await self._drive_service.ingest_via_internal_copy(
            user_id=requester_id,
            source_object_key=att.object_key,
            name=target_name,
            sha256=att.sha256,
            size_bytes=att.size_bytes,
            mime_type=att.mime_type,
            parent_id=payload.parent_id,
        )
