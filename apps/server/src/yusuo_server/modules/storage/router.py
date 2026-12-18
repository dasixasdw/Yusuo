"""
模块职责: 暴露 5 GB 个人云盘 (/v1/storage/*, /v1/files/*) 与聊天附件 (/v1/chat/attachments/*) 代理路由。
关键依赖: DriveService, ChatAttachmentService, auth.dependencies.get_current_auth。
安全不变量:
  1. 全部路由强制要求已完成改密的合法会话令牌；严禁匿名访问私有对象存储。
  2. 所有代理下载响应强制附带 Content-Disposition: attachment 与 X-Content-Type-Options: nosniff。
  3. 默认 server_proxy 模式下响应体与响应头绝不泄露任何 COS 桶名、内网 Endpoint 或密钥。
运维关联: 对应 docs/04-storage-and-media/01-storage-drive-and-cleanup.md 全量 REST 契约。
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Header, Path, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.db import get_db_session
from yusuo_server.modules.auth.dependencies import (
    AuthContext,
    get_signature_verifier,
    require_active_auth,
)
from yusuo_server.modules.auth.verifier import HybridSignatureVerifier
from yusuo_server.modules.storage.attachment_service import ChatAttachmentService
from yusuo_server.modules.storage.drive_service import (
    DriveService,
    build_content_disposition,
)
from yusuo_server.modules.storage.models import DriveFileStatus
from yusuo_server.modules.storage.schemas import (
    ChatAttachmentInitRequest,
    ChatAttachmentInitResponse,
    ChatAttachmentResponse,
    CreateFolderRequest,
    DeleteDriveFileResponse,
    DriveFileItemResponse,
    DriveFileListResponse,
    DriveUploadInitRequest,
    DriveUploadInitResponse,
    ForwardAttachmentResponse,
    SaveAttachmentToDriveRequest,
    StorageQuotaResponse,
    UploadPartResponse,
    UploadStatusResponse,
    VaultKemSignedBundle,
    VaultKeyListResponse,
    VaultKeyPublishResponse,
    VaultOwnerEnvelopeResponse,
    VaultShareCreateRequest,
    VaultShareDirection,
    VaultShareItemResponse,
    VaultShareListResponse,
    VaultShareRevokedResponse,
)
from yusuo_server.modules.storage.vault_key_service import (
    VaultKeyService,
    ensure_no_duplicate_json_keys,
)
from yusuo_server.modules.storage.vault_service import VaultService

router = APIRouter(tags=["storage"])


def get_drive_service(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> DriveService:
    """构造请求作用域的 DriveService 实例。"""
    return DriveService(
        session=session,
        storage=request.app.state.storage_gateway,
        settings=request.app.state.settings,
        quota_locks=request.app.state.quota_locks,
        proxy_semaphore=request.app.state.storage_proxy_semaphore,
        watermark_state=request.app.state.bucket_watermark_state,
    )


def get_vault_service(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> VaultService:
    """构造请求作用域的量子保险箱授权 broker 服务。"""
    return VaultService(
        session=session,
        storage=request.app.state.storage_gateway,
        proxy_semaphore=request.app.state.storage_proxy_semaphore,
    )


def get_vault_key_service(
    session: Annotated[AsyncSession, Depends(get_db_session)],
    verifier: Annotated[HybridSignatureVerifier, Depends(get_signature_verifier)],
) -> VaultKeyService:
    """构造请求作用域的保险箱 KEM 公钥目录服务。"""
    return VaultKeyService(session=session, verifier=verifier)


def get_chat_attachment_service(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db_session)],
    drive_service: Annotated[DriveService, Depends(get_drive_service)],
) -> ChatAttachmentService:
    """构造请求作用域的 ChatAttachmentService 实例。"""
    return ChatAttachmentService(
        session=session,
        storage=request.app.state.storage_gateway,
        settings=request.app.state.settings,
        drive_service=drive_service,
        proxy_semaphore=request.app.state.storage_proxy_semaphore,
        watermark_state=request.app.state.bucket_watermark_state,
    )


def _build_proxy_download_response(
    *,
    stream_iter: object,
    filename: str,
    mime_type: str,
    total_size: int,
    byte_range: tuple[int, int] | None,
) -> StreamingResponse:
    """构造带安全响应头与 Range 断点续下支持的代理流式下载响应。"""
    headers: dict[str, str] = {
        "Content-Disposition": build_content_disposition(filename),
        "X-Content-Type-Options": "nosniff",
        "Accept-Ranges": "bytes",
        "Cache-Control": "private, no-store",
    }
    if byte_range is not None:
        start, end = byte_range
        content_len = end - start + 1
        headers["Content-Range"] = f"bytes {start}-{end}/{total_size}"
        headers["Content-Length"] = str(content_len)
        status_code = status.HTTP_206_PARTIAL_CONTENT
    else:
        headers["Content-Length"] = str(total_size)
        status_code = status.HTTP_200_OK

    return StreamingResponse(
        stream_iter,  # type: ignore[arg-type]
        status_code=status_code,
        media_type=mime_type or "application/octet-stream",
        headers=headers,
    )


@router.get("/v1/storage/quota", response_model=StorageQuotaResponse)
async def get_my_storage_quota(
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[DriveService, Depends(get_drive_service)],
) -> StorageQuotaResponse:
    """查看当前用户的 5 GB 个人云盘配额使用与预占状态。"""
    return await service.get_quota(auth.user.id)


@router.post(
    "/v1/files/folders",
    response_model=DriveFileItemResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_drive_folder(
    payload: CreateFolderRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[DriveService, Depends(get_drive_service)],
) -> DriveFileItemResponse:
    """在个人云盘中创建虚拟目录。"""
    return await service.create_folder(user_id=auth.user.id, payload=payload)


@router.get("/v1/files", response_model=DriveFileListResponse)
async def list_drive_files(
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[DriveService, Depends(get_drive_service)],
    parent_id: uuid.UUID | None = None,
    file_status: Annotated[str, Query(alias="status")] = DriveFileStatus.ACTIVE.value,
) -> DriveFileListResponse:
    """列出指定目录或回收站中的个人云盘文件及当前配额。"""
    return await service.list_files(
        user_id=auth.user.id,
        parent_id=parent_id,
        status_filter=file_status,
    )


@router.post(
    "/v1/files/uploads/init",
    response_model=DriveUploadInitResponse,
    status_code=status.HTTP_201_CREATED,
)
async def init_drive_upload(
    payload: DriveUploadInitRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[DriveService, Depends(get_drive_service)],
) -> DriveUploadInitResponse:
    """发起 5 GB 云盘上传预占（命中同用户 SHA-256 秒传则立刻转正）。"""
    return await service.init_upload(user_id=auth.user.id, payload=payload)


@router.put("/v1/files/{file_id}/content", response_model=DriveFileItemResponse)
async def upload_drive_file_content(
    file_id: uuid.UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[DriveService, Depends(get_drive_service)],
) -> DriveFileItemResponse:
    """单次流式代理上传个人云盘文件至私有桶（实时防超限与 SHA-256 验真）。"""
    return await service.upload_single_stream(
        user_id=auth.user.id,
        file_id=file_id,
        body_stream=request.stream(),
    )


@router.put("/v1/files/{file_id}/parts/{part_number}", response_model=UploadPartResponse)
async def upload_drive_file_part(
    file_id: uuid.UUID,
    part_number: Annotated[int, Path(ge=1, le=10000)],
    request: Request,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[DriveService, Depends(get_drive_service)],
) -> UploadPartResponse:
    """上传单个云盘文件分片至私有桶（支持断点续传）。"""
    return await service.upload_part_stream(
        user_id=auth.user.id,
        file_id=file_id,
        part_number=part_number,
        body_stream=request.stream(),
    )


@router.get("/v1/files/{file_id}/upload-status", response_model=UploadStatusResponse)
async def get_drive_upload_status(
    file_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[DriveService, Depends(get_drive_service)],
) -> UploadStatusResponse:
    """查询分片断点续传的已完成分片序号列表。"""
    return await service.get_upload_status(user_id=auth.user.id, file_id=file_id)


@router.post("/v1/files/{file_id}/complete", response_model=DriveFileItemResponse)
async def complete_drive_multipart_upload(
    file_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[DriveService, Depends(get_drive_service)],
) -> DriveFileItemResponse:
    """合并分片、执行内网 HEAD/SHA-256 验真并将预占转为已用配额。"""
    return await service.complete_multipart_upload(user_id=auth.user.id, file_id=file_id)


@router.get("/v1/files/{file_id}/content")
async def download_drive_file_content(
    file_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[DriveService, Depends(get_drive_service)],
    range_header: Annotated[str | None, Header(alias="Range")] = None,
) -> StreamingResponse:
    """服务端流式代理下载个人云盘文件（支持 Range 断点续下，零私有桶暴露）。"""
    record, byte_range, total_size = await service.prepare_download(
        user_id=auth.user.id,
        file_id=file_id,
        range_header=range_header,
    )
    object_key = record.object_key or ""
    return _build_proxy_download_response(
        stream_iter=service.stream_download(
            object_key=object_key,
            byte_range=byte_range,
        ),
        filename=record.name,
        mime_type=record.mime_type or "application/octet-stream",
        total_size=total_size,
        byte_range=byte_range,
    )


@router.delete("/v1/files/{file_id}", response_model=DeleteDriveFileResponse)
async def delete_drive_file(
    file_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[DriveService, Depends(get_drive_service)],
    permanent: bool = False,
) -> DeleteDriveFileResponse:
    """删除云盘文件：默认移入 14 天回收站；permanent=true 立即彻底删除并释放配额。"""
    return await service.delete_file(
        user_id=auth.user.id,
        file_id=file_id,
        permanent=permanent,
    )


@router.post("/v1/files/{file_id}/restore", response_model=DriveFileItemResponse)
async def restore_drive_file(
    file_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[DriveService, Depends(get_drive_service)],
) -> DriveFileItemResponse:
    """从 14 天回收站恢复已删除的云盘文件。"""
    return await service.restore_file(user_id=auth.user.id, file_id=file_id)


@router.get(
    "/v1/vault/files/{file_id}/envelope",
    response_model=VaultOwnerEnvelopeResponse,
)
async def get_vault_owner_envelope(
    file_id: uuid.UUID,
    response: Response,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[VaultService, Depends(get_vault_service)],
) -> VaultOwnerEnvelopeResponse:
    """仅允许保险箱所有者读回自己上传的本地解封信封（不进入通用列表）。"""
    response.headers["Cache-Control"] = "private, no-store"
    return await service.get_owner_envelope(owner_id=auth.user.id, file_id=file_id)


@router.post(
    "/v1/vault/files/{file_id}/share",
    response_model=VaultShareItemResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_vault_share(
    file_id: uuid.UUID,
    payload: VaultShareCreateRequest,
    response: Response,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[VaultService, Depends(get_vault_service)],
) -> VaultShareItemResponse:
    """向已接受好友创建保险箱分享：保存好友专属 KEM 信封并授予临时零拷贝下载权。"""
    response.headers["Cache-Control"] = "private, no-store"
    return await service.create_share(
        grantor_id=auth.user.id,
        file_id=file_id,
        payload=payload,
    )


@router.get("/v1/vault/shares", response_model=VaultShareListResponse)
async def list_vault_shares(
    response: Response,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[VaultService, Depends(get_vault_service)],
    direction: VaultShareDirection = "received",
) -> VaultShareListResponse:
    """列出当前用户仍有效的收到/发出保险箱授权；接收方响应包含专属信封。"""
    response.headers["Cache-Control"] = "private, no-store"
    return await service.list_shares(user_id=auth.user.id, direction=direction)


@router.delete(
    "/v1/vault/shares/{grant_id}",
    response_model=VaultShareRevokedResponse,
)
async def revoke_vault_share(
    grant_id: uuid.UUID,
    response: Response,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[VaultService, Depends(get_vault_service)],
) -> VaultShareRevokedResponse:
    """由授权发起者撤销保险箱分享，后续列表与下载立即拒绝。"""
    response.headers["Cache-Control"] = "private, no-store"
    return await service.revoke_share(grantor_id=auth.user.id, grant_id=grant_id)


@router.get("/v1/vault/shares/{grant_id}/content")
async def download_vault_shared_content(
    grant_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[VaultService, Depends(get_vault_service)],
    range_header: Annotated[str | None, Header(alias="Range")] = None,
) -> StreamingResponse:
    """接收方零拷贝下载原保险箱密文；每次请求实时校验撤销/过期/拉黑/来源状态。"""
    record, byte_range, total_size = await service.prepare_share_download(
        recipient_id=auth.user.id,
        grant_id=grant_id,
        range_header=range_header,
    )
    object_key = record.object_key or ""
    return _build_proxy_download_response(
        stream_iter=service.stream_download(
            object_key=object_key,
            byte_range=byte_range,
        ),
        filename=record.name,
        mime_type=record.mime_type or "application/octet-stream",
        total_size=total_size,
        byte_range=byte_range,
    )


@router.put("/v1/vault/keys/me", response_model=VaultKeyPublishResponse)
async def publish_my_vault_key_bundle(
    payload: VaultKemSignedBundle,
    request: Request,
    response: Response,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[VaultKeyService, Depends(get_vault_key_service)],
) -> VaultKeyPublishResponse:
    """发布或更新当前认证设备的已签名保险箱 KEM 公钥包（严格验签、防降级）。"""
    ensure_no_duplicate_json_keys(await request.body())
    response.headers["Cache-Control"] = "private, no-store"
    return await service.publish_bundle(
        user_id=auth.user.id,
        device=auth.device,
        payload=payload,
    )


@router.get("/v1/vault/keys/me", response_model=VaultKeyListResponse)
async def list_my_vault_key_bundles(
    response: Response,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[VaultKeyService, Depends(get_vault_key_service)],
) -> VaultKeyListResponse:
    """列出当前用户全部未吊销设备的已签名保险箱 KEM 公钥包（最新优先）。"""
    response.headers["Cache-Control"] = "private, no-store"
    return await service.list_own_bundles(user_id=auth.user.id)


@router.get("/v1/vault/keys/{user_id}", response_model=VaultKeyListResponse)
async def list_user_vault_key_bundles(
    user_id: uuid.UUID,
    response: Response,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[VaultKeyService, Depends(get_vault_key_service)],
) -> VaultKeyListResponse:
    """仅本人或已接受且双向无拉黑好友可读取目标用户的未吊销设备公钥包。"""
    response.headers["Cache-Control"] = "private, no-store"
    return await service.list_visible_bundles(
        requester_id=auth.user.id,
        target_user_id=user_id,
    )


@router.post(
    "/v1/chat/attachments/init",
    response_model=ChatAttachmentInitResponse,
    status_code=status.HTTP_201_CREATED,
)
async def init_chat_attachment(
    payload: ChatAttachmentInitRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatAttachmentService, Depends(get_chat_attachment_service)],
) -> ChatAttachmentInitResponse:
    """初始化聊天图片/文件/Opus 语音上传会话（7–14 天滚动缓存，不占个人 5 GB 配额）。"""
    return await service.init_attachment(user_id=auth.user.id, payload=payload)


@router.put("/v1/chat/attachments/{attachment_id}/content", response_model=ChatAttachmentResponse)
async def upload_chat_attachment_content(
    attachment_id: uuid.UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatAttachmentService, Depends(get_chat_attachment_service)],
) -> ChatAttachmentResponse:
    """流式代理上传聊天附件主体至私有桶 chat-media/ 前缀。"""
    return await service.upload_payload_stream(
        user_id=auth.user.id,
        attachment_id=attachment_id,
        body_stream=request.stream(),
    )


@router.put("/v1/chat/attachments/{attachment_id}/thumb", response_model=ChatAttachmentResponse)
async def upload_chat_attachment_thumb(
    attachment_id: uuid.UUID,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatAttachmentService, Depends(get_chat_attachment_service)],
) -> ChatAttachmentResponse:
    """上传聊天图片压缩缩略图 thumb.webp（<= 512 KiB）。"""
    return await service.upload_thumb_stream(
        user_id=auth.user.id,
        attachment_id=attachment_id,
        body_stream=request.stream(),
    )


@router.get("/v1/chat/attachments/{attachment_id}/content")
async def download_chat_attachment_content(
    attachment_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatAttachmentService, Depends(get_chat_attachment_service)],
    range_header: Annotated[str | None, Header(alias="Range")] = None,
) -> StreamingResponse:
    """权限校验后经同地域内网流式代理下载聊天附件（支持 Range）。"""
    att, object_key, mime, byte_range, total_size = await service.prepare_download(
        requester_id=auth.user.id,
        requester_role=auth.user.role,
        attachment_id=attachment_id,
        is_thumb=False,
        range_header=range_header,
    )
    return _build_proxy_download_response(
        stream_iter=service.stream_download(object_key=object_key, byte_range=byte_range),
        filename=att.file_name,
        mime_type=mime,
        total_size=total_size,
        byte_range=byte_range,
    )


@router.get("/v1/chat/attachments/{attachment_id}/thumb")
async def download_chat_attachment_thumb(
    attachment_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatAttachmentService, Depends(get_chat_attachment_service)],
) -> StreamingResponse:
    """权限校验后流式代理下载聊天图片压缩预览图 thumb.webp。"""
    _att, object_key, mime, byte_range, total_size = await service.prepare_download(
        requester_id=auth.user.id,
        requester_role=auth.user.role,
        attachment_id=attachment_id,
        is_thumb=True,
        range_header=None,
    )
    return _build_proxy_download_response(
        stream_iter=service.stream_download(object_key=object_key, byte_range=byte_range),
        filename="thumb.webp",
        mime_type=mime,
        total_size=total_size,
        byte_range=byte_range,
    )


@router.post(
    "/v1/chat/attachments/{attachment_id}/forward",
    response_model=ForwardAttachmentResponse,
)
async def forward_chat_attachment(
    attachment_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatAttachmentService, Depends(get_chat_attachment_service)],
) -> ForwardAttachmentResponse:
    """零上传流量秒转发聊天附件（递增 ref_count）。"""
    return await service.forward_attachment(
        requester_id=auth.user.id,
        requester_role=auth.user.role,
        attachment_id=attachment_id,
    )


@router.post(
    "/v1/chat/attachments/{attachment_id}/save-to-drive",
    response_model=DriveFileItemResponse,
    status_code=status.HTTP_201_CREATED,
)
async def save_chat_attachment_to_drive(
    attachment_id: uuid.UUID,
    payload: SaveAttachmentToDriveRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatAttachmentService, Depends(get_chat_attachment_service)],
) -> DriveFileItemResponse:
    """经同地域免费内网 CopyObject 将聊天附件一键转存至个人 5 GB 云盘。"""
    return await service.save_to_drive(
        requester_id=auth.user.id,
        requester_role=auth.user.role,
        attachment_id=attachment_id,
        payload=payload,
    )
