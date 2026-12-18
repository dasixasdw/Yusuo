"""
模块职责: 实现量子保险箱密文零拷贝授权broker、接收方专属信封保存与临时下载权撤销。
关键依赖: SQLAlchemy 2.0, StorageGateway, chat.models (好友/黑名单), auth/用户模型。
安全不变量:
  1. 服务端只搬运客户端生成的 KEM 信封，绝不接触 DEK/明文，也绝不生成、解封或宣称已验证信封内容。
  2. 接收方只能下载与授权关联的同一份原密文对象；绝不复制/重加密/新增配额占用，也不暴露 object_key。
  3. 所有有效授权必须同时满足：未撤销、未过期、来源文件 active 且仍是保险箱、双方未被任一方拉黑。
  4. 保险箱上传必须携带信封且禁止按 SHA-256 秒传复用（客户端 AAD 绑定独立 vault_id；服务端 file_id 不参与 AAD，但禁止复用对象避免信封/对象管理歧义）。
运维关联: 配合 Rust/客户端 #1 量子保险箱；本模块仅完成服务端授权与密文代理，不等于 #1 全链路验收。
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.errors import AppError, ErrorCode
from yusuo_server.modules.chat.models import Friendship, UserBlock
from yusuo_server.modules.storage.cos_client import StorageGateway, parse_http_range_header
from yusuo_server.modules.storage.models import DriveFile, DriveFileStatus, VaultShareGrant
from yusuo_server.modules.storage.schemas import (
    VaultOwnerEnvelopeResponse,
    VaultShareCreateRequest,
    VaultShareDirection,
    VaultShareItemResponse,
    VaultShareListResponse,
    VaultShareRevokedResponse,
)
from yusuo_server.modules.users.models import User, UserStatus

VAULT_ENVELOPE_VERSION = "x25519-mlkem768-v1"
VAULT_ENVELOPE_MIN_BYTES = 64
VAULT_ENVELOPE_MAX_BYTES = 6144


def _as_utc(value: datetime) -> datetime:
    """将 SQLite 返回的无时区时间补齐为 UTC，保证授权过期比较严格一致。"""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def decode_vault_envelope_b64(value: str) -> bytes:
    """严格解码规范 Base64 信封，并检查长度上下界与非零性。

    WHY: 信封是不透明密文二进制，但服务端可以拒绝空/截断/超限输入，避免把垃圾授权写入数据库。
    """
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise AppError(
            code=ErrorCode.BAD_REQUEST,
            message="vault_envelope_b64 必须为合法标准 Base64 字符串",
            status_code=400,
        ) from exc
    if base64.b64encode(raw).decode("ascii") != value:
        raise AppError(
            code=ErrorCode.BAD_REQUEST,
            message="保险箱信封必须使用规范带填充标准 Base64",
            status_code=400,
        )
    if not (VAULT_ENVELOPE_MIN_BYTES <= len(raw) <= VAULT_ENVELOPE_MAX_BYTES) or not any(raw):
        raise AppError(
            code=ErrorCode.BAD_REQUEST,
            message=(
                f"保险箱信封解码后必须为 {VAULT_ENVELOPE_MIN_BYTES}–{VAULT_ENVELOPE_MAX_BYTES} "
                "字节的合法非零二进数据"
            ),
            status_code=400,
        )
    return raw


async def revoke_grants_for_file(
    session: AsyncSession,
    *,
    file_id: uuid.UUID,
    revoked_at: datetime | None = None,
) -> None:
    """在调用方同一事务中撤销指定文件尚有效的全部分享授权（不自动解除）。"""
    timestamp = revoked_at or datetime.now(UTC)
    await session.execute(
        update(VaultShareGrant)
        .where(
            VaultShareGrant.file_id == file_id,
            VaultShareGrant.revoked_at.is_(None),
        )
        .values(revoked_at=timestamp)
    )


async def revoke_grants_between_users(
    session: AsyncSession,
    *,
    user_a: uuid.UUID,
    user_b: uuid.UUID,
    revoked_at: datetime | None = None,
) -> None:
    """拉黑时永久撤销双方之间尚有效的保险箱分享；之后解除拉黑也不会复活旧授权。"""
    timestamp = revoked_at or datetime.now(UTC)
    await session.execute(
        update(VaultShareGrant)
        .where(
            VaultShareGrant.revoked_at.is_(None),
            or_(
                and_(
                    VaultShareGrant.grantor_id == user_a,
                    VaultShareGrant.recipient_id == user_b,
                ),
                and_(
                    VaultShareGrant.grantor_id == user_b,
                    VaultShareGrant.recipient_id == user_a,
                ),
            ),
        )
        .values(revoked_at=timestamp)
    )


def _envelope_response(file: DriveFile, envelope: bytes) -> VaultOwnerEnvelopeResponse:
    """构造只面向文件所有者的信封响应；绝不包含对象存储 Key。"""
    return VaultOwnerEnvelopeResponse(
        file_id=file.id,
        envelope_version=VAULT_ENVELOPE_VERSION,
        envelope_b64=base64.b64encode(envelope).decode("ascii"),
    )


class VaultService:
    """保险箱授权、撤销与零拷贝原密文流式读取服务。"""

    def __init__(
        self,
        *,
        session: AsyncSession,
        storage: StorageGateway,
        proxy_semaphore: asyncio.Semaphore,
    ) -> None:
        """初始化保险箱服务（不接触明文/DEK）。"""
        self._session = session
        self._storage = storage
        self._proxy_semaphore = proxy_semaphore

    async def _get_active_vault_source(
        self,
        *,
        file_id: uuid.UUID,
        owner_id: uuid.UUID | None,
        lock_for_share: bool = False,
    ) -> DriveFile:
        """读取 active 状态的保险箱密文文件，并可锁定来源行避免并发删除/分享竞态。"""
        stmt = select(DriveFile).where(DriveFile.id == file_id)
        if owner_id is not None:
            stmt = stmt.where(DriveFile.user_id == owner_id)
        if lock_for_share:
            stmt = stmt.with_for_update()
        file = (await self._session.execute(stmt)).scalar_one_or_none()
        if (
            file is None
            or file.is_folder
            or not file.is_vault
            or file.status != DriveFileStatus.ACTIVE.value
            or not file.object_key
            or file.vault_envelope is None
        ):
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="保险箱文件不存在、无权访问或当前不可分享",
                status_code=404,
            )
        return file

    async def _is_blocked_between(self, user_a: uuid.UUID, user_b: uuid.UUID) -> bool:
        """检查双方任一方向是否存在拉黑关系（授权后新拉黑也立即阻断）。"""
        stmt = select(func.count(UserBlock.blocker_id)).where(
            or_(
                and_(UserBlock.blocker_id == user_a, UserBlock.blocked_id == user_b),
                and_(UserBlock.blocker_id == user_b, UserBlock.blocked_id == user_a),
            )
        )
        return int((await self._session.execute(stmt)).scalar_one()) > 0

    async def _are_accepted_friends(self, user_a: uuid.UUID, user_b: uuid.UUID) -> bool:
        """仅允许已接受好友关系，挂起/拒绝/陌生人一律不能获得保险箱信封。"""
        stmt = select(func.count(Friendship.id)).where(
            Friendship.status == "accepted",
            or_(
                and_(Friendship.requester_id == user_a, Friendship.addressee_id == user_b),
                and_(Friendship.requester_id == user_b, Friendship.addressee_id == user_a),
            ),
        )
        return int((await self._session.execute(stmt)).scalar_one()) > 0

    async def get_owner_envelope(
        self,
        *,
        owner_id: uuid.UUID,
        file_id: uuid.UUID,
    ) -> VaultOwnerEnvelopeResponse:
        """文件所有者读回自己上传的本地解封信封（用于多端解锁恢复）。"""
        file = await self._get_active_vault_source(file_id=file_id, owner_id=owner_id)
        # `_get_active_vault_source` 已保证非 None；该分支仅用于类型收窄。
        if file.vault_envelope is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="保险箱信封不存在", status_code=404)
        return _envelope_response(file, file.vault_envelope)

    @staticmethod
    def _to_share_item(
        grant: VaultShareGrant,
        file: DriveFile,
        *,
        current_user_id: uuid.UUID,
    ) -> VaultShareItemResponse:
        """将授权与来源文件投影为脱敏响应；仅接收方获得下载端点和信封。"""
        is_recipient = current_user_id == grant.recipient_id
        return VaultShareItemResponse(
            id=grant.id,
            file_id=grant.file_id,
            file_name=file.name,
            file_size_bytes=file.size_bytes,
            grantor_id=grant.grantor_id,
            recipient_id=grant.recipient_id,
            envelope_version=grant.envelope_version,
            envelope_b64=(
                base64.b64encode(grant.envelope).decode("ascii") if is_recipient else None
            ),
            download_endpoint=(f"/v1/vault/shares/{grant.id}/content" if is_recipient else None),
            created_at=_as_utc(grant.created_at),
            expires_at=_as_utc(grant.expires_at),
        )

    async def create_share(
        self,
        *,
        grantor_id: uuid.UUID,
        file_id: uuid.UUID,
        payload: VaultShareCreateRequest,
    ) -> VaultShareItemResponse:
        """校验好友与来源文件后，保存接收方专属 KEM 信封并授予临时原密文下载权。"""
        envelope = decode_vault_envelope_b64(payload.envelope_b64)
        now = datetime.now(UTC)
        expires_at = now + timedelta(seconds=payload.ttl_seconds)

        file = await self._get_active_vault_source(
            file_id=file_id,
            owner_id=grantor_id,
            lock_for_share=True,
        )
        recipient = await self._session.get(User, payload.recipient_user_id)
        if recipient is None or recipient.status != UserStatus.ACTIVE.value:
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="分享接收方不存在或账号不可用",
                status_code=404,
            )
        if recipient.id == grantor_id:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="不能向自己创建保险箱分享授权",
                status_code=400,
            )
        if await self._is_blocked_between(grantor_id, recipient.id):
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="双方存在拉黑关系，无法分享保险箱密文",
                status_code=403,
            )
        if not await self._are_accepted_friends(grantor_id, recipient.id):
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="仅可向已接受且未拉黑的好友分享保险箱密文",
                status_code=403,
            )
        grant = VaultShareGrant(
            file_id=file.id,
            grantor_id=grantor_id,
            recipient_id=recipient.id,
            envelope=envelope,
            envelope_version=payload.envelope_version,
            created_at=now,
            expires_at=expires_at,
        )
        self._session.add(grant)
        await self._session.commit()
        await self._session.refresh(grant)
        return self._to_share_item(grant, file, current_user_id=grantor_id)

    async def list_shares(
        self,
        *,
        user_id: uuid.UUID,
        direction: VaultShareDirection,
    ) -> VaultShareListResponse:
        """列出当前用户尚有效的发出/收到授权；过期、撤销、已删或新拉黑自动隐藏。"""
        now = datetime.now(UTC)
        owner_column = (
            VaultShareGrant.recipient_id if direction == "received" else VaultShareGrant.grantor_id
        )
        stmt = (
            select(VaultShareGrant, DriveFile)
            .join(DriveFile, DriveFile.id == VaultShareGrant.file_id)
            .where(
                owner_column == user_id,
                VaultShareGrant.revoked_at.is_(None),
                VaultShareGrant.expires_at > now,
                DriveFile.status == DriveFileStatus.ACTIVE.value,
                DriveFile.is_vault.is_(True),
                DriveFile.is_folder.is_(False),
            )
            .order_by(VaultShareGrant.created_at.desc())
        )
        rows = (await self._session.execute(stmt)).all()
        items: list[VaultShareItemResponse] = []
        for grant, file in rows:
            other_id = grant.grantor_id if direction == "received" else grant.recipient_id
            if await self._is_blocked_between(user_id, other_id):
                continue
            items.append(self._to_share_item(grant, file, current_user_id=user_id))
        return VaultShareListResponse(direction=direction, items=items)

    async def revoke_share(
        self,
        *,
        grantor_id: uuid.UUID,
        grant_id: uuid.UUID,
    ) -> VaultShareRevokedResponse:
        """仅授权发起者可撤销；重复撤销幂等并保留首次撤销时间。"""
        grant = await self._session.get(VaultShareGrant, grant_id)
        if grant is None or grant.grantor_id != grantor_id:
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="分享授权不存在或无权撤销", status_code=404
            )
        if grant.revoked_at is None:
            revoked_now = datetime.now(UTC)
            grant.revoked_at = revoked_now
            await self._session.commit()
            return VaultShareRevokedResponse(id=grant.id, revoked_at=_as_utc(revoked_now))
        return VaultShareRevokedResponse(id=grant.id, revoked_at=_as_utc(grant.revoked_at))

    async def prepare_share_download(
        self,
        *,
        recipient_id: uuid.UUID,
        grant_id: uuid.UUID,
        range_header: str | None,
    ) -> tuple[DriveFile, tuple[int, int] | None, int]:
        """重新校验实时授权状态并解析原密文的 Range；绝不信任过期/撤销/已删授权。"""
        grant = await self._session.get(VaultShareGrant, grant_id)
        now = datetime.now(UTC)
        if (
            grant is None
            or grant.recipient_id != recipient_id
            or grant.revoked_at is not None
            or _as_utc(grant.expires_at) <= now
        ):
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="保险箱分享授权不存在、已撤销、已过期或无权访问",
                status_code=404,
            )
        file = await self._session.get(DriveFile, grant.file_id)
        grantor = await self._session.get(User, grant.grantor_id)
        if (
            file is None
            or file.is_folder
            or not file.is_vault
            or file.status != DriveFileStatus.ACTIVE.value
            or not file.object_key
            or grantor is None
            or grantor.status != UserStatus.ACTIVE.value
            or await self._is_blocked_between(recipient_id, grant.grantor_id)
        ):
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="保险箱来源文件不存在、已撤销或已失去分享权限",
                status_code=404,
            )
        head_meta = await self._storage.head_object(file.object_key)
        if head_meta is None:
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="私有桶内找不到对应保险箱密文内容",
                status_code=404,
            )
        byte_range: tuple[int, int] | None = None
        if range_header:
            byte_range = parse_http_range_header(range_header, head_meta.size_bytes)
        return file, byte_range, head_meta.size_bytes

    async def stream_download(
        self,
        *,
        object_key: str,
        byte_range: tuple[int, int] | None,
    ) -> AsyncIterator[bytes]:
        """通过既有流式代理信号量读出同一份密文对象，不执行复制或重新计费。"""
        async with self._proxy_semaphore:
            async for chunk in self._storage.open_object_stream(
                object_key,
                byte_range=byte_range,
            ):
                yield chunk
