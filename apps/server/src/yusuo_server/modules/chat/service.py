"""
模块职责: 实现 Stage 5 聊天核心全量业务（好友/黑名单、单聊/群组/自聊、并发连续序号、幂等发消息、严格 60s 撤回、
         单方删除/清空、表情回应、置顶、≤50人零写放大已读明细、邀请审批、禁言、高危群治理与跨端收藏）。
关键依赖: SQLAlchemy 2.0, SyncService, RealtimeHub, SafeLinkPreviewFetcher, AuthService, ContentModerator。
安全不变量:
  1. # INVARIANT: 群/单聊发消息始终在会话锁与 SELECT ... FOR UPDATE 下顺序递增 last_seq，保证 seq 严格连续且无重复。
  2. # INVARIANT: 撤回严格以权威服务端 UTC 时钟校验 <= 60s，撤回瞬间彻底清空 content/attachment_id/link_preview、
     标记附件 recalled 并级联取消群置顶。
  3. # SECURITY: 转让群主与解散群组必须经 AuthService.verify_and_audit_high_risk_action 校验 Ed25519 + ML-DSA-65 二次签名。
  4. # WHY: ≤50 人小群已读明细直接基于 conversation_members.last_read_seq >= message.seq 计算，零新增明细表、零写放大。
运维关联: 所有跨端可见写操作均在同一事务内原子落盘 sync_events，提交后经 RealtimeHub 扇出至所有在线设备。
"""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.errors import AppError, ErrorCode
from yusuo_server.core.logging import get_logger
from yusuo_server.modules.ai.service import ContentModerator
from yusuo_server.modules.auth.dependencies import AuthContext
from yusuo_server.modules.auth.service import AuthService
from yusuo_server.modules.chat.link_preview import SafeLinkPreviewFetcher, extract_first_url
from yusuo_server.modules.chat.models import (
    Conversation,
    ConversationMember,
    ConversationType,
    E2eeSenderKey,
    Friendship,
    FriendshipStatus,
    GroupInvite,
    GroupJoinRequest,
    JoinRequestStatus,
    MemberRole,
    Message,
    MessageDeletion,
    MessageReaction,
    MessageType,
    PinnedMessage,
    SandboxPermLevel,
    UserBlock,
    UserFavorite,
)
from yusuo_server.modules.chat.schemas import (
    AddGroupMembersRequest,
    BlockStatusResponse,
    ClearHistoryResponse,
    ConversationListResponse,
    ConversationResponse,
    CreateDirectConversationRequest,
    CreateFavoriteRequest,
    CreateGroupConversationRequest,
    CreateGroupInviteRequest,
    DeleteMessagesResponse,
    DissolveGroupRequest,
    E2eeSenderKeyEnvelopeResponse,
    E2eeSenderKeyListResponse,
    FavoriteItemResponse,
    FavoriteListResponse,
    FriendListItemResponse,
    FriendListResponse,
    FriendRequestCreate,
    FriendRequestRespond,
    FriendshipResponse,
    GroupInviteResponse,
    GroupJoinRequestResponse,
    JoinByInviteRequest,
    JoinByInviteResponse,
    MarkReadRequest,
    MarkReadResponse,
    MemberSummaryResponse,
    MessagePageResponse,
    MessageReceiptsResponse,
    MessageResponse,
    PinnedMessageItemResponse,
    ReactionSummaryItem,
    ReactionUpdateResponse,
    ReviewJoinRequestBody,
    SendMessageRequest,
    TransferOwnerRequest,
    UpdateConversationPreferencesRequest,
    UpdateGroupMemberRequest,
    UpdateGroupRequest,
    UploadE2eeSenderKeysRequest,
)
from yusuo_server.modules.realtime.ws_manager import RealtimeHub
from yusuo_server.modules.sandbox.models import GroupSandbox
from yusuo_server.modules.sandbox.service import SandboxService, split_terminal_command
from yusuo_server.modules.storage.models import AttachmentStatus, ChatAttachment
from yusuo_server.modules.storage.vault_service import revoke_grants_between_users
from yusuo_server.modules.sync.service import SyncService
from yusuo_server.modules.users.models import User, UserStatus

_LOGGER = get_logger(__name__)

RECALL_WINDOW_SECONDS = 60
MAX_REACTIONS_PER_USER_PER_MESSAGE = 6
MAX_PINNED_MESSAGES_PER_GROUP = 10
SMALL_GROUP_RECEIPT_MAX_MEMBERS = 50


def _as_utc(dt: datetime) -> datetime:
    """将 SQLite 无时区时间统一补齐为 UTC 以便严格时间窗口比较。"""
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _canonical_pair_key(user_a: uuid.UUID, user_b: uuid.UUID) -> str:
    """构造按 UUID 字典序升序排列的规范双人键，防并发建重复关系/单聊。"""
    first, second = sorted((str(user_a), str(user_b)))
    return f"{first}:{second}"


class ConversationSeqLockRegistry:
    """进程级每会话异步顺序锁注册表（配合数据库行锁保证高并发 seq 严格单调无空洞）。"""

    def __init__(self) -> None:
        self._locks: dict[uuid.UUID, asyncio.Lock] = {}

    def for_conversation(self, conversation_id: uuid.UUID) -> asyncio.Lock:
        """获取目标会话专属的异步顺序锁。"""
        lock = self._locks.get(conversation_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[conversation_id] = lock
        return lock


class ChatService:
    """聊天核心、社交关系、群管理与统一增量同步聚合服务。"""

    def __init__(
        self,
        *,
        session: AsyncSession,
        realtime_hub: RealtimeHub,
        seq_locks: ConversationSeqLockRegistry,
        link_preview_fetcher: SafeLinkPreviewFetcher,
        content_moderator: ContentModerator,
        auth_service: AuthService,
        sandbox_service: SandboxService | None = None,
    ) -> None:
        """初始化聊天业务服务。"""
        self._session = session
        self._sync = SyncService(session)
        self._hub = realtime_hub
        self._seq_locks = seq_locks
        self._link_preview = link_preview_fetcher
        self._moderator = content_moderator
        self._auth_service = auth_service
        self._sandbox_service = sandbox_service

    # -------------------- 内部公共校验与投影辅助 --------------------

    async def _require_active_user(self, user_id: uuid.UUID) -> User:
        """确认目标用户存在且未被冻结。"""
        user = await self._session.get(User, user_id)
        if user is None or user.status != UserStatus.ACTIVE.value:
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="目标用户不存在或已被冻结",
                status_code=404,
            )
        return user

    async def _is_blocked_between(self, user_a: uuid.UUID, user_b: uuid.UUID) -> bool:
        """检测两位用户之间任意方向是否存在拉黑记录。"""
        stmt = select(func.count(UserBlock.blocker_id)).where(
            or_(
                (UserBlock.blocker_id == user_a) & (UserBlock.blocked_id == user_b),
                (UserBlock.blocker_id == user_b) & (UserBlock.blocked_id == user_a),
            )
        )
        return int((await self._session.execute(stmt)).scalar_one()) > 0

    async def _get_active_member(
        self,
        *,
        conversation_id: uuid.UUID,
        user_id: uuid.UUID,
    ) -> ConversationMember:
        """校验调用者为目标会话当前活跃成员。"""
        stmt = select(ConversationMember).where(
            ConversationMember.conversation_id == conversation_id,
            ConversationMember.user_id == user_id,
            ConversationMember.left_at.is_(None),
        )
        member = (await self._session.execute(stmt)).scalar_one_or_none()
        if member is None:
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="你不是该会话的成员或已退出该群",
                status_code=403,
            )
        return member

    async def _get_active_member_ids(self, conversation_id: uuid.UUID) -> list[uuid.UUID]:
        """获取指定会话全部活跃成员 ID 列表。"""
        stmt = select(ConversationMember.user_id).where(
            ConversationMember.conversation_id == conversation_id,
            ConversationMember.left_at.is_(None),
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def _require_group_manager(
        self,
        *,
        conversation_id: uuid.UUID,
        user_id: uuid.UUID,
        owner_only: bool = False,
    ) -> tuple[Conversation, ConversationMember]:
        """校验目标会话为未解散群组且操作人满足群主/管理员权限。"""
        conv = await self._session.get(Conversation, conversation_id)
        if conv is None or conv.type != ConversationType.GROUP.value:
            raise AppError(code=ErrorCode.NOT_FOUND, message="目标群组不存在", status_code=404)
        if conv.dissolved_at is not None:
            raise AppError(code=ErrorCode.CONFLICT, message="该群组已解散", status_code=409)
        member = await self._get_active_member(conversation_id=conversation_id, user_id=user_id)
        allowed = (
            {MemberRole.OWNER.value}
            if owner_only
            else {
                MemberRole.OWNER.value,
                MemberRole.ADMIN.value,
            }
        )
        if member.role not in allowed:
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="仅群主或管理员可执行此操作",
                status_code=403,
            )
        return conv, member

    async def _to_conversation_response(
        self,
        conv: Conversation,
        member: ConversationMember,
    ) -> ConversationResponse:
        """将 Conversation + ConversationMember 组合投影为标准响应。"""
        count_stmt = select(func.count(ConversationMember.user_id)).where(
            ConversationMember.conversation_id == conv.id,
            ConversationMember.left_at.is_(None),
        )
        member_count = int((await self._session.execute(count_stmt)).scalar_one())
        unread = max(conv.last_seq - max(member.last_read_seq, member.cleared_before_seq), 0)
        return ConversationResponse(
            id=conv.id,
            type=conv.type,
            title=conv.title,
            announcement=conv.announcement,
            owner_id=conv.owner_id,
            e2ee_enabled=conv.e2ee_enabled,
            e2ee_key_epoch=conv.e2ee_key_epoch,
            join_approval_required=conv.join_approval_required,
            all_muted=conv.all_muted,
            max_members=conv.max_members,
            last_seq=conv.last_seq,
            sync_version=conv.sync_version,
            last_message_at=conv.last_message_at,
            dissolved_at=conv.dissolved_at,
            my_role=member.role,
            is_pinned=member.is_pinned,
            muted_until=member.muted_until,
            marked_unread=member.marked_unread,
            last_read_seq=member.last_read_seq,
            cleared_before_seq=member.cleared_before_seq,
            unread_count=unread,
            member_count=member_count,
        )

    async def _load_reactions_map(
        self,
        message_ids: Sequence[uuid.UUID],
    ) -> dict[uuid.UUID, list[ReactionSummaryItem]]:
        """批量查询多条消息的表情回应并按 emoji 聚合，避免 N+1 查询。"""
        if not message_ids:
            return {}
        stmt = (
            select(MessageReaction)
            .where(MessageReaction.message_id.in_(message_ids))
            .order_by(MessageReaction.created_at.asc())
        )
        rows = list((await self._session.execute(stmt)).scalars().all())
        grouped: dict[uuid.UUID, dict[str, list[uuid.UUID]]] = {}
        for row in rows:
            grouped.setdefault(row.message_id, {}).setdefault(row.emoji, []).append(row.user_id)
        result: dict[uuid.UUID, list[ReactionSummaryItem]] = {}
        for mid, emoji_map in grouped.items():
            result[mid] = [
                ReactionSummaryItem(emoji=emoji, user_ids=uids, count=len(uids))
                for emoji, uids in emoji_map.items()
            ]
        return result

    def _to_message_response(
        self,
        msg: Message,
        *,
        is_pinned: bool = False,
        reactions: list[ReactionSummaryItem] | None = None,
    ) -> MessageResponse:
        """投影权威消息响应；若消息已撤回则强制输出空内容防二次泄露。"""
        is_recalled = msg.recalled_at is not None
        return MessageResponse(
            id=msg.id,
            conversation_id=msg.conversation_id,
            seq=msg.seq,
            client_msg_id=msg.client_msg_id,
            sender_id=msg.sender_id,
            msg_type=msg.msg_type,
            delivery_origin=msg.delivery_origin,
            hlc_ts=msg.hlc_ts,
            content=None if is_recalled else msg.content,
            mentions=dict(msg.mentions or {}),
            link_preview=None if is_recalled else msg.link_preview,
            attachment_id=None if is_recalled else msg.attachment_id,
            reply_to_msg_id=msg.reply_to_msg_id,
            created_at=_as_utc(msg.created_at),
            recalled_at=_as_utc(msg.recalled_at) if msg.recalled_at else None,
            recalled_by=msg.recalled_by,
            is_pinned=False if is_recalled else is_pinned,
            reactions=reactions or [],
        )

    # -------------------- 1. 好友与黑名单 --------------------

    async def send_friend_request(
        self,
        *,
        requester_id: uuid.UUID,
        payload: FriendRequestCreate,
    ) -> FriendshipResponse:
        """发起好友申请（自动防御自加、拉黑拦截与并发重复申请）。"""
        if payload.target_user_id == requester_id:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="不能添加自己为好友",
                status_code=400,
            )
        await self._require_active_user(payload.target_user_id)
        if await self._is_blocked_between(requester_id, payload.target_user_id):
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="因黑名单限制，无法发起好友申请",
                status_code=403,
            )

        pair_key = _canonical_pair_key(requester_id, payload.target_user_id)
        existing_stmt = select(Friendship).where(Friendship.pair_key == pair_key)
        existing = (await self._session.execute(existing_stmt)).scalar_one_or_none()
        if existing is not None:
            if existing.status == FriendshipStatus.ACCEPTED.value:
                raise AppError(
                    code=ErrorCode.CONFLICT,
                    message="你们已经是好友关系",
                    status_code=409,
                )
            if existing.status == FriendshipStatus.PENDING.value:
                raise AppError(
                    code=ErrorCode.CONFLICT,
                    message="已存在待处理的好友申请",
                    status_code=409,
                )
            # 曾被拒绝后允许重新发起申请
            existing.requester_id = requester_id
            existing.addressee_id = payload.target_user_id
            existing.status = FriendshipStatus.PENDING.value
            existing.note = payload.note
            existing.updated_at = datetime.now(UTC)
            record = existing
        else:
            record = Friendship(
                requester_id=requester_id,
                addressee_id=payload.target_user_id,
                pair_key=pair_key,
                status=FriendshipStatus.PENDING.value,
                note=payload.note,
            )
            self._session.add(record)

        await self._session.flush()
        events = await self._sync.emit_events(
            user_ids=[payload.target_user_id],
            conversation_id=None,
            event_type="friend.request",
            payload={
                "friendship_id": str(record.id),
                "requester_id": str(requester_id),
                "note": payload.note,
            },
        )
        await self._session.commit()
        await self._session.refresh(record)
        await self._hub.push_sync_events(events)
        return FriendshipResponse(
            id=record.id,
            requester_id=record.requester_id,
            addressee_id=record.addressee_id,
            status=record.status,
            note=record.note,
            created_at=_as_utc(record.created_at),
            updated_at=_as_utc(record.updated_at),
        )

    async def respond_friend_request(
        self,
        *,
        user_id: uuid.UUID,
        request_id: uuid.UUID,
        payload: FriendRequestRespond,
    ) -> FriendshipResponse:
        """同意或拒绝收到的好友申请。"""
        record = await self._session.get(Friendship, request_id)
        if record is None or record.addressee_id != user_id:
            raise AppError(code=ErrorCode.NOT_FOUND, message="好友申请不存在", status_code=404)
        if record.status != FriendshipStatus.PENDING.value:
            raise AppError(code=ErrorCode.CONFLICT, message="该好友申请已处理", status_code=409)

        record.status = (
            FriendshipStatus.ACCEPTED.value
            if payload.action == "accept"
            else FriendshipStatus.REJECTED.value
        )
        record.updated_at = datetime.now(UTC)
        events = await self._sync.emit_events(
            user_ids=[record.requester_id, record.addressee_id],
            conversation_id=None,
            event_type="friend.updated",
            payload={
                "friendship_id": str(record.id),
                "status": record.status,
                "requester_id": str(record.requester_id),
                "addressee_id": str(record.addressee_id),
            },
        )
        await self._session.commit()
        await self._session.refresh(record)
        await self._hub.push_sync_events(events)
        return FriendshipResponse(
            id=record.id,
            requester_id=record.requester_id,
            addressee_id=record.addressee_id,
            status=record.status,
            note=record.note,
            created_at=_as_utc(record.created_at),
            updated_at=_as_utc(record.updated_at),
        )

    async def list_friends(self, *, user_id: uuid.UUID) -> FriendListResponse:
        """获取已互加好友列表（含纯内存在线状态）及待处理的入站申请。"""
        accepted_stmt = select(Friendship).where(
            Friendship.status == FriendshipStatus.ACCEPTED.value,
            or_(Friendship.requester_id == user_id, Friendship.addressee_id == user_id),
        )
        accepted_rows = list((await self._session.execute(accepted_stmt)).scalars().all())
        friend_ids = [
            r.addressee_id if r.requester_id == user_id else r.requester_id for r in accepted_rows
        ]
        users_map: dict[uuid.UUID, User] = {}
        if friend_ids:
            u_rows = list(
                (await self._session.execute(select(User).where(User.id.in_(friend_ids))))
                .scalars()
                .all()
            )
            users_map = {u.id: u for u in u_rows}

        friends: list[FriendListItemResponse] = []
        for row in accepted_rows:
            fid = row.addressee_id if row.requester_id == user_id else row.requester_id
            u = users_map.get(fid)
            if u is None:
                continue
            friends.append(
                FriendListItemResponse(
                    friendship_id=row.id,
                    friend_user_id=fid,
                    username=u.username,
                    display_name=u.display_name,
                    presence=self._hub.get_presence(fid),
                    created_at=_as_utc(row.updated_at),
                )
            )

        incoming_stmt = select(Friendship).where(
            Friendship.addressee_id == user_id,
            Friendship.status == FriendshipStatus.PENDING.value,
        )
        incoming_rows = list((await self._session.execute(incoming_stmt)).scalars().all())
        incoming = [
            FriendshipResponse(
                id=r.id,
                requester_id=r.requester_id,
                addressee_id=r.addressee_id,
                status=r.status,
                note=r.note,
                created_at=_as_utc(r.created_at),
                updated_at=_as_utc(r.updated_at),
            )
            for r in incoming_rows
        ]
        return FriendListResponse(friends=friends, incoming_requests=incoming)

    async def block_user(
        self,
        *,
        blocker_id: uuid.UUID,
        target_user_id: uuid.UUID,
    ) -> BlockStatusResponse:
        """拉黑目标用户（幂等；拉黑后禁止单聊发消息与好友申请）。"""
        if blocker_id == target_user_id:
            raise AppError(code=ErrorCode.BAD_REQUEST, message="不能拉黑自己", status_code=400)
        await self._require_active_user(target_user_id)
        existing = await self._session.get(UserBlock, (blocker_id, target_user_id))
        if existing is None:
            self._session.add(UserBlock(blocker_id=blocker_id, blocked_id=target_user_id))
        await revoke_grants_between_users(
            self._session,
            user_a=blocker_id,
            user_b=target_user_id,
        )
        await self._session.commit()
        return BlockStatusResponse(target_user_id=target_user_id, blocked=True)

    async def unblock_user(
        self,
        *,
        blocker_id: uuid.UUID,
        target_user_id: uuid.UUID,
    ) -> BlockStatusResponse:
        """取消拉黑目标用户（幂等）。"""
        existing = await self._session.get(UserBlock, (blocker_id, target_user_id))
        if existing is not None:
            await self._session.delete(existing)
            await self._session.commit()
        return BlockStatusResponse(target_user_id=target_user_id, blocked=False)

    # -------------------- 2. 会话、个人备忘与偏好 --------------------

    async def get_or_create_self_conversation(self, *, user_id: uuid.UUID) -> ConversationResponse:
        """懒初始化个人备忘 / 文件传输助手 (type='self')。"""
        pair_key = f"self:{user_id}"
        stmt = select(Conversation).where(Conversation.direct_pair_key == pair_key)
        conv = (await self._session.execute(stmt)).scalar_one_or_none()
        if conv is None:
            conv = Conversation(
                type=ConversationType.SELF.value,
                direct_pair_key=pair_key,
                title="文件传输助手",
                owner_id=user_id,
                max_members=1,
            )
            self._session.add(conv)
            await self._session.flush()
            member = ConversationMember(
                conversation_id=conv.id,
                user_id=user_id,
                role=MemberRole.OWNER.value,
                sandbox_perms=SandboxPermLevel.EXEC.value,
            )
            self._session.add(member)
            await self._session.commit()
            await self._session.refresh(conv)
            await self._session.refresh(member)
            return await self._to_conversation_response(conv, member)

        member = await self._get_active_member(conversation_id=conv.id, user_id=user_id)
        return await self._to_conversation_response(conv, member)

    async def get_or_create_direct_conversation(
        self,
        *,
        user_id: uuid.UUID,
        payload: CreateDirectConversationRequest,
    ) -> ConversationResponse:
        """创建或复用两位用户之间的唯一单聊会话。"""
        if payload.target_user_id == user_id:
            return await self.get_or_create_self_conversation(user_id=user_id)
        await self._require_active_user(payload.target_user_id)
        if await self._is_blocked_between(user_id, payload.target_user_id):
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="因黑名单限制，无法发起单聊",
                status_code=403,
            )

        pair_key = _canonical_pair_key(user_id, payload.target_user_id)
        stmt = select(Conversation).where(Conversation.direct_pair_key == pair_key)
        conv = (await self._session.execute(stmt)).scalar_one_or_none()
        if conv is None:
            conv = Conversation(
                type=ConversationType.DIRECT.value,
                direct_pair_key=pair_key,
                e2ee_enabled=payload.e2ee_enabled,
                max_members=2,
            )
            self._session.add(conv)
            await self._session.flush()
            for uid in (user_id, payload.target_user_id):
                self._session.add(
                    ConversationMember(
                        conversation_id=conv.id,
                        user_id=uid,
                        role=MemberRole.MEMBER.value,
                    )
                )
            await self._session.commit()
            await self._session.refresh(conv)

        member = await self._get_active_member(conversation_id=conv.id, user_id=user_id)
        if member.hidden_at is not None:
            member.hidden_at = None
            await self._session.commit()
        return await self._to_conversation_response(conv, member)

    async def create_group_conversation(
        self,
        *,
        owner_id: uuid.UUID,
        payload: CreateGroupConversationRequest,
    ) -> ConversationResponse:
        """创建群组会话并原子落盘 sync_events 通知所有初始成员。"""
        unique_members = [uid for uid in dict.fromkeys(payload.member_ids) if uid != owner_id]
        if unique_members:
            existing_users = list(
                (
                    await self._session.execute(
                        select(User.id).where(
                            User.id.in_(unique_members),
                            User.status == UserStatus.ACTIVE.value,
                        )
                    )
                )
                .scalars()
                .all()
            )
            if len(existing_users) != len(unique_members):
                raise AppError(
                    code=ErrorCode.NOT_FOUND,
                    message="部分邀请成员不存在或已被冻结",
                    status_code=404,
                )

        conv = Conversation(
            type=ConversationType.GROUP.value,
            title=payload.title,
            owner_id=owner_id,
            e2ee_enabled=payload.e2ee_enabled,
            join_approval_required=payload.join_approval_required,
            max_members=200,
        )
        self._session.add(conv)
        await self._session.flush()

        owner_member = ConversationMember(
            conversation_id=conv.id,
            user_id=owner_id,
            role=MemberRole.OWNER.value,
            sandbox_perms=SandboxPermLevel.EXEC.value,
        )
        self._session.add(owner_member)
        for uid in unique_members:
            self._session.add(
                ConversationMember(
                    conversation_id=conv.id,
                    user_id=uid,
                    role=MemberRole.MEMBER.value,
                    sandbox_perms=SandboxPermLevel.READ.value,
                )
            )

        all_uids = [owner_id, *unique_members]
        events = await self._sync.emit_events(
            user_ids=all_uids,
            conversation_id=conv.id,
            event_type="group.updated",
            payload={
                "conversation_id": str(conv.id),
                "action": "created",
                "title": conv.title,
                "owner_id": str(owner_id),
                "sync_version": conv.sync_version,
            },
        )
        await self._session.commit()
        await self._session.refresh(conv)
        await self._session.refresh(owner_member)
        await self._hub.push_sync_events(events)
        return await self._to_conversation_response(conv, owner_member)

    async def list_conversations(self, *, user_id: uuid.UUID) -> ConversationListResponse:
        """返回当前用户所有活跃且未隐藏的会话列表（置顶优先，按最新消息时间倒序）。"""
        stmt = (
            select(Conversation, ConversationMember)
            .join(ConversationMember, Conversation.id == ConversationMember.conversation_id)
            .where(
                ConversationMember.user_id == user_id,
                ConversationMember.left_at.is_(None),
                ConversationMember.hidden_at.is_(None),
                Conversation.dissolved_at.is_(None),
            )
            .order_by(
                ConversationMember.is_pinned.desc(),
                Conversation.last_message_at.desc().nullslast(),
                Conversation.created_at.desc(),
            )
        )
        rows = list((await self._session.execute(stmt)).all())
        items = [await self._to_conversation_response(conv, mem) for conv, mem in rows]
        return ConversationListResponse(items=items)

    async def update_group(
        self,
        *,
        user_id: uuid.UUID,
        conversation_id: uuid.UUID,
        payload: UpdateGroupRequest,
    ) -> ConversationResponse:
        """群主或管理员更新群名称、群公告、入群审批开关或全员禁言。"""
        conv, member = await self._require_group_manager(
            conversation_id=conversation_id,
            user_id=user_id,
        )
        if payload.title is not None:
            conv.title = payload.title
        if payload.announcement is not None:
            conv.announcement = payload.announcement
        if payload.join_approval_required is not None:
            conv.join_approval_required = payload.join_approval_required
        if payload.all_muted is not None:
            conv.all_muted = payload.all_muted
        conv.sync_version += 1
        conv.updated_at = datetime.now(UTC)

        active_uids = await self._get_active_member_ids(conv.id)
        events = await self._sync.emit_events(
            user_ids=active_uids,
            conversation_id=conv.id,
            event_type="group.updated",
            payload={
                "conversation_id": str(conv.id),
                "title": conv.title,
                "announcement": conv.announcement,
                "join_approval_required": conv.join_approval_required,
                "all_muted": conv.all_muted,
                "sync_version": conv.sync_version,
            },
        )
        await self._session.commit()
        await self._session.refresh(conv)
        await self._hub.push_sync_events(events)
        return await self._to_conversation_response(conv, member)

    async def update_preferences(
        self,
        *,
        user_id: uuid.UUID,
        conversation_id: uuid.UUID,
        payload: UpdateConversationPreferencesRequest,
    ) -> ConversationResponse:
        """更新个人会话置顶、免打扰或标为未读偏好，并同步至本人其他在线端。"""
        conv = await self._session.get(Conversation, conversation_id)
        if conv is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="会话不存在", status_code=404)
        member = await self._get_active_member(conversation_id=conversation_id, user_id=user_id)

        if payload.is_pinned is not None:
            member.is_pinned = payload.is_pinned
        if payload.clear_mute:
            member.muted_until = None
        elif payload.muted_until is not None:
            member.muted_until = payload.muted_until
        if payload.marked_unread is not None:
            member.marked_unread = payload.marked_unread
        member.updated_at = datetime.now(UTC)

        events = await self._sync.emit_events(
            user_ids=[user_id],
            conversation_id=conv.id,
            event_type="conversation.pref_updated",
            payload={
                "conversation_id": str(conv.id),
                "is_pinned": member.is_pinned,
                "muted_until": member.muted_until.isoformat() if member.muted_until else None,
                "marked_unread": member.marked_unread,
            },
        )
        await self._session.commit()
        await self._hub.push_sync_events(events)
        return await self._to_conversation_response(conv, member)

    async def clear_history(
        self,
        *,
        user_id: uuid.UUID,
        conversation_id: uuid.UUID,
    ) -> ClearHistoryResponse:
        """O(1) 单方清空会话历史并隐藏（零影响他人；新消息到达自动清除 hidden_at）。"""
        conv = await self._session.get(Conversation, conversation_id)
        if conv is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="会话不存在", status_code=404)
        member = await self._get_active_member(conversation_id=conversation_id, user_id=user_id)
        now = datetime.now(UTC)
        member.cleared_before_seq = max(member.cleared_before_seq, conv.last_seq)
        member.last_read_seq = max(member.last_read_seq, conv.last_seq)
        member.marked_unread = False
        member.hidden_at = now
        member.updated_at = now

        events = await self._sync.emit_events(
            user_ids=[user_id],
            conversation_id=conv.id,
            event_type="conversation.cleared",
            payload={
                "conversation_id": str(conv.id),
                "cleared_before_seq": member.cleared_before_seq,
            },
        )
        await self._session.commit()
        await self._hub.push_sync_events(events)
        return ClearHistoryResponse(
            conversation_id=conv.id,
            cleared_before_seq=member.cleared_before_seq,
        )

    async def mark_read(
        self,
        *,
        user_id: uuid.UUID,
        conversation_id: uuid.UUID,
        payload: MarkReadRequest,
    ) -> MarkReadResponse:
        """防抖上报最新已读序号（单调递增，支撑 ≤50 人小群零写放大已读明细）。"""
        conv = await self._session.get(Conversation, conversation_id)
        if conv is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="会话不存在", status_code=404)
        member = await self._get_active_member(conversation_id=conversation_id, user_id=user_id)
        clamped_seq = min(payload.last_read_seq, conv.last_seq)
        member.last_read_seq = max(member.last_read_seq, clamped_seq)
        member.marked_unread = False
        member.updated_at = datetime.now(UTC)

        active_uids = await self._get_active_member_ids(conv.id)
        # WHY: 大群 (>50 人) 仅同步给本人其他端以消红点；<=50 人小群同步给全员支撑实时已读回执
        notify_uids = (
            active_uids if len(active_uids) <= SMALL_GROUP_RECEIPT_MAX_MEMBERS else [user_id]
        )
        events = await self._sync.emit_events(
            user_ids=notify_uids,
            conversation_id=conv.id,
            event_type="conversation.read",
            payload={
                "conversation_id": str(conv.id),
                "user_id": str(user_id),
                "last_read_seq": member.last_read_seq,
            },
        )
        await self._session.commit()
        await self._hub.push_sync_events(events)
        return MarkReadResponse(conversation_id=conv.id, last_read_seq=member.last_read_seq)

    # -------------------- 3. 群成员、邀请、审批与高危治理 --------------------

    async def add_group_members(
        self,
        *,
        actor_id: uuid.UUID,
        conversation_id: uuid.UUID,
        payload: AddGroupMembersRequest,
    ) -> list[MemberSummaryResponse]:
        """群主或管理员直接邀请成员入群（严守 max_members 上限）。"""
        conv, _ = await self._require_group_manager(
            conversation_id=conversation_id,
            user_id=actor_id,
        )
        active_ids = set(await self._get_active_member_ids(conv.id))
        to_add = [uid for uid in dict.fromkeys(payload.user_ids) if uid not in active_ids]
        if len(active_ids) + len(to_add) > conv.max_members:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message=f"超出群成员上限（最多 {conv.max_members} 人）",
                status_code=409,
            )

        added_members: list[ConversationMember] = []
        now = datetime.now(UTC)
        for uid in to_add:
            await self._require_active_user(uid)
            existing = await self._session.get(ConversationMember, (conv.id, uid))
            if existing is not None:
                existing.left_at = None
                existing.hidden_at = None
                existing.role = MemberRole.MEMBER.value
                existing.joined_seq = conv.last_seq
                existing.cleared_before_seq = conv.last_seq
                existing.updated_at = now
                added_members.append(existing)
            else:
                new_mem = ConversationMember(
                    conversation_id=conv.id,
                    user_id=uid,
                    role=MemberRole.MEMBER.value,
                    joined_seq=conv.last_seq,
                    cleared_before_seq=conv.last_seq,
                )
                self._session.add(new_mem)
                added_members.append(new_mem)

        conv.sync_version += 1
        all_uids = list(active_ids | set(to_add))
        events = await self._sync.emit_events(
            user_ids=all_uids,
            conversation_id=conv.id,
            event_type="group.member_changed",
            payload={
                "conversation_id": str(conv.id),
                "action": "added",
                "actor_id": str(actor_id),
                "user_ids": [str(u) for u in to_add],
                "sync_version": conv.sync_version,
            },
        )
        await self._session.commit()
        await self._hub.push_sync_events(events)
        return [
            MemberSummaryResponse(
                user_id=m.user_id,
                role=m.role,
                nickname=m.nickname,
                sandbox_perms=m.sandbox_perms,
                chat_muted_until=m.chat_muted_until,
                last_read_seq=m.last_read_seq,
            )
            for m in added_members
        ]

    async def update_group_member(
        self,
        *,
        actor_id: uuid.UUID,
        conversation_id: uuid.UUID,
        target_user_id: uuid.UUID,
        payload: UpdateGroupMemberRequest,
    ) -> MemberSummaryResponse:
        """调整成员角色、沙箱权限、单人禁言或群昵称。"""
        conv, actor_mem = await self._require_group_manager(
            conversation_id=conversation_id,
            user_id=actor_id,
        )
        target_mem = await self._get_active_member(
            conversation_id=conversation_id,
            user_id=target_user_id,
        )
        if target_mem.role == MemberRole.OWNER.value and actor_id != target_user_id:
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="无权修改群主的群成员属性",
                status_code=403,
            )
        if payload.role is not None:
            if actor_mem.role != MemberRole.OWNER.value:
                raise AppError(
                    code=ErrorCode.FORBIDDEN,
                    message="仅群主可任命或撤销管理员",
                    status_code=403,
                )
            target_mem.role = payload.role.value
        if payload.sandbox_perms is not None:
            target_mem.sandbox_perms = payload.sandbox_perms.value
        if payload.clear_chat_mute:
            target_mem.chat_muted_until = None
        elif payload.chat_muted_until is not None:
            target_mem.chat_muted_until = payload.chat_muted_until
        if payload.nickname is not None:
            target_mem.nickname = payload.nickname
        target_mem.updated_at = datetime.now(UTC)
        conv.sync_version += 1

        active_uids = await self._get_active_member_ids(conv.id)
        events = await self._sync.emit_events(
            user_ids=active_uids,
            conversation_id=conv.id,
            event_type="group.member_changed",
            payload={
                "conversation_id": str(conv.id),
                "action": "updated",
                "target_user_id": str(target_user_id),
                "role": target_mem.role,
                "sandbox_perms": target_mem.sandbox_perms,
                "chat_muted_until": (
                    target_mem.chat_muted_until.isoformat() if target_mem.chat_muted_until else None
                ),
                "sync_version": conv.sync_version,
            },
        )
        await self._session.commit()
        await self._hub.push_sync_events(events)
        return MemberSummaryResponse(
            user_id=target_mem.user_id,
            role=target_mem.role,
            nickname=target_mem.nickname,
            sandbox_perms=target_mem.sandbox_perms,
            chat_muted_until=target_mem.chat_muted_until,
            last_read_seq=target_mem.last_read_seq,
        )

    async def remove_or_leave_member(
        self,
        *,
        actor_id: uuid.UUID,
        conversation_id: uuid.UUID,
        target_user_id: uuid.UUID,
    ) -> None:
        """主动退群或由群主/管理员移出成员（群主退群前须先转让群主或解散群）。"""
        conv = await self._session.get(Conversation, conversation_id)
        if conv is None or conv.type != ConversationType.GROUP.value:
            raise AppError(code=ErrorCode.NOT_FOUND, message="目标群组不存在", status_code=404)
        actor_mem = await self._get_active_member(conversation_id=conv.id, user_id=actor_id)
        target_mem = await self._get_active_member(conversation_id=conv.id, user_id=target_user_id)

        if actor_id == target_user_id:
            if actor_mem.role == MemberRole.OWNER.value:
                raise AppError(
                    code=ErrorCode.CONFLICT,
                    message="群主退出前必须先转让群主或解散群组",
                    status_code=409,
                )
            action = "left"
        else:
            if actor_mem.role not in {MemberRole.OWNER.value, MemberRole.ADMIN.value}:
                raise AppError(
                    code=ErrorCode.FORBIDDEN,
                    message="仅群主或管理员可移出群成员",
                    status_code=403,
                )
            if target_mem.role == MemberRole.OWNER.value or (
                actor_mem.role == MemberRole.ADMIN.value
                and target_mem.role == MemberRole.ADMIN.value
            ):
                raise AppError(
                    code=ErrorCode.FORBIDDEN,
                    message="无权移出同级或更高级别的群成员",
                    status_code=403,
                )
            action = "removed"

        active_before = await self._get_active_member_ids(conv.id)
        target_mem.left_at = datetime.now(UTC)
        conv.sync_version += 1

        event_payload: dict[str, Any] = {
            "conversation_id": str(conv.id),
            "action": action,
            "actor_id": str(actor_id),
            "target_user_id": str(target_user_id),
            "sync_version": conv.sync_version,
        }
        if conv.e2ee_enabled:
            # SECURITY: E2EE 群成员退群/被移出时递增密钥纪元并吊销离群成员关联的 SenderKey 信封，
            # 强制剩余成员轮换新 SenderKey 以保障前向/后向安全。
            conv.e2ee_key_epoch += 1
            now_utc = datetime.now(UTC)
            revoke_stmt = select(E2eeSenderKey).where(
                E2eeSenderKey.conversation_id == conv.id,
                E2eeSenderKey.revoked_at.is_(None),
                or_(
                    E2eeSenderKey.sender_user_id == target_user_id,
                    E2eeSenderKey.recipient_user_id == target_user_id,
                ),
            )
            for row in (await self._session.execute(revoke_stmt)).scalars().all():
                row.revoked_at = now_utc
            event_payload["e2ee_rotate_required"] = True
            event_payload["e2ee_key_epoch"] = conv.e2ee_key_epoch

        events = await self._sync.emit_events(
            user_ids=active_before,
            conversation_id=conv.id,
            event_type="group.member_changed",
            payload=event_payload,
        )
        await self._session.commit()
        await self._hub.push_sync_events(events)

    async def create_group_invite(
        self,
        *,
        actor_id: uuid.UUID,
        conversation_id: uuid.UUID,
        payload: CreateGroupInviteRequest,
    ) -> GroupInviteResponse:
        """群主或管理员生成带有效期与使用次数上限的邀请短码。"""
        conv, _ = await self._require_group_manager(
            conversation_id=conversation_id,
            user_id=actor_id,
        )
        code = secrets.token_urlsafe(12)[:16]
        expires_at = datetime.now(UTC) + timedelta(hours=payload.expires_in_hours)
        invite = GroupInvite(
            code=code,
            conversation_id=conv.id,
            created_by=actor_id,
            max_uses=payload.max_uses,
            used_count=0,
            expires_at=expires_at,
        )
        self._session.add(invite)
        await self._session.commit()
        return GroupInviteResponse(
            code=invite.code,
            conversation_id=invite.conversation_id,
            max_uses=invite.max_uses,
            used_count=invite.used_count,
            expires_at=expires_at,
        )

    async def join_group_by_invite(
        self,
        *,
        user_id: uuid.UUID,
        code: str,
        payload: JoinByInviteRequest,
    ) -> JoinByInviteResponse:
        """使用邀请码入群：未开审批直接入群；已开审批则生成待审单并推送给群管理员。"""
        invite = await self._session.get(GroupInvite, code)
        now = datetime.now(UTC)
        if (
            invite is None
            or invite.revoked_at is not None
            or _as_utc(invite.expires_at) <= now
            or invite.used_count >= invite.max_uses
        ):
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="邀请码无效、已过期或已达使用次数上限",
                status_code=404,
            )

        conv = await self._session.get(Conversation, invite.conversation_id)
        if conv is None or conv.dissolved_at is not None:
            raise AppError(
                code=ErrorCode.NOT_FOUND, message="目标群组不存在或已解散", status_code=404
            )

        existing_mem = await self._session.get(ConversationMember, (conv.id, user_id))
        if existing_mem is not None and existing_mem.left_at is None:
            return JoinByInviteResponse(joined=True, conversation_id=conv.id, join_request=None)

        active_ids = await self._get_active_member_ids(conv.id)
        if len(active_ids) >= conv.max_members:
            raise AppError(code=ErrorCode.CONFLICT, message="该群组人数已满", status_code=409)

        if conv.join_approval_required:
            req = GroupJoinRequest(
                conversation_id=conv.id,
                applicant_id=user_id,
                invite_code=invite.code,
                note=payload.note,
                status=JoinRequestStatus.PENDING.value,
            )
            self._session.add(req)
            await self._session.flush()

            mgr_stmt = select(ConversationMember.user_id).where(
                ConversationMember.conversation_id == conv.id,
                ConversationMember.left_at.is_(None),
                ConversationMember.role.in_([MemberRole.OWNER.value, MemberRole.ADMIN.value]),
            )
            mgr_ids = list((await self._session.execute(mgr_stmt)).scalars().all())
            events = await self._sync.emit_events(
                user_ids=mgr_ids,
                conversation_id=conv.id,
                event_type="group.join_request",
                payload={
                    "request_id": str(req.id),
                    "conversation_id": str(conv.id),
                    "applicant_id": str(user_id),
                    "note": payload.note,
                },
            )
            await self._session.commit()
            await self._session.refresh(req)
            await self._hub.push_sync_events(events)
            return JoinByInviteResponse(
                joined=False,
                conversation_id=conv.id,
                join_request=GroupJoinRequestResponse(
                    id=req.id,
                    conversation_id=req.conversation_id,
                    applicant_id=req.applicant_id,
                    invite_code=req.invite_code,
                    note=req.note,
                    status=req.status,
                    reviewed_by=req.reviewed_by,
                    created_at=_as_utc(req.created_at),
                ),
            )

        invite.used_count += 1
        if existing_mem is not None:
            existing_mem.left_at = None
            existing_mem.hidden_at = None
            existing_mem.role = MemberRole.MEMBER.value
            existing_mem.joined_seq = conv.last_seq
            existing_mem.cleared_before_seq = conv.last_seq
        else:
            self._session.add(
                ConversationMember(
                    conversation_id=conv.id,
                    user_id=user_id,
                    role=MemberRole.MEMBER.value,
                    joined_seq=conv.last_seq,
                    cleared_before_seq=conv.last_seq,
                )
            )
        conv.sync_version += 1
        events = await self._sync.emit_events(
            user_ids=[*active_ids, user_id],
            conversation_id=conv.id,
            event_type="group.member_changed",
            payload={
                "conversation_id": str(conv.id),
                "action": "joined",
                "user_id": str(user_id),
                "sync_version": conv.sync_version,
            },
        )
        await self._session.commit()
        await self._hub.push_sync_events(events)
        return JoinByInviteResponse(joined=True, conversation_id=conv.id, join_request=None)

    async def list_join_requests(
        self,
        *,
        actor_id: uuid.UUID,
        conversation_id: uuid.UUID,
    ) -> list[GroupJoinRequestResponse]:
        """群主或管理员查看群待审批申请列表。"""
        conv, _ = await self._require_group_manager(
            conversation_id=conversation_id,
            user_id=actor_id,
        )
        stmt = (
            select(GroupJoinRequest)
            .where(
                GroupJoinRequest.conversation_id == conv.id,
                GroupJoinRequest.status == JoinRequestStatus.PENDING.value,
            )
            .order_by(GroupJoinRequest.created_at.asc())
        )
        rows = list((await self._session.execute(stmt)).scalars().all())
        return [
            GroupJoinRequestResponse(
                id=r.id,
                conversation_id=r.conversation_id,
                applicant_id=r.applicant_id,
                invite_code=r.invite_code,
                note=r.note,
                status=r.status,
                reviewed_by=r.reviewed_by,
                created_at=_as_utc(r.created_at),
            )
            for r in rows
        ]

    async def review_join_request(
        self,
        *,
        actor_id: uuid.UUID,
        conversation_id: uuid.UUID,
        request_id: uuid.UUID,
        payload: ReviewJoinRequestBody,
    ) -> GroupJoinRequestResponse:
        """群主或管理员审批通过或拒绝入群申请。"""
        conv, _ = await self._require_group_manager(
            conversation_id=conversation_id,
            user_id=actor_id,
        )
        req = await self._session.get(GroupJoinRequest, request_id)
        if req is None or req.conversation_id != conv.id:
            raise AppError(code=ErrorCode.NOT_FOUND, message="入群申请不存在", status_code=404)
        if req.status != JoinRequestStatus.PENDING.value:
            raise AppError(code=ErrorCode.CONFLICT, message="该入群申请已被审批", status_code=409)

        req.reviewed_by = actor_id
        req.updated_at = datetime.now(UTC)

        if payload.action == "approve":
            req.status = JoinRequestStatus.APPROVED.value
            if req.invite_code:
                inv = await self._session.get(GroupInvite, req.invite_code)
                if inv is not None:
                    inv.used_count += 1
            existing_mem = await self._session.get(ConversationMember, (conv.id, req.applicant_id))
            if existing_mem is not None:
                existing_mem.left_at = None
                existing_mem.hidden_at = None
                existing_mem.role = MemberRole.MEMBER.value
                existing_mem.joined_seq = conv.last_seq
                existing_mem.cleared_before_seq = conv.last_seq
            else:
                self._session.add(
                    ConversationMember(
                        conversation_id=conv.id,
                        user_id=req.applicant_id,
                        role=MemberRole.MEMBER.value,
                        joined_seq=conv.last_seq,
                        cleared_before_seq=conv.last_seq,
                    )
                )
            conv.sync_version += 1
            active_uids = await self._get_active_member_ids(conv.id)
            events = await self._sync.emit_events(
                user_ids=[*active_uids, req.applicant_id],
                conversation_id=conv.id,
                event_type="group.member_changed",
                payload={
                    "conversation_id": str(conv.id),
                    "action": "approved",
                    "user_id": str(req.applicant_id),
                    "reviewed_by": str(actor_id),
                    "sync_version": conv.sync_version,
                },
            )
        else:
            req.status = JoinRequestStatus.REJECTED.value
            events = await self._sync.emit_events(
                user_ids=[req.applicant_id],
                conversation_id=conv.id,
                event_type="group.join_request",
                payload={
                    "request_id": str(req.id),
                    "conversation_id": str(conv.id),
                    "status": req.status,
                },
            )

        await self._session.commit()
        await self._session.refresh(req)
        await self._hub.push_sync_events(events)
        return GroupJoinRequestResponse(
            id=req.id,
            conversation_id=req.conversation_id,
            applicant_id=req.applicant_id,
            invite_code=req.invite_code,
            note=req.note,
            status=req.status,
            reviewed_by=req.reviewed_by,
            created_at=_as_utc(req.created_at),
        )

    async def transfer_group_owner(
        self,
        *,
        auth: AuthContext,
        conversation_id: uuid.UUID,
        request_body: TransferOwnerRequest,
    ) -> ConversationResponse:
        """转让群主（强制校验 Ed25519 + ML-DSA-65 二次混合签名并写入审计表）。"""
        conv, old_owner_mem = await self._require_group_manager(
            conversation_id=conversation_id,
            user_id=auth.user.id,
            owner_only=True,
        )
        new_owner_id = request_body.payload.new_owner_id
        if new_owner_id == auth.user.id:
            raise AppError(code=ErrorCode.BAD_REQUEST, message="不能转让给自己", status_code=400)
        new_owner_mem = await self._get_active_member(
            conversation_id=conv.id,
            user_id=new_owner_id,
        )

        # SECURITY: 转让群主属于高危治理动作，强制通过抗量子混合二次签名验证并留痕
        await self._auth_service.verify_and_audit_high_risk_action(
            actor_user=auth.user,
            actor_device=auth.device,
            action="group_transfer_owner",
            target_type="conversation",
            target_id=str(conv.id),
            params={"new_owner_id": str(new_owner_id)},
            action_proof=request_body.action_proof,
            tls_group=auth.tls_group,
            client_ip=auth.client_ip,
        )

        old_owner_mem.role = MemberRole.ADMIN.value
        new_owner_mem.role = MemberRole.OWNER.value
        new_owner_mem.sandbox_perms = SandboxPermLevel.EXEC.value
        conv.owner_id = new_owner_id
        conv.sync_version += 1

        active_uids = await self._get_active_member_ids(conv.id)
        events = await self._sync.emit_events(
            user_ids=active_uids,
            conversation_id=conv.id,
            event_type="group.updated",
            payload={
                "conversation_id": str(conv.id),
                "action": "owner_transferred",
                "new_owner_id": str(new_owner_id),
                "sync_version": conv.sync_version,
            },
        )
        await self._session.commit()
        await self._hub.push_sync_events(events)
        return await self._to_conversation_response(conv, old_owner_mem)

    async def dissolve_group(
        self,
        *,
        auth: AuthContext,
        conversation_id: uuid.UUID,
        request_body: DissolveGroupRequest,
    ) -> dict[str, Any]:
        """解散群组（强制校验 Ed25519 + ML-DSA-65 二次混合签名并向全员推送 group.dissolved）。"""
        conv, _ = await self._require_group_manager(
            conversation_id=conversation_id,
            user_id=auth.user.id,
            owner_only=True,
        )

        # SECURITY: 解散群组属于不可逆高危动作，强制通过抗量子混合二次签名验证并留痕
        await self._auth_service.verify_and_audit_high_risk_action(
            actor_user=auth.user,
            actor_device=auth.device,
            action="group_dissolve",
            target_type="conversation",
            target_id=str(conv.id),
            params={"reason": request_body.payload.reason},
            action_proof=request_body.action_proof,
            tls_group=auth.tls_group,
            client_ip=auth.client_ip,
        )

        now = datetime.now(UTC)
        conv.dissolved_at = now
        conv.sync_version += 1
        active_uids = await self._get_active_member_ids(conv.id)
        events = await self._sync.emit_events(
            user_ids=active_uids,
            conversation_id=conv.id,
            event_type="group.dissolved",
            payload={
                "conversation_id": str(conv.id),
                "dissolved_by": str(auth.user.id),
                "reason": request_body.payload.reason,
                "sync_version": conv.sync_version,
            },
        )
        await self._session.commit()
        await self._hub.push_sync_events(events)
        return {"conversation_id": str(conv.id), "dissolved": True}

    # -------------------- 4. 消息发送、分页、60 秒撤回、删除、回应、已读与置顶 --------------------

    async def send_message(
        self,
        *,
        sender_id: uuid.UUID,
        conversation_id: uuid.UUID,
        payload: SendMessageRequest,
    ) -> MessageResponse:
        """发送消息：事务行锁严格递增 seq、client_msg_id 幂等去重、SSRF 链接预览与实时扇出。"""
        # 1) 提前预检：非 E2EE 文本消息在持锁之前做内容审核与 SSRF 安全链接预览，绝不让外网 IO 拖慢数据库行锁
        conv_preview_check = await self._session.get(Conversation, conversation_id)
        if conv_preview_check is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="会话不存在", status_code=404)
        if conv_preview_check.dissolved_at is not None:
            raise AppError(
                code=ErrorCode.CONFLICT, message="该群组已解散，禁止继续发言", status_code=409
            )
        if conv_preview_check.e2ee_enabled:
            # SECURITY: E2EE 会话只接受客户端加密后的规范密文信封，严禁写入明文或触发 /terminal 沙箱命令。
            _validate_e2ee_message_envelope(payload.content, conv_type=conv_preview_check.type)

        if payload.msg_type == MessageType.TEXT and not (
            payload.content and payload.content.strip()
        ):
            raise AppError(
                code=ErrorCode.BAD_REQUEST, message="文本消息内容不能为空", status_code=400
            )

        terminal_command = (
            split_terminal_command(payload.content)
            if not conv_preview_check.e2ee_enabled
            and payload.msg_type == MessageType.TEXT
            and conv_preview_check.type == "group"
            else None
        )
        if terminal_command is not None:
            if self._sandbox_service is None:
                raise AppError(
                    code=ErrorCode.SERVICE_UNAVAILABLE,
                    message="沙箱终端服务暂不可用，请稍后重试。",
                    status_code=503,
                )
            return await self._sandbox_service.send_terminal_command(
                group_id=conversation_id,
                sender_id=sender_id,
                command=terminal_command,
                client_msg_id=payload.client_msg_id,
                mentions={
                    "user_ids": [str(uid) for uid in payload.mentions.user_ids],
                    "mention_all": payload.mentions.mention_all,
                },
                reply_to_msg_id=payload.reply_to_msg_id,
            )

        link_preview_data: dict[str, Any] | None = None
        if not conv_preview_check.e2ee_enabled and payload.content:
            allowed, reject_reason = await self._moderator.check_text(payload.content)
            if not allowed:
                raise AppError(
                    code=ErrorCode.FORBIDDEN,
                    message=reject_reason or "消息内容未通过安全审核",
                    status_code=403,
                )
            if payload.msg_type == MessageType.TEXT and payload.fetch_link_preview:
                first_url = extract_first_url(payload.content)
                if first_url is not None:
                    link_preview_data = await self._link_preview.fetch_preview(first_url)

        # 2) 会话级顺序锁 + 数据库行锁 (SELECT ... FOR UPDATE) 分配严格单调 seq
        async with self._seq_locks.for_conversation(conversation_id):
            # INVARIANT: 结束前置只读快照并清空 Identity Map，确保读到全站最新 last_seq，严防并发序号碰撞
            await self._session.rollback()

            conv_stmt = (
                select(Conversation)
                .where(Conversation.id == conversation_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            conv = (await self._session.execute(conv_stmt)).scalar_one_or_none()
            if conv is None or conv.dissolved_at is not None:
                raise AppError(
                    code=ErrorCode.NOT_FOUND,
                    message="会话不存在或已解散",
                    status_code=404,
                )

            member = await self._get_active_member(
                conversation_id=conversation_id,
                user_id=sender_id,
            )

            # 幂等去重：相同 (conversation_id, sender_id, client_msg_id) 直接返回原权威消息且不递增 seq
            dup_stmt = select(Message).where(
                Message.conversation_id == conversation_id,
                Message.sender_id == sender_id,
                Message.client_msg_id == payload.client_msg_id,
            )
            existing_msg = (await self._session.execute(dup_stmt)).scalar_one_or_none()
            if existing_msg is not None:
                reactions_map = await self._load_reactions_map([existing_msg.id])
                return self._to_message_response(
                    existing_msg,
                    reactions=reactions_map.get(existing_msg.id, []),
                )

            now = datetime.now(UTC)
            active_members = list(
                (
                    await self._session.execute(
                        select(ConversationMember).where(
                            ConversationMember.conversation_id == conversation_id,
                            ConversationMember.left_at.is_(None),
                        )
                    )
                )
                .scalars()
                .all()
            )
            active_uids = [m.user_id for m in active_members]

            # 单聊黑名单拦截
            if conv.type == ConversationType.DIRECT.value:
                peer_ids = [uid for uid in active_uids if uid != sender_id]
                if peer_ids and await self._is_blocked_between(sender_id, peer_ids[0]):
                    raise AppError(
                        code=ErrorCode.FORBIDDEN,
                        message="对方已拒收消息或已被拉黑",
                        status_code=403,
                    )

            # 群禁言与 @所有人 权限校验（群主/管理员豁免禁言）
            is_manager = member.role in {MemberRole.OWNER.value, MemberRole.ADMIN.value}
            if conv.type == ConversationType.GROUP.value:
                if not is_manager and conv.all_muted:
                    raise AppError(
                        code=ErrorCode.FORBIDDEN,
                        message="当前群组已开启全员禁言",
                        status_code=403,
                    )
                if (
                    not is_manager
                    and member.chat_muted_until is not None
                    and _as_utc(member.chat_muted_until) > now
                ):
                    raise AppError(
                        code=ErrorCode.FORBIDDEN,
                        message="你当前处于群禁言期间，暂无法发言",
                        status_code=403,
                    )
                if payload.mentions.mention_all and not is_manager:
                    raise AppError(
                        code=ErrorCode.FORBIDDEN,
                        message="仅群主或管理员可使用 @所有人",
                        status_code=403,
                    )

            # 校验关联附件（如存在）并绑定 conversation_id，使同会话成员均可经代理流式下载
            if payload.attachment_id is not None:
                att = await self._session.get(ChatAttachment, payload.attachment_id)
                if (
                    att is None
                    or att.status != AttachmentStatus.ACTIVE.value
                    or (att.uploader_id != sender_id and att.conversation_id != conversation_id)
                ):
                    raise AppError(
                        code=ErrorCode.NOT_FOUND,
                        message="关联聊天附件不存在、未上传完成或无权使用",
                        status_code=404,
                    )
                if att.conversation_id is None:
                    att.conversation_id = conversation_id

            # 校验引用原消息存在且归属同一会话
            if payload.reply_to_msg_id is not None:
                replied = await self._session.get(Message, payload.reply_to_msg_id)
                if replied is None or replied.conversation_id != conversation_id:
                    raise AppError(
                        code=ErrorCode.NOT_FOUND,
                        message="引用的原消息不存在或不属于当前会话",
                        status_code=404,
                    )

            # 原子递增会话序号并自动唤醒曾被隐藏的会话条目
            next_seq = conv.last_seq + 1
            conv.last_seq = next_seq
            conv.last_message_at = now
            conv.updated_at = now

            for mem in active_members:
                if mem.hidden_at is not None:
                    mem.hidden_at = None
                if mem.user_id == sender_id:
                    mem.last_read_seq = max(mem.last_read_seq, next_seq)

            mentions_json: dict[str, Any] = {
                "user_ids": [str(u) for u in payload.mentions.user_ids],
                "mention_all": payload.mentions.mention_all,
            }
            msg = Message(
                conversation_id=conversation_id,
                seq=next_seq,
                client_msg_id=payload.client_msg_id,
                sender_id=sender_id,
                msg_type=payload.msg_type.value,
                delivery_origin=payload.delivery_origin.value,
                hlc_ts=payload.hlc_ts,
                content=payload.content,
                mentions=mentions_json,
                link_preview=link_preview_data,
                attachment_id=payload.attachment_id,
                reply_to_msg_id=payload.reply_to_msg_id,
                created_at=now,
            )
            self._session.add(msg)
            await self._session.flush()

            msg_resp = self._to_message_response(msg)
            events = await self._sync.emit_events(
                user_ids=active_uids,
                conversation_id=conversation_id,
                event_type="message.new",
                payload=msg_resp.model_dump(mode="json"),
            )
            await self._session.commit()

        await self._hub.push_sync_events(events)
        return msg_resp

    async def list_messages(
        self,
        *,
        user_id: uuid.UUID,
        conversation_id: uuid.UUID,
        before_seq: int | None = None,
        after_seq: int | None = None,
        limit: int = 50,
    ) -> MessagePageResponse:
        """按 seq 游标分页拉取消息（自动过滤单方清空水位与单方删除条目，并附带表情回应与置顶标记）。"""
        member = await self._get_active_member(
            conversation_id=conversation_id,
            user_id=user_id,
        )

        deleted_subq = select(MessageDeletion.message_id).where(MessageDeletion.user_id == user_id)
        stmt = select(Message).where(
            Message.conversation_id == conversation_id,
            Message.seq > member.cleared_before_seq,
            Message.id.not_in(deleted_subq),
        )
        if before_seq is not None:
            stmt = stmt.where(Message.seq < before_seq).order_by(Message.seq.desc())
        elif after_seq is not None:
            stmt = stmt.where(Message.seq > after_seq).order_by(Message.seq.asc())
        else:
            stmt = stmt.order_by(Message.seq.desc())

        rows = list((await self._session.execute(stmt.limit(limit + 1))).scalars().all())
        has_more = len(rows) > limit
        page = rows[:limit]
        if after_seq is None:
            page.reverse()  # 对外统一按 seq 升序返回便于时间轴渲染

        msg_ids = [m.id for m in page]
        reactions_map = await self._load_reactions_map(msg_ids)
        pinned_ids: set[uuid.UUID] = set()
        if msg_ids:
            p_stmt = select(PinnedMessage.message_id).where(
                PinnedMessage.conversation_id == conversation_id,
                PinnedMessage.message_id.in_(msg_ids),
            )
            pinned_ids = set((await self._session.execute(p_stmt)).scalars().all())

        return MessagePageResponse(
            items=[
                self._to_message_response(
                    m,
                    is_pinned=m.id in pinned_ids,
                    reactions=reactions_map.get(m.id, []),
                )
                for m in page
            ],
            has_more=has_more,
        )

    async def recall_message(
        self,
        *,
        user_id: uuid.UUID,
        message_id: uuid.UUID,
        now_override: datetime | None = None,
    ) -> MessageResponse:
        """严格 60 秒消息撤回：权威时钟判定、彻底擦除正文/附件/预览、级联取消置顶并同步全员。

        INVARIANT: 严格使用服务端权威 UTC 时钟判定 ``now - message.created_at <= 60s``；
        超出 60 秒一律返回 ``403 CHAT_RECALL_WINDOW_EXPIRED``；撤回瞬间清空原文/附件并删置顶记录。
        """
        msg = await self._session.get(Message, message_id)
        if msg is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="目标消息不存在", status_code=404)
        await self._get_active_member(conversation_id=msg.conversation_id, user_id=user_id)

        if msg.sender_id != user_id:
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="仅消息发送者本人可执行撤回",
                status_code=403,
            )
        if msg.msg_type == MessageType.SYSTEM.value:
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="系统通知消息不支持撤回",
                status_code=403,
            )
        if msg.recalled_at is not None:
            return self._to_message_response(msg)

        now = now_override or datetime.now(UTC)
        elapsed = now - _as_utc(msg.created_at)
        if elapsed > timedelta(seconds=RECALL_WINDOW_SECONDS):
            raise AppError(
                code=ErrorCode.RECALL_WINDOW_EXPIRED,
                message="消息发送已超过 60 秒撤回时限，无法撤回",
                status_code=403,
                details={
                    "elapsed_seconds": round(elapsed.total_seconds(), 2),
                    "limit_seconds": RECALL_WINDOW_SECONDS,
                },
            )

        linked_att_id = msg.attachment_id
        msg.recalled_at = now
        msg.recalled_by = user_id
        # SECURITY: 彻底擦除原文、附件指针与链接预览卡片，杜绝历史拉取或引用回复二次泄露
        msg.content = None
        msg.attachment_id = None
        msg.link_preview = None

        if linked_att_id is not None:
            att = await self._session.get(ChatAttachment, linked_att_id)
            if att is not None and att.status != AttachmentStatus.PURGED.value:
                att.status = AttachmentStatus.RECALLED.value

        # INVARIANT: 级联取消该消息的群置顶记录
        await self._session.execute(
            delete(PinnedMessage).where(
                PinnedMessage.conversation_id == msg.conversation_id,
                PinnedMessage.message_id == msg.id,
            )
        )

        conv = await self._session.get(Conversation, msg.conversation_id)
        if conv is not None:
            conv.sync_version += 1

        active_uids = await self._get_active_member_ids(msg.conversation_id)
        events = await self._sync.emit_events(
            user_ids=active_uids,
            conversation_id=msg.conversation_id,
            event_type="message.recalled",
            payload={
                "conversation_id": str(msg.conversation_id),
                "message_id": str(msg.id),
                "seq": msg.seq,
                "recalled_by": str(user_id),
                "recalled_at": now.isoformat(),
            },
        )
        await self._session.commit()
        await self._hub.push_sync_events(events)
        return self._to_message_response(msg)

    async def delete_messages_for_me(
        self,
        *,
        user_id: uuid.UUID,
        message_ids: Sequence[uuid.UUID],
    ) -> DeleteMessagesResponse:
        """单条或批量单方删除消息（仅对本人隐藏，并同步至本人其他端）。"""
        unique_ids = list(dict.fromkeys(message_ids))
        rows = list(
            (await self._session.execute(select(Message).where(Message.id.in_(unique_ids))))
            .scalars()
            .all()
        )
        if not rows:
            raise AppError(code=ErrorCode.NOT_FOUND, message="目标消息不存在", status_code=404)

        by_conv: dict[uuid.UUID, list[uuid.UUID]] = {}
        for msg in rows:
            await self._get_active_member(conversation_id=msg.conversation_id, user_id=user_id)
            existing = await self._session.get(MessageDeletion, (user_id, msg.id))
            if existing is None:
                self._session.add(MessageDeletion(user_id=user_id, message_id=msg.id))
            by_conv.setdefault(msg.conversation_id, []).append(msg.id)

        all_events = []
        for conv_id, mids in by_conv.items():
            evs = await self._sync.emit_events(
                user_ids=[user_id],
                conversation_id=conv_id,
                event_type="message.deleted_for_me",
                payload={
                    "conversation_id": str(conv_id),
                    "message_ids": [str(m) for m in mids],
                },
            )
            all_events.extend(evs)

        await self._session.commit()
        await self._hub.push_sync_events(all_events)
        return DeleteMessagesResponse(deleted_message_ids=[m.id for m in rows])

    async def add_reaction(
        self,
        *,
        user_id: uuid.UUID,
        message_id: uuid.UUID,
        emoji: str,
    ) -> ReactionUpdateResponse:
        """为消息添加快捷表情回应（单人单条上限 6 个防刷屏）。"""
        clean_emoji = emoji.strip()
        if not clean_emoji or len(clean_emoji) > 32:
            raise AppError(code=ErrorCode.BAD_REQUEST, message="表情标识无效", status_code=400)
        msg = await self._session.get(Message, message_id)
        if msg is None or msg.recalled_at is not None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="消息不存在或已撤回", status_code=404)
        await self._get_active_member(conversation_id=msg.conversation_id, user_id=user_id)

        existing = await self._session.get(MessageReaction, (msg.id, user_id, clean_emoji))
        if existing is None:
            count_stmt = select(func.count(MessageReaction.emoji)).where(
                MessageReaction.message_id == msg.id,
                MessageReaction.user_id == user_id,
            )
            user_emoji_count = int((await self._session.execute(count_stmt)).scalar_one())
            if user_emoji_count >= MAX_REACTIONS_PER_USER_PER_MESSAGE:
                raise AppError(
                    code=ErrorCode.BAD_REQUEST,
                    message=f"单条消息每人最多添加 {MAX_REACTIONS_PER_USER_PER_MESSAGE} 个表情回应",
                    status_code=400,
                )
            self._session.add(
                MessageReaction(message_id=msg.id, user_id=user_id, emoji=clean_emoji)
            )
            active_uids = await self._get_active_member_ids(msg.conversation_id)
            events = await self._sync.emit_events(
                user_ids=active_uids,
                conversation_id=msg.conversation_id,
                event_type="message.reaction_updated",
                payload={
                    "conversation_id": str(msg.conversation_id),
                    "message_id": str(msg.id),
                    "user_id": str(user_id),
                    "emoji": clean_emoji,
                    "action": "added",
                },
            )
            await self._session.commit()
            await self._hub.push_sync_events(events)

        reactions = (await self._load_reactions_map([msg.id])).get(msg.id, [])
        return ReactionUpdateResponse(
            message_id=msg.id,
            emoji=clean_emoji,
            action="added",
            reactions=reactions,
        )

    async def remove_reaction(
        self,
        *,
        user_id: uuid.UUID,
        message_id: uuid.UUID,
        emoji: str,
    ) -> ReactionUpdateResponse:
        """取消本人对消息的指定表情回应。"""
        clean_emoji = emoji.strip()
        msg = await self._session.get(Message, message_id)
        if msg is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="消息不存在", status_code=404)
        await self._get_active_member(conversation_id=msg.conversation_id, user_id=user_id)

        existing = await self._session.get(MessageReaction, (msg.id, user_id, clean_emoji))
        if existing is not None:
            await self._session.delete(existing)
            active_uids = await self._get_active_member_ids(msg.conversation_id)
            events = await self._sync.emit_events(
                user_ids=active_uids,
                conversation_id=msg.conversation_id,
                event_type="message.reaction_updated",
                payload={
                    "conversation_id": str(msg.conversation_id),
                    "message_id": str(msg.id),
                    "user_id": str(user_id),
                    "emoji": clean_emoji,
                    "action": "removed",
                },
            )
            await self._session.commit()
            await self._hub.push_sync_events(events)

        reactions = (await self._load_reactions_map([msg.id])).get(msg.id, [])
        return ReactionUpdateResponse(
            message_id=msg.id,
            emoji=clean_emoji,
            action="removed",
            reactions=reactions,
        )

    async def get_message_receipts(
        self,
        *,
        user_id: uuid.UUID,
        conversation_id: uuid.UUID,
        message_id: uuid.UUID,
    ) -> MessageReceiptsResponse:
        """≤50 人小群零写放大已读回执明细（直接复用 conversation_members.last_read_seq 计算）。

        WHY: 不建单条消息×N人的回执表，零额外写放大，2C4G 轻松支撑群聊高频已读。
        """
        await self._get_active_member(conversation_id=conversation_id, user_id=user_id)
        msg = await self._session.get(Message, message_id)
        if msg is None or msg.conversation_id != conversation_id:
            raise AppError(code=ErrorCode.NOT_FOUND, message="目标消息不存在", status_code=404)

        members = list(
            (
                await self._session.execute(
                    select(ConversationMember).where(
                        ConversationMember.conversation_id == conversation_id,
                        ConversationMember.left_at.is_(None),
                    )
                )
            )
            .scalars()
            .all()
        )
        if len(members) > SMALL_GROUP_RECEIPT_MAX_MEMBERS:
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message=f"仅活跃人数不超过 {SMALL_GROUP_RECEIPT_MAX_MEMBERS} 人的会话支持查看已读明细",
                status_code=403,
            )

        read_ids: list[uuid.UUID] = []
        unread_ids: list[uuid.UUID] = []
        for mem in members:
            if mem.user_id == msg.sender_id:
                continue
            if mem.last_read_seq >= msg.seq:
                read_ids.append(mem.user_id)
            else:
                unread_ids.append(mem.user_id)

        return MessageReceiptsResponse(
            conversation_id=conversation_id,
            message_id=msg.id,
            seq=msg.seq,
            read_user_ids=read_ids,
            unread_user_ids=unread_ids,
        )

    async def pin_message(
        self,
        *,
        actor_id: uuid.UUID,
        conversation_id: uuid.UUID,
        message_id: uuid.UUID,
    ) -> PinnedMessageItemResponse:
        """置顶群消息（每群上限 10 条；禁止置顶已撤回消息）。"""
        conv, _ = await self._require_group_manager(
            conversation_id=conversation_id,
            user_id=actor_id,
        )
        msg = await self._session.get(Message, message_id)
        if msg is None or msg.conversation_id != conv.id or msg.recalled_at is not None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="消息不存在或已撤回", status_code=404)

        existing = await self._session.get(PinnedMessage, (conv.id, msg.id))
        if existing is not None:
            return PinnedMessageItemResponse(
                conversation_id=existing.conversation_id,
                message_id=existing.message_id,
                pinned_by=existing.pinned_by,
                pinned_at=_as_utc(existing.pinned_at),
            )

        pin_count = int(
            (
                await self._session.execute(
                    select(func.count(PinnedMessage.message_id)).where(
                        PinnedMessage.conversation_id == conv.id
                    )
                )
            ).scalar_one()
        )
        if pin_count >= MAX_PINNED_MESSAGES_PER_GROUP:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message=f"每个群最多置顶 {MAX_PINNED_MESSAGES_PER_GROUP} 条消息，请先取消旧置顶",
                status_code=409,
            )

        pin = PinnedMessage(
            conversation_id=conv.id,
            message_id=msg.id,
            pinned_by=actor_id,
        )
        self._session.add(pin)
        conv.sync_version += 1
        active_uids = await self._get_active_member_ids(conv.id)
        events = await self._sync.emit_events(
            user_ids=active_uids,
            conversation_id=conv.id,
            event_type="conversation.pin_updated",
            payload={
                "conversation_id": str(conv.id),
                "message_id": str(msg.id),
                "action": "pinned",
                "pinned_by": str(actor_id),
            },
        )
        await self._session.commit()
        await self._session.refresh(pin)
        await self._hub.push_sync_events(events)
        return PinnedMessageItemResponse(
            conversation_id=pin.conversation_id,
            message_id=pin.message_id,
            pinned_by=pin.pinned_by,
            pinned_at=_as_utc(pin.pinned_at),
        )

    async def unpin_message(
        self,
        *,
        actor_id: uuid.UUID,
        conversation_id: uuid.UUID,
        message_id: uuid.UUID,
    ) -> dict[str, Any]:
        """取消群置顶消息。"""
        conv, _ = await self._require_group_manager(
            conversation_id=conversation_id,
            user_id=actor_id,
        )
        existing = await self._session.get(PinnedMessage, (conv.id, message_id))
        if existing is not None:
            await self._session.delete(existing)
            conv.sync_version += 1
            active_uids = await self._get_active_member_ids(conv.id)
            events = await self._sync.emit_events(
                user_ids=active_uids,
                conversation_id=conv.id,
                event_type="conversation.pin_updated",
                payload={
                    "conversation_id": str(conv.id),
                    "message_id": str(message_id),
                    "action": "unpinned",
                    "actor_id": str(actor_id),
                },
            )
            await self._session.commit()
            await self._hub.push_sync_events(events)
        return {"conversation_id": str(conv.id), "message_id": str(message_id), "pinned": False}

    # -------------------- 5. 跨端个人收藏 --------------------

    async def create_favorite(
        self,
        *,
        user_id: uuid.UUID,
        payload: CreateFavoriteRequest,
    ) -> FavoriteItemResponse:
        """添加跨端个人收藏。"""
        if payload.source_conversation_id is not None:
            await self._get_active_member(
                conversation_id=payload.source_conversation_id,
                user_id=user_id,
            )
        fav = UserFavorite(
            user_id=user_id,
            source_conversation_id=payload.source_conversation_id,
            source_message_id=payload.source_message_id,
            snapshot_json=dict(payload.snapshot_json),
            attachment_id=payload.attachment_id,
        )
        self._session.add(fav)
        await self._session.commit()
        await self._session.refresh(fav)
        return FavoriteItemResponse(
            id=fav.id,
            source_conversation_id=fav.source_conversation_id,
            source_message_id=fav.source_message_id,
            snapshot_json=fav.snapshot_json,
            attachment_id=fav.attachment_id,
            created_at=_as_utc(fav.created_at),
        )

    async def list_favorites(self, *, user_id: uuid.UUID) -> FavoriteListResponse:
        """查询当前用户的全部个人收藏列表。"""
        stmt = (
            select(UserFavorite)
            .where(UserFavorite.user_id == user_id)
            .order_by(UserFavorite.created_at.desc())
        )
        rows = list((await self._session.execute(stmt)).scalars().all())
        return FavoriteListResponse(
            items=[
                FavoriteItemResponse(
                    id=r.id,
                    source_conversation_id=r.source_conversation_id,
                    source_message_id=r.source_message_id,
                    snapshot_json=r.snapshot_json,
                    attachment_id=r.attachment_id,
                    created_at=_as_utc(r.created_at),
                )
                for r in rows
            ]
        )

    async def delete_favorite(self, *, user_id: uuid.UUID, fav_id: uuid.UUID) -> None:
        """移除单条个人收藏。"""
        fav = await self._session.get(UserFavorite, fav_id)
        if fav is None or fav.user_id != user_id:
            raise AppError(code=ErrorCode.NOT_FOUND, message="收藏条目不存在", status_code=404)
        await self._session.delete(fav)
        await self._session.commit()

    async def enable_conversation_e2ee(
        self,
        *,
        actor_id: uuid.UUID,
        conversation_id: uuid.UUID,
    ) -> ConversationResponse:
        """为已有单聊或私密小群开启端到端加密（开启后仅对后续消息生效，且与群组远程沙箱强互斥）。"""
        conv = await self._session.get(Conversation, conversation_id)
        if conv is None or conv.dissolved_at is not None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="会话不存在或已解散", status_code=404)
        member = await self._get_active_member(conversation_id=conv.id, user_id=actor_id)
        if conv.type == ConversationType.GROUP.value:
            if member.role not in {MemberRole.OWNER.value, MemberRole.ADMIN.value}:
                raise AppError(
                    code=ErrorCode.FORBIDDEN,
                    message="仅群主或管理员可为群组开启端到端加密",
                    status_code=403,
                )
            existing_sandbox = await self._session.get(GroupSandbox, conv.id)
            if existing_sandbox is not None:
                raise AppError(
                    code=ErrorCode.SANDBOX_E2EE_CONFLICT,
                    message="已启用远程沙箱的群组不可开启端到端加密（两者互斥）",
                    status_code=409,
                )

        if not conv.e2ee_enabled:
            conv.e2ee_enabled = True
            conv.sync_version += 1
            active_members = await self._get_active_member_ids(conv.id)
            events = await self._sync.emit_events(
                user_ids=active_members,
                conversation_id=conv.id,
                event_type="conversation.e2ee_enabled",
                payload={
                    "conversation_id": str(conv.id),
                    "actor_id": str(actor_id),
                    "e2ee_key_epoch": conv.e2ee_key_epoch,
                    "sync_version": conv.sync_version,
                },
            )
            await self._session.commit()
            await self._hub.push_sync_events(events)
            await self._session.refresh(conv)
        return await self._to_conversation_response(conv, member)

    async def upload_e2ee_sender_keys(
        self,
        *,
        sender_user_id: uuid.UUID,
        conversation_id: uuid.UUID,
        payload: UploadE2eeSenderKeysRequest,
    ) -> E2eeSenderKeyListResponse:
        """上传本设备在指定密钥纪元下的群组 SenderKey 混合 KEM 信封批次。"""
        conv = await self._session.get(Conversation, conversation_id)
        if conv is None or conv.dissolved_at is not None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="会话不存在或已解散", status_code=404)
        if not conv.e2ee_enabled:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="该会话未开启端到端加密，拒绝写入 SenderKey",
                status_code=409,
            )
        await self._get_active_member(conversation_id=conv.id, user_id=sender_user_id)
        if payload.key_epoch < conv.e2ee_key_epoch:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message=f"SenderKey 密钥纪元过旧（当前纪元 {conv.e2ee_key_epoch}）",
                status_code=409,
            )
        active_members = set(await self._get_active_member_ids(conv.id))
        saved_rows: list[E2eeSenderKey] = []
        notified_users: set[uuid.UUID] = set()

        for item in payload.envelopes:
            if item.recipient_user_id not in active_members:
                raise AppError(
                    code=ErrorCode.FORBIDDEN,
                    message="SenderKey 接收方不是当前会话的活跃成员",
                    status_code=403,
                )
            _validate_base64_blob(item.envelope_b64, min_bytes=32, field_name="envelope_b64")
            existing_stmt = select(E2eeSenderKey).where(
                E2eeSenderKey.conversation_id == conv.id,
                E2eeSenderKey.sender_device_id == payload.sender_device_id,
                E2eeSenderKey.recipient_device_id == item.recipient_device_id,
                E2eeSenderKey.key_epoch == payload.key_epoch,
            )
            existing = (await self._session.execute(existing_stmt)).scalar_one_or_none()
            if existing is None:
                row = E2eeSenderKey(
                    conversation_id=conv.id,
                    sender_user_id=sender_user_id,
                    sender_device_id=payload.sender_device_id,
                    recipient_user_id=item.recipient_user_id,
                    recipient_device_id=item.recipient_device_id,
                    key_epoch=payload.key_epoch,
                    envelope_b64=item.envelope_b64,
                )
                self._session.add(row)
                saved_rows.append(row)
            else:
                existing.envelope_b64 = item.envelope_b64
                existing.revoked_at = None
                saved_rows.append(existing)
            notified_users.add(item.recipient_user_id)

        await self._session.flush()
        events = await self._sync.emit_events(
            user_ids=list(notified_users),
            conversation_id=conv.id,
            event_type="e2ee.sender_key_updated",
            payload={
                "conversation_id": str(conv.id),
                "sender_user_id": str(sender_user_id),
                "sender_device_id": str(payload.sender_device_id),
                "key_epoch": payload.key_epoch,
            },
        )
        await self._session.commit()
        await self._hub.push_sync_events(events)

        return E2eeSenderKeyListResponse(
            conversation_id=conv.id,
            e2ee_key_epoch=conv.e2ee_key_epoch,
            items=[
                E2eeSenderKeyEnvelopeResponse(
                    id=r.id,
                    conversation_id=r.conversation_id,
                    sender_user_id=r.sender_user_id,
                    sender_device_id=r.sender_device_id,
                    recipient_user_id=r.recipient_user_id,
                    recipient_device_id=r.recipient_device_id,
                    key_epoch=r.key_epoch,
                    envelope_b64=r.envelope_b64,
                    created_at=_as_utc(r.created_at),
                )
                for r in saved_rows
            ],
        )

    async def list_e2ee_sender_keys(
        self,
        *,
        user_id: uuid.UUID,
        conversation_id: uuid.UUID,
        recipient_device_id: uuid.UUID | None = None,
        key_epoch: int | None = None,
    ) -> E2eeSenderKeyListResponse:
        """拉取面向当前用户的有效群组 SenderKey 信封。"""
        conv = await self._session.get(Conversation, conversation_id)
        if conv is None or conv.dissolved_at is not None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="会话不存在或已解散", status_code=404)
        await self._get_active_member(conversation_id=conv.id, user_id=user_id)
        stmt = (
            select(E2eeSenderKey)
            .where(
                E2eeSenderKey.conversation_id == conv.id,
                E2eeSenderKey.recipient_user_id == user_id,
                E2eeSenderKey.revoked_at.is_(None),
            )
            .order_by(E2eeSenderKey.key_epoch.desc(), E2eeSenderKey.created_at.desc())
        )
        if recipient_device_id is not None:
            stmt = stmt.where(E2eeSenderKey.recipient_device_id == recipient_device_id)
        if key_epoch is not None:
            stmt = stmt.where(E2eeSenderKey.key_epoch == key_epoch)
        rows = list((await self._session.execute(stmt)).scalars().all())
        return E2eeSenderKeyListResponse(
            conversation_id=conv.id,
            e2ee_key_epoch=conv.e2ee_key_epoch,
            items=[
                E2eeSenderKeyEnvelopeResponse(
                    id=r.id,
                    conversation_id=r.conversation_id,
                    sender_user_id=r.sender_user_id,
                    sender_device_id=r.sender_device_id,
                    recipient_user_id=r.recipient_user_id,
                    recipient_device_id=r.recipient_device_id,
                    key_epoch=r.key_epoch,
                    envelope_b64=r.envelope_b64,
                    created_at=_as_utc(r.created_at),
                )
                for r in rows
            ],
        )


def _validate_base64_blob(value: str, *, min_bytes: int, field_name: str) -> bytes:
    """严格校验标准 Base64 字段并确保字节数不低于下限。"""
    try:
        decoded = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise AppError(
            code=ErrorCode.E2EE_CIPHERTEXT_REQUIRED,
            message=f"E2EE 密文字段 {field_name} 不是合法 Base64",
            status_code=422,
        ) from exc
    if len(decoded) < min_bytes:
        raise AppError(
            code=ErrorCode.E2EE_CIPHERTEXT_REQUIRED,
            message=f"E2EE 密文字段 {field_name} 长度不足",
            status_code=422,
        )
    return decoded


def _validate_e2ee_message_envelope(content: str | None, *, conv_type: str) -> None:
    """强校验 E2EE 会话的消息载荷必须为规范密文信封，绝不允许写入明文或触发终端命令。"""
    if not content or not content.strip():
        raise AppError(
            code=ErrorCode.E2EE_CIPHERTEXT_REQUIRED,
            message="E2EE 会话必须发送规范密文信封，禁止空消息或明文",
            status_code=422,
        )
    try:
        envelope: Any = json.loads(content)
    except json.JSONDecodeError as exc:
        raise AppError(
            code=ErrorCode.E2EE_CIPHERTEXT_REQUIRED,
            message="E2EE 会话仅接受合法 JSON 密文信封（拒绝明文降级）",
            status_code=422,
        ) from exc
    if not isinstance(envelope, dict):
        raise AppError(
            code=ErrorCode.E2EE_CIPHERTEXT_REQUIRED,
            message="E2EE 密文信封必须为 JSON 对象",
            status_code=422,
        )
    if envelope.get("v") != 1 or envelope.get("alg") != "AES-256-GCM":
        raise AppError(
            code=ErrorCode.E2EE_CIPHERTEXT_REQUIRED,
            message="E2EE 密文信封版本或算法不受支持（需 v=1, alg=AES-256-GCM）",
            status_code=422,
        )
    mode = envelope.get("mode")
    expected_mode = "group" if conv_type == ConversationType.GROUP.value else "dm"
    if mode != expected_mode:
        raise AppError(
            code=ErrorCode.E2EE_CIPHERTEXT_REQUIRED,
            message=f"E2EE 密文模式不匹配（当前会话要求 mode={expected_mode}）",
            status_code=422,
        )
    sender_device = envelope.get("sender_device_id")
    if not isinstance(sender_device, str):
        raise AppError(
            code=ErrorCode.E2EE_CIPHERTEXT_REQUIRED,
            message="E2EE 密文信封缺少 sender_device_id",
            status_code=422,
        )
    try:
        uuid.UUID(sender_device)
    except ValueError as exc:
        raise AppError(
            code=ErrorCode.E2EE_CIPHERTEXT_REQUIRED,
            message="E2EE 密文信封的 sender_device_id 不是合法 UUID",
            status_code=422,
        ) from exc

    nonce_b64 = envelope.get("nonce_b64")
    ciphertext_b64 = envelope.get("ciphertext_b64")
    if not isinstance(nonce_b64, str) or not isinstance(ciphertext_b64, str):
        raise AppError(
            code=ErrorCode.E2EE_CIPHERTEXT_REQUIRED,
            message="E2EE 密文信封缺少 nonce_b64 或 ciphertext_b64",
            status_code=422,
        )
    nonce = _validate_base64_blob(nonce_b64, min_bytes=12, field_name="nonce_b64")
    if len(nonce) != 12:
        raise AppError(
            code=ErrorCode.E2EE_CIPHERTEXT_REQUIRED,
            message="E2EE AES-256-GCM nonce_b64 必须恰为 12 字节",
            status_code=422,
        )
    _validate_base64_blob(ciphertext_b64, min_bytes=16, field_name="ciphertext_b64")

    if mode == "group":
        key_epoch = envelope.get("key_epoch")
        if not isinstance(key_epoch, int) or isinstance(key_epoch, bool) or key_epoch < 1:
            raise AppError(
                code=ErrorCode.E2EE_CIPHERTEXT_REQUIRED,
                message="E2EE 群消息信封必须携带正整数 key_epoch",
                status_code=422,
            )
    else:
        envelopes_map = envelope.get("envelopes")
        if not isinstance(envelopes_map, dict) or not envelopes_map:
            raise AppError(
                code=ErrorCode.E2EE_CIPHERTEXT_REQUIRED,
                message="E2EE 单聊信封必须携带至少一个混合 KEM 密钥封装项",
                status_code=422,
            )
        for dev_id, env_b64 in envelopes_map.items():
            if not isinstance(dev_id, str) or not isinstance(env_b64, str):
                raise AppError(
                    code=ErrorCode.E2EE_CIPHERTEXT_REQUIRED,
                    message="E2EE 单聊信封映射键与值必须为字符串",
                    status_code=422,
                )
            _validate_base64_blob(env_b64, min_bytes=32, field_name="envelopes")
