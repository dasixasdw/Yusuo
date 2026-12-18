"""
模块职责: 定义 Stage 5 全部 12 张聊天与社交核心 ORM 数据表模型与约束。
关键依赖: SQLAlchemy 2.0, UUIDv7 主键, PostgreSQL JSONB/SQLite JSON 兼容类型。
安全不变量:
  1. UNIQUE (direct_pair_key) 杜绝并发创建重复单聊/个人备忘会话。
  2. UNIQUE (conversation_id, seq) 与 UNIQUE (conversation_id, sender_id, client_msg_id)
     同时保证并发发消息序号严格连续与弱网重试绝对幂等。
  3. 好友关系 pair_key 与黑名单双主键保证关系链无竞态重复记录。
运维关联: 对应 Alembic 迁移 0005_init_chat_and_sync_tables。
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Mapped, mapped_column

from yusuo_server.core.db import Base
from yusuo_server.core.ids import new_uuid7

_JSONB_COMPAT = JSON().with_variant(postgresql.JSONB(), "postgresql")


def _utc_now() -> datetime:
    """返回带 UTC 时区的当前时间。"""
    return datetime.now(UTC)


class FriendshipStatus(StrEnum):
    """好友关系状态。"""

    PENDING = "pending"
    ACCEPTED = "accepted"
    REJECTED = "rejected"


class ConversationType(StrEnum):
    """会话类型枚举。"""

    DIRECT = "direct"
    GROUP = "group"
    SELF = "self"


class MemberRole(StrEnum):
    """群成员角色枚举。"""

    OWNER = "owner"
    ADMIN = "admin"
    MEMBER = "member"


class SandboxPermLevel(StrEnum):
    """群组沙箱权限等级（供 Stage 8 群沙箱复用）。"""

    READ = "read"
    WRITE = "write"
    EXEC = "exec"


class MessageType(StrEnum):
    """消息载荷类型枚举。"""

    TEXT = "text"
    IMAGE = "image"
    FILE = "file"
    VOICE = "voice"
    STICKER = "sticker"
    FORWARD_BUNDLE = "forward_bundle"
    TERMINAL_EXEC = "terminal_exec"
    SYSTEM = "system"


class DeliveryOrigin(StrEnum):
    """消息投递来源标识（兼容 Stage 9 P2P QUIC 直连记录同步）。"""

    SERVER = "server"
    P2P_LAN = "p2p_lan"
    P2P_WAN = "p2p_wan"


class JoinRequestStatus(StrEnum):
    """入群审批申请状态。"""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class Friendship(Base):
    """好友申请与双向好友关系表。"""

    __tablename__ = "friendships"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'accepted', 'rejected')",
            name="friendship_status_valid",
        ),
        CheckConstraint("requester_id <> addressee_id", name="friendship_not_self"),
        UniqueConstraint("pair_key", name="uq_friendships_pair_key"),
        Index("idx_friendships_addressee_status", "addressee_id", "status"),
        Index("idx_friendships_requester_status", "requester_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid7)
    requester_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    addressee_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    pair_key: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=FriendshipStatus.PENDING.value,
        server_default=FriendshipStatus.PENDING.value,
    )
    note: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
        onupdate=_utc_now,
    )


class UserBlock(Base):
    """用户黑名单防骚扰表。"""

    __tablename__ = "user_blocks"
    __table_args__ = (CheckConstraint("blocker_id <> blocked_id", name="user_block_not_self"),)

    blocker_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    blocked_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )


class Conversation(Base):
    """单聊、群组与个人备忘助手 (type='self') 统一会话主表。"""

    __tablename__ = "conversations"
    __table_args__ = (
        CheckConstraint(
            "type IN ('direct', 'group', 'self')",
            name="conversation_type_valid",
        ),
        CheckConstraint("last_seq >= 0", name="conversation_last_seq_non_negative"),
        CheckConstraint("max_members >= 1", name="conversation_max_members_positive"),
        UniqueConstraint("direct_pair_key", name="uq_conversations_direct_pair_key"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid7)
    type: Mapped[str] = mapped_column(String(16), nullable=False)
    direct_pair_key: Mapped[str | None] = mapped_column(String(96), nullable=True)
    title: Mapped[str | None] = mapped_column(String(128), nullable=True)
    announcement: Mapped[str | None] = mapped_column(Text, nullable=True)
    avatar_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    e2ee_enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="false",
    )
    e2ee_key_epoch: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
        server_default="1",
    )
    join_approval_required: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="false",
    )
    all_muted: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="false",
    )
    max_members: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=200,
        server_default="200",
    )
    last_seq: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
        server_default="0",
    )
    sync_version: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=1,
        server_default="1",
    )
    last_message_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    dissolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
        onupdate=_utc_now,
    )


class ConversationMember(Base):
    """会话成员表（承载群角色、沙箱权限、置顶/免打扰/未读偏好、禁言、已读游标与清空水位）。"""

    __tablename__ = "conversation_members"
    __table_args__ = (
        CheckConstraint(
            "role IN ('owner', 'admin', 'member')",
            name="conv_member_role_valid",
        ),
        CheckConstraint(
            "sandbox_perms IN ('read', 'write', 'exec')",
            name="conv_member_sandbox_perms_valid",
        ),
        Index("idx_conv_members_user_active", "user_id", "left_at"),
    )

    conversation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("conversations.id", ondelete="CASCADE"),
        primary_key=True,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    role: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=MemberRole.MEMBER.value,
        server_default=MemberRole.MEMBER.value,
    )
    nickname: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sandbox_perms: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=SandboxPermLevel.READ.value,
        server_default=SandboxPermLevel.READ.value,
    )
    is_pinned: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="false",
    )
    muted_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    chat_muted_until: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    marked_unread: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="false",
    )
    joined_seq: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
        server_default="0",
    )
    last_read_seq: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
        server_default="0",
    )
    cleared_before_seq: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
        server_default="0",
    )
    hidden_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    left_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
        onupdate=_utc_now,
    )


class Message(Base):
    """会话消息主表（严格会话内单调 seq + client_msg_id 幂等 + 60 秒撤回彻底擦除）。"""

    __tablename__ = "messages"
    __table_args__ = (
        CheckConstraint(
            "msg_type IN ('text', 'image', 'file', 'voice', 'sticker', 'forward_bundle', 'terminal_exec', 'system')",
            name="message_type_valid",
        ),
        CheckConstraint(
            "delivery_origin IN ('server', 'p2p_lan', 'p2p_wan')",
            name="message_delivery_origin_valid",
        ),
        UniqueConstraint("conversation_id", "seq", name="uq_messages_conv_seq"),
        UniqueConstraint(
            "conversation_id",
            "sender_id",
            "client_msg_id",
            name="uq_messages_conv_sender_client_id",
        ),
        Index("idx_messages_conv_seq_desc", "conversation_id", "seq"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid7)
    conversation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("conversations.id", ondelete="CASCADE"),
        nullable=False,
    )
    seq: Mapped[int] = mapped_column(BigInteger, nullable=False)
    client_msg_id: Mapped[str] = mapped_column(String(64), nullable=False)
    sender_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    msg_type: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default=MessageType.TEXT.value,
        server_default=MessageType.TEXT.value,
    )
    delivery_origin: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=DeliveryOrigin.SERVER.value,
        server_default=DeliveryOrigin.SERVER.value,
    )
    hlc_ts: Mapped[str | None] = mapped_column(String(64), nullable=True)
    content: Mapped[str | None] = mapped_column(Text, nullable=True)
    mentions: Mapped[dict[str, Any]] = mapped_column(_JSONB_COMPAT, nullable=False, default=dict)
    link_preview: Mapped[dict[str, Any] | None] = mapped_column(_JSONB_COMPAT, nullable=True)
    attachment_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("chat_attachments.id", ondelete="SET NULL"),
        nullable=True,
    )
    reply_to_msg_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("messages.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
    recalled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    recalled_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )


class MessageDeletion(Base):
    """单方删除消息隐藏记录表（仅对本人生效，零影响会话内其他成员）。"""

    __tablename__ = "message_deletions"

    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    message_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("messages.id", ondelete="CASCADE"),
        primary_key=True,
    )
    deleted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )


class MessageReaction(Base):
    """消息快捷表情回应表（单人单条上限 6 个表情）。"""

    __tablename__ = "message_reactions"
    __table_args__ = (Index("idx_message_reactions_msg_user", "message_id", "user_id"),)

    message_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("messages.id", ondelete="CASCADE"),
        primary_key=True,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    emoji: Mapped[str] = mapped_column(String(32), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )


class PinnedMessage(Base):
    """群消息置顶表（每群最多 10 条；原消息撤回时自动级联删除）。"""

    __tablename__ = "pinned_messages"

    conversation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("conversations.id", ondelete="CASCADE"),
        primary_key=True,
    )
    message_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("messages.id", ondelete="CASCADE"),
        primary_key=True,
    )
    pinned_by: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    pinned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )


class GroupInvite(Base):
    """群组邀请短码/二维码表（支持最大使用次数、过期时间与提前吊销）。"""

    __tablename__ = "group_invites"
    __table_args__ = (Index("idx_group_invites_conv", "conversation_id"),)

    code: Mapped[str] = mapped_column(String(32), primary_key=True)
    conversation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("conversations.id", ondelete="CASCADE"),
        nullable=False,
    )
    created_by: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    max_uses: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=100,
        server_default="100",
    )
    used_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=0,
        server_default="0",
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )


class GroupJoinRequest(Base):
    """入群审批申请表（群开启 join_approval_required 时由群主/管理员审批）。"""

    __tablename__ = "group_join_requests"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'approved', 'rejected')",
            name="group_join_req_status_valid",
        ),
        Index("idx_group_join_req_conv_status", "conversation_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid7)
    conversation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("conversations.id", ondelete="CASCADE"),
        nullable=False,
    )
    applicant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    invite_code: Mapped[str | None] = mapped_column(String(32), nullable=True)
    note: Mapped[str | None] = mapped_column(String(200), nullable=True)
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=JoinRequestStatus.PENDING.value,
        server_default=JoinRequestStatus.PENDING.value,
    )
    reviewed_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
        onupdate=_utc_now,
    )


class UserFavorite(Base):
    """个人跨端消息与片段收藏表。"""

    __tablename__ = "user_favorites"
    __table_args__ = (Index("idx_user_favorites_user_created", "user_id", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid7)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    source_conversation_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        nullable=True,
    )
    source_message_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        nullable=True,
    )
    snapshot_json: Mapped[dict[str, Any]] = mapped_column(
        _JSONB_COMPAT,
        nullable=False,
        default=dict,
    )
    attachment_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("chat_attachments.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )


class UserSticker(Base):
    """个人常用贴纸 / 表情包收藏表（计入个人 5 GB 配额，Stage 9 完整联动客户端）。"""

    __tablename__ = "user_stickers"
    __table_args__ = (Index("idx_user_stickers_user", "user_id", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid7)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    object_key: Mapped[str] = mapped_column(Text, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(64), nullable=False)
    width: Mapped[int | None] = mapped_column(Integer, nullable=True)
    height: Mapped[int | None] = mapped_column(Integer, nullable=True)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )


class E2eeSenderKey(Base):
    """E2EE 私密小群 SenderKey 信封分发表（服务端仅存混合 KEM 密文信封，永不接触明文密钥）。"""

    __tablename__ = "e2ee_sender_keys"
    __table_args__ = (
        CheckConstraint("key_epoch >= 1", name="ck_e2ee_sender_keys_epoch_positive"),
        UniqueConstraint(
            "conversation_id",
            "sender_device_id",
            "recipient_device_id",
            "key_epoch",
            name="uq_e2ee_sender_keys_conv_pair_epoch",
        ),
        Index(
            "idx_e2ee_sender_keys_conv_recipient",
            "conversation_id",
            "recipient_user_id",
            "revoked_at",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid7)
    conversation_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("conversations.id", ondelete="CASCADE"),
        nullable=False,
    )
    sender_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    sender_device_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    recipient_user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    recipient_device_id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    key_epoch: Mapped[int] = mapped_column(Integer, nullable=False)
    envelope_b64: Mapped[str] = mapped_column(Text, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
