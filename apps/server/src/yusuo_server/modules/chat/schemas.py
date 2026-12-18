"""
模块职责: 定义 Stage 5 好友/黑名单、会话/群管理、消息/撤回/回应/置顶/已读明细与收藏的 Pydantic v2 契约。
关键依赖: Pydantic v2, modules.auth.schemas.ActionProofSchema, modules.chat.models。
安全不变量: 转让群主与解散群组高危操作强制携带 ActionProofSchema（Ed25519 + ML-DSA-65 二次签名）。
运维关联: 严格遵循 snake_case 字段命名，将随 Stage 5 自动导出至 apps/server/openapi.json。
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from yusuo_server.modules.auth.schemas import ActionProofSchema
from yusuo_server.modules.chat.models import (
    DeliveryOrigin,
    MemberRole,
    MessageType,
    SandboxPermLevel,
)

# -------------------- 好友与黑名单 --------------------


class FriendRequestCreate(BaseModel):
    """发起好友申请请求。"""

    target_user_id: uuid.UUID
    note: str | None = Field(default=None, max_length=200)


class FriendRequestRespond(BaseModel):
    """响应好友申请请求。"""

    action: Literal["accept", "reject"]


class FriendshipResponse(BaseModel):
    """好友关系或申请响应。"""

    id: uuid.UUID
    requester_id: uuid.UUID
    addressee_id: uuid.UUID
    status: str
    note: str | None
    created_at: datetime
    updated_at: datetime


class FriendListItemResponse(BaseModel):
    """已互加好友列表条目。"""

    friendship_id: uuid.UUID
    friend_user_id: uuid.UUID
    username: str
    display_name: str
    presence: str
    created_at: datetime


class FriendListResponse(BaseModel):
    """好友列表与待处理申请汇总响应。"""

    friends: list[FriendListItemResponse]
    incoming_requests: list[FriendshipResponse]


class BlockStatusResponse(BaseModel):
    """拉黑/取消拉黑结果响应。"""

    target_user_id: uuid.UUID
    blocked: bool


# -------------------- 会话与偏好 --------------------


class CreateDirectConversationRequest(BaseModel):
    """发起或获取单聊会话请求。"""

    target_user_id: uuid.UUID
    e2ee_enabled: bool = Field(default=False)


class CreateGroupConversationRequest(BaseModel):
    """创建群组会话请求。"""

    title: str = Field(..., min_length=1, max_length=128)
    member_ids: list[uuid.UUID] = Field(default_factory=list, max_length=199)
    e2ee_enabled: bool = Field(default=False)
    join_approval_required: bool = Field(default=False)


class UpdateGroupRequest(BaseModel):
    """修改群资料、群公告、入群审批开关与全员禁言请求。"""

    title: str | None = Field(default=None, min_length=1, max_length=128)
    announcement: str | None = Field(default=None, max_length=2000)
    join_approval_required: bool | None = None
    all_muted: bool | None = None


class UpdateConversationPreferencesRequest(BaseModel):
    """更新个人会话偏好（置顶 / 免打扰 / 标为未读）。"""

    is_pinned: bool | None = None
    muted_until: datetime | None = None
    clear_mute: bool = Field(default=False, description="置 true 时显式取消免打扰")
    marked_unread: bool | None = None


class MarkReadRequest(BaseModel):
    """防抖上报最新已读序号请求。"""

    last_read_seq: int = Field(..., ge=0)


class MemberSummaryResponse(BaseModel):
    """会话成员摘要。"""

    user_id: uuid.UUID
    role: str
    nickname: str | None
    sandbox_perms: str
    chat_muted_until: datetime | None
    last_read_seq: int


class ConversationResponse(BaseModel):
    """会话详情与当前成员偏好摘要。"""

    id: uuid.UUID
    type: str
    title: str | None
    announcement: str | None
    owner_id: uuid.UUID | None
    e2ee_enabled: bool
    e2ee_key_epoch: int = 1
    join_approval_required: bool
    all_muted: bool
    max_members: int
    last_seq: int
    sync_version: int
    last_message_at: datetime | None
    dissolved_at: datetime | None
    my_role: str
    is_pinned: bool
    muted_until: datetime | None
    marked_unread: bool
    last_read_seq: int
    cleared_before_seq: int
    unread_count: int
    member_count: int


class ConversationListResponse(BaseModel):
    """当前用户的活跃会话列表。"""

    items: list[ConversationResponse]


class ClearHistoryResponse(BaseModel):
    """单方清空会话历史响应。"""

    conversation_id: uuid.UUID
    cleared_before_seq: int


class MarkReadResponse(BaseModel):
    """已读水位更新响应。"""

    conversation_id: uuid.UUID
    last_read_seq: int


# -------------------- 群成员、邀请、审批与高危治理 --------------------


class AddGroupMembersRequest(BaseModel):
    """邀请成员入群请求。"""

    user_ids: list[uuid.UUID] = Field(..., min_length=1, max_length=50)


class UpdateGroupMemberRequest(BaseModel):
    """更新群成员角色、沙箱权限、单人禁言或群昵称请求。"""

    role: Literal[MemberRole.ADMIN, MemberRole.MEMBER] | None = None
    sandbox_perms: SandboxPermLevel | None = None
    chat_muted_until: datetime | None = None
    clear_chat_mute: bool = Field(default=False)
    nickname: str | None = Field(default=None, max_length=64)


class CreateGroupInviteRequest(BaseModel):
    """生成群组邀请短码请求。"""

    max_uses: int = Field(default=50, ge=1, le=500)
    expires_in_hours: int = Field(default=168, ge=1, le=720)


class GroupInviteResponse(BaseModel):
    """群组邀请短码响应。"""

    code: str
    conversation_id: uuid.UUID
    max_uses: int
    used_count: int
    expires_at: datetime


class JoinByInviteRequest(BaseModel):
    """通过邀请码申请或直接加入群组请求。"""

    note: str | None = Field(default=None, max_length=200)


class GroupJoinRequestResponse(BaseModel):
    """入群审批单响应。"""

    id: uuid.UUID
    conversation_id: uuid.UUID
    applicant_id: uuid.UUID
    invite_code: str | None
    note: str | None
    status: str
    reviewed_by: uuid.UUID | None
    created_at: datetime


class JoinByInviteResponse(BaseModel):
    """扫码/邀请码入群结果（直入或进入审批队列）。"""

    joined: bool
    conversation_id: uuid.UUID
    join_request: GroupJoinRequestResponse | None = None


class ReviewJoinRequestBody(BaseModel):
    """管理员审批入群申请请求。"""

    action: Literal["approve", "reject"]


class TransferOwnerPayload(BaseModel):
    """转让群主业务参数。"""

    new_owner_id: uuid.UUID


class TransferOwnerRequest(BaseModel):
    """转让群主高危请求（强制二次混合签名）。"""

    payload: TransferOwnerPayload
    action_proof: ActionProofSchema


class DissolveGroupPayload(BaseModel):
    """解散群组业务参数。"""

    reason: str = Field(default="owner_dissolved", min_length=1, max_length=128)


class DissolveGroupRequest(BaseModel):
    """解散群组高危请求（强制二次混合签名）。"""

    payload: DissolveGroupPayload
    action_proof: ActionProofSchema


# -------------------- 消息、撤回、回应、置顶、已读明细与收藏 --------------------


class MentionsSchema(BaseModel):
    """消息 @提及 结构。"""

    user_ids: list[uuid.UUID] = Field(default_factory=list, max_length=50)
    mention_all: bool = Field(default=False)


class SendMessageRequest(BaseModel):
    """发送消息请求（强制携带幂等键 client_msg_id）。"""

    client_msg_id: str = Field(..., min_length=8, max_length=64)
    msg_type: MessageType = Field(default=MessageType.TEXT)
    content: str | None = Field(default=None, max_length=16_384)
    mentions: MentionsSchema = Field(default_factory=MentionsSchema)
    attachment_id: uuid.UUID | None = Field(default=None)
    reply_to_msg_id: uuid.UUID | None = Field(default=None)
    delivery_origin: DeliveryOrigin = Field(default=DeliveryOrigin.SERVER)
    hlc_ts: str | None = Field(default=None, max_length=64)
    fetch_link_preview: bool = Field(
        default=True,
        description="是否对非 E2EE 文本消息中的首个公网 URL 尝试抓取安全预览卡片",
    )


class ReactionSummaryItem(BaseModel):
    """单条消息的单个表情回应聚合项。"""

    emoji: str
    user_ids: list[uuid.UUID]
    count: int


class MessageResponse(BaseModel):
    """权威消息响应对象。"""

    id: uuid.UUID
    conversation_id: uuid.UUID
    seq: int
    client_msg_id: str
    sender_id: uuid.UUID
    msg_type: str
    delivery_origin: str
    hlc_ts: str | None
    content: str | None
    mentions: dict[str, Any]
    link_preview: dict[str, Any] | None
    attachment_id: uuid.UUID | None
    reply_to_msg_id: uuid.UUID | None
    created_at: datetime
    recalled_at: datetime | None
    recalled_by: uuid.UUID | None
    is_pinned: bool = False
    reactions: list[ReactionSummaryItem] = Field(default_factory=list)


class MessagePageResponse(BaseModel):
    """会话消息分页查询响应。"""

    items: list[MessageResponse]
    has_more: bool


class BatchDeleteMessagesRequest(BaseModel):
    """批量单方删除消息请求。"""

    message_ids: list[uuid.UUID] = Field(..., min_length=1, max_length=100)


class DeleteMessagesResponse(BaseModel):
    """单方删除消息响应。"""

    deleted_message_ids: list[uuid.UUID]


class ReactionUpdateResponse(BaseModel):
    """消息表情回应变更响应。"""

    message_id: uuid.UUID
    emoji: str
    action: Literal["added", "removed"]
    reactions: list[ReactionSummaryItem]


class MessageReceiptsResponse(BaseModel):
    """≤50 人小群零写放大已读回执明细。"""

    conversation_id: uuid.UUID
    message_id: uuid.UUID
    seq: int
    read_user_ids: list[uuid.UUID]
    unread_user_ids: list[uuid.UUID]


class PinnedMessageItemResponse(BaseModel):
    """群置顶消息条目。"""

    conversation_id: uuid.UUID
    message_id: uuid.UUID
    pinned_by: uuid.UUID
    pinned_at: datetime


class CreateFavoriteRequest(BaseModel):
    """跨端个人收藏请求。"""

    source_conversation_id: uuid.UUID | None = None
    source_message_id: uuid.UUID | None = None
    snapshot_json: dict[str, Any] = Field(default_factory=dict)
    attachment_id: uuid.UUID | None = None


class FavoriteItemResponse(BaseModel):
    """个人收藏条目响应。"""

    id: uuid.UUID
    source_conversation_id: uuid.UUID | None
    source_message_id: uuid.UUID | None
    snapshot_json: dict[str, Any]
    attachment_id: uuid.UUID | None
    created_at: datetime


class FavoriteListResponse(BaseModel):
    """个人收藏列表响应。"""

    items: list[FavoriteItemResponse]


# -------------------- 端到端加密（E2EE）与群组 SenderKey 分发 --------------------


class E2eeSenderKeyEnvelopeInput(BaseModel):
    """单条面向目标设备的混合 KEM SenderKey 信封。"""

    recipient_user_id: uuid.UUID
    recipient_device_id: uuid.UUID
    envelope_b64: str = Field(..., min_length=64, max_length=8192)


class UploadE2eeSenderKeysRequest(BaseModel):
    """上传本设备在指定密钥纪元下的群组 SenderKey 分发信封批次。"""

    sender_device_id: uuid.UUID
    key_epoch: int = Field(..., ge=1)
    envelopes: list[E2eeSenderKeyEnvelopeInput] = Field(..., min_length=1, max_length=256)


class E2eeSenderKeyEnvelopeResponse(BaseModel):
    """服务端返回的 SenderKey 信封条目。"""

    id: uuid.UUID
    conversation_id: uuid.UUID
    sender_user_id: uuid.UUID
    sender_device_id: uuid.UUID
    recipient_user_id: uuid.UUID
    recipient_device_id: uuid.UUID
    key_epoch: int
    envelope_b64: str
    created_at: datetime


class E2eeSenderKeyListResponse(BaseModel):
    """面向当前用户的有效 SenderKey 信封列表。"""

    conversation_id: uuid.UUID
    e2ee_key_epoch: int
    items: list[E2eeSenderKeyEnvelopeResponse]
