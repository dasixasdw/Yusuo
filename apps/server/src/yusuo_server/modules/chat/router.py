"""
模块职责: 暴露 Stage 5 全部好友/黑名单、会话/群组管理、消息收发/撤回/回应/置顶/已读明细与收藏 REST 路由。
关键依赖: ChatService, auth.dependencies.require_active_auth, auth.dependencies.get_auth_service。
安全不变量: 全部路由强校验活跃会话与完成初始改密；转让群主与解散群组强校验 Ed25519 + ML-DSA-65 二次签名。
运维关联: 契约严格对齐 docs/03-messaging-and-sync/01-chat-core-and-sync.md 第五节接口总表。
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.db import get_db_session
from yusuo_server.modules.auth.dependencies import (
    AuthContext,
    get_auth_service,
    require_active_auth,
)
from yusuo_server.modules.auth.service import AuthService
from yusuo_server.modules.chat.schemas import (
    AddGroupMembersRequest,
    BatchDeleteMessagesRequest,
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
    E2eeSenderKeyListResponse,
    FavoriteItemResponse,
    FavoriteListResponse,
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
    ReactionUpdateResponse,
    ReviewJoinRequestBody,
    SendMessageRequest,
    TransferOwnerRequest,
    UpdateConversationPreferencesRequest,
    UpdateGroupMemberRequest,
    UpdateGroupRequest,
    UploadE2eeSenderKeysRequest,
)
from yusuo_server.modules.chat.service import ChatService
from yusuo_server.modules.sandbox.router import get_sandbox_runner
from yusuo_server.modules.sandbox.service import SandboxService

router = APIRouter(tags=["chat"])


def get_chat_service(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db_session)],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> ChatService:
    """构造请求作用域的 ChatService 实例。"""
    return ChatService(
        session=session,
        realtime_hub=request.app.state.realtime_hub,
        seq_locks=request.app.state.conversation_seq_locks,
        link_preview_fetcher=request.app.state.link_preview_fetcher,
        content_moderator=request.app.state.content_moderator,
        auth_service=auth_service,
        sandbox_service=SandboxService(
            session=session,
            settings=request.app.state.settings,
            storage_gateway=request.app.state.storage_gateway,
            runner=get_sandbox_runner(request),
            auth_service=auth_service,
            realtime_hub=request.app.state.realtime_hub,
            seq_locks=request.app.state.conversation_seq_locks,
        ),
    )


# -------------------- 好友与黑名单 --------------------


@router.post(
    "/v1/friends/requests",
    response_model=FriendshipResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_friend_request(
    payload: FriendRequestCreate,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> FriendshipResponse:
    """发起好友申请。"""
    return await service.send_friend_request(requester_id=auth.user.id, payload=payload)


@router.post("/v1/friends/requests/{request_id}/respond", response_model=FriendshipResponse)
async def respond_friend_request(
    request_id: uuid.UUID,
    payload: FriendRequestRespond,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> FriendshipResponse:
    """同意或拒绝好友申请。"""
    return await service.respond_friend_request(
        user_id=auth.user.id,
        request_id=request_id,
        payload=payload,
    )


@router.get("/v1/friends", response_model=FriendListResponse)
async def list_friends(
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> FriendListResponse:
    """获取好友列表与待处理申请。"""
    return await service.list_friends(user_id=auth.user.id)


@router.post("/v1/blocks/{user_id}", response_model=BlockStatusResponse)
async def block_user(
    user_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> BlockStatusResponse:
    """拉黑指定用户。"""
    return await service.block_user(blocker_id=auth.user.id, target_user_id=user_id)


@router.delete("/v1/blocks/{user_id}", response_model=BlockStatusResponse)
async def unblock_user(
    user_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> BlockStatusResponse:
    """取消拉黑指定用户。"""
    return await service.unblock_user(blocker_id=auth.user.id, target_user_id=user_id)


# -------------------- 会话、个人备忘与偏好 --------------------


@router.post(
    "/v1/conversations/direct",
    response_model=ConversationResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_or_get_direct_conversation(
    payload: CreateDirectConversationRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> ConversationResponse:
    """创建或复用与目标用户的单聊会话。"""
    return await service.get_or_create_direct_conversation(user_id=auth.user.id, payload=payload)


@router.get("/v1/conversations/self", response_model=ConversationResponse)
async def get_self_conversation(
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> ConversationResponse:
    """获取或懒初始化个人备忘 / 文件传输助手会话。"""
    return await service.get_or_create_self_conversation(user_id=auth.user.id)


@router.post(
    "/v1/conversations/groups",
    response_model=ConversationResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_group_conversation(
    payload: CreateGroupConversationRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> ConversationResponse:
    """创建新群组会话。"""
    return await service.create_group_conversation(owner_id=auth.user.id, payload=payload)


@router.get("/v1/conversations", response_model=ConversationListResponse)
async def list_conversations(
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> ConversationListResponse:
    """获取当前用户的活跃会话列表。"""
    return await service.list_conversations(user_id=auth.user.id)


@router.patch("/v1/conversations/{conversation_id}", response_model=ConversationResponse)
async def update_group_conversation(
    conversation_id: uuid.UUID,
    payload: UpdateGroupRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> ConversationResponse:
    """更新群资料、群公告、入群审批开关与全员禁言状态。"""
    return await service.update_group(
        user_id=auth.user.id,
        conversation_id=conversation_id,
        payload=payload,
    )


@router.patch(
    "/v1/conversations/{conversation_id}/preferences",
    response_model=ConversationResponse,
)
async def update_conversation_preferences(
    conversation_id: uuid.UUID,
    payload: UpdateConversationPreferencesRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> ConversationResponse:
    """更新个人会话置顶、免打扰与标为未读状态。"""
    return await service.update_preferences(
        user_id=auth.user.id,
        conversation_id=conversation_id,
        payload=payload,
    )


@router.delete(
    "/v1/conversations/{conversation_id}/history",
    response_model=ClearHistoryResponse,
)
async def clear_conversation_history(
    conversation_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> ClearHistoryResponse:
    """O(1) 单方清空会话历史记录并隐藏会话。"""
    return await service.clear_history(user_id=auth.user.id, conversation_id=conversation_id)


@router.post("/v1/conversations/{conversation_id}/read", response_model=MarkReadResponse)
async def mark_conversation_read(
    conversation_id: uuid.UUID,
    payload: MarkReadRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> MarkReadResponse:
    """防抖上报最新已读序号 last_read_seq。"""
    return await service.mark_read(
        user_id=auth.user.id,
        conversation_id=conversation_id,
        payload=payload,
    )


# -------------------- 群成员、邀请、审批与高危治理 --------------------


@router.post(
    "/v1/conversations/{conversation_id}/members",
    response_model=list[MemberSummaryResponse],
    status_code=status.HTTP_201_CREATED,
)
async def add_group_members(
    conversation_id: uuid.UUID,
    payload: AddGroupMembersRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> list[MemberSummaryResponse]:
    """邀请成员加入群组。"""
    return await service.add_group_members(
        actor_id=auth.user.id,
        conversation_id=conversation_id,
        payload=payload,
    )


@router.patch(
    "/v1/conversations/{conversation_id}/members/{target_user_id}",
    response_model=MemberSummaryResponse,
)
async def update_group_member(
    conversation_id: uuid.UUID,
    target_user_id: uuid.UUID,
    payload: UpdateGroupMemberRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> MemberSummaryResponse:
    """更新群成员角色、沙箱权限、单人禁言或群昵称。"""
    return await service.update_group_member(
        actor_id=auth.user.id,
        conversation_id=conversation_id,
        target_user_id=target_user_id,
        payload=payload,
    )


@router.delete(
    "/v1/conversations/{conversation_id}/members/{target_user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def remove_or_leave_group_member(
    conversation_id: uuid.UUID,
    target_user_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> Response:
    """主动退群或由管理员移出群成员。"""
    await service.remove_or_leave_member(
        actor_id=auth.user.id,
        conversation_id=conversation_id,
        target_user_id=target_user_id,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/v1/conversations/{conversation_id}/invites",
    response_model=GroupInviteResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_group_invite(
    conversation_id: uuid.UUID,
    payload: CreateGroupInviteRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> GroupInviteResponse:
    """生成群组邀请短码/二维码。"""
    return await service.create_group_invite(
        actor_id=auth.user.id,
        conversation_id=conversation_id,
        payload=payload,
    )


@router.post("/v1/groups/join/{code}", response_model=JoinByInviteResponse)
async def join_group_by_invite(
    code: str,
    payload: JoinByInviteRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> JoinByInviteResponse:
    """扫码/输入邀请码入群或提交待审批入群申请。"""
    return await service.join_group_by_invite(user_id=auth.user.id, code=code, payload=payload)


@router.get(
    "/v1/conversations/{conversation_id}/join-requests",
    response_model=list[GroupJoinRequestResponse],
)
async def list_group_join_requests(
    conversation_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> list[GroupJoinRequestResponse]:
    """查看群待审入群申请列表。"""
    return await service.list_join_requests(
        actor_id=auth.user.id,
        conversation_id=conversation_id,
    )


@router.post(
    "/v1/conversations/{conversation_id}/join-requests/{request_id}",
    response_model=GroupJoinRequestResponse,
)
async def review_group_join_request(
    conversation_id: uuid.UUID,
    request_id: uuid.UUID,
    payload: ReviewJoinRequestBody,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> GroupJoinRequestResponse:
    """审批通过或拒绝入群申请。"""
    return await service.review_join_request(
        actor_id=auth.user.id,
        conversation_id=conversation_id,
        request_id=request_id,
        payload=payload,
    )


@router.post(
    "/v1/conversations/{conversation_id}/transfer-owner",
    response_model=ConversationResponse,
)
async def transfer_group_owner(
    conversation_id: uuid.UUID,
    request_body: TransferOwnerRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> ConversationResponse:
    """转让群主（强校验 Ed25519 + ML-DSA-65 二次混合签名）。"""
    return await service.transfer_group_owner(
        auth=auth,
        conversation_id=conversation_id,
        request_body=request_body,
    )


@router.delete("/v1/conversations/{conversation_id}")
async def dissolve_group(
    conversation_id: uuid.UUID,
    request_body: DissolveGroupRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> dict[str, Any]:
    """解散群组（强校验 Ed25519 + ML-DSA-65 二次混合签名）。"""
    return await service.dissolve_group(
        auth=auth,
        conversation_id=conversation_id,
        request_body=request_body,
    )


# -------------------- 消息、撤回、回应、置顶、已读明细与收藏 --------------------


@router.post(
    "/v1/conversations/{conversation_id}/messages",
    response_model=MessageResponse,
    status_code=status.HTTP_201_CREATED,
)
async def send_message(
    conversation_id: uuid.UUID,
    payload: SendMessageRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> MessageResponse:
    """发送消息（行锁连续 seq、client_msg_id 幂等、@提及、合并转发与防 SSRF 链接预览）。"""
    return await service.send_message(
        sender_id=auth.user.id,
        conversation_id=conversation_id,
        payload=payload,
    )


@router.get("/v1/conversations/{conversation_id}/messages", response_model=MessagePageResponse)
async def list_messages(
    conversation_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
    before_seq: Annotated[int | None, Query(ge=1)] = None,
    after_seq: Annotated[int | None, Query(ge=0)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> MessagePageResponse:
    """按序号游标分页拉取会话消息。"""
    return await service.list_messages(
        user_id=auth.user.id,
        conversation_id=conversation_id,
        before_seq=before_seq,
        after_seq=after_seq,
        limit=limit,
    )


@router.post("/v1/messages/{message_id}/recall", response_model=MessageResponse)
async def recall_message(
    message_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> MessageResponse:
    """严格 60 秒撤回本人消息（清空原文/附件并级联取消群置顶）。"""
    return await service.recall_message(user_id=auth.user.id, message_id=message_id)


@router.delete("/v1/messages/{message_id}", response_model=DeleteMessagesResponse)
async def delete_single_message(
    message_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> DeleteMessagesResponse:
    """单方删除单条消息。"""
    return await service.delete_messages_for_me(user_id=auth.user.id, message_ids=[message_id])


@router.post("/v1/messages/batch-delete", response_model=DeleteMessagesResponse)
async def batch_delete_messages(
    payload: BatchDeleteMessagesRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> DeleteMessagesResponse:
    """单方批量删除多条消息。"""
    return await service.delete_messages_for_me(
        user_id=auth.user.id,
        message_ids=payload.message_ids,
    )


@router.put("/v1/messages/{message_id}/reactions/{emoji}", response_model=ReactionUpdateResponse)
async def add_message_reaction(
    message_id: uuid.UUID,
    emoji: str,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> ReactionUpdateResponse:
    """为消息添加快捷表情回应（单人单条上限 6 个）。"""
    return await service.add_reaction(user_id=auth.user.id, message_id=message_id, emoji=emoji)


@router.delete(
    "/v1/messages/{message_id}/reactions/{emoji}",
    response_model=ReactionUpdateResponse,
)
async def remove_message_reaction(
    message_id: uuid.UUID,
    emoji: str,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> ReactionUpdateResponse:
    """取消本人对消息的表情回应。"""
    return await service.remove_reaction(user_id=auth.user.id, message_id=message_id, emoji=emoji)


@router.get(
    "/v1/conversations/{conversation_id}/messages/{message_id}/receipts",
    response_model=MessageReceiptsResponse,
)
async def get_message_receipts(
    conversation_id: uuid.UUID,
    message_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> MessageReceiptsResponse:
    """≤50 人小群零写放大查看单条消息已读/未读明细。"""
    return await service.get_message_receipts(
        user_id=auth.user.id,
        conversation_id=conversation_id,
        message_id=message_id,
    )


@router.post(
    "/v1/conversations/{conversation_id}/pins/{message_id}",
    response_model=PinnedMessageItemResponse,
    status_code=status.HTTP_201_CREATED,
)
async def pin_group_message(
    conversation_id: uuid.UUID,
    message_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> PinnedMessageItemResponse:
    """置顶群消息（每群最多 10 条）。"""
    return await service.pin_message(
        actor_id=auth.user.id,
        conversation_id=conversation_id,
        message_id=message_id,
    )


@router.delete("/v1/conversations/{conversation_id}/pins/{message_id}")
async def unpin_group_message(
    conversation_id: uuid.UUID,
    message_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> dict[str, Any]:
    """取消置顶群消息。"""
    return await service.unpin_message(
        actor_id=auth.user.id,
        conversation_id=conversation_id,
        message_id=message_id,
    )


@router.post(
    "/v1/favorites",
    response_model=FavoriteItemResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_favorite(
    payload: CreateFavoriteRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> FavoriteItemResponse:
    """添加跨端个人收藏。"""
    return await service.create_favorite(user_id=auth.user.id, payload=payload)


@router.get("/v1/favorites", response_model=FavoriteListResponse)
async def list_favorites(
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> FavoriteListResponse:
    """获取跨端个人收藏列表。"""
    return await service.list_favorites(user_id=auth.user.id)


@router.delete("/v1/favorites/{fav_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_favorite(
    fav_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> Response:
    """移除单条跨端收藏。"""
    await service.delete_favorite(user_id=auth.user.id, fav_id=fav_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/v1/conversations/{conversation_id}/e2ee/enable",
    response_model=ConversationResponse,
)
async def enable_conversation_e2ee(
    conversation_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> ConversationResponse:
    """为单聊或私密小群开启端到端加密（与群组远程沙箱强互斥）。"""
    return await service.enable_conversation_e2ee(
        actor_id=auth.user.id,
        conversation_id=conversation_id,
    )


@router.post(
    "/v1/conversations/{conversation_id}/e2ee/sender-keys",
    response_model=E2eeSenderKeyListResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_e2ee_sender_keys(
    conversation_id: uuid.UUID,
    payload: UploadE2eeSenderKeysRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
) -> E2eeSenderKeyListResponse:
    """上传本设备在指定密钥纪元下的群组 SenderKey 混合 KEM 分发信封。"""
    return await service.upload_e2ee_sender_keys(
        sender_user_id=auth.user.id,
        conversation_id=conversation_id,
        payload=payload,
    )


@router.get(
    "/v1/conversations/{conversation_id}/e2ee/sender-keys",
    response_model=E2eeSenderKeyListResponse,
)
async def list_e2ee_sender_keys(
    conversation_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[ChatService, Depends(get_chat_service)],
    recipient_device_id: Annotated[uuid.UUID | None, Query()] = None,
    key_epoch: Annotated[int | None, Query(ge=1)] = None,
) -> E2eeSenderKeyListResponse:
    """拉取面向当前用户的有效群组 SenderKey 分发信封。"""
    return await service.list_e2ee_sender_keys(
        user_id=auth.user.id,
        conversation_id=conversation_id,
        recipient_device_id=recipient_device_id,
        key_epoch=key_epoch,
    )
