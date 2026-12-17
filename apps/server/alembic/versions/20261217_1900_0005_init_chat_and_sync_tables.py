"""init Stage 5 chat and sync tables

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-17 19:00:00.000000+00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: str | Sequence[str] | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSONB_COMPAT = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
_BIGINT_PK_COMPAT = sa.BigInteger().with_variant(sa.Integer(), "sqlite")


def upgrade() -> None:
    """创建 Stage 5 全部 13 张聊天与统一增量同步核心数据表。"""
    op.create_table(
        "sync_events",
        sa.Column("event_id", _BIGINT_PK_COMPAT, autoincrement=True, nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("conversation_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("payload", _JSONB_COMPAT, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_sync_events_user_id", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("event_id", name="pk_sync_events"),
    )
    op.create_index("idx_sync_events_user_cursor", "sync_events", ["user_id", "event_id"])
    op.create_index("idx_sync_events_created_at", "sync_events", ["created_at"])

    op.create_table(
        "friendships",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("requester_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("addressee_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("pair_key", sa.String(length=80), nullable=False),
        sa.Column("status", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("note", sa.String(length=200), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('pending', 'accepted', 'rejected')",
            name="ck_friendships_friendship_status_valid",
        ),
        sa.CheckConstraint("requester_id <> addressee_id", name="ck_friendships_not_self"),
        sa.ForeignKeyConstraint(
            ["requester_id"], ["users.id"], name="fk_friendships_requester_id", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["addressee_id"], ["users.id"], name="fk_friendships_addressee_id", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_friendships"),
        sa.UniqueConstraint("pair_key", name="uq_friendships_pair_key"),
    )
    op.create_index("idx_friendships_addressee_status", "friendships", ["addressee_id", "status"])
    op.create_index("idx_friendships_requester_status", "friendships", ["requester_id", "status"])

    op.create_table(
        "user_blocks",
        sa.Column("blocker_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("blocked_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("blocker_id <> blocked_id", name="ck_user_blocks_not_self"),
        sa.ForeignKeyConstraint(
            ["blocker_id"], ["users.id"], name="fk_user_blocks_blocker_id", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["blocked_id"], ["users.id"], name="fk_user_blocks_blocked_id", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("blocker_id", "blocked_id", name="pk_user_blocks"),
    )

    op.create_table(
        "conversations",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("type", sa.String(length=16), nullable=False),
        sa.Column("direct_pair_key", sa.String(length=96), nullable=True),
        sa.Column("title", sa.String(length=128), nullable=True),
        sa.Column("announcement", sa.Text(), nullable=True),
        sa.Column("avatar_key", sa.Text(), nullable=True),
        sa.Column("owner_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("e2ee_enabled", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("join_approval_required", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("all_muted", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("max_members", sa.Integer(), server_default="200", nullable=False),
        sa.Column("last_seq", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("sync_version", sa.BigInteger(), server_default="1", nullable=False),
        sa.Column("last_message_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("dissolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "type IN ('direct', 'group', 'self')",
            name="ck_conversations_conversation_type_valid",
        ),
        sa.CheckConstraint("last_seq >= 0", name="ck_conversations_last_seq_non_negative"),
        sa.CheckConstraint("max_members >= 1", name="ck_conversations_max_members_positive"),
        sa.ForeignKeyConstraint(
            ["owner_id"], ["users.id"], name="fk_conversations_owner_id", ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_conversations"),
        sa.UniqueConstraint("direct_pair_key", name="uq_conversations_direct_pair_key"),
    )

    op.create_table(
        "conversation_members",
        sa.Column("conversation_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("role", sa.String(length=16), server_default="member", nullable=False),
        sa.Column("nickname", sa.String(length=64), nullable=True),
        sa.Column("sandbox_perms", sa.String(length=16), server_default="read", nullable=False),
        sa.Column("is_pinned", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("muted_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("chat_muted_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("marked_unread", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("joined_seq", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("last_read_seq", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("cleared_before_seq", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("hidden_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("left_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "role IN ('owner', 'admin', 'member')",
            name="ck_conversation_members_role_valid",
        ),
        sa.CheckConstraint(
            "sandbox_perms IN ('read', 'write', 'exec')",
            name="ck_conversation_members_sandbox_perms_valid",
        ),
        sa.ForeignKeyConstraint(
            ["conversation_id"],
            ["conversations.id"],
            name="fk_conversation_members_conversation_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_conversation_members_user_id", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("conversation_id", "user_id", name="pk_conversation_members"),
    )
    op.create_index("idx_conv_members_user_active", "conversation_members", ["user_id", "left_at"])

    op.create_table(
        "messages",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("conversation_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("seq", sa.BigInteger(), nullable=False),
        sa.Column("client_msg_id", sa.String(length=64), nullable=False),
        sa.Column("sender_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("msg_type", sa.String(length=24), server_default="text", nullable=False),
        sa.Column("delivery_origin", sa.String(length=16), server_default="server", nullable=False),
        sa.Column("hlc_ts", sa.String(length=64), nullable=True),
        sa.Column("content", sa.Text(), nullable=True),
        sa.Column("mentions", _JSONB_COMPAT, nullable=False),
        sa.Column("link_preview", _JSONB_COMPAT, nullable=True),
        sa.Column("attachment_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("reply_to_msg_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("recalled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("recalled_by", sa.Uuid(as_uuid=True), nullable=True),
        sa.CheckConstraint(
            "msg_type IN ('text', 'image', 'file', 'voice', 'sticker', 'forward_bundle', 'terminal_exec', 'system')",
            name="ck_messages_type_valid",
        ),
        sa.CheckConstraint(
            "delivery_origin IN ('server', 'p2p_lan', 'p2p_wan')",
            name="ck_messages_delivery_origin_valid",
        ),
        sa.ForeignKeyConstraint(
            ["conversation_id"],
            ["conversations.id"],
            name="fk_messages_conversation_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["sender_id"], ["users.id"], name="fk_messages_sender_id", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["attachment_id"],
            ["chat_attachments.id"],
            name="fk_messages_attachment_id",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["reply_to_msg_id"],
            ["messages.id"],
            name="fk_messages_reply_to_msg_id",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["recalled_by"], ["users.id"], name="fk_messages_recalled_by", ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_messages"),
        sa.UniqueConstraint("conversation_id", "seq", name="uq_messages_conv_seq"),
        sa.UniqueConstraint(
            "conversation_id",
            "sender_id",
            "client_msg_id",
            name="uq_messages_conv_sender_client_id",
        ),
    )
    op.create_index("idx_messages_conv_seq_desc", "messages", ["conversation_id", "seq"])

    op.create_table(
        "message_deletions",
        sa.Column("user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("message_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_message_deletions_user_id", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["message_id"],
            ["messages.id"],
            name="fk_message_deletions_message_id",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("user_id", "message_id", name="pk_message_deletions"),
    )

    op.create_table(
        "message_reactions",
        sa.Column("message_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("emoji", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["message_id"],
            ["messages.id"],
            name="fk_message_reactions_message_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_message_reactions_user_id", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("message_id", "user_id", "emoji", name="pk_message_reactions"),
    )
    op.create_index(
        "idx_message_reactions_msg_user", "message_reactions", ["message_id", "user_id"]
    )

    op.create_table(
        "pinned_messages",
        sa.Column("conversation_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("message_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("pinned_by", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("pinned_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["conversation_id"],
            ["conversations.id"],
            name="fk_pinned_messages_conversation_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["message_id"],
            ["messages.id"],
            name="fk_pinned_messages_message_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["pinned_by"], ["users.id"], name="fk_pinned_messages_pinned_by", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("conversation_id", "message_id", name="pk_pinned_messages"),
    )

    op.create_table(
        "group_invites",
        sa.Column("code", sa.String(length=32), nullable=False),
        sa.Column("conversation_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("created_by", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("max_uses", sa.Integer(), server_default="100", nullable=False),
        sa.Column("used_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["conversation_id"],
            ["conversations.id"],
            name="fk_group_invites_conversation_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"], ["users.id"], name="fk_group_invites_created_by", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("code", name="pk_group_invites"),
    )
    op.create_index("idx_group_invites_conv", "group_invites", ["conversation_id"])

    op.create_table(
        "group_join_requests",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("conversation_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("applicant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("invite_code", sa.String(length=32), nullable=True),
        sa.Column("note", sa.String(length=200), nullable=True),
        sa.Column("status", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("reviewed_by", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'rejected')",
            name="ck_group_join_requests_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["conversation_id"],
            ["conversations.id"],
            name="fk_group_join_requests_conversation_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["applicant_id"],
            ["users.id"],
            name="fk_group_join_requests_applicant_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["reviewed_by"],
            ["users.id"],
            name="fk_group_join_requests_reviewed_by",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_group_join_requests"),
    )
    op.create_index(
        "idx_group_join_req_conv_status",
        "group_join_requests",
        ["conversation_id", "status"],
    )

    op.create_table(
        "user_favorites",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("source_conversation_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("source_message_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("snapshot_json", _JSONB_COMPAT, nullable=False),
        sa.Column("attachment_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_user_favorites_user_id", ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["attachment_id"],
            ["chat_attachments.id"],
            name="fk_user_favorites_attachment_id",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_user_favorites"),
    )
    op.create_index("idx_user_favorites_user_created", "user_favorites", ["user_id", "created_at"])

    op.create_table(
        "user_stickers",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("object_key", sa.Text(), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("mime_type", sa.String(length=64), nullable=False),
        sa.Column("width", sa.Integer(), nullable=True),
        sa.Column("height", sa.Integer(), nullable=True),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name="fk_user_stickers_user_id", ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id", name="pk_user_stickers"),
    )
    op.create_index("idx_user_stickers_user", "user_stickers", ["user_id", "created_at"])


def downgrade() -> None:
    """回退 Stage 5 全部 13 张聊天与同步表。"""
    op.drop_index("idx_user_stickers_user", table_name="user_stickers")
    op.drop_table("user_stickers")

    op.drop_index("idx_user_favorites_user_created", table_name="user_favorites")
    op.drop_table("user_favorites")

    op.drop_index("idx_group_join_req_conv_status", table_name="group_join_requests")
    op.drop_table("group_join_requests")

    op.drop_index("idx_group_invites_conv", table_name="group_invites")
    op.drop_table("group_invites")

    op.drop_table("pinned_messages")

    op.drop_index("idx_message_reactions_msg_user", table_name="message_reactions")
    op.drop_table("message_reactions")

    op.drop_table("message_deletions")

    op.drop_index("idx_messages_conv_seq_desc", table_name="messages")
    op.drop_table("messages")

    op.drop_index("idx_conv_members_user_active", table_name="conversation_members")
    op.drop_table("conversation_members")

    op.drop_table("conversations")
    op.drop_table("user_blocks")

    op.drop_index("idx_friendships_requester_status", table_name="friendships")
    op.drop_index("idx_friendships_addressee_status", table_name="friendships")
    op.drop_table("friendships")

    op.drop_index("idx_sync_events_created_at", table_name="sync_events")
    op.drop_index("idx_sync_events_user_cursor", table_name="sync_events")
    op.drop_table("sync_events")
