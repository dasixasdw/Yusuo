"""
模块职责: 定义 5 GB 个人云盘 (drive_files) 与聊天滚动附件 (chat_attachments) 核心 ORM 模型。
关键依赖: SQLAlchemy 2.0, UUIDv7 主键, PostgreSQL JSONB/SQLite JSON 兼容类型。
安全不变量:
  1. 文件与附件状态均受数据库 CHECK 约束严格保护，杜绝非法状态跃迁。
  2. size_bytes 与 ref_count 受非负约束，配合行锁保证个人 5 GB 配额绝不超卖。
运维关联: 对应 Alembic 迁移 0004_init_storage_tables；状态字段直接支撑 1h 碎片清理与 14 天回收站任务。
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    CHAR,
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    Uuid,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Mapped, mapped_column

from yusuo_server.core.db import Base
from yusuo_server.core.ids import new_uuid7

# WHY: 生产环境使用 PostgreSQL 原生 JSONB，单元测试 SQLite 自动回退标准 JSON
_JSONB_COMPAT = JSON().with_variant(postgresql.JSONB(), "postgresql")


def _utc_now() -> datetime:
    """返回带 UTC 时区的当前时间。"""
    return datetime.now(UTC)


class DriveFileStatus(StrEnum):
    """个人 5 GB 云盘文件生命周期状态。"""

    PENDING = "pending"
    ACTIVE = "active"
    TRASHED = "trashed"
    PURGED = "purged"


class AttachmentKind(StrEnum):
    """聊天附件媒体类型。"""

    IMAGE = "image"
    FILE = "file"
    VOICE = "voice"
    STICKER = "sticker"


class AttachmentStatus(StrEnum):
    """聊天附件生命周期状态。"""

    PENDING = "pending"
    ACTIVE = "active"
    RECALLED = "recalled"
    PURGED = "purged"


class DriveFile(Base):
    """个人 5 GB 云盘文件与虚拟目录树主表（支持量子保险箱与分片断点续传）。"""

    __tablename__ = "drive_files"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'active', 'trashed', 'purged')",
            name="drive_file_status_valid",
        ),
        CheckConstraint("size_bytes >= 0", name="drive_file_size_non_negative"),
        Index("idx_drive_user_parent", "user_id", "parent_id"),
        Index("idx_drive_user_sha", "user_id", "sha256"),
        Index("idx_drive_trash_exp", "trashed_at"),
        Index("idx_drive_pending_created", "status", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid7)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    parent_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("drive_files.id", ondelete="SET NULL"),
        nullable=True,
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    is_folder: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="false",
    )
    is_vault: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="false",
    )
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=DriveFileStatus.PENDING.value,
        server_default=DriveFileStatus.PENDING.value,
    )
    object_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mime_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    size_bytes: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
        server_default="0",
    )
    upload_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    uploaded_parts_json: Mapped[dict[str, Any]] = mapped_column(
        _JSONB_COMPAT,
        nullable=False,
        default=dict,
    )
    vault_envelope: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    trashed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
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


class VaultShareGrant(Base):
    """量子保险箱密文免口令分享授权与接收方专属 KEM 信封。

    SECURITY: 服务端只保存客户端生成的密文信封，不持有 DEK、不解封、不复制底层密文对象。
    授权是否有效还必须同时满足：未撤销、未过期、来源文件仍 active、双方未被拉黑。
    """

    __tablename__ = "vault_share_grants"
    __table_args__ = (
        CheckConstraint("grantor_id <> recipient_id", name="vault_grant_not_self"),
        CheckConstraint(
            "length(envelope) >= 64 AND length(envelope) <= 6144",
            name="vault_grant_envelope_size",
        ),
        CheckConstraint("expires_at > created_at", name="vault_grant_expiry_after_created"),
        Index("idx_vault_grants_recipient_active", "recipient_id", "revoked_at", "expires_at"),
        Index("idx_vault_grants_file_active", "file_id", "revoked_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid7)
    file_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("drive_files.id", ondelete="CASCADE"),
        nullable=False,
    )
    grantor_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    recipient_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    envelope: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    envelope_version: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="x25519-mlkem768-v1",
        server_default="x25519-mlkem768-v1",
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class VaultKeyBundle(Base):
    """已由设备混合签名背书的量子保险箱 KEM 公钥目录（每设备仅保留最新版本）。

    SECURITY: 服务端仅保存客户端签名的公开 KEM 公钥包与元数据，绝不保存 KEM 私钥或 DEK；
    更新遵循 ``issued_at_ms`` 单调递增，同值仅允许字节级同一签名包幂等重试，防止降级/回滚。
    """

    __tablename__ = "vault_key_bundles"
    __table_args__ = (
        CheckConstraint("issued_at_ms > 0", name="vault_key_issued_positive"),
        Index("idx_vault_key_bundles_user_id", "user_id"),
    )

    device_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("user_devices.device_id", ondelete="CASCADE"),
        primary_key=True,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    bundle_json: Mapped[dict[str, Any]] = mapped_column(_JSONB_COMPAT, nullable=False)
    vault_fingerprint_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    signer_fingerprint_sha256: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    issued_at_ms: Mapped[int] = mapped_column(BigInteger, nullable=False)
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


class ChatAttachment(Base):
    """聊天图片、文件、Opus 短语音与贴纸滚动缓存元数据表（7–14 天自动回收，不占 5 GB 配额）。"""

    __tablename__ = "chat_attachments"
    __table_args__ = (
        CheckConstraint(
            "kind IN ('image', 'file', 'voice', 'sticker')",
            name="chat_att_kind_valid",
        ),
        CheckConstraint(
            "status IN ('pending', 'active', 'recalled', 'purged')",
            name="chat_att_status_valid",
        ),
        CheckConstraint("size_bytes >= 0", name="chat_att_size_non_negative"),
        CheckConstraint("ref_count >= 0", name="chat_att_ref_count_non_negative"),
        Index("idx_chat_att_uploader", "uploader_id", "created_at"),
        Index("idx_chat_att_expires", "status", "expires_at"),
        Index("idx_chat_att_key", "object_key"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=new_uuid7)
    uploader_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    conversation_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default=AttachmentStatus.PENDING.value,
        server_default=AttachmentStatus.PENDING.value,
    )
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    mime_type: Mapped[str] = mapped_column(
        String(128),
        nullable=False,
        default="application/octet-stream",
    )
    object_key: Mapped[str] = mapped_column(Text, nullable=False)
    thumb_object_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    thumbhash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    width: Mapped[int | None] = mapped_column(Integer, nullable=True)
    height: Mapped[int | None] = mapped_column(Integer, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    size_bytes: Mapped[int] = mapped_column(
        BigInteger,
        nullable=False,
        default=0,
        server_default="0",
    )
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    upload_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    uploaded_parts_json: Mapped[dict[str, Any]] = mapped_column(
        _JSONB_COMPAT,
        nullable=False,
        default=dict,
    )
    ref_count: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=1,
        server_default="1",
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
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
