"""
模块职责: pytest 公共夹具（提供隔离 SQLite 异步库、测试主密钥与临时配置对象）。
关键依赖: pytest, pytest-asyncio, aiosqlite, yusuo_server.core。
安全不变量: 所有测试密钥均为单次进程内随机生成，绝不复用于真实环境。
运维关联: 保障无 Docker 环境也能毫秒级跑通全量单元与协议契约测试。
"""

from __future__ import annotations

import base64
import os
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from pydantic import SecretStr

from yusuo_server.core.config import Settings
from yusuo_server.core.db import Base, build_async_engine, build_session_factory


@pytest.fixture
def test_master_key_b64() -> str:
    """每次测试动态生成合法的 32 字节 Base64 测试主密钥。"""
    return base64.b64encode(os.urandom(32)).decode("ascii")


@pytest.fixture
def test_settings(tmp_path: Path, test_master_key_b64: str) -> Settings:
    """构造指向临时文件 SQLite 库的隔离测试配置。"""
    db_file = tmp_path / "yusuo_test.db"
    cred_file = tmp_path / "bootstrap_admin.txt"
    storage_dir = tmp_path / "local_storage"
    cache_dir = tmp_path / "host_cache"
    return Settings(
        env="test",
        log_level="INFO",
        app_version="0.1.0-test",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        master_key=SecretStr(test_master_key_b64),
        bootstrap_admin_account="admin",
        bootstrap_admin_password=None,
        bootstrap_credential_file=str(cred_file),
        local_storage_dir=str(storage_dir),
        host_cache_dir=str(cache_dir),
        storage_enable_scheduler=True,
    )


@pytest.fixture
async def initialized_db_settings(test_settings: Settings) -> AsyncIterator[Settings]:
    """在测试临时库上建好全量表结构后返回配置对象。"""
    # 确保全部模型元数据已注册到 Base.metadata
    from yusuo_server.modules.admin.models import SystemSetting
    from yusuo_server.modules.ai.models import AiUsageDaily
    from yusuo_server.modules.auth.models import (
        AuthChallenge,
        DeviceSession,
        QrLoginSession,
        SecurityAuditLog,
        UserDevice,
    )
    from yusuo_server.modules.chat.models import (
        Conversation,
        ConversationMember,
        Friendship,
        GroupInvite,
        GroupJoinRequest,
        Message,
        MessageDeletion,
        MessageReaction,
        PinnedMessage,
        UserBlock,
        UserFavorite,
        UserSticker,
    )
    from yusuo_server.modules.sandbox.models import GroupSandbox, SandboxExecLog, SandboxUpload
    from yusuo_server.modules.storage.models import (
        ChatAttachment,
        DriveFile,
        VaultKeyBundle,
        VaultShareGrant,
    )
    from yusuo_server.modules.sync.models import SyncEvent
    from yusuo_server.modules.users.models import User

    assert SystemSetting.__tablename__ == "system_settings"
    assert AiUsageDaily.__tablename__ == "ai_usage_daily"
    assert User.__tablename__ == "users"
    assert UserDevice.__tablename__ == "user_devices"
    assert DeviceSession.__tablename__ == "device_sessions"
    assert AuthChallenge.__tablename__ == "auth_challenges"
    assert QrLoginSession.__tablename__ == "qr_login_sessions"
    assert SecurityAuditLog.__tablename__ == "security_audit_logs"
    assert DriveFile.__tablename__ == "drive_files"
    assert ChatAttachment.__tablename__ == "chat_attachments"
    assert VaultShareGrant.__tablename__ == "vault_share_grants"
    assert VaultKeyBundle.__tablename__ == "vault_key_bundles"
    assert SyncEvent.__tablename__ == "sync_events"
    assert Friendship.__tablename__ == "friendships"
    assert UserBlock.__tablename__ == "user_blocks"
    assert Conversation.__tablename__ == "conversations"
    assert ConversationMember.__tablename__ == "conversation_members"
    assert Message.__tablename__ == "messages"
    assert MessageDeletion.__tablename__ == "message_deletions"
    assert MessageReaction.__tablename__ == "message_reactions"
    assert PinnedMessage.__tablename__ == "pinned_messages"
    assert GroupInvite.__tablename__ == "group_invites"
    assert GroupJoinRequest.__tablename__ == "group_join_requests"
    assert UserFavorite.__tablename__ == "user_favorites"
    assert UserSticker.__tablename__ == "user_stickers"
    assert GroupSandbox.__tablename__ == "group_sandboxes"
    assert SandboxExecLog.__tablename__ == "sandbox_exec_logs"
    assert SandboxUpload.__tablename__ == "sandbox_uploads"

    engine = build_async_engine(test_settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    await engine.dispose()
    yield test_settings


@pytest.fixture
async def db_session(initialized_db_settings: Settings):
    """为单个测试用例提供独立异步数据库会话。"""
    engine = build_async_engine(initialized_db_settings)
    factory = build_session_factory(engine)
    async with factory() as session:
        yield session
    await engine.dispose()
