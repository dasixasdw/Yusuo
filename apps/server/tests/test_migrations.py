"""
模块职责: 验证 Alembic 异步数据库迁移（upgrade head -> downgrade base -> upgrade head）完整可逆。
关键依赖: Alembic Command API, SQLAlchemy inspect。
安全不变量: 每次新增表迁移必须经受正向/回退/再正向三步回归，杜绝半截迁移破坏生产库。
运维关联: 直接对应 Stage 1 Exit Gate 与 03-operations-and-maintenance-runbook.md 发版迁移校验。
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import inspect

from yusuo_server.core.config import Settings
from yusuo_server.core.db import build_async_engine

SERVER_ROOT = Path(__file__).resolve().parents[1]


def test_alembic_upgrade_downgrade_roundtrip(test_settings: Settings) -> None:
    """验证 Alembic 0001 初始迁移可干净执行 upgrade -> downgrade -> upgrade。"""
    alembic_cfg = Config(str(SERVER_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(SERVER_ROOT / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", test_settings.database_url)

    command.upgrade(alembic_cfg, "head")

    async def _list_tables() -> set[str]:
        engine = build_async_engine(test_settings)
        async with engine.connect() as conn:
            names = await conn.run_sync(lambda sync_conn: set(inspect(sync_conn).get_table_names()))
        await engine.dispose()
        return names

    expected_tables = {
        "users",
        "system_settings",
        "user_devices",
        "device_sessions",
        "auth_challenges",
        "qr_login_sessions",
        "security_audit_logs",
        "ai_usage_daily",
        "drive_files",
        "chat_attachments",
        "vault_share_grants",
        "vault_key_bundles",
        "sync_events",
        "friendships",
        "user_blocks",
        "conversations",
        "conversation_members",
        "messages",
        "message_deletions",
        "message_reactions",
        "pinned_messages",
        "group_invites",
        "group_join_requests",
        "user_favorites",
        "user_stickers",
    }

    tables_after_up = asyncio.run(_list_tables())
    assert (expected_tables | {"alembic_version"}).issubset(tables_after_up)

    command.downgrade(alembic_cfg, "base")
    tables_after_down = asyncio.run(_list_tables())
    assert expected_tables.isdisjoint(tables_after_down)

    command.upgrade(alembic_cfg, "head")
    tables_after_reup = asyncio.run(_list_tables())
    assert expected_tables.issubset(tables_after_reup)
