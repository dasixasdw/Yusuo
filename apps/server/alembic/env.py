"""
模块职责: Alembic 异步数据库迁移环境入口（统一从 YUSUO_DATABASE_URL 读取连接串）。
关键依赖: Alembic, SQLAlchemy 2.0 asyncio, 全量业务 ORM 模型元数据。
安全不变量: 禁止在 alembic.ini 中写死真实生产数据库连接密码。
运维关联: 每次新增业务模块表必须在此处显式导入其 models，确保 autogenerate 可感知。
"""

from __future__ import annotations

import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

from yusuo_server.core.config import get_settings
from yusuo_server.core.db import Base

# 显式注册所有已落地的 ORM 模型元数据，供 Alembic 比对与迁移使用
from yusuo_server.modules.admin import models as _admin_models  # noqa: F401
from yusuo_server.modules.ai import models as _ai_models  # noqa: F401
from yusuo_server.modules.auth import models as _auth_models  # noqa: F401
from yusuo_server.modules.chat import models as _chat_models  # noqa: F401
from yusuo_server.modules.storage import models as _storage_models  # noqa: F401
from yusuo_server.modules.sync import models as _sync_models  # noqa: F401
from yusuo_server.modules.users import models as _users_models  # noqa: F401

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _get_database_url() -> str:
    """优先使用运行时注入的 sqlalchemy.url（便于测试覆盖），否则读取 YUSUO_DATABASE_URL。"""
    override = config.get_main_option("sqlalchemy.url")
    if override:
        return override
    return get_settings().database_url


def run_migrations_offline() -> None:
    """离线模式：仅生成 SQL DDL 而不直连数据库。"""
    context.configure(
        url=_get_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def _do_run_migrations(connection: Connection) -> None:
    """在同步连接回调内执行 Alembic 迁移上下文。"""
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    """异步在线模式：使用 asyncpg / aiosqlite 执行迁移并回收临时连接。"""
    section = config.get_section(config.config_ini_section, {})
    section["sqlalchemy.url"] = _get_database_url()

    connectable = async_engine_from_config(
        section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    async with connectable.connect() as connection:
        await connection.run_sync(_do_run_migrations)
    await connectable.dispose()


def run_migrations_online() -> None:
    """在线迁移入口：兼容已有事件循环或独立 CLI 启动。"""
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
