"""
模块职责: 管理 SQLAlchemy 2.0 异步数据库引擎、会话工厂、基类模型与就绪探针。
关键依赖: SQLAlchemy 2.0 (asyncio), asyncpg (生产) / aiosqlite (轻量单测)。
安全不变量: 严禁在异步上下文中使用同步数据库驱动；会话结束后强制释放连接回连接池。
运维关联: 连接池配置受 YUSUO_DB_POOL_SIZE / YUSUO_DB_MAX_OVERFLOW 控制，供 /readyz 探测。
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from fastapi import Request
from sqlalchemy import MetaData, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from yusuo_server.core.config import Settings

# INVARIANT: 显式约束命名模板确保 Alembic 自动生成的约束名在所有环境确定一致
NAMING_CONVENTION: dict[str, str] = {
    "ix": "idx_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """全服务端统一的 SQLAlchemy 2.0 声明式基类。"""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def build_async_engine(settings: Settings) -> AsyncEngine:
    """按当前环境配置构建异步 SQLAlchemy 引擎。

    Args:
        settings: 全局强类型配置对象。

    Returns:
        已配置连接探活与池上限的 ``AsyncEngine`` 实例。
    """
    engine_kwargs: dict[str, Any] = {
        "echo": settings.db_echo,
        "pool_pre_ping": True,
    }
    # WHY: SQLite 内存库在单测中使用 StaticPool/NullPool，不接受 pool_size/max_overflow
    if not settings.database_url.startswith("sqlite"):
        engine_kwargs["pool_size"] = settings.db_pool_size
        engine_kwargs["max_overflow"] = settings.db_max_overflow

    return create_async_engine(settings.database_url, **engine_kwargs)


def build_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """构建不自动过期的异步会话工厂（expire_on_commit=False 防止异步属性懒加载报错）。"""
    return async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        autoflush=False,
        expire_on_commit=False,
    )


async def get_db_session(request: Request) -> AsyncIterator[AsyncSession]:
    """FastAPI 依赖注入：为单个 HTTP 请求提供受管异步数据库会话。"""
    session_factory: async_sessionmaker[AsyncSession] = request.app.state.session_factory
    async with session_factory() as session:
        yield session


async def check_db_ready(engine: AsyncEngine) -> bool:
    """执行极轻 ``SELECT 1`` 探测数据库连通性，供 ``/readyz`` 就绪探针使用。"""
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False
