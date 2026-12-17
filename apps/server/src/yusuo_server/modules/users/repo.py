"""
模块职责: 提供 users 表的异步仓储查询与原子创建操作。
关键依赖: SQLAlchemy 2.0 AsyncSession, User ORM 模型。
安全不变量: 所有涉及配额或角色的关键修改查询必须显式加行锁或受事务保护。
运维关联: 供 admin/bootstrap.py 及后续 auth/storage/admin 模块复用。
"""

from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.modules.users.models import User, UserRole, UserStatus


class UserRepository:
    """用户主表异步数据访问层。"""

    def __init__(self, session: AsyncSession) -> None:
        """绑定当前请求或任务作用域的异步数据库会话。"""
        self._session = session

    async def get_by_id(self, user_id: uuid.UUID) -> User | None:
        """按主键 UUIDv7 查询用户。"""
        stmt = select(User).where(User.id == user_id)
        return await self._session.scalar(stmt)

    async def get_by_username(self, username: str) -> User | None:
        """按唯一用户名查询用户。"""
        stmt = select(User).where(User.username == username)
        return await self._session.scalar(stmt)

    async def count_active_super_admins(self) -> int:
        """统计当前处于启用状态的超级管理员数量。

        INVARIANT: 全站必须始终存在至少 1 个启用态 super_admin。
        """
        stmt = select(func.count(User.id)).where(
            User.role == UserRole.SUPER_ADMIN.value,
            User.status == UserStatus.ACTIVE.value,
        )
        result = await self._session.scalar(stmt)
        return int(result or 0)

    async def create(
        self,
        *,
        username: str,
        password_hash: str,
        display_name: str,
        role: UserRole = UserRole.USER,
        must_change_password: bool = False,
        email: str | None = None,
        phone: str | None = None,
    ) -> User:
        """向当前会话添加新用户并 flush 获取落库主键（事务提交由上层 service 控制）。"""
        user = User(
            username=username,
            password_hash=password_hash,
            display_name=display_name,
            role=role.value,
            status=UserStatus.ACTIVE.value,
            must_change_password=must_change_password,
            email=email,
            phone=phone,
        )
        self._session.add(user)
        await self._session.flush()
        return user
