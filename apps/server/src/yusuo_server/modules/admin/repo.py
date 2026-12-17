"""
模块职责: 提供超级管理员后台所需的聚合统计、分页用户检索、设备批量吊销与审计查询仓储。
关键依赖: SQLAlchemy 2.0 AsyncSession, users / auth ORM 模型。
安全不变量: 所有用户检索与审计查询必须显式分页限流（limit <= 100），防全表扫描拖垮 2C4G 内存。
运维关联: 支撑 /v1/admin/system/health、/v1/admin/users 与 /v1/admin/audit-logs。
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.modules.auth.models import SecurityAuditLog, UserDevice
from yusuo_server.modules.users.models import User, UserRole, UserStatus


class AdminRepository:
    """超级管理员后台异步仓储层。"""

    def __init__(self, session: AsyncSession) -> None:
        """绑定当前请求作用域异步数据库会话。"""
        self._session = session

    async def get_system_counts(self) -> dict[str, int]:
        """一次性汇总全站用户、活跃超管、活跃设备与审计日志数量。"""
        total_users = int((await self._session.scalar(select(func.count(User.id)))) or 0)
        active_users = int(
            (
                await self._session.scalar(
                    select(func.count(User.id)).where(User.status == UserStatus.ACTIVE.value)
                )
            )
            or 0
        )
        active_super_admins = int(
            (
                await self._session.scalar(
                    select(func.count(User.id)).where(
                        User.role == UserRole.SUPER_ADMIN.value,
                        User.status == UserStatus.ACTIVE.value,
                    )
                )
            )
            or 0
        )
        active_devices = int(
            (
                await self._session.scalar(
                    select(func.count(UserDevice.device_id)).where(UserDevice.revoked_at.is_(None))
                )
            )
            or 0
        )
        audit_logs = int((await self._session.scalar(select(func.count(SecurityAuditLog.id)))) or 0)
        return {
            "total_users": total_users,
            "active_users": active_users,
            "active_super_admins": active_super_admins,
            "active_devices": active_devices,
            "audit_log_count": audit_logs,
        }

    async def search_users(
        self,
        *,
        query: str | None,
        role: UserRole | None,
        status: UserStatus | None,
        offset: int,
        limit: int,
    ) -> tuple[list[User], int]:
        """按关键字、角色与状态分页检索全站用户。"""
        filters = []
        if query and query.strip():
            like_pattern = f"%{query.strip()}%"
            filters.append(
                or_(
                    User.username.ilike(like_pattern),
                    User.display_name.ilike(like_pattern),
                    User.email.ilike(like_pattern),
                )
            )
        if role is not None:
            filters.append(User.role == role.value)
        if status is not None:
            filters.append(User.status == status.value)

        count_stmt = select(func.count(User.id))
        list_stmt = select(User).order_by(User.created_at.desc()).offset(offset).limit(limit)
        for cond in filters:
            count_stmt = count_stmt.where(cond)
            list_stmt = list_stmt.where(cond)

        total = int((await self._session.scalar(count_stmt)) or 0)
        rows = list((await self._session.scalars(list_stmt)).all())
        return rows, total

    async def revoke_all_user_devices(
        self,
        *,
        user_id: uuid.UUID,
        revoked_at: datetime,
    ) -> int:
        """批量吊销目标用户全部尚未吊销的设备公钥并返回条数。"""
        stmt = (
            update(UserDevice)
            .where(UserDevice.user_id == user_id, UserDevice.revoked_at.is_(None))
            .values(revoked_at=revoked_at)
        )
        result = await self._session.execute(stmt)
        return int(result.rowcount or 0)  # type: ignore[attr-defined]

    async def list_audit_logs(
        self,
        *,
        action: str | None,
        actor_user_id: uuid.UUID | None,
        limit: int,
    ) -> tuple[list[SecurityAuditLog], bool]:
        """按时间倒序分页查询安全审计日志（多查 1 条判断 has_more）。"""
        stmt = (
            select(SecurityAuditLog).order_by(SecurityAuditLog.created_at.desc()).limit(limit + 1)
        )
        if action and action.strip():
            stmt = stmt.where(SecurityAuditLog.action == action.strip())
        if actor_user_id is not None:
            stmt = stmt.where(SecurityAuditLog.actor_user_id == actor_user_id)

        rows = list((await self._session.scalars(stmt)).all())
        has_more = len(rows) > limit
        return rows[:limit], has_more
