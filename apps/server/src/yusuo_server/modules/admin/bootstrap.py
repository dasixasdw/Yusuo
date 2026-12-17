"""
模块职责: 空库首次启动时安全初始化默认超级管理员账号（零硬编码弱密码）。
关键依赖: UserRepository, yusuo_server.core.crypto (Argon2id + 144-bit 随机口令)。
安全不变量:
  1. 绝不将随机生成的明文初始密码写入集中式 JSON 标准输出日志（日志流会被采集与脱敏）。
  2. 新创建的默认超管强制标记 must_change_password=True，首次登录后必须改密并绑定管理设备。
  3. 当 YUSUO_BOOTSTRAP_CREDENTIAL_FILE 已配置且为自动生成口令时，以 POSIX 0600 权限单次写入凭证文件。
运维关联: 在 FastAPI lifespan 启动阶段幂等执行；若库中已存在活跃 super_admin 则直接跳过。
"""

from __future__ import annotations

import asyncio
import os
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.config import Settings
from yusuo_server.core.crypto import generate_bootstrap_password, hash_password
from yusuo_server.core.logging import get_logger
from yusuo_server.modules.users.models import UserRole
from yusuo_server.modules.users.repo import UserRepository

_LOGGER = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class BootstrapResult:
    """超级管理员初始化执行结果。"""

    created: bool
    username: str
    generated_random_password: bool
    credential_file: str | None


def _write_restricted_credential_file(path_str: str, username: str, raw_password: str) -> None:
    """将一次性随机初始凭证写入仅属主可读的受限文件。

    SECURITY: 在 POSIX 系统强制设置 0600 权限，使用后运维人员应立即删除该文件。
    """
    target = Path(path_str)
    target.parent.mkdir(parents=True, exist_ok=True)
    content = (
        f"account={username}\n"
        f"initial_password={raw_password}\n"
        "notice=首次登录后必须修改密码，并请立即删除本临时凭证文件。\n"
    )
    target.write_text(content, encoding="utf-8")
    if os.name == "posix":
        os.chmod(target, 0o600)


async def ensure_bootstrap_super_admin(
    session: AsyncSession,
    settings: Settings,
) -> BootstrapResult:
    """幂等确保数据库内至少存在一个启用状态的默认超级管理员。

    Args:
        session: 异步数据库会话。
        settings: 全局配置（读取 YUSUO_BOOTSTRAP_ADMIN_* 配置项）。

    Returns:
        ``BootstrapResult``，描述本次是否新建及凭证落盘位置。
    """
    repo = UserRepository(session)
    if await repo.count_active_super_admins() > 0:
        return BootstrapResult(
            created=False,
            username=settings.bootstrap_admin_account,
            generated_random_password=False,
            credential_file=None,
        )

    username = settings.bootstrap_admin_account.strip()
    configured_secret = settings.bootstrap_admin_password
    generated_random = configured_secret is None
    raw_password = (
        generate_bootstrap_password()
        if configured_secret is None
        else configured_secret.get_secret_value()
    )

    password_hash = await hash_password(raw_password)

    try:
        # INVARIANT: 首次创建的默认超管强制要求首次登录改密，防止初始口令长期留存
        await repo.create(
            username=username,
            password_hash=password_hash,
            display_name="系统超级管理员",
            role=UserRole.SUPER_ADMIN,
            must_change_password=True,
        )
        await session.commit()
    except IntegrityError:
        # WHY: 多实例并发冷启时，唯一约束保护保证只有首个实例成功落库，其余安全回滚跳过
        await session.rollback()
        _LOGGER.info("bootstrap_super_admin_already_initialized", username=username)
        return BootstrapResult(
            created=False,
            username=username,
            generated_random_password=False,
            credential_file=None,
        )

    credential_file: str | None = None
    if generated_random and settings.bootstrap_credential_file:
        credential_file = settings.bootstrap_credential_file
        await asyncio.to_thread(
            _write_restricted_credential_file,
            credential_file,
            username,
            raw_password,
        )

    # SECURITY: 仅记录初始化审计事件，严禁把 raw_password 写入集中式日志流
    _LOGGER.warning(
        "bootstrap_super_admin_created",
        username=username,
        generated_random_password=generated_random,
        credential_file=credential_file,
        must_change_password=True,
    )
    return BootstrapResult(
        created=True,
        username=username,
        generated_random_password=generated_random,
        credential_file=credential_file,
    )
