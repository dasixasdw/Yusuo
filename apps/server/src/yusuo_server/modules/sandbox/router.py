"""
模块职责: 暴露群组 5 GB 远程沙箱 REST API（/v1/groups/{group_id}/sandbox/*）。
关键依赖: SandboxService、require_active_auth、app.state.storage_gateway / settings / sandbox_runner。
安全不变量: 全部路由强制登录鉴权，群成员资格与 sandbox_perms 权限在 Service 层二次校验。
运维关联: 对应 docs/05-sandbox-ai-and-admin/01-group-remote-sandbox.md 接口清单（核心生命周期子集）。
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.db import get_db_session
from yusuo_server.modules.auth.dependencies import AuthContext, require_active_auth
from yusuo_server.modules.sandbox.runner import DockerSandboxRunner, SandboxRunner
from yusuo_server.modules.sandbox.schemas import (
    SandboxExecRequest,
    SandboxExecResponse,
    SandboxPreflightResponse,
    SandboxStatusResponse,
)
from yusuo_server.modules.sandbox.service import SandboxService

router = APIRouter(tags=["sandbox"])


def get_sandbox_runner(request: Request) -> SandboxRunner:
    """获取（或懒初始化）应用级沙箱 Runner；测试可注入 FakeRunner。"""
    runner = getattr(request.app.state, "sandbox_runner", None)
    if runner is None:
        runner = DockerSandboxRunner()
        request.app.state.sandbox_runner = runner
    assert runner is not None  # noqa: S101
    return runner


def get_sandbox_service(
    request: Request,
    session: Annotated[AsyncSession, Depends(get_db_session)],
    runner: Annotated[SandboxRunner, Depends(get_sandbox_runner)],
) -> SandboxService:
    """构造请求作用域的 SandboxService 实例。"""
    return SandboxService(
        session=session,
        settings=request.app.state.settings,
        storage_gateway=request.app.state.storage_gateway,
        runner=runner,
    )


@router.get(
    "/v1/groups/{group_id}/sandbox/preflight",
    response_model=SandboxPreflightResponse,
)
async def sandbox_preflight(
    group_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[SandboxService, Depends(get_sandbox_service)],
) -> SandboxPreflightResponse:
    """三维容量准入预检：对象存储水位 / 宿主机磁盘 / 活跃沙箱槽位（含 E2EE 互斥）。"""
    return await service.get_preflight(group_id, auth)


@router.get(
    "/v1/groups/{group_id}/sandbox/status",
    response_model=SandboxStatusResponse,
)
async def sandbox_status(
    group_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[SandboxService, Depends(get_sandbox_service)],
) -> SandboxStatusResponse:
    """查看群组沙箱状态、5 GB 配额占用与容器运行时可用性。"""
    return await service.get_status(group_id, auth)


@router.post(
    "/v1/groups/{group_id}/sandbox/enable",
    response_model=SandboxStatusResponse,
)
async def sandbox_enable(
    group_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[SandboxService, Depends(get_sandbox_service)],
) -> SandboxStatusResponse:
    """群主自助开启 5 GB 群组沙箱（容量不足时返回 409 SANDBOX_CAPACITY_REJECTED）。"""
    return await service.enable(group_id, auth)


@router.post(
    "/v1/groups/{group_id}/sandbox/stop",
    response_model=SandboxStatusResponse,
)
async def sandbox_stop(
    group_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[SandboxService, Depends(get_sandbox_service)],
) -> SandboxStatusResponse:
    """群主/管理员手动停止容器并进入 sleeping（保留工作区数据卷）。"""
    return await service.stop(group_id, auth)


@router.post(
    "/v1/groups/{group_id}/sandbox/exec",
    response_model=SandboxExecResponse,
)
async def sandbox_exec(
    group_id: uuid.UUID,
    payload: SandboxExecRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[SandboxService, Depends(get_sandbox_service)],
) -> SandboxExecResponse:
    """执行 `/terminal` 非交互式命令并写入 sandbox_exec_logs 审计表。"""
    return await service.exec_command(group_id, auth, payload.command)
