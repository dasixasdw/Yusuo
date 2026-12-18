"""
模块职责: 暴露群组 5 GB 远程沙箱 REST API（/v1/groups/{group_id}/sandbox/*）。
关键依赖: SandboxService、require_active_auth、app.state.storage_gateway / settings / sandbox_runner。
安全不变量: 全部路由强制登录鉴权，群成员资格与 sandbox_perms 权限在 Service 层二次校验。
运维关联: 对应 docs/05-sandbox-ai-and-admin/01-group-remote-sandbox.md 接口清单（核心生命周期子集）。
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.db import get_db_session
from yusuo_server.modules.auth.dependencies import (
    AuthContext,
    require_active_auth,
    require_super_admin,
)
from yusuo_server.modules.sandbox.runner import DockerSandboxRunner, SandboxRunner
from yusuo_server.modules.sandbox.schemas import (
    SandboxAdminListResponse,
    SandboxEgressPolicyRequest,
    SandboxExecRequest,
    SandboxExecResponse,
    SandboxFileListResponse,
    SandboxFileUploadRequest,
    SandboxFileUploadResponse,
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


@router.get(
    "/v1/groups/{group_id}/sandbox/files",
    response_model=SandboxFileListResponse,
)
async def sandbox_list_files(
    group_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[SandboxService, Depends(get_sandbox_service)],
    path: Annotated[str, Query(max_length=512)] = "/",
) -> SandboxFileListResponse:
    """浏览工作区目录树（需要该群活跃成员身份）。"""
    return await service.list_files(group_id, auth, path)


@router.post(
    "/v1/groups/{group_id}/sandbox/files",
    response_model=SandboxFileUploadResponse,
)
async def sandbox_upload_file(
    group_id: uuid.UUID,
    payload: SandboxFileUploadRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[SandboxService, Depends(get_sandbox_service)],
) -> SandboxFileUploadResponse:
    """上传 BASE64 文件到工作区（需 write/exec 权限，≤8 MiB）。"""
    return await service.upload_file(group_id, auth, payload.path, payload.content_base64)


@router.get("/v1/groups/{group_id}/sandbox/files/download")
async def sandbox_download_file(
    group_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[SandboxService, Depends(get_sandbox_service)],
    path: Annotated[str, Query(min_length=1, max_length=512)],
) -> Response:
    """下载工作区文件原始字节（禁止目录穿越与下载根目录）。"""
    filename, data = await service.download_file(group_id, auth, path)
    safe_name = filename.replace('"', "").replace("\\", "_").replace("\r", "").replace("\n", "")
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.delete("/v1/groups/{group_id}/sandbox/files", status_code=204)
async def sandbox_delete_file(
    group_id: uuid.UUID,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[SandboxService, Depends(get_sandbox_service)],
    path: Annotated[str, Query(min_length=1, max_length=512)],
) -> Response:
    """删除工作区文件或目录（需 write/exec 权限；根目录受保护）。"""
    await service.delete_file(group_id, auth, path)
    return Response(status_code=204)


@router.get("/v1/admin/sandboxes", response_model=SandboxAdminListResponse)
async def admin_list_sandboxes(
    _admin: Annotated[AuthContext, Depends(require_super_admin)],
    service: Annotated[SandboxService, Depends(get_sandbox_service)],
) -> SandboxAdminListResponse:
    """超管：列出全部群组沙箱状态、出网策略与用量。"""
    return await service.admin_list()


@router.post(
    "/v1/admin/sandboxes/{group_id}/egress-policy",
    response_model=SandboxStatusResponse,
)
async def admin_set_sandbox_egress_policy(
    group_id: uuid.UUID,
    payload: SandboxEgressPolicyRequest,
    _admin: Annotated[AuthContext, Depends(require_super_admin)],
    service: Annotated[SandboxService, Depends(get_sandbox_service)],
) -> SandboxStatusResponse:
    """超管：一键切换群组出网策略（blocked 立即止损）。"""
    return await service.admin_set_egress_policy(group_id, payload.policy, payload.reason)


@router.post(
    "/v1/admin/sandboxes/{group_id}/force-stop",
    response_model=SandboxStatusResponse,
)
async def admin_force_stop_sandbox(
    group_id: uuid.UUID,
    _admin: Annotated[AuthContext, Depends(require_super_admin)],
    service: Annotated[SandboxService, Depends(get_sandbox_service)],
) -> SandboxStatusResponse:
    """超管：立即强制停止容器并暂停该群沙箱（suspended）。"""
    return await service.admin_force_stop(group_id)
