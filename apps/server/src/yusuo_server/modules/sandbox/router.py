"""
模块职责: 暴露群组 5 GB 远程沙箱 REST API（/v1/groups/{group_id}/sandbox/*）。
关键依赖: SandboxService、require_active_auth、app.state.storage_gateway / settings / sandbox_runner。
安全不变量: 全部路由强制登录鉴权，群成员资格与 sandbox_perms 权限在 Service 层二次校验。
运维关联: 对应 docs/05-sandbox-ai-and-admin/01-group-remote-sandbox.md 接口清单（核心生命周期子集）。
"""

from __future__ import annotations

import asyncio
import json
import uuid
from contextlib import suppress
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response, WebSocket, WebSocketDisconnect
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.db import get_db_session
from yusuo_server.core.errors import AppError, ErrorCode
from yusuo_server.modules.auth.dependencies import (
    AuthContext,
    get_auth_service,
    require_active_auth,
    require_super_admin,
)
from yusuo_server.modules.auth.service import AuthService
from yusuo_server.modules.sandbox.models import GroupSandbox
from yusuo_server.modules.sandbox.pty import SandboxPtyTicketStore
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
    SandboxPtyTicketRequest,
    SandboxPtyTicketResponse,
    SandboxResetRequest,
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
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> SandboxService:
    """构造请求作用域的 SandboxService 实例。"""
    return SandboxService(
        session=session,
        settings=request.app.state.settings,
        storage_gateway=request.app.state.storage_gateway,
        runner=runner,
        auth_service=auth_service,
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


def _pty_store(request: Request) -> SandboxPtyTicketStore:
    store = getattr(request.app.state, "sandbox_pty_store", None)
    if store is None:
        store = SandboxPtyTicketStore()
        request.app.state.sandbox_pty_store = store
    return store


@router.post(
    "/v1/groups/{group_id}/sandbox/pty-ticket",
    response_model=SandboxPtyTicketResponse,
)
async def sandbox_pty_ticket(
    group_id: uuid.UUID,
    payload: SandboxPtyTicketRequest,
    request: Request,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[SandboxService, Depends(get_sandbox_service)],
) -> SandboxPtyTicketResponse:
    """签发 30 秒一次性 PTY/tmux 隧道票据。"""
    await service.authorize_pty(group_id, auth.user.id, payload.mode)
    ticket, ttl = await _pty_store(request).issue(
        group_id=group_id, user_id=auth.user.id, mode=payload.mode, session=payload.session
    )
    return SandboxPtyTicketResponse(
        ticket=ticket,
        expires_in_seconds=ttl,
        websocket_path=f"/v1/groups/{group_id}/sandbox/pty",
        mode=payload.mode,
        session=payload.session,
    )


@router.post(
    "/v1/groups/{group_id}/sandbox/reset",
    response_model=SandboxStatusResponse,
)
async def sandbox_reset(
    group_id: uuid.UUID,
    payload: SandboxResetRequest,
    auth: Annotated[AuthContext, Depends(require_active_auth)],
    service: Annotated[SandboxService, Depends(get_sandbox_service)],
) -> SandboxStatusResponse:
    """群主重置工作区（强制 Ed25519 + ML-DSA-65 二次签名并写入安全审计）。"""
    return await service.reset_workspace(
        group_id, auth, action_proof=payload.action_proof, reason=payload.payload.reason
    )


@router.websocket("/v1/groups/{group_id}/sandbox/pty")
async def sandbox_pty_websocket(
    websocket: WebSocket, group_id: uuid.UUID, ticket: str = Query(default="")
) -> None:
    """全双工 PTY/tmux 终端桥（二进制帧 ↔ docker exec TTY 进程 stdin/stdout）。"""
    app = websocket.app
    store = getattr(app.state, "sandbox_pty_store", None)
    record = await store.consume(ticket) if store is not None and ticket else None
    if record is None or record.group_id != group_id:
        await websocket.close(code=4401, reason="invalid_or_expired_ticket")
        return
    runner = getattr(app.state, "sandbox_runner", None) or DockerSandboxRunner()
    container_id: str | None = None
    try:
        async with app.state.session_factory() as session:
            service = SandboxService(
                session=session,
                settings=app.state.settings,
                storage_gateway=app.state.storage_gateway,
                runner=runner,
            )
            await service.authorize_pty(group_id, record.user_id, record.mode)
            sandbox = await session.get(GroupSandbox, group_id)
            if sandbox is None:
                raise AppError(code=ErrorCode.NOT_FOUND, message="沙箱不存在", status_code=404)
            container_id = await service._ensure_running(sandbox)
    except AppError as exc:
        await websocket.close(code=4403, reason=exc.code.value[:100])
        return
    except Exception:
        await websocket.close(code=1011, reason="sandbox_start_failed")
        return
    if record.mode == "shell":
        inner = "exec bash -l"
    elif record.mode == "pair":
        inner = f"exec tmux new-session -A -s {record.session}"
    else:
        inner = f"exec tmux attach -r -t {record.session}"
    await websocket.accept()
    try:
        process = await asyncio.create_subprocess_exec(
            "docker",
            "exec",
            "-i",
            "-t",
            "--user",
            "1000:1000",
            "--workdir",
            "/workspace",
            container_id,
            "/bin/bash",
            "-lc",
            inner,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
    except Exception:
        await websocket.close(code=1011, reason="pty_spawn_failed")
        return

    async def _pump_stdout() -> None:
        while process.stdout is not None:
            chunk = await process.stdout.read(4096)
            if not chunk:
                return
            await websocket.send_bytes(chunk)

    pump_task = asyncio.create_task(_pump_stdout())
    try:
        while True:
            message = await websocket.receive()
            if message["type"] == "websocket.disconnect":
                break
            data = message.get("bytes")
            if data is None:
                text = message.get("text")
                if text is None:
                    continue
                try:
                    parsed = json.loads(text)
                    if isinstance(parsed, dict) and parsed.get("type") == "resize":
                        continue  # Docker CLI TTY 暂不支持动态 resize；保留协议兼容
                except ValueError:
                    pass
                data = text.encode()
            if process.stdin is not None:
                process.stdin.write(data)
                await process.stdin.drain()
    except WebSocketDisconnect:
        pass
    except Exception:  # noqa: S110
        pass
    finally:
        pump_task.cancel()
        with suppress(BaseException):
            await pump_task
        if process.stdin is not None:
            with suppress(Exception):
                process.stdin.close()
        if process.returncode is None:
            with suppress(Exception):
                process.terminate()
            with suppress(Exception):
                await asyncio.wait_for(process.wait(), timeout=3)
        with suppress(Exception):
            await websocket.close()
