"""
模块职责: FastAPI 应用工厂、生命周期管理（数据库池初始化 / 默认超管安全引导）与健康探针端点。
关键依赖: yusuo_server.core, yusuo_server.modules.admin.bootstrap。
安全不变量: /healthz 不暴露敏感配置；/readyz 仅输出各核心依赖布尔连通态。
运维关联: Docker HEALTHCHECK 访问 /healthz，发布验收与监控探针访问 /readyz。
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager, suppress

import httpx
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from yusuo_server.core.config import Settings, get_settings
from yusuo_server.core.db import build_async_engine, build_session_factory, check_db_ready
from yusuo_server.core.logging import configure_logging, get_logger
from yusuo_server.core.middleware import register_middleware_and_handlers
from yusuo_server.modules.admin.bootstrap import ensure_bootstrap_super_admin
from yusuo_server.modules.admin.router import router as admin_router
from yusuo_server.modules.ai.router import router as ai_router
from yusuo_server.modules.ai.service import (
    AiRuntimeConfigCache,
    ContentModerator,
    DefaultAllowModerator,
)
from yusuo_server.modules.auth.router import router as auth_router
from yusuo_server.modules.auth.verifier import HybridSignatureVerifier
from yusuo_server.modules.chat.link_preview import DnsResolverFn, SafeLinkPreviewFetcher
from yusuo_server.modules.chat.router import router as chat_router
from yusuo_server.modules.chat.service import ConversationSeqLockRegistry
from yusuo_server.modules.realtime.router import router as realtime_router
from yusuo_server.modules.realtime.ws_manager import RealtimeHub, WsTicketStore
from yusuo_server.modules.sandbox.pty import SandboxPtyTicketStore
from yusuo_server.modules.sandbox.router import router as sandbox_router
from yusuo_server.modules.sandbox.runner import DockerSandboxRunner
from yusuo_server.modules.sandbox.service import hibernate_idle_sandboxes
from yusuo_server.modules.storage.cleanup_jobs import StorageCleanupManager
from yusuo_server.modules.storage.cos_client import StorageGateway, build_storage_gateway
from yusuo_server.modules.storage.drive_service import (
    BucketWatermarkState,
    UserQuotaLockRegistry,
)
from yusuo_server.modules.storage.router import router as storage_router
from yusuo_server.modules.sync.router import router as sync_router

_LOGGER = get_logger(__name__)


class HealthzResponse(BaseModel):
    """存活探针标准响应（不检查外部依赖，确保进程活着即秒返）。"""

    status: str = Field(default="ok")
    version: str = Field(..., description="当前运行版本标识")


class ReadyzResponse(BaseModel):
    """就绪探针标准响应（汇总数据库、私有对象存储与定时清理调度器连通态）。"""

    status: str = Field(..., description="ready 或 degraded")
    version: str = Field(..., description="当前运行版本标识")
    checks: dict[str, bool] = Field(..., description="各依赖组件实时探测结果")


def create_app(
    settings: Settings | None = None,
    *,
    run_bootstrap: bool = True,
    signature_verifier: HybridSignatureVerifier | None = None,
    http_transport: httpx.AsyncBaseTransport | None = None,
    content_moderator: ContentModerator | None = None,
    storage_gateway: StorageGateway | None = None,
    dns_resolver: DnsResolverFn | None = None,
) -> FastAPI:
    """创建并装配 Yusuo 云端 FastAPI 应用实例。

    Args:
        settings: 可选显式注入配置（便于测试隔离）；默认读取环境变量单例。
        run_bootstrap: 启动 lifespan 时是否执行默认超级管理员幂等引导。
        signature_verifier: 可选注入 Ed25519 + ML-DSA-65 混合验签器（便于测试与 Stage 9 切换 openHiTLS）。
        http_transport: 可选注入自定义 httpx 异步传输层（便于单元测试模拟上游 OpenAI 接口）。
        content_moderator: 可选注入内容安全审核器（生产接入腾讯云 TMS）。
        storage_gateway: 可选注入对象存储网关（生产默认按配置构建私有 COS 内网网关）。

    Returns:
        已完成中间件、异常处理与路由装配的 ``FastAPI`` 实例。
    """
    resolved_settings = settings or get_settings()
    resolved_verifier = signature_verifier or HybridSignatureVerifier()
    resolved_moderator: ContentModerator = content_moderator or DefaultAllowModerator()
    resolved_storage: StorageGateway = storage_gateway or build_storage_gateway(resolved_settings)
    configure_logging(resolved_settings.log_level)

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncGenerator[None, None]:
        """管理异步数据库引擎、私有对象存储网关、APScheduler 调度器与共享 httpx 连接池。"""
        engine = build_async_engine(resolved_settings)
        session_factory = build_session_factory(engine)
        http_client = httpx.AsyncClient(
            transport=http_transport,
            timeout=httpx.Timeout(60.0, connect=10.0),
        )
        quota_locks = UserQuotaLockRegistry()
        watermark_state = BucketWatermarkState(
            capacity_bytes=resolved_settings.cos_bucket_capacity_gb * 1024 * 1024 * 1024,
        )
        cleanup_manager = StorageCleanupManager(
            session_factory=session_factory,
            storage=resolved_storage,
            settings=resolved_settings,
            quota_locks=quota_locks,
            watermark_state=watermark_state,
        )

        app_instance.state.settings = resolved_settings
        app_instance.state.engine = engine
        app_instance.state.session_factory = session_factory
        app_instance.state.signature_verifier = resolved_verifier
        app_instance.state.ai_config_cache = AiRuntimeConfigCache()
        app_instance.state.http_client = http_client
        app_instance.state.content_moderator = resolved_moderator
        app_instance.state.storage_gateway = resolved_storage
        app_instance.state.quota_locks = quota_locks
        app_instance.state.storage_proxy_semaphore = asyncio.Semaphore(
            resolved_settings.storage_proxy_max_concurrency,
        )
        app_instance.state.bucket_watermark_state = watermark_state
        app_instance.state.cleanup_manager = cleanup_manager
        app_instance.state.ws_ticket_store = WsTicketStore()
        app_instance.state.realtime_hub = RealtimeHub()
        app_instance.state.sandbox_runner = DockerSandboxRunner()
        app_instance.state.sandbox_pty_store = SandboxPtyTicketStore()
        app_instance.state.conversation_seq_locks = ConversationSeqLockRegistry()
        app_instance.state.link_preview_fetcher = SafeLinkPreviewFetcher(
            http_client=http_client,
            dns_resolver=dns_resolver,
        )

        _LOGGER.info(
            "server_starting",
            env=resolved_settings.env,
            version=resolved_settings.app_version,
            storage_backend=resolved_storage.backend_name,
            storage_access_mode=resolved_storage.access_mode,
        )

        if run_bootstrap:
            async with session_factory() as session:
                await ensure_bootstrap_super_admin(session, resolved_settings)

        cleanup_manager.start()

        async def _sandbox_hibernation_loop() -> None:
            """每 5 分钟休眠空闲超过 15 分钟的 running 沙箱（释放 512MB 内存与容器槽位）。"""
            while True:
                await asyncio.sleep(300)
                try:
                    hibernated = await hibernate_idle_sandboxes(
                        session_factory,
                        app_instance.state.sandbox_runner,
                        storage_gateway=resolved_storage,
                        settings=resolved_settings,
                    )
                    if hibernated:
                        _LOGGER.info("sandbox_hibernated", count=hibernated)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    _LOGGER.warning("sandbox_hibernate_failed", exc_info=True)

        sandbox_scheduler_task: asyncio.Task[None] | None = None
        if resolved_settings.storage_enable_scheduler:
            sandbox_scheduler_task = asyncio.create_task(_sandbox_hibernation_loop())

        try:
            yield
        finally:
            if sandbox_scheduler_task is not None:
                sandbox_scheduler_task.cancel()
                with suppress(asyncio.CancelledError):
                    await sandbox_scheduler_task
            cleanup_manager.stop()
            await http_client.aclose()
            await engine.dispose()
            _LOGGER.info("server_stopped", version=resolved_settings.app_version)

    is_prod = resolved_settings.env == "production"
    application = FastAPI(
        title="Yusuo Server API",
        version=resolved_settings.app_version,
        # SECURITY: 生产环境关闭交互式文档入口，避免暴露完整后台管理接口面
        docs_url=None if is_prod else "/docs",
        redoc_url=None if is_prod else "/redoc",
        openapi_url=None if is_prod else "/openapi.json",
        lifespan=lifespan,
    )

    register_middleware_and_handlers(application, resolved_settings)
    application.include_router(auth_router)
    application.include_router(ai_router)
    application.include_router(admin_router)
    application.include_router(storage_router)
    application.include_router(sync_router)
    application.include_router(realtime_router)
    application.include_router(chat_router)
    application.include_router(sandbox_router)

    @application.get("/healthz", response_model=HealthzResponse, tags=["ops"])
    async def healthz() -> HealthzResponse:
        """进程存活探针（Liveness）：无外部 IO，供容器与网关高频检测。"""
        return HealthzResponse(status="ok", version=resolved_settings.app_version)

    @application.get("/readyz", response_model=ReadyzResponse, tags=["ops"])
    async def readyz(request: Request) -> JSONResponse:
        """依赖就绪探针（Readiness）：实时检测 PostgreSQL、私有对象存储与 APScheduler 状态。"""
        db_ok = await check_db_ready(request.app.state.engine)
        storage_ok = await request.app.state.storage_gateway.is_ready()
        scheduler_ok = (
            request.app.state.cleanup_manager.is_running
            if request.app.state.settings.storage_enable_scheduler
            else True
        )
        all_ok = db_ok and storage_ok and scheduler_ok
        payload = ReadyzResponse(
            status="ready" if all_ok else "degraded",
            version=resolved_settings.app_version,
            checks={
                "database": db_ok,
                "storage": storage_ok,
                "scheduler": scheduler_ok,
            },
        )
        http_status = status.HTTP_200_OK if all_ok else status.HTTP_503_SERVICE_UNAVAILABLE
        return JSONResponse(status_code=http_status, content=payload.model_dump())

    return application


app = create_app()
