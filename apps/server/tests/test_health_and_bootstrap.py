"""
模块职责: 验证 Stage 0–1 HTTP 探针、中间件追踪头、统一错误信封与默认超级管理员安全引导。
关键依赖: httpx.AsyncClient, FastAPI lifespan, UserRepository。
安全不变量: 验证首次启动生成 24 位强随机密码、强制 must_change_password=True、幂等不重复创建。
运维关联: 直接对应 Stage 0 与 Stage 1 Exit Gate 验收项。
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import APIRouter
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.config import Settings
from yusuo_server.core.crypto import verify_password
from yusuo_server.core.db import build_async_engine, build_session_factory
from yusuo_server.core.errors import AppError, ErrorCode
from yusuo_server.main import create_app
from yusuo_server.modules.admin.bootstrap import ensure_bootstrap_super_admin
from yusuo_server.modules.users.models import UserRole
from yusuo_server.modules.users.repo import UserRepository


async def test_healthz_readyz_and_request_headers(initialized_db_settings: Settings) -> None:
    """验证 /healthz、/readyz 响应、追踪头与可信 TLS 协商组回传。"""
    app = create_app(initialized_db_settings, run_bootstrap=True)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            health = await client.get(
                "/healthz",
                headers={"X-Yusuo-TLS-Group": "x25519mlkem768"},
            )
            assert health.status_code == 200
            assert health.json() == {"status": "ok", "version": "0.1.0-test"}
            assert health.headers["X-Yusuo-Request-Id"].startswith("req_")
            assert health.headers["X-Yusuo-TLS-Group"] == "x25519mlkem768"

            ready = await client.get("/readyz")
            assert ready.status_code == 200
            ready_body = ready.json()
            assert ready_body["status"] == "ready"
            assert ready_body["checks"] == {
                "database": True,
                "storage": True,
                "scheduler": True,
            }


async def test_standard_error_envelope_for_app_error_and_404(
    initialized_db_settings: Settings,
) -> None:
    """验证业务异常与 404 均返回全局标准 ErrorResponse 信封。"""
    app = create_app(initialized_db_settings, run_bootstrap=False)

    probe_router = APIRouter()

    @probe_router.get("/__test__/quota-error")
    async def _raise_quota() -> dict[str, str]:
        raise AppError(
            code=ErrorCode.QUOTA_EXCEEDED,
            message="空间配额不足",
            status_code=403,
            details={"quota_bytes": 5368709120},
        )

    app.include_router(probe_router)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp_err = await client.get(
                "/__test__/quota-error",
                headers={"X-Yusuo-Request-Id": "req_custom_trace_01"},
            )
            assert resp_err.status_code == 403
            body = resp_err.json()
            assert body == {
                "code": "STORAGE_QUOTA_EXCEEDED",
                "message": "空间配额不足",
                "request_id": "req_custom_trace_01",
                "details": {"quota_bytes": 5368709120},
            }

            resp_404 = await client.get("/v1/non-existent-endpoint")
            assert resp_404.status_code == 404
            body_404 = resp_404.json()
            assert body_404["code"] == "COMMON_NOT_FOUND"
            assert body_404["request_id"].startswith("req_")


async def test_bootstrap_super_admin_creates_once_and_writes_credential_file(
    initialized_db_settings: Settings,
    db_session: AsyncSession,
) -> None:
    """验证空库首次启动自动生成 24 位强随机超管、写入凭证文件且二次执行幂等跳过。"""
    first = await ensure_bootstrap_super_admin(db_session, initialized_db_settings)
    assert first.created is True
    assert first.generated_random_password is True
    assert first.credential_file is not None

    cred_path = Path(first.credential_file)
    raw_content = await asyncio.to_thread(cred_path.read_text, encoding="utf-8")
    lines = dict(line.split("=", 1) for line in raw_content.splitlines() if "=" in line)
    assert lines["account"] == "admin"
    assert len(lines["initial_password"]) == 24

    # 校验数据库中超管角色、默认 5 GB 配额、强制首次改密与 Argon2id 哈希
    engine = build_async_engine(initialized_db_settings)
    factory = build_session_factory(engine)
    async with factory() as verify_session:
        repo = UserRepository(verify_session)
        admin_user = await repo.get_by_username("admin")
        assert admin_user is not None
        assert admin_user.role == UserRole.SUPER_ADMIN.value
        assert admin_user.must_change_password is True
        assert admin_user.drive_quota_bytes == 5 * 1024 * 1024 * 1024
        assert await verify_password(admin_user.password_hash, lines["initial_password"]) is True

        # 二次调用必须幂等跳过，不覆盖现有超管
        second = await ensure_bootstrap_super_admin(verify_session, initialized_db_settings)
        assert second.created is False
        assert await repo.count_active_super_admins() == 1
    await engine.dispose()
