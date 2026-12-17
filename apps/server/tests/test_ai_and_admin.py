"""
模块职责: 验证 Stage 3 唯一云端 OpenAI 兼容网关与超级管理员后台全部 Exit Gate。
关键依赖: httpx.MockTransport, SQLAlchemy 2.0, DeterministicTestMlDsaVerifier。
安全不变量:
  1. 数据库密文列与审计表绝不出现明文 OpenAI API Key。
  2. 普通用户请求任意 /v1/admin/* 必返 403；热更新无需重启立刻切换上游提供商。
  3. 严禁冻结或降权全站最后 1 个活跃 super_admin；冻结/重置/吊销立刻踢下线旧令牌。
运维关联: 直接对应 Stage 3 Exit Gate 回归验证。
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from tests.test_auth_and_audit import DeterministicTestMlDsaVerifier, VirtualDevice
from yusuo_server.core.config import Settings
from yusuo_server.core.db import build_async_engine, build_session_factory
from yusuo_server.main import create_app
from yusuo_server.modules.admin.models import SystemSetting
from yusuo_server.modules.ai.repo import AI_CONFIG_SETTING_KEY
from yusuo_server.modules.auth.models import SecurityAuditLog
from yusuo_server.modules.auth.verifier import (
    HybridSignatureVerifier,
    build_high_risk_action_digest,
)


class KeywordRejectModerator:
    """测试专用内容审核替身：拦截包含 FORBIDDEN_WORD 的输入。"""

    async def check_text(self, text: str) -> tuple[bool, str | None]:
        """拦截命中测试敏感词的输入文本。"""
        if "FORBIDDEN_WORD" in text:
            return False, "触发内容安全审核拦截"
        return True, None


async def _sign_action_proof(
    *,
    client: AsyncClient,
    device: VirtualDevice,
    device_id: uuid.UUID,
    action: str,
    target_type: str,
    target_id: str,
    params: dict[str, Any],
) -> dict[str, Any]:
    """辅助函数：向 /v1/auth/challenge 申请 nonce 并构造合法高危二次签名凭证。"""
    ch = await client.post(
        "/v1/auth/challenge",
        json={"device_id": str(device_id), "purpose": "high_risk_action"},
    )
    assert ch.status_code == 200
    nonce_b64 = ch.json()["nonce"]
    ts_ms = int(time.time() * 1000)
    digest = build_high_risk_action_digest(
        action=action,
        target_type=target_type,
        target_id=target_id,
        nonce=base64.b64decode(nonce_b64),
        timestamp_ms=ts_ms,
        params=params,
    )
    ed_sig, ml_sig = device.sign_hybrid(digest)
    return {
        "nonce": nonce_b64,
        "timestamp_ms": ts_ms,
        "device_id": str(device_id),
        "ed25519_sig": ed_sig,
        "mldsa65_sig": ml_sig,
    }


async def _bootstrap_and_unlock_admin(
    client: AsyncClient,
    settings: Settings,
    admin_device: VirtualDevice,
) -> tuple[dict[str, str], uuid.UUID, uuid.UUID]:
    """读取初始超管随机密码、完成首次强制改密并返回已解锁的超管请求头、user_id 与 device_id。"""
    assert settings.bootstrap_credential_file is not None
    raw_text = await asyncio.to_thread(
        Path(settings.bootstrap_credential_file).read_text,
        encoding="utf-8",
    )
    creds = dict(line.split("=", 1) for line in raw_text.splitlines() if "=" in line)

    login = await client.post(
        "/v1/auth/password/login",
        headers={"X-Yusuo-TLS-Group": "x25519mlkem768"},
        json={
            "username": creds["account"],
            "password": creds["initial_password"],
            "device": admin_device.registration_payload(),
        },
    )
    assert login.status_code == 200
    body = login.json()
    headers = {"Authorization": f"Bearer {body['access_token']}"}
    changed = await client.post(
        "/v1/auth/password/change",
        headers=headers,
        json={
            "current_password": creds["initial_password"],
            "new_password": "TEST_ONLY_SuperAdmin!2026",
        },
    )
    assert changed.status_code == 200
    return headers, uuid.UUID(body["user"]["id"]), uuid.UUID(body["device"]["device_id"])


async def test_single_openai_gateway_encryption_hot_reload_sse_and_quota(
    initialized_db_settings: Settings,
) -> None:
    """验证唯一云端 AI 加密存库、脱敏回显、热切换提供商无需重启、SSE 流式转发、内容审核与日限额。"""
    recorded_upstream_calls: list[tuple[str, str]] = []

    def _mock_upstream(request: httpx.Request) -> httpx.Response:
        recorded_upstream_calls.append((str(request.url), request.headers.get("Authorization", "")))
        req_body = json.loads(request.content.decode("utf-8"))
        if not req_body.get("stream", False):
            return httpx.Response(
                200,
                json={"choices": [{"message": {"content": "pong"}}]},
            )
        provider_tag = "provider-A" if "provider-a" in str(request.url) else "provider-B"
        sse_payload = (
            f'data: {{"choices":[{{"delta":{{"content":"hello from {provider_tag}"}}}}]}}\n\n'
            'data: {"choices":[],"usage":{"total_tokens":42}}\n\n'
            "data: [DONE]\n\n"
        )
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            content=sse_payload.encode("utf-8"),
        )

    verifier = HybridSignatureVerifier(DeterministicTestMlDsaVerifier())
    app = create_app(
        initialized_db_settings,
        run_bootstrap=True,
        signature_verifier=verifier,
        http_transport=httpx.MockTransport(_mock_upstream),
        content_moderator=KeywordRejectModerator(),
    )
    admin_dev = VirtualDevice.generate(platform="windows", device_name="Admin-WS", seed_byte=51)
    user_dev = VirtualDevice.generate(platform="macos", device_name="User-Mac", seed_byte=52)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            admin_headers, _admin_uid, admin_dev_id = await _bootstrap_and_unlock_admin(
                client,
                initialized_db_settings,
                admin_dev,
            )

            # 注册并登录普通用户，验证普通用户无法访问 /v1/admin/*
            await client.post(
                "/v1/auth/register",
                json={
                    "username": "member_ai",
                    "password": "TEST_ONLY_MemberPass!22",
                    "display_name": "Member",
                },
            )
            u_login = await client.post(
                "/v1/auth/password/login",
                json={
                    "username": "member_ai",
                    "password": "TEST_ONLY_MemberPass!22",
                    "device": user_dev.registration_payload(),
                },
            )
            user_headers = {"Authorization": f"Bearer {u_login.json()['access_token']}"}

            forbidden = await client.get("/v1/admin/ai-config", headers=user_headers)
            assert forbidden.status_code == 403
            assert forbidden.json()["code"] == "AUTH_FORBIDDEN"

            # 1) 超管配置 Provider A（日请求上限设为 2 次便于测配额）
            key_a = "sk-TEST_ONLY_PROVIDER_A_1111"
            cfg_a = {
                "enabled": True,
                "provider_preset": "deepseek",
                "base_url": "https://provider-a.example/v1",
                "default_model": "deepseek-chat",
                "temperature": 0.7,
                "max_tokens": 2048,
                "timeout_seconds": 30,
                "daily_user_request_limit": 2,
                "daily_user_token_limit": 10000,
                "content_moderation_enabled": True,
            }
            proof_a = await _sign_action_proof(
                client=client,
                device=admin_dev,
                device_id=admin_dev_id,
                action="admin_update_ai_config",
                target_type="system_setting",
                target_id=AI_CONFIG_SETTING_KEY,
                params={
                    **cfg_a,
                    "api_key_sha256": hashlib.sha256(key_a.encode("utf-8")).hexdigest(),
                },
            )
            put_a = await client.put(
                "/v1/admin/ai-config",
                headers=admin_headers,
                json={"payload": {**cfg_a, "api_key": key_a}, "action_proof": proof_a},
            )
            assert put_a.status_code == 200
            assert put_a.json()["has_api_key"] is True
            assert put_a.json()["api_key_masked"] == "sk-****1111"
            assert key_a not in put_a.text

            # 一键连通性测试
            probe = await client.post("/v1/admin/ai-config/test", headers=admin_headers, json={})
            assert probe.status_code == 200
            assert probe.json()["ok"] is True
            assert probe.json()["reply_preview"] == "pong"

            # 2) 内容安全审核拒绝敏感词
            blocked_chat = await client.post(
                "/v1/ai/chat",
                headers=user_headers,
                json={"messages": [{"role": "user", "content": "please echo FORBIDDEN_WORD"}]},
            )
            assert blocked_chat.status_code == 400

            # 3) 正常 SSE 对话命中 Provider A 并准确扣减配额
            chat_a = await client.post(
                "/v1/ai/chat",
                headers=user_headers,
                json={"messages": [{"role": "user", "content": "hi"}]},
            )
            assert chat_a.status_code == 200
            assert "hello from provider-A" in chat_a.text
            assert '"total_tokens":42' in chat_a.text
            assert recorded_upstream_calls[-1] == (
                "https://provider-a.example/v1/chat/completions",
                f"Bearer {key_a}",
            )

            quota_mid = await client.get("/v1/ai/quota", headers=user_headers)
            assert quota_mid.json()["requests_used"] == 1
            assert quota_mid.json()["tokens_used"] == 42

            # 4) 超管热切换至 Provider B（无需重启 FastAPI），下一次对话立即生效
            key_b = "sk-TEST_ONLY_PROVIDER_B_2222"
            cfg_b = {
                **cfg_a,
                "provider_preset": "qwen",
                "base_url": "https://provider-b.example/v1",
                "default_model": "qwen-plus",
            }
            proof_b = await _sign_action_proof(
                client=client,
                device=admin_dev,
                device_id=admin_dev_id,
                action="admin_update_ai_config",
                target_type="system_setting",
                target_id=AI_CONFIG_SETTING_KEY,
                params={
                    **cfg_b,
                    "api_key_sha256": hashlib.sha256(key_b.encode("utf-8")).hexdigest(),
                },
            )
            put_b = await client.put(
                "/v1/admin/ai-config",
                headers=admin_headers,
                json={"payload": {**cfg_b, "api_key": key_b}, "action_proof": proof_b},
            )
            assert put_b.status_code == 200
            assert put_b.json()["api_key_masked"] == "sk-****2222"

            chat_b = await client.post(
                "/v1/ai/chat",
                headers=user_headers,
                json={"messages": [{"role": "user", "content": "second call"}]},
            )
            assert chat_b.status_code == 200
            assert "hello from provider-B" in chat_b.text
            assert recorded_upstream_calls[-1] == (
                "https://provider-b.example/v1/chat/completions",
                f"Bearer {key_b}",
            )

            # 5) 第 3 次请求触发单用户日限额（limit=2）返回 429
            over_limit = await client.post(
                "/v1/ai/chat",
                headers=user_headers,
                json={"messages": [{"role": "user", "content": "third call"}]},
            )
            assert over_limit.status_code == 429
            assert over_limit.json()["code"] == "COMMON_RATE_LIMITED"

        # 6) 核验数据库密文列与审计日志绝不含任何明文 sk-
        engine = build_async_engine(initialized_db_settings)
        factory = build_session_factory(engine)
        async with factory() as verify_session:
            setting_row = await verify_session.scalar(
                select(SystemSetting).where(SystemSetting.key == AI_CONFIG_SETTING_KEY)
            )
            assert setting_row is not None
            assert setting_row.encrypted_secret is not None
            assert b"sk-" not in setting_row.encrypted_secret
            assert key_b.encode("utf-8") not in setting_row.encrypted_secret
            assert key_b not in json.dumps(setting_row.value_json)

            audit_rows = list(
                (
                    await verify_session.scalars(
                        select(SecurityAuditLog).where(
                            SecurityAuditLog.action == "admin_update_ai_config"
                        )
                    )
                ).all()
            )
            assert len(audit_rows) == 2
            for row in audit_rows:
                assert key_a not in json.dumps(row.target_digest)
                assert key_b not in json.dumps(row.target_digest)
        await engine.dispose()


async def test_super_admin_user_governance_and_last_super_admin_guard(
    initialized_db_settings: Settings,
) -> None:
    """验证超管创建/检索/冻结/改配额/吊销设备/重置密码及最后一个超管保护不变量。"""
    verifier = HybridSignatureVerifier(DeterministicTestMlDsaVerifier())
    app = create_app(initialized_db_settings, run_bootstrap=True, signature_verifier=verifier)
    admin_dev = VirtualDevice.generate(platform="windows", device_name="Admin-PC", seed_byte=61)
    staff_dev = VirtualDevice.generate(platform="android", device_name="Staff-Phone", seed_byte=62)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            admin_headers, admin_uid, admin_dev_id = await _bootstrap_and_unlock_admin(
                client,
                initialized_db_settings,
                admin_dev,
            )

            # 1) 尝试冻结最后一个启用态 super_admin 必须被 409 拦截
            self_disable_payload = {"status": "disabled"}
            self_proof = await _sign_action_proof(
                client=client,
                device=admin_dev,
                device_id=admin_dev_id,
                action="admin_update_user",
                target_type="user",
                target_id=str(admin_uid),
                params=self_disable_payload,
            )
            deny_self = await client.patch(
                f"/v1/admin/users/{admin_uid}",
                headers=admin_headers,
                json={"payload": self_disable_payload, "action_proof": self_proof},
            )
            assert deny_self.status_code == 409
            assert deny_self.json()["code"] == "COMMON_CONFLICT"

            # 2) 超管创建新员工账号（10 GiB 配额）
            create_payload = {
                "username": "staff_carol",
                "display_name": "Carol",
                "role": "user",
                "drive_quota_bytes": 10 * 1024 * 1024 * 1024,
                "email": None,
                "phone": None,
            }
            create_proof = await _sign_action_proof(
                client=client,
                device=admin_dev,
                device_id=admin_dev_id,
                action="admin_create_user",
                target_type="user",
                target_id="staff_carol",
                params=create_payload,
            )
            created = await client.post(
                "/v1/admin/users",
                headers=admin_headers,
                json={"payload": create_payload, "action_proof": create_proof},
            )
            assert created.status_code == 201
            carol_uid = created.json()["user"]["id"]
            carol_temp_pw = created.json()["temporary_password"]
            assert len(carol_temp_pw) == 24
            assert created.json()["user"]["drive_quota_bytes"] == 10 * 1024 * 1024 * 1024

            # Carol 用临时密码登录并修改密码拿到正常会话
            c_login = await client.post(
                "/v1/auth/password/login",
                json={
                    "username": "staff_carol",
                    "password": carol_temp_pw,
                    "device": staff_dev.registration_payload(),
                },
            )
            assert c_login.status_code == 200
            c_headers = {"Authorization": f"Bearer {c_login.json()['access_token']}"}
            await client.post(
                "/v1/auth/password/change",
                headers=c_headers,
                json={
                    "current_password": carol_temp_pw,
                    "new_password": "TEST_ONLY_CarolRealPass!1",
                },
            )

            # 3) 超管冻结 Carol 后，Carol 现有令牌必须立即失效 (401)
            freeze_payload = {"status": "disabled"}
            freeze_proof = await _sign_action_proof(
                client=client,
                device=admin_dev,
                device_id=admin_dev_id,
                action="admin_update_user",
                target_type="user",
                target_id=carol_uid,
                params=freeze_payload,
            )
            frozen = await client.patch(
                f"/v1/admin/users/{carol_uid}",
                headers=admin_headers,
                json={"payload": freeze_payload, "action_proof": freeze_proof},
            )
            assert frozen.status_code == 200
            assert frozen.json()["status"] == "disabled"

            c_after_freeze = await client.get("/v1/auth/devices", headers=c_headers)
            assert c_after_freeze.status_code == 401

            # 4) 超管一键吊销 Carol 全部设备并重置密码
            revoke_proof = await _sign_action_proof(
                client=client,
                device=admin_dev,
                device_id=admin_dev_id,
                action="admin_revoke_user_devices",
                target_type="user",
                target_id=carol_uid,
                params={"reason": "offboarding"},
            )
            revoked = await client.post(
                f"/v1/admin/users/{carol_uid}/revoke-devices",
                headers=admin_headers,
                json={"payload": {"reason": "offboarding"}, "action_proof": revoke_proof},
            )
            assert revoked.status_code == 200
            assert revoked.json()["revoked_devices"] == 1

            reset_proof = await _sign_action_proof(
                client=client,
                device=admin_dev,
                device_id=admin_dev_id,
                action="admin_reset_user_password",
                target_type="user",
                target_id=carol_uid,
                params={"reason": "forgot_password"},
            )
            reset = await client.post(
                f"/v1/admin/users/{carol_uid}/reset-password",
                headers=admin_headers,
                json={"payload": {"reason": "forgot_password"}, "action_proof": reset_proof},
            )
            assert reset.status_code == 200
            assert len(reset.json()["temporary_password"]) == 24

            # 5) 健康概览、用户分页检索与审计日志查询均正常
            health = await client.get("/v1/admin/system/health", headers=admin_headers)
            assert health.status_code == 200
            assert health.json()["database_ready"] is True
            assert health.json()["total_users"] == 2
            assert health.json()["active_super_admins"] == 1

            listed = await client.get("/v1/admin/users?q=carol", headers=admin_headers)
            assert listed.status_code == 200
            assert listed.json()["total"] == 1

            audits = await client.get("/v1/admin/audit-logs?limit=20", headers=admin_headers)
            assert audits.status_code == 200
            actions = {item["action"] for item in audits.json()["items"]}
            assert {
                "admin_create_user",
                "admin_update_user",
                "admin_revoke_user_devices",
                "admin_reset_user_password",
            }.issubset(actions)
