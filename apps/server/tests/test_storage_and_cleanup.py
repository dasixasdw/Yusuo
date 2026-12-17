"""
模块职责: 验证 Stage 4 私有对象存储 server_proxy 代理网关、5 GB 配额行锁、分片断点续传、聊天附件与双层定时清理全部 Exit Gate。
关键依赖: httpx.AsyncClient, LocalDiskStorageGateway, TencentCosStorageGateway, StorageCleanupManager。
安全不变量:
  1. 5 并发超配压测严守 5 GB 配额上限，绝不出现负余额或超卖。
  2. 谎报体积与 SHA-256 篡改在流式接收期即时截断、释放预占并返回 400。
  3. 默认 server_proxy 模式下响应体与响应头绝不泄露桶名、COS 域名或凭据；代理下载强制 attachment + nosniff。
  4. 95% 总桶水位触发 freeze_95 保护，死守最后 5 GB 保障每日 pg_dump 备份。
运维关联: 直接对应 Stage 4 Exit Gate 与 04-storage-and-media/01-storage-drive-and-cleanup.md 全部验收项。
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import select

from tests.test_auth_and_audit import DeterministicTestMlDsaVerifier, VirtualDevice
from yusuo_server.core.config import Settings
from yusuo_server.core.db import build_async_engine, build_session_factory
from yusuo_server.core.logging import redact_sensitive_fields
from yusuo_server.main import create_app
from yusuo_server.modules.auth.models import SecurityAuditLog
from yusuo_server.modules.auth.verifier import (
    HybridSignatureVerifier,
    build_high_risk_action_digest,
)
from yusuo_server.modules.storage.cos_client import (
    TencentCosStorageGateway,
    evaluate_watermark_level,
)
from yusuo_server.modules.storage.models import (
    AttachmentStatus,
    ChatAttachment,
    DriveFile,
    DriveFileStatus,
)
from yusuo_server.modules.users.models import User


async def _build_action_proof(
    *,
    client: AsyncClient,
    device: VirtualDevice,
    device_id: uuid.UUID,
    action: str,
    target_type: str,
    target_id: str,
    params: dict[str, Any],
) -> dict[str, Any]:
    """辅助函数：申请 challenge nonce 并签发 Ed25519 + ML-DSA-65 二次高危签名凭证。"""
    ch = await client.post(
        "/v1/auth/challenge",
        json={"device_id": str(device_id), "purpose": "high_risk_action"},
    )
    assert ch.status_code == 200, ch.text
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


async def _register_and_login_user(
    client: AsyncClient,
    *,
    username: str,
    password: str | None = None,
) -> tuple[str, uuid.UUID, uuid.UUID, VirtualDevice]:
    """辅助函数：注册普通用户并完成设备登录，返回 (access_token, user_id, device_id, device)。"""
    resolved_password = password or "TEST_ONLY_UserPass!2026"
    dev = VirtualDevice.generate(
        platform="windows",
        device_name=f"{username}-desktop",
        seed_byte=(sum(username.encode("utf-8")) % 200) + 1,
    )
    reg = await client.post(
        "/v1/auth/register",
        json={
            "username": username,
            "password": resolved_password,
            "display_name": username,
        },
    )
    assert reg.status_code == 201, reg.text
    login = await client.post(
        "/v1/auth/password/login",
        json={
            "username": username,
            "password": resolved_password,
            "device": dev.registration_payload(),
        },
    )
    assert login.status_code == 200, login.text
    body = login.json()
    return (
        body["access_token"],
        uuid.UUID(body["user"]["id"]),
        uuid.UUID(body["device"]["device_id"]),
        dev,
    )


async def _login_bootstrap_super_admin(
    client: AsyncClient,
    settings: Settings,
) -> tuple[str, uuid.UUID, VirtualDevice]:
    """辅助函数：登录默认超管、完成强制首次改密并返回 (access_token, device_id, device)。"""
    assert settings.bootstrap_credential_file is not None
    raw = await asyncio.to_thread(Path(settings.bootstrap_credential_file).read_text, "utf-8")
    lines = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
    init_password = lines["initial_password"]

    dev = VirtualDevice.generate(
        platform="windows",
        device_name="super-admin-console",
        seed_byte=99,
    )
    login = await client.post(
        "/v1/auth/password/login",
        json={
            "username": "admin",
            "password": init_password,
            "device": dev.registration_payload(),
        },
    )
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]
    device_id = uuid.UUID(login.json()["device"]["device_id"])

    ch_pwd = await client.post(
        "/v1/auth/password/change",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "current_password": init_password,
            "new_password": "TEST_ONLY_AdminNewPass!2026",
        },
    )
    assert ch_pwd.status_code == 200, ch_pwd.text
    return token, device_id, dev


async def test_concurrent_quota_oversubscription_prevented(
    initialized_db_settings: Settings,
) -> None:
    """Exit Gate 1: 剩余 200 KB 配额账号 5 并发申请 100 KB，严格仅 2 成功、3 返 403 QUOTA_EXCEEDED。"""
    verifier = HybridSignatureVerifier(DeterministicTestMlDsaVerifier())
    app = create_app(initialized_db_settings, run_bootstrap=False, signature_verifier=verifier)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            token, user_id, _, _ = await _register_and_login_user(client, username="quota_racer")
            headers = {"Authorization": f"Bearer {token}"}

            # 将用户配额精确设为 200_000 字节（模拟剩余 200 MB 场景）
            engine = build_async_engine(initialized_db_settings)
            factory = build_session_factory(engine)
            async with factory() as session:
                user = await session.get(User, user_id)
                assert user is not None
                user.drive_quota_bytes = 200_000
                await session.commit()
            await engine.dispose()

            async def _init_one(idx: int) -> tuple[int, dict[str, Any]]:
                fake_sha = hashlib.sha256(f"unique-blob-{idx}".encode()).hexdigest()
                resp = await client.post(
                    "/v1/files/uploads/init",
                    headers=headers,
                    json={
                        "name": f"chunk_{idx}.bin",
                        "size_bytes": 100_000,
                        "sha256": fake_sha,
                    },
                )
                return resp.status_code, resp.json()

            results = await asyncio.gather(*(_init_one(i) for i in range(5)))
            ok_list = [body for code, body in results if code == 201]
            rejected = [body for code, body in results if code == 403]

            assert len(ok_list) == 2
            assert len(rejected) == 3
            assert all(item["code"] == "STORAGE_QUOTA_EXCEEDED" for item in rejected)

            quota = await client.get("/v1/storage/quota", headers=headers)
            assert quota.status_code == 200
            q_body = quota.json()
            assert q_body["reserved_bytes"] == 200_000
            assert q_body["available_bytes"] == 0
            assert q_body["access_mode"] == "server_proxy"


async def test_spoofed_oversize_and_checksum_mismatch_rejected_and_released(
    initialized_db_settings: Settings,
) -> None:
    """Exit Gate 2: 谎报 1 KB 却流式灌入 10 KB 或篡改摘要时即刻截断、返 400 且释放预占配额。"""
    verifier = HybridSignatureVerifier(DeterministicTestMlDsaVerifier())
    app = create_app(initialized_db_settings, run_bootstrap=False, signature_verifier=verifier)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            token, _, _, _ = await _register_and_login_user(client, username="spoofer")
            headers = {"Authorization": f"Bearer {token}"}

            declared = b"A" * 1024
            declared_sha = hashlib.sha256(declared).hexdigest()

            # 1) 谎报 1024 字节，实际发送 10240 字节
            init_resp = await client.post(
                "/v1/files/uploads/init",
                headers=headers,
                json={"name": "lie.bin", "size_bytes": 1024, "sha256": declared_sha},
            )
            assert init_resp.status_code == 201
            upload_ep = init_resp.json()["upload_endpoint"]

            oversize = await client.put(upload_ep, headers=headers, content=b"X" * 10240)
            assert oversize.status_code == 400
            assert oversize.json()["code"] == "STORAGE_SIZE_MISMATCH"

            quota_after_lie = (await client.get("/v1/storage/quota", headers=headers)).json()
            assert quota_after_lie["reserved_bytes"] == 0
            assert quota_after_lie["used_bytes"] == 0

            # 2) 字节数相同但 SHA-256 篡改
            init_bad_sha = await client.post(
                "/v1/files/uploads/init",
                headers=headers,
                json={"name": "tampered.bin", "size_bytes": 1024, "sha256": declared_sha},
            )
            assert init_bad_sha.status_code == 201
            bad_put = await client.put(
                init_bad_sha.json()["upload_endpoint"],
                headers=headers,
                content=b"B" * 1024,
            )
            assert bad_put.status_code == 400
            assert bad_put.json()["code"] == "STORAGE_CHECKSUM_MISMATCH"

            quota_after_bad = (await client.get("/v1/storage/quota", headers=headers)).json()
            assert quota_after_bad["reserved_bytes"] == 0
            assert quota_after_bad["used_bytes"] == 0


async def test_server_proxy_drive_upload_dedup_range_download_trash_and_zero_bucket_leak(
    initialized_db_settings: Settings,
) -> None:
    """Exit Gate 3: 私有桶零暴露、流式代理读写与 Range 断点续下、同用户秒传、14 天回收站与引用计数删桶。"""
    verifier = HybridSignatureVerifier(DeterministicTestMlDsaVerifier())
    app = create_app(initialized_db_settings, run_bootstrap=False, signature_verifier=verifier)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            tok_alice, _, _, _ = await _register_and_login_user(client, username="alice_drive")
            tok_bob, _, _, _ = await _register_and_login_user(client, username="bob_outsider")
            h_alice = {"Authorization": f"Bearer {tok_alice}"}
            h_bob = {"Authorization": f"Bearer {tok_bob}"}

            # 创建虚拟目录
            folder = await client.post(
                "/v1/files/folders",
                headers=h_alice,
                json={"name": "工作资料"},
            )
            assert folder.status_code == 201
            folder_id = folder.json()["id"]

            # 上传 HTML 内容（验证 attachment + nosniff 防御 XSS 且不暴露桶信息）
            payload = (
                b"<html><body><script>alert(1)</script>" + (b"YusuoData" * 50) + b"</body></html>"
            )
            sha = hashlib.sha256(payload).hexdigest()
            init_resp = await client.post(
                "/v1/files/uploads/init",
                headers=h_alice,
                json={
                    "name": "测试报告.html",
                    "parent_id": folder_id,
                    "size_bytes": len(payload),
                    "sha256": sha,
                    "mime_type": "text/html",
                },
            )
            assert init_resp.status_code == 201
            init_body = init_resp.json()
            assert init_body["instant_dedup"] is False
            assert init_body["access_mode"] == "server_proxy"
            assert "myqcloud.com" not in init_resp.text
            assert "object_key" not in init_body["file"]
            file1_id = init_body["file"]["id"]

            put_resp = await client.put(
                init_body["upload_endpoint"],
                headers=h_alice,
                content=payload,
            )
            assert put_resp.status_code == 200
            assert put_resp.json()["status"] == "active"

            # 全量代理下载与安全响应头校验
            dl = await client.get(f"/v1/files/{file1_id}/content", headers=h_alice)
            assert dl.status_code == 200
            assert dl.content == payload
            assert dl.headers["content-disposition"].startswith("attachment;")
            assert dl.headers["x-content-type-options"] == "nosniff"
            assert dl.headers["accept-ranges"] == "bytes"

            # Range 断点续下
            dl_range = await client.get(
                f"/v1/files/{file1_id}/content",
                headers={**h_alice, "Range": "bytes=10-49"},
            )
            assert dl_range.status_code == 206
            assert dl_range.content == payload[10:50]
            assert dl_range.headers["content-range"] == f"bytes 10-49/{len(payload)}"

            # 越权访问拦截
            bob_dl = await client.get(f"/v1/files/{file1_id}/content", headers=h_bob)
            assert bob_dl.status_code == 404

            # 同用户 SHA-256 秒传（零额外上传、零重复计费）
            dedup_init = await client.post(
                "/v1/files/uploads/init",
                headers=h_alice,
                json={
                    "name": "测试报告-副本.html",
                    "parent_id": folder_id,
                    "size_bytes": len(payload),
                    "sha256": sha,
                    "mime_type": "text/html",
                },
            )
            assert dedup_init.status_code == 201
            assert dedup_init.json()["instant_dedup"] is True
            assert dedup_init.json()["upload_endpoint"] is None
            file2_id = dedup_init.json()["file"]["id"]

            q_after_dedup = (await client.get("/v1/storage/quota", headers=h_alice)).json()
            assert q_after_dedup["used_bytes"] == len(payload)

            # 默认删除进入 14 天回收站 -> 禁止下载 -> 恢复后再次可下
            soft_del = await client.delete(f"/v1/files/{file1_id}", headers=h_alice)
            assert soft_del.status_code == 200
            assert soft_del.json()["status"] == "trashed"
            assert (
                await client.get(f"/v1/files/{file1_id}/content", headers=h_alice)
            ).status_code == 404

            restored = await client.post(f"/v1/files/{file1_id}/restore", headers=h_alice)
            assert restored.status_code == 200
            assert restored.json()["status"] == "active"

            # 彻底删除副本 1：因副本 2 仍引用同一 blob，绝不物理删桶也不误扣配额
            perm1 = await client.delete(f"/v1/files/{file1_id}?permanent=true", headers=h_alice)
            assert perm1.status_code == 200
            assert perm1.json()["physically_deleted"] is False
            assert perm1.json()["freed_quota_bytes"] == 0
            assert (
                await client.get(f"/v1/files/{file2_id}/content", headers=h_alice)
            ).content == payload

            # 彻底删除最后引用副本 2：物理删桶并精准释放全部已用配额
            perm2 = await client.delete(f"/v1/files/{file2_id}?permanent=true", headers=h_alice)
            assert perm2.status_code == 200
            assert perm2.json()["physically_deleted"] is True
            assert perm2.json()["freed_quota_bytes"] == len(payload)

            q_final = (await client.get("/v1/storage/quota", headers=h_alice)).json()
            assert q_final["used_bytes"] == 0
            assert q_final["reserved_bytes"] == 0


async def test_resumable_multipart_upload_disconnect_and_complete(
    initialized_db_settings: Settings,
) -> None:
    """Exit Gate 4: 分片上传至 50% 断网重连查询断点、补传剩余 50% 并校验 SHA-256 合并成功。"""
    verifier = HybridSignatureVerifier(DeterministicTestMlDsaVerifier())
    app = create_app(initialized_db_settings, run_bootstrap=False, signature_verifier=verifier)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            token, _, _, _ = await _register_and_login_user(client, username="mp_user")
            headers = {"Authorization": f"Bearer {token}"}

            parts = [os.urandom(64 * 1024) for _ in range(4)]
            full_bytes = b"".join(parts)
            full_sha = hashlib.sha256(full_bytes).hexdigest()

            init = await client.post(
                "/v1/files/uploads/init",
                headers=headers,
                json={
                    "name": "large_archive.tar.zst",
                    "size_bytes": len(full_bytes),
                    "sha256": full_sha,
                    "use_multipart": True,
                },
            )
            assert init.status_code == 201
            body = init.json()
            assert body["upload_strategy"] == "multipart"
            file_id = body["file"]["id"]

            # 仅上传前 50%（分片 1 与 2）模拟进地铁断网
            for idx in (1, 2):
                r = await client.put(
                    f"/v1/files/{file_id}/parts/{idx}",
                    headers=headers,
                    content=parts[idx - 1],
                )
                assert r.status_code == 200, r.text

            status_resp = await client.get(f"/v1/files/{file_id}/upload-status", headers=headers)
            assert status_resp.status_code == 200
            assert status_resp.json()["uploaded_parts"] == [1, 2]
            assert status_resp.json()["total_uploaded_bytes"] == 128 * 1024

            # 重连后仅补传剩余 50%（分片 3 与 4）并合并
            for idx in (3, 4):
                r = await client.put(
                    f"/v1/files/{file_id}/parts/{idx}",
                    headers=headers,
                    content=parts[idx - 1],
                )
                assert r.status_code == 200, r.text

            done = await client.post(f"/v1/files/{file_id}/complete", headers=headers)
            assert done.status_code == 200, done.text
            assert done.json()["status"] == "active"

            # 校验下载内容与原字节 100% 一致，预占归零、已用精确
            dl = await client.get(f"/v1/files/{file_id}/content", headers=headers)
            assert dl.status_code == 200
            assert dl.content == full_bytes

            quota = (await client.get("/v1/storage/quota", headers=headers)).json()
            assert quota["reserved_bytes"] == 0
            assert quota["used_bytes"] == len(full_bytes)


async def test_chat_attachment_stream_thumb_forward_and_zero_traffic_save_to_drive(
    initialized_db_settings: Settings,
) -> None:
    """验证聊天附件不占 5 GB 配额、防越权下载、零流量转发 ref_count 与内网 CopyObject 一键转存云盘。"""
    verifier = HybridSignatureVerifier(DeterministicTestMlDsaVerifier())
    app = create_app(initialized_db_settings, run_bootstrap=False, signature_verifier=verifier)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            tok_a, _, _, _ = await _register_and_login_user(client, username="chat_sender")
            tok_b, _, _, _ = await _register_and_login_user(client, username="chat_stranger")
            h_a = {"Authorization": f"Bearer {tok_a}"}
            h_b = {"Authorization": f"Bearer {tok_b}"}

            img_bytes = b"\x89PNG\r\n\x1a\n" + os.urandom(4096)
            img_sha = hashlib.sha256(img_bytes).hexdigest()
            thumb_bytes = b"RIFFxxxxWEBPVP8 " + os.urandom(2048)

            init = await client.post(
                "/v1/chat/attachments/init",
                headers=h_a,
                json={
                    "kind": "image",
                    "file_name": "diagram.png",
                    "mime_type": "image/png",
                    "size_bytes": len(img_bytes),
                    "sha256": img_sha,
                    "thumbhash": "3PcSHwKXd4h4d4iFeHeAeAiIeA==",
                    "width": 1280,
                    "height": 720,
                    "ttl_days": 7,
                },
            )
            assert init.status_code == 201
            att_id = init.json()["attachment"]["id"]

            up = await client.put(
                init.json()["upload_endpoint"],
                headers=h_a,
                content=img_bytes,
            )
            assert up.status_code == 200
            assert up.json()["status"] == "active"

            # 缩略图超 512 KiB 必拒；正常缩略图成功
            bad_thumb = await client.put(
                init.json()["thumb_upload_endpoint"],
                headers=h_a,
                content=b"0" * (600 * 1024),
            )
            assert bad_thumb.status_code == 400
            assert bad_thumb.json()["code"] == "STORAGE_SIZE_MISMATCH"

            ok_thumb = await client.put(
                init.json()["thumb_upload_endpoint"],
                headers=h_a,
                content=thumb_bytes,
            )
            assert ok_thumb.status_code == 200
            assert ok_thumb.json()["has_thumb"] is True

            # 聊天附件严禁消耗 5 GB 个人云盘配额
            q_before = (await client.get("/v1/storage/quota", headers=h_a)).json()
            assert q_before["used_bytes"] == 0

            # 越权下载被 403 拒绝；本人下载原图与缩略图成功
            assert (
                await client.get(f"/v1/chat/attachments/{att_id}/content", headers=h_b)
            ).status_code == 403
            assert (
                await client.get(f"/v1/chat/attachments/{att_id}/content", headers=h_a)
            ).content == img_bytes
            assert (
                await client.get(f"/v1/chat/attachments/{att_id}/thumb", headers=h_a)
            ).content == thumb_bytes

            # 零流量秒转发
            fwd = await client.post(f"/v1/chat/attachments/{att_id}/forward", headers=h_a)
            assert fwd.status_code == 200
            assert fwd.json()["ref_count"] == 2

            # 同地域免费内网 CopyObject 一键转存至个人 5 GB 云盘
            saved = await client.post(
                f"/v1/chat/attachments/{att_id}/save-to-drive",
                headers=h_a,
                json={"name": "架构图收藏.png"},
            )
            assert saved.status_code == 201
            drive_id = saved.json()["id"]
            assert (
                await client.get(f"/v1/files/{drive_id}/content", headers=h_a)
            ).content == img_bytes

            q_after = (await client.get("/v1/storage/quota", headers=h_a)).json()
            assert q_after["used_bytes"] == len(img_bytes)


async def test_cleanup_jobs_orphan_abort_expired_media_trash_reconcile_watermark_and_admin_cleanup_now(
    initialized_db_settings: Settings,
) -> None:
    """验证 5 项双层定时清理任务、95% 水位保护红线与超管 /v1/admin/system/cleanup-now 二次签名闭环。"""
    verifier = HybridSignatureVerifier(DeterministicTestMlDsaVerifier())
    app = create_app(initialized_db_settings, run_bootstrap=True, signature_verifier=verifier)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            admin_token, admin_dev_id, admin_dev = await _login_bootstrap_super_admin(
                client,
                initialized_db_settings,
            )
            h_admin = {"Authorization": f"Bearer {admin_token}"}

            user_token, user_id, _, _ = await _register_and_login_user(client, username="cleanup_u")
            h_user = {"Authorization": f"Bearer {user_token}"}

            # 1) 制造一个超时未完成的 multipart pending 上传（>2h）
            orphan_init = await client.post(
                "/v1/files/uploads/init",
                headers=h_user,
                json={
                    "name": "abandoned.bin",
                    "size_bytes": 50_000,
                    "sha256": hashlib.sha256(b"abandoned").hexdigest(),
                    "use_multipart": True,
                },
            )
            assert orphan_init.status_code == 201
            orphan_id = uuid.UUID(orphan_init.json()["file"]["id"])

            # 2) 制造一个 15 天前进入回收站的已上传文件
            old_data = b"old-trash-bytes" * 100
            old_sha = hashlib.sha256(old_data).hexdigest()
            trash_init = await client.post(
                "/v1/files/uploads/init",
                headers=h_user,
                json={"name": "old_trash.txt", "size_bytes": len(old_data), "sha256": old_sha},
            )
            trash_id = uuid.UUID(trash_init.json()["file"]["id"])
            assert (
                await client.put(
                    trash_init.json()["upload_endpoint"],
                    headers=h_user,
                    content=old_data,
                )
            ).status_code == 200
            assert (await client.delete(f"/v1/files/{trash_id}", headers=h_user)).status_code == 200

            # 3) 制造一个已过期的聊天附件
            exp_data = b"expired-chat-media" * 50
            exp_init = await client.post(
                "/v1/chat/attachments/init",
                headers=h_user,
                json={
                    "kind": "file",
                    "file_name": "temp.bin",
                    "size_bytes": len(exp_data),
                    "sha256": hashlib.sha256(exp_data).hexdigest(),
                },
            )
            exp_id = uuid.UUID(exp_init.json()["attachment"]["id"])
            assert (
                await client.put(
                    exp_init.json()["upload_endpoint"],
                    headers=h_user,
                    content=exp_data,
                )
            ).status_code == 200

            # 4) 制造宿主机临时缓存过期文件（3 小时前）
            cache_dir = await asyncio.to_thread(
                Path(initialized_db_settings.host_cache_dir).resolve
            )
            await asyncio.to_thread(cache_dir.mkdir, parents=True, exist_ok=True)
            stale_cache_file = cache_dir / "stale_temp.spool"
            await asyncio.to_thread(stale_cache_file.write_bytes, b"Z" * 4096)
            old_mtime = time.time() - 3 * 3600
            await asyncio.to_thread(os.utime, stale_cache_file, (old_mtime, old_mtime))

            # 将数据库时间戳拨回到过期窗口并人为制造配额漂移，检验自动对账修复
            past_3h = datetime.now(UTC) - timedelta(hours=3)
            past_15d = datetime.now(UTC) - timedelta(days=15)
            engine = build_async_engine(initialized_db_settings)
            factory = build_session_factory(engine)
            async with factory() as session:
                orphan_row = await session.get(DriveFile, orphan_id)
                assert orphan_row is not None
                orphan_row.created_at = past_3h

                trash_row = await session.get(DriveFile, trash_id)
                assert trash_row is not None
                trash_row.trashed_at = past_15d

                att_row = await session.get(ChatAttachment, exp_id)
                assert att_row is not None
                att_row.expires_at = past_3h

                u_row = await session.get(User, user_id)
                assert u_row is not None
                u_row.drive_used_bytes += 9999  # 故意制造漂移
                await session.commit()
            await engine.dispose()

            # 超管查看系统健康：包含 storage_ready、access_mode 与调度器状态
            health = await client.get("/v1/admin/system/health", headers=h_admin)
            assert health.status_code == 200
            h_body = health.json()
            assert h_body["storage_ready"] is True
            assert h_body["storage_access_mode"] == "server_proxy"
            assert h_body["scheduler_running"] is True
            assert "users/" in h_body["storage_prefix_breakdown"]

            # 超管携带混合二次签名触发一键清理 SOP 2
            proof = await _build_action_proof(
                client=client,
                device=admin_dev,
                device_id=admin_dev_id,
                action="admin_system_cleanup_now",
                target_type="system",
                target_id="storage_cleanup",
                params={"reason": "manual_sop2_test"},
            )
            cleanup_resp = await client.post(
                "/v1/admin/system/cleanup-now",
                headers=h_admin,
                json={"payload": {"reason": "manual_sop2_test"}, "action_proof": proof},
            )
            assert cleanup_resp.status_code == 200, cleanup_resp.text
            rep = cleanup_resp.json()["report"]
            assert rep["host_cache_deleted_files"] >= 1
            assert rep["orphan_drive_aborted"] == 1
            assert rep["orphan_drive_released_bytes"] == 50_000
            assert rep["expired_chat_media_purged"] == 1
            assert rep["expired_trash_purged"] == 1
            assert rep["reconciled_users"] >= 1

            # 清理后用户已用与预占配额均精确归零，审计日志完整落库
            q_after = (await client.get("/v1/storage/quota", headers=h_user)).json()
            assert q_after["reserved_bytes"] == 0
            assert q_after["used_bytes"] == 0

            engine2 = build_async_engine(initialized_db_settings)
            factory2 = build_session_factory(engine2)
            async with factory2() as session:
                logs = list(
                    (
                        await session.execute(
                            select(SecurityAuditLog).where(
                                SecurityAuditLog.action == "admin_system_cleanup_now"
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                assert len(logs) == 1
                orphan_check = await session.get(DriveFile, orphan_id)
                assert orphan_check is not None
                assert orphan_check.status == DriveFileStatus.PURGED.value
                att_check = await session.get(ChatAttachment, exp_id)
                assert att_check is not None
                assert att_check.status == AttachmentStatus.PURGED.value
            await engine2.dispose()

            # 验证 95% 保护红线：模拟桶水位进入 freeze_95 时拒绝非关键云盘上传以保护每日 PG 备份
            app.state.bucket_watermark_state.update(
                total_bytes=96 * 1024**3,
                capacity_bytes=100 * 1024**3,
                usage_ratio=0.96,
                level="freeze_95",
                object_count=100,
                prefix_bytes={},
            )
            blocked = await client.post(
                "/v1/files/uploads/init",
                headers=h_user,
                json={
                    "name": "blocked_at_95.bin",
                    "size_bytes": 1024,
                    "sha256": hashlib.sha256(b"blocked").hexdigest(),
                },
            )
            assert blocked.status_code == 503
            assert blocked.json()["code"] == "STORAGE_WATERMARK_CRITICAL"


async def test_tencent_cos_gateway_uses_internal_https_endpoint_and_validates_credentials() -> None:
    """验证私有 COS 网关强校验成对凭据、默认使用同地域 HTTPS 内网端点，且日志脱敏 AKID。"""
    # 配置桶名却缺密钥必须 fail-closed 拒绝启动
    with pytest.raises(ValueError, match="YUSUO_COS_SECRET_ID"):
        Settings(
            env="development",
            cos_bucket="private-bucket-1250000000",
            cos_secret_id=SecretStr(""),
            cos_secret_key=SecretStr(""),
        )

    # 4 级水位阈值边界验证
    assert evaluate_watermark_level(69, 100)[1] == "normal"
    assert evaluate_watermark_level(70, 100)[1] == "warning_70"
    assert evaluate_watermark_level(75, 100)[1] == "sandbox_warning_75"
    assert evaluate_watermark_level(85, 100)[1] == "critical_85"
    assert evaluate_watermark_level(95, 100)[1] == "freeze_95"

    # AKID 凭据脱敏验证
    sanitized = redact_sensitive_fields(
        None,
        "info",
        {"msg": "attempted with AKIDTestExample1234567890", "cos_secret_key": "raw-secret"},
    )
    assert "AKIDTestExample1234567890" not in sanitized["msg"]
    assert sanitized["cos_secret_key"] == "[REDACTED]"

    # 使用内存假 CosS3Client 校验 TencentCosStorageGateway 内网端点与核心调用契约
    class _FakeCosClient:
        def __init__(self) -> None:
            self.objects: dict[str, bytes] = {}

        def head_bucket(self, *, Bucket: str) -> dict[str, str]:  # noqa: N803
            return {"Bucket": Bucket}

        def put_object(
            self,
            *,
            Bucket: str,  # noqa: N803
            Body: bytes,  # noqa: N803
            Key: str,  # noqa: N803
            ContentType: str,  # noqa: N803
        ) -> dict[str, str]:
            _ = Bucket, ContentType
            self.objects[Key] = Body
            return {"ETag": '"etag123"'}

        def head_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:  # noqa: N803
            _ = Bucket
            return {"Content-Length": str(len(self.objects[Key])), "ETag": '"etag123"'}

        def copy_object(
            self,
            *,
            Bucket: str,  # noqa: N803
            Key: str,  # noqa: N803
            CopySource: dict[str, str],  # noqa: N803
        ) -> dict[str, str]:
            _ = Bucket
            self.objects[Key] = self.objects[CopySource["Key"]]
            return {"ETag": '"etag123"'}

        def list_objects(
            self,
            *,
            Bucket: str,  # noqa: N803
            Prefix: str,  # noqa: N803
            Marker: str,  # noqa: N803
            MaxKeys: int,  # noqa: N803
        ) -> dict[str, Any]:
            _ = Bucket, Marker, MaxKeys
            return {
                "IsTruncated": "false",
                "Contents": [
                    {"Key": k, "Size": str(len(v))}
                    for k, v in self.objects.items()
                    if k.startswith(Prefix)
                ],
            }

        def delete_objects(self, *, Bucket: str, Delete: dict[str, Any]) -> dict[str, Any]:  # noqa: N803
            _ = Bucket
            for item in Delete["Object"]:
                self.objects.pop(item["Key"], None)
            return {}

    fake = _FakeCosClient()
    gw = TencentCosStorageGateway(
        bucket="private-bucket-1250000000",
        region="ap-guangzhou",
        secret_id="TEST_ONLY_ID",
        secret_key="TEST_ONLY_KEY",
        use_internal=True,
        access_mode="server_proxy",
        client=fake,
    )
    assert gw.backend_name == "tencent_cos"
    assert gw.access_mode == "server_proxy"
    assert gw.internal_endpoint == "cos-internal.ap-guangzhou.myqcloud.com"
    assert await gw.is_ready() is True

    meta = await gw.put_object("chat-media/2026-12-17/a/payload", b"hello-cos")
    assert meta.size_bytes == 9
    copied = await gw.copy_object("chat-media/2026-12-17/a/payload", "users/u1/blobs/abc")
    assert copied.size_bytes == 9

    usage = await gw.compute_bucket_usage(capacity_bytes=100)
    assert usage.total_bytes == 18
    assert usage.prefix_bytes["chat-media/"] == 9
    assert usage.prefix_bytes["users/"] == 9

    deleted = await gw.delete_objects(["chat-media/2026-12-17/a/payload", "users/u1/blobs/abc"])
    assert deleted == 2
