"""
模块职责: 验证 Stage 9 量子保险箱服务端信封 broker：好友专属信封、临时授权、零拷贝原密文读取与撤销生命周期。
关键依赖: httpx.AsyncClient, SQLAlchemy 2.0, 真实 Ed25519 + ML-DSA-65 测试设备。
安全不变量: 非好友/陌生人/被拉黑方不可读取信封或密文；撤销/过期/软删后即使恢复文件授权也不复活。
运维关联: 对应 Stage 9 #1 的服务端授权一半；服务端零知识且不解封信封，不等于客户端加密全链路验收。
"""

from __future__ import annotations

import base64
import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from tests.test_storage_and_cleanup import register_and_login_user
from yusuo_server.core.config import Settings
from yusuo_server.core.db import build_async_engine, build_session_factory
from yusuo_server.main import create_app
from yusuo_server.modules.storage.models import DriveFile, VaultShareGrant
from yusuo_server.modules.storage.vault_service import VAULT_ENVELOPE_VERSION


def _b64(raw: bytes) -> str:
    """返回标准带填充 Base64。"""
    return base64.b64encode(raw).decode("ascii")


def _auth(token: str) -> dict[str, str]:
    """构造 Bearer 鉴权头。"""
    return {"Authorization": f"Bearer {token}"}


async def _make_friends(
    client: AsyncClient,
    *,
    requester_token: str,
    target_user_id: uuid.UUID,
    target_token: str,
) -> None:
    """通过真实好友申请与接受接口建立已接受好友关系。"""
    requested = await client.post(
        "/v1/friends/requests",
        headers=_auth(requester_token),
        json={"target_user_id": str(target_user_id), "note": "vault share test"},
    )
    assert requested.status_code == 201, requested.text
    accepted = await client.post(
        f"/v1/friends/requests/{requested.json()['id']}/respond",
        headers=_auth(target_token),
        json={"action": "accept"},
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["status"] == "accepted"


async def _upload_file(
    client: AsyncClient,
    *,
    token: str,
    name: str,
    content: bytes,
    is_vault: bool,
    envelope: bytes | None = None,
) -> dict[str, Any]:
    """经生产 init + PUT content 路径上传文件并返回初始化响应。"""
    payload: dict[str, object] = {
        "name": name,
        "size_bytes": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
        "mime_type": "application/octet-stream",
        "is_vault": is_vault,
    }
    if envelope is not None:
        payload["vault_envelope_b64"] = _b64(envelope)
    init = await client.post("/v1/files/uploads/init", headers=_auth(token), json=payload)
    assert init.status_code == 201, init.text
    upload_endpoint = init.json()["upload_endpoint"]
    uploaded = await client.put(upload_endpoint, headers=_auth(token), content=content)
    assert uploaded.status_code == 200, uploaded.text
    return init.json()


async def _expire_grant(settings: Settings, grant_id: str) -> None:
    """测试辅助：在隔离库里将授权改为已过期，避免等待真实 TTL。"""
    engine = build_async_engine(settings)
    factory = build_session_factory(engine)
    async with factory() as session:
        grant = await session.get(VaultShareGrant, uuid.UUID(grant_id))
        assert grant is not None
        now = datetime.now(UTC)
        # 同时前移创建时间，维持 expires_at > created_at 的真实生命周期约束。
        grant.created_at = now - timedelta(hours=2)
        grant.expires_at = now - timedelta(seconds=1)
        await session.commit()
    await engine.dispose()


async def test_vault_owner_envelope_friend_share_zero_copy_and_out_of_band_checks(
    initialized_db_settings: Settings,
) -> None:
    """验证保险箱上传/信封回读、好友专属信封、同密文零拷贝下载/Range 与越权拒绝。"""
    app = create_app(initialized_db_settings, run_bootstrap=False)
    alice_master_envelope = bytes(range(1, 129))
    bob_envelope = bytes(range(33, 161))
    ciphertext = b"YUSUO-VAULT-CIPHERTEXT-TEST\x00" + bytes(range(256)) * 3

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            alice_token, alice_id, _, _ = await register_and_login_user(
                client, username="vault_alice"
            )
            bob_token, bob_id, _, _ = await register_and_login_user(client, username="vault_bob")
            carol_token, carol_id, _, _ = await register_and_login_user(
                client, username="vault_carol"
            )
            await _make_friends(
                client,
                requester_token=alice_token,
                target_user_id=bob_id,
                target_token=bob_token,
            )
            bob_quota_before = (
                await client.get("/v1/storage/quota", headers=_auth(bob_token))
            ).json()

            first = await _upload_file(
                client,
                token=alice_token,
                name="contract.bin",
                content=ciphertext,
                is_vault=True,
                envelope=alice_master_envelope,
            )
            file_id = str(first["file"]["id"])
            assert first["file"]["is_vault"] is True

            # 同 SHA 必须生成新 ID 与新 object_key：保险箱禁止秒传复用旧密文。
            second = await _upload_file(
                client,
                token=alice_token,
                name="contract-copy.bin",
                content=ciphertext,
                is_vault=True,
                envelope=alice_master_envelope,
            )
            assert second["file"]["id"] != file_id
            assert second["instant_dedup"] is False

            owner_envelope = await client.get(
                f"/v1/vault/files/{file_id}/envelope",
                headers=_auth(alice_token),
            )
            assert owner_envelope.status_code == 200, owner_envelope.text
            assert owner_envelope.json()["envelope_b64"] == _b64(alice_master_envelope)
            assert owner_envelope.json()["envelope_version"] == VAULT_ENVELOPE_VERSION
            assert owner_envelope.headers["cache-control"] == "private, no-store"
            # 通用文件列表不泄露保险箱信封内容或字段。
            general_list = await client.get("/v1/files", headers=_auth(alice_token))
            assert general_list.status_code == 200
            assert "envelope" not in general_list.text
            assert _b64(alice_master_envelope) not in general_list.text
            # 非所有者不能读取所有者本地解封信封。
            assert (
                await client.get(
                    f"/v1/vault/files/{file_id}/envelope",
                    headers=_auth(bob_token),
                )
            ).status_code == 404

            # 未建立好友关系/自分享均不得创建授权。
            outsider = await client.post(
                f"/v1/vault/files/{file_id}/share",
                headers=_auth(alice_token),
                json={"recipient_user_id": str(carol_id), "envelope_b64": _b64(bob_envelope)},
            )
            assert outsider.status_code == 403
            self_share = await client.post(
                f"/v1/vault/files/{file_id}/share",
                headers=_auth(alice_token),
                json={"recipient_user_id": str(alice_id), "envelope_b64": _b64(bob_envelope)},
            )
            assert self_share.status_code == 400

            created = await client.post(
                f"/v1/vault/files/{file_id}/share",
                headers=_auth(alice_token),
                json={
                    "recipient_user_id": str(bob_id),
                    "envelope_b64": _b64(bob_envelope),
                    "envelope_version": VAULT_ENVELOPE_VERSION,
                    "ttl_seconds": 7200,
                },
            )
            assert created.status_code == 201, created.text
            grant = created.json()
            grant_id = grant["id"]
            assert grant["envelope_b64"] is None
            assert grant["download_endpoint"] is None
            assert created.headers["cache-control"] == "private, no-store"

            received = await client.get(
                "/v1/vault/shares?direction=received",
                headers=_auth(bob_token),
            )
            assert received.status_code == 200
            assert len(received.json()["items"]) == 1
            received_item = received.json()["items"][0]
            assert received_item["id"] == grant_id
            assert received_item["envelope_b64"] == _b64(bob_envelope)
            assert received_item["download_endpoint"] == f"/v1/vault/shares/{grant_id}/content"
            assert received_item["recipient_id"] == str(bob_id)
            assert received_item["grantor_id"] == str(alice_id)
            assert "object_key" not in received.text
            assert received.headers["cache-control"] == "private, no-store"

            sent = await client.get("/v1/vault/shares?direction=sent", headers=_auth(alice_token))
            assert sent.status_code == 200
            assert len(sent.json()["items"]) == 1
            assert sent.json()["items"][0]["envelope_b64"] is None
            assert sent.json()["items"][0]["download_endpoint"] is None

            # 第三方看不到任何列表/授权，也不能下载原密文。
            carol_received = await client.get(
                "/v1/vault/shares?direction=received",
                headers=_auth(carol_token),
            )
            assert carol_received.json()["items"] == []
            assert (
                await client.get(
                    f"/v1/vault/shares/{grant_id}/content",
                    headers=_auth(carol_token),
                )
            ).status_code == 404
            assert (
                await client.delete(
                    f"/v1/vault/shares/{grant_id}",
                    headers=_auth(carol_token),
                )
            ).status_code == 404

            # 接收方读取同一份密文（零 CopyObject/零新增配额）并支持 Range。
            downloaded = await client.get(
                f"/v1/vault/shares/{grant_id}/content",
                headers=_auth(bob_token),
            )
            assert downloaded.status_code == 200, downloaded.text
            assert downloaded.content == ciphertext
            assert downloaded.headers["content-disposition"].startswith("attachment;")
            assert downloaded.headers["x-content-type-options"] == "nosniff"
            assert downloaded.headers["cache-control"] == "private, no-store"
            ranged = await client.get(
                f"/v1/vault/shares/{grant_id}/content",
                headers={**_auth(bob_token), "Range": "bytes=10-29"},
            )
            assert ranged.status_code == 206
            assert ranged.content == ciphertext[10:30]
            assert ranged.headers["content-range"] == f"bytes 10-29/{len(ciphertext)}"
            bob_quota_after = (
                await client.get("/v1/storage/quota", headers=_auth(bob_token))
            ).json()
            assert bob_quota_after["used_bytes"] == bob_quota_before["used_bytes"] == 0
            assert bob_quota_after["reserved_bytes"] == 0

    # 数据库中两次保险箱上传的 object_key 不同，分享不产生任何密文副本或额外 DriveFile。
    engine = build_async_engine(initialized_db_settings)
    factory = build_session_factory(engine)
    async with factory() as session:
        rows = list(
            (
                await session.execute(
                    select(DriveFile).where(
                        DriveFile.user_id == alice_id,
                        DriveFile.is_vault.is_(True),
                    )
                )
            )
            .scalars()
            .all()
        )
        assert len(rows) == 2
        keys = {row.object_key for row in rows}
        assert len(keys) == 2
        assert all(key is not None and "/vault/" in key for key in keys)
        assert all(len(row.vault_envelope or b"") == len(alice_master_envelope) for row in rows)
    await engine.dispose()


async def test_vault_grants_revoked_by_explicit_revoke_expiry_block_delete_and_restore(
    initialized_db_settings: Settings,
) -> None:
    """验证明确撤销、到期、拉黑、软删除与恢复均不让旧保险箱授权复活。"""
    app = create_app(initialized_db_settings, run_bootstrap=False)
    envelope = b"V" * 96
    ciphertext = b"VAULT-LIFECYCLE-CIPHERTEXT" * 30

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            alice_token, alice_id, _, _ = await register_and_login_user(
                client, username="vault_life_a"
            )
            bob_token, bob_id, _, _ = await register_and_login_user(client, username="vault_life_b")
            await _make_friends(
                client,
                requester_token=alice_token,
                target_user_id=bob_id,
                target_token=bob_token,
            )
            upload = await _upload_file(
                client,
                token=alice_token,
                name="lifecycle.bin",
                content=ciphertext,
                is_vault=True,
                envelope=envelope,
            )
            file_id = str(upload["file"]["id"])

            async def share() -> str:
                response = await client.post(
                    f"/v1/vault/files/{file_id}/share",
                    headers=_auth(alice_token),
                    json={"recipient_user_id": str(bob_id), "envelope_b64": _b64(envelope)},
                )
                assert response.status_code == 201, response.text
                grant_id = str(response.json()["id"])
                return grant_id

            async def bob_can_download(grant_id: str) -> bool:
                response = await client.get(
                    f"/v1/vault/shares/{grant_id}/content",
                    headers=_auth(bob_token),
                )
                return response.status_code == 200 and response.content == ciphertext

            # 1) 显式撤销幂等，旧 token 不缓存，下载立即 404。
            grant_revoke = await share()
            assert await bob_can_download(grant_revoke)
            revoked = await client.delete(
                f"/v1/vault/shares/{grant_revoke}",
                headers=_auth(alice_token),
            )
            assert revoked.status_code == 200
            first_revoked_at = revoked.json()["revoked_at"]
            again = await client.delete(
                f"/v1/vault/shares/{grant_revoke}",
                headers=_auth(alice_token),
            )
            assert again.status_code == 200
            assert again.json()["revoked_at"] == first_revoked_at
            assert not await bob_can_download(grant_revoke)
            assert (await client.get("/v1/vault/shares", headers=_auth(bob_token))).json()[
                "items"
            ] == []

            # 2) 拉黑立即永久撤销双方授权；解除拉黑也不能复活。
            grant_block = await share()
            blocked = await client.post(f"/v1/blocks/{alice_id}", headers=_auth(bob_token))
            assert blocked.status_code == 200
            assert not await bob_can_download(grant_block)
            assert (await client.get("/v1/vault/shares", headers=_auth(bob_token))).json()[
                "items"
            ] == []
            unblocked = await client.delete(f"/v1/blocks/{alice_id}", headers=_auth(bob_token))
            assert unblocked.status_code == 200
            assert not await bob_can_download(grant_block)
            assert (await client.get("/v1/vault/shares", headers=_auth(bob_token))).json()[
                "items"
            ] == []

            # 3) 到期授权从列表消失且下载拒绝；新授权不受旧到期影响。
            grant_expired = await share()
            await _expire_grant(initialized_db_settings, grant_expired)
            assert not await bob_can_download(grant_expired)
            assert (await client.get("/v1/vault/shares", headers=_auth(bob_token))).json()[
                "items"
            ] == []

            # 4) 软删除撤销全部授权，恢复 active 后授权仍是已撤销终态。
            grant_deleted = await share()
            assert await bob_can_download(grant_deleted)
            deleted = await client.delete(f"/v1/files/{file_id}", headers=_auth(alice_token))
            assert deleted.status_code == 200
            assert deleted.json()["status"] == "trashed"
            assert not await bob_can_download(grant_deleted)
            restored = await client.post(
                f"/v1/files/{file_id}/restore",
                headers=_auth(alice_token),
            )
            assert restored.status_code == 200
            assert restored.json()["status"] == "active"
            assert not await bob_can_download(grant_deleted)
            assert (await client.get("/v1/vault/shares", headers=_auth(bob_token))).json()[
                "items"
            ] == []

    engine = build_async_engine(initialized_db_settings)
    factory = build_session_factory(engine)
    async with factory() as session:
        grants = list(
            (
                await session.execute(
                    select(VaultShareGrant).where(VaultShareGrant.file_id == uuid.UUID(file_id))
                )
            )
            .scalars()
            .all()
        )
        assert len(grants) == 4
        assert all(grant.revoked_at is not None for grant in grants)
    await engine.dispose()


async def test_vault_upload_and_share_payload_validation_fail_closed(
    initialized_db_settings: Settings,
) -> None:
    """验证缺失/多余/非规范信封、非法 TTL/版本与非保险箱来源全部拒绝。"""
    app = create_app(initialized_db_settings, run_bootstrap=False)
    envelope = b"E" * 128
    content = b"some vault ciphertext bytes" * 10

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            token, _, _, _ = await register_and_login_user(client, username="vault_validate")
            common = {
                "name": "x.bin",
                "size_bytes": len(content),
                "sha256": hashlib.sha256(content).hexdigest(),
                "mime_type": "application/octet-stream",
            }
            missing = await client.post(
                "/v1/files/uploads/init",
                headers=_auth(token),
                json={**common, "is_vault": True},
            )
            assert missing.status_code == 400
            extra = await client.post(
                "/v1/files/uploads/init",
                headers=_auth(token),
                json={**common, "is_vault": False, "vault_envelope_b64": _b64(envelope)},
            )
            assert extra.status_code == 400
            zero_envelope = await client.post(
                "/v1/files/uploads/init",
                headers=_auth(token),
                json={**common, "is_vault": True, "vault_envelope_b64": _b64(b"\x00" * 96)},
            )
            assert zero_envelope.status_code == 400
            oversized = await client.post(
                "/v1/files/uploads/init",
                headers=_auth(token),
                json={**common, "is_vault": True, "vault_envelope_b64": "A" * 8192 + "A"},
            )
            assert oversized.status_code == 400

            ordinary = await _upload_file(
                client,
                token=token,
                name="normal.bin",
                content=content,
                is_vault=False,
            )
            ordinary_id = str(ordinary["file"]["id"])
            vault = await _upload_file(
                client,
                token=token,
                name="vault.bin",
                content=content,
                is_vault=True,
                envelope=envelope,
            )
            vault_id = str(vault["file"]["id"])

            share_non_vault = await client.post(
                f"/v1/vault/files/{ordinary_id}/share",
                headers=_auth(token),
                json={"recipient_user_id": str(uuid.uuid4()), "envelope_b64": _b64(envelope)},
            )
            assert share_non_vault.status_code == 404

            recipient = str(uuid.uuid4())
            invalid_ttl = await client.post(
                f"/v1/vault/files/{vault_id}/share",
                headers=_auth(token),
                json={
                    "recipient_user_id": recipient,
                    "envelope_b64": _b64(envelope),
                    "ttl_seconds": 60,
                },
            )
            assert invalid_ttl.status_code == 400
            invalid_version = await client.post(
                f"/v1/vault/files/{vault_id}/share",
                headers=_auth(token),
                json={
                    "recipient_user_id": recipient,
                    "envelope_b64": _b64(envelope),
                    "envelope_version": "plaintext-v0",
                },
            )
            assert invalid_version.status_code == 400
            invalid_envelope = await client.post(
                f"/v1/vault/files/{vault_id}/share",
                headers=_auth(token),
                json={"recipient_user_id": recipient, "envelope_b64": _b64(b"\x00" * 96)},
            )
            assert invalid_envelope.status_code == 400
