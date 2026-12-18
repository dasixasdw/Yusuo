"""
模块职责: 验证 V1.1.0 单聊与私密小群 E2EE 服务端协议、密文强校验、沙箱强互斥、SenderKey 分发与成员变更轮换。
关键依赖: httpx.AsyncClient, SQLAlchemy 2.0, 隔离 SQLite。
安全不变量:
  1. E2EE 会话严禁写入明文或触发 /terminal 沙箱命令与链接预览。
  2. E2EE 群与 5 GB 远程沙箱双向强互斥（SANDBOX_E2EE_CONFLICT）。
  3. 群成员被移出或退群时递增 e2ee_key_epoch 并吊销离群成员关联的 SenderKey 信封。
"""

from __future__ import annotations

import base64
import json
import uuid

from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from tests.test_storage_and_cleanup import register_and_login_user
from yusuo_server.core.config import Settings
from yusuo_server.core.db import build_async_engine, build_session_factory
from yusuo_server.main import create_app
from yusuo_server.modules.chat.models import E2eeSenderKey, Message
from yusuo_server.modules.sandbox.models import GroupSandbox, SandboxStatus


def _sample_group_envelope(sender_device_id: uuid.UUID, key_epoch: int) -> str:
    return json.dumps(
        {
            "v": 1,
            "mode": "group",
            "alg": "AES-256-GCM",
            "sender_device_id": str(sender_device_id),
            "key_epoch": key_epoch,
            "nonce_b64": base64.b64encode(b"123456789012").decode("ascii"),
            "ciphertext_b64": base64.b64encode(b"0123456789abcdef_opaque_group_ct").decode("ascii"),
        },
        separators=(",", ":"),
    )


def _sample_dm_envelope(sender_device_id: uuid.UUID, recipient_device_id: uuid.UUID) -> str:
    return json.dumps(
        {
            "v": 1,
            "mode": "dm",
            "alg": "AES-256-GCM",
            "sender_device_id": str(sender_device_id),
            "nonce_b64": base64.b64encode(b"abcdefghijkl").decode("ascii"),
            "ciphertext_b64": base64.b64encode(b"0123456789abcdef_opaque_dm_ct").decode("ascii"),
            "envelopes": {
                str(recipient_device_id): base64.b64encode(b"K" * 64).decode("ascii"),
                str(sender_device_id): base64.b64encode(b"S" * 64).decode("ascii"),
            },
        },
        separators=(",", ":"),
    )


async def test_e2ee_dm_group_sender_keys_rotation_and_sandbox_mutual_exclusion(
    initialized_db_settings: Settings,
) -> None:
    """验证 E2EE 单聊/群聊密文强校验、SenderKey 分发、踢人纪元轮换及沙箱双向互斥。"""
    app = create_app(initialized_db_settings, run_bootstrap=False)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            alice_token, _, alice_dev, _ = await register_and_login_user(
                client, username="e2ee_alice"
            )
            bob_token, bob_id, bob_dev, _ = await register_and_login_user(
                client, username="e2ee_bob"
            )
            alice_headers = {"Authorization": f"Bearer {alice_token}"}
            bob_headers = {"Authorization": f"Bearer {bob_token}"}

            # 1) 创建 E2EE 群组
            created = await client.post(
                "/v1/conversations/groups",
                headers=alice_headers,
                json={
                    "title": "私密抗量子小群",
                    "member_ids": [str(bob_id)],
                    "e2ee_enabled": True,
                },
            )
            assert created.status_code == 201, created.text
            group_data = created.json()
            group_id = uuid.UUID(group_data["id"])
            assert group_data["e2ee_enabled"] is True
            assert group_data["e2ee_key_epoch"] == 1

            # 2) E2EE 群严禁明文与 /terminal 命令
            for bad_content, client_msg_id in [
                ("明文绝不能写入 E2EE 会话", "e2ee-plain-reject-01"),
                ("/terminal echo must-not-run", "e2ee-term-reject-02"),
            ]:
                denied = await client.post(
                    f"/v1/conversations/{group_id}/messages",
                    headers=alice_headers,
                    json={"client_msg_id": client_msg_id, "content": bad_content},
                )
                assert denied.status_code == 422, denied.text
                assert denied.json()["code"] == "CHAT_E2EE_CIPHERTEXT_REQUIRED"

            # 3) E2EE 群严禁启用/访问远程沙箱
            for method, path, body in [
                ("POST", f"/v1/groups/{group_id}/sandbox/enable", None),
                ("GET", f"/v1/groups/{group_id}/sandbox/files", None),
            ]:
                resp = await client.request(method, path, headers=alice_headers, json=body)
                assert resp.status_code == 409, resp.text
                assert resp.json()["code"] == "SANDBOX_E2EE_CONFLICT"
            exec_resp = await client.post(
                f"/v1/groups/{group_id}/sandbox/exec",
                headers=alice_headers,
                json={"command": "echo no"},
            )
            assert exec_resp.status_code in {404, 409}, exec_resp.text

            # 4) 分发并拉取群组 SenderKey 信封
            fake_env_b64 = base64.b64encode(b"E" * 64).decode("ascii")
            upload = await client.post(
                f"/v1/conversations/{group_id}/e2ee/sender-keys",
                headers=alice_headers,
                json={
                    "sender_device_id": str(alice_dev),
                    "key_epoch": 1,
                    "envelopes": [
                        {
                            "recipient_user_id": str(bob_id),
                            "recipient_device_id": str(bob_dev),
                            "envelope_b64": fake_env_b64,
                        }
                    ],
                },
            )
            assert upload.status_code == 201, upload.text
            assert len(upload.json()["items"]) == 1

            fetched = await client.get(
                f"/v1/conversations/{group_id}/e2ee/sender-keys",
                headers=bob_headers,
                params={"recipient_device_id": str(bob_dev)},
            )
            assert fetched.status_code == 200, fetched.text
            assert fetched.json()["e2ee_key_epoch"] == 1
            assert len(fetched.json()["items"]) == 1
            assert fetched.json()["items"][0]["envelope_b64"] == fake_env_b64

            # 5) 发送合法 E2EE 群密文消息（不触发链接预览）
            group_ct = _sample_group_envelope(alice_dev, key_epoch=1)
            sent_group = await client.post(
                f"/v1/conversations/{group_id}/messages",
                headers=alice_headers,
                json={
                    "client_msg_id": "e2ee-group-valid-01",
                    "content": group_ct,
                    "fetch_link_preview": True,
                },
            )
            assert sent_group.status_code == 201, sent_group.text
            assert sent_group.json()["link_preview"] is None
            assert sent_group.json()["content"] == group_ct

            # 6) 移出成员后自动递增 e2ee_key_epoch 并吊销离群成员 SenderKey
            kicked = await client.delete(
                f"/v1/conversations/{group_id}/members/{bob_id}",
                headers=alice_headers,
            )
            assert kicked.status_code == 204, kicked.text

            # 7) 单聊 E2EE：创建、拒绝明文、允许合法 DM 密文信封
            dm_resp = await client.post(
                "/v1/conversations/direct",
                headers=alice_headers,
                json={"target_user_id": str(bob_id), "e2ee_enabled": True},
            )
            assert dm_resp.status_code in {200, 201}, dm_resp.text
            dm_id = uuid.UUID(dm_resp.json()["id"])
            assert dm_resp.json()["e2ee_enabled"] is True

            dm_plain = await client.post(
                f"/v1/conversations/{dm_id}/messages",
                headers=alice_headers,
                json={"client_msg_id": "e2ee-dm-plain-01", "content": "明文单聊必须拒绝"},
            )
            assert dm_plain.status_code == 422
            assert dm_plain.json()["code"] == "CHAT_E2EE_CIPHERTEXT_REQUIRED"

            dm_ct = _sample_dm_envelope(alice_dev, bob_dev)
            dm_ok = await client.post(
                f"/v1/conversations/{dm_id}/messages",
                headers=alice_headers,
                json={"client_msg_id": "e2ee-dm-valid-01", "content": dm_ct},
            )
            assert dm_ok.status_code == 201, dm_ok.text
            assert dm_ok.json()["content"] == dm_ct

            # 8) 反向互斥：已挂载沙箱的普通群不可开启 E2EE
            sandbox_group = await client.post(
                "/v1/conversations/groups",
                headers=alice_headers,
                json={"title": "沙箱开发群", "e2ee_enabled": False},
            )
            assert sandbox_group.status_code == 201
            sandbox_group_id = uuid.UUID(sandbox_group.json()["id"])

        engine = build_async_engine(initialized_db_settings)
        factory = build_session_factory(engine)
        async with factory() as session:
            session.add(
                GroupSandbox(
                    group_id=sandbox_group_id,
                    status=SandboxStatus.RUNNING.value,
                    image_tag="sandbox:test",
                    container_id="sandbox-container-1",
                )
            )
            await session.commit()
            active_keys = int(
                (
                    await session.execute(
                        select(func.count(E2eeSenderKey.id)).where(
                            E2eeSenderKey.conversation_id == group_id,
                            E2eeSenderKey.revoked_at.is_(None),
                        )
                    )
                ).scalar_one()
            )
            assert active_keys == 0
            msg_count = int(
                (
                    await session.execute(
                        select(func.count(Message.id)).where(Message.conversation_id == group_id)
                    )
                ).scalar_one()
            )
            assert msg_count == 1
        await engine.dispose()

        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            conflict = await client.post(
                f"/v1/conversations/{sandbox_group_id}/e2ee/enable",
                headers=alice_headers,
            )
            assert conflict.status_code == 409, conflict.text
            assert conflict.json()["code"] == "SANDBOX_E2EE_CONFLICT"
