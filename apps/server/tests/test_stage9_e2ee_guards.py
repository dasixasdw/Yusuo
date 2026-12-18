"""
模块职责: 验证 Stage 9 E2EE 尚未交付时的失败关闭边界，以及 E2EE 与群沙箱的强制互斥。
关键依赖: httpx.AsyncClient, SQLAlchemy 2.0, 隔离 SQLite。
安全不变量: 不得把普通明文消息标记为 E2EE 或写入 E2EE 会话；E2EE 历史行也不得启用/访问沙箱。
运维关联: 在真正 Sender Keys/AES-GCM 客户端协议落地前，防止“隐私提示但服务端明文”的虚假安全承诺。
"""

from __future__ import annotations

import uuid

from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from tests.test_storage_and_cleanup import register_and_login_user
from yusuo_server.core.config import Settings
from yusuo_server.core.db import build_async_engine, build_session_factory
from yusuo_server.main import create_app
from yusuo_server.modules.chat.models import Conversation, Message
from yusuo_server.modules.sandbox.models import GroupSandbox, SandboxStatus


async def test_e2ee_protocol_is_fail_closed_for_new_groups_and_legacy_rows(
    initialized_db_settings: Settings,
) -> None:
    """创建被拒绝；直接存在的历史 e2ee 行拒绝新消息且不调用沙箱/写入明文。"""
    app = create_app(initialized_db_settings, run_bootstrap=False)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            token, _, _, _ = await register_and_login_user(client, username="e2ee_guard_owner")
            headers = {"Authorization": f"Bearer {token}"}

            rejected = await client.post(
                "/v1/conversations/groups",
                headers=headers,
                json={"title": "不允许的 E2EE 群", "e2ee_enabled": True},
            )
            assert rejected.status_code == 503
            assert rejected.json()["code"] == "CHAT_E2EE_PROTOCOL_UNAVAILABLE"

            ordinary = await client.post(
                "/v1/conversations/groups",
                headers=headers,
                json={"title": "普通群", "e2ee_enabled": False},
            )
            assert ordinary.status_code == 201, ordinary.text
            group_id = uuid.UUID(ordinary.json()["id"])
            assert ordinary.json()["e2ee_enabled"] is False

        # 模拟升级前遗留的 e2ee_enabled=true 行：服务端不能假定它已有密文协议。
        engine = build_async_engine(initialized_db_settings)
        factory = build_session_factory(engine)
        async with factory() as session:
            conv = await session.get(Conversation, group_id)
            assert conv is not None
            conv.e2ee_enabled = True
            session.add(
                GroupSandbox(
                    group_id=group_id,
                    status=SandboxStatus.RUNNING.value,
                    image_tag="legacy-sandbox:test",
                    container_id="legacy-container-must-not-be-used",
                )
            )
            await session.commit()
        await engine.dispose()

        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            for payload, client_msg_id in [
                (
                    {
                        "client_msg_id": "legacy-e2ee-text-0001",
                        "content": "这条明文绝不能写入标为 E2EE 的会话",
                    },
                    "legacy-e2ee-text-0001",
                ),
                (
                    {
                        "client_msg_id": "legacy-e2ee-term-0002",
                        "content": "/terminal echo should-not-run",
                    },
                    "legacy-e2ee-term-0002",
                ),
            ]:
                denied = await client.post(
                    f"/v1/conversations/{group_id}/messages",
                    headers=headers,
                    json=payload,
                )
                assert denied.status_code == 503
                assert denied.json()["code"] == "CHAT_E2EE_PROTOCOL_UNAVAILABLE"
                assert client_msg_id not in denied.text

            # 已有 sleeping/running 沙箱记录时，所有明文工作区路径仍必须被阻断。
            enable = await client.post(
                f"/v1/groups/{group_id}/sandbox/enable",
                headers=headers,
            )
            assert enable.status_code == 409
            assert enable.json()["code"] == "SANDBOX_E2EE_CONFLICT"
            files = await client.get(
                f"/v1/groups/{group_id}/sandbox/files",
                headers=headers,
            )
            assert files.status_code == 409
            assert files.json()["code"] == "SANDBOX_E2EE_CONFLICT"
            execute = await client.post(
                f"/v1/groups/{group_id}/sandbox/exec",
                headers=headers,
                json={"command": "echo must-not-run"},
            )
            assert execute.status_code == 409
            assert execute.json()["code"] == "SANDBOX_E2EE_CONFLICT"
            assert "must-not-run" not in execute.text

            # 历史标 flag 的会话保持可读，但拒绝写入后消息数严格为 0。
            listed = await client.get(
                f"/v1/conversations/{group_id}/messages",
                headers=headers,
            )
            assert listed.status_code == 200
            assert listed.json()["items"] == []

        engine = build_async_engine(initialized_db_settings)
        factory = build_session_factory(engine)
        async with factory() as session:
            message_count = int(
                (
                    await session.execute(
                        select(func.count(Message.id)).where(Message.conversation_id == group_id)
                    )
                ).scalar_one()
            )
            assert message_count == 0
            sandbox = await session.get(GroupSandbox, group_id)
            assert sandbox is not None
            assert sandbox.status == SandboxStatus.RUNNING.value
            assert sandbox.container_id == "legacy-container-must-not-be-used"
        await engine.dispose()
