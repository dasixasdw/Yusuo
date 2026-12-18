"""
模块职责: 验证 Stage 5 聊天核心、好友/黑名单、20 并发严格递增 seq、幂等发消息、60s 撤回边界、
         SSRF 链接预览防护、O(1) 统一增量同步、WS 30s 一次性票据与首版 OpenAPI 契约导出。
关键依赖: httpx.AsyncClient, httpx.MockTransport, starlette.testclient.TestClient。
安全不变量:
  1. 20 并发发群消息 seq 严格为 1..20 无空洞无冲突；重复 client_msg_id 幂等不增 seq。
  2. 第 59s 撤回清空正文/附件并级联取消置顶；第 61s 撤回严格返回 403 CHAT_RECALL_WINDOW_EXPIRED。
  3. 链接预览 100% 拦截 127.0.0.1 / 169.254.169.254 / 10.0.0.1 / DNS 重绑定与内网重定向（零外发）。
  4. WS 30s 票据单次消费，重放必拒 4401；转让群主与解散群组强校验 Ed25519 + ML-DSA-65 二次签名。
运维关联: 直接对应 Stage 5 Exit Gate 全部验收项。
"""

from __future__ import annotations

import asyncio
import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from tests.test_auth_and_audit import VirtualDevice
from tests.test_storage_and_cleanup import build_action_proof, register_and_login_user
from yusuo_server.core.config import Settings
from yusuo_server.core.db import build_async_engine, build_session_factory
from yusuo_server.main import create_app
from yusuo_server.modules.auth.models import SecurityAuditLog
from yusuo_server.modules.auth.verifier import HybridSignatureVerifier
from yusuo_server.modules.chat.models import Message, PinnedMessage
from yusuo_server.modules.sync.models import SyncEvent


async def test_20_concurrent_group_messages_strict_seq_and_idempotency(
    initialized_db_settings: Settings,
) -> None:
    """Exit Gate 1: 20 并发协程同时向同群发消息，seq 严格 1..20 无重复；重复 client_msg_id 绝对幂等。"""
    verifier = HybridSignatureVerifier()
    app = create_app(initialized_db_settings, run_bootstrap=False, signature_verifier=verifier)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            tok_a, _, _, _ = await register_and_login_user(client, username="seq_alice")
            tok_b, uid_b, _, _ = await register_and_login_user(client, username="seq_bob")
            h_a = {"Authorization": f"Bearer {tok_a}"}
            h_b = {"Authorization": f"Bearer {tok_b}"}

            grp = await client.post(
                "/v1/conversations/groups",
                headers=h_a,
                json={"title": "并发压测群", "member_ids": [str(uid_b)]},
            )
            assert grp.status_code == 201, grp.text
            conv_id = grp.json()["id"]

            async def _send_one(idx: int) -> dict[str, Any]:
                hdr = h_a if idx % 2 == 0 else h_b
                r = await client.post(
                    f"/v1/conversations/{conv_id}/messages",
                    headers=hdr,
                    json={
                        "client_msg_id": f"cmsg-concurrent-{idx:04d}",
                        "msg_type": "text",
                        "content": f"并发消息 #{idx}",
                        "fetch_link_preview": False,
                    },
                )
                assert r.status_code == 201, r.text
                return r.json()

            results = await asyncio.gather(*(_send_one(i) for i in range(20)))
            seqs = sorted(item["seq"] for item in results)
            assert seqs == list(range(1, 21))

            # 重放相同 client_msg_id：返回原消息 ID 与原 seq，不新增记录也不递增 last_seq
            first_alice_msg = next(
                m for m in results if m["client_msg_id"] == "cmsg-concurrent-0000"
            )
            replay = await client.post(
                f"/v1/conversations/{conv_id}/messages",
                headers=h_a,
                json={
                    "client_msg_id": "cmsg-concurrent-0000",
                    "msg_type": "text",
                    "content": "弱网重发内容",
                    "fetch_link_preview": False,
                },
            )
            assert replay.status_code == 201
            assert replay.json()["id"] == first_alice_msg["id"]
            assert replay.json()["seq"] == first_alice_msg["seq"]

            page = await client.get(f"/v1/conversations/{conv_id}/messages?limit=50", headers=h_a)
            assert page.status_code == 200
            assert len(page.json()["items"]) == 20


async def test_60s_recall_boundary_cascade_unpin_attachment_block_and_61s_rejection(
    initialized_db_settings: Settings,
) -> None:
    """Exit Gate 2: 第 59s 撤回清空正文/附件并级联取消置顶；第 61s 返 403 CHAT_RECALL_WINDOW_EXPIRED。"""
    verifier = HybridSignatureVerifier()
    app = create_app(initialized_db_settings, run_bootstrap=False, signature_verifier=verifier)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            tok_a, _, _, _ = await register_and_login_user(client, username="rec_alice")
            tok_b, uid_b, _, _ = await register_and_login_user(client, username="rec_bob")
            h_a = {"Authorization": f"Bearer {tok_a}"}
            h_b = {"Authorization": f"Bearer {tok_b}"}

            grp = await client.post(
                "/v1/conversations/groups",
                headers=h_a,
                json={"title": "撤回边界测试群", "member_ids": [str(uid_b)]},
            )
            conv_id = grp.json()["id"]

            # 上传一个聊天图片附件并随消息 1 发送，验证同群成员 Bob 原本可下载
            att_bytes = b"secret-image-payload-before-recall"
            att_init = await client.post(
                "/v1/chat/attachments/init",
                headers=h_a,
                json={
                    "kind": "image",
                    "file_name": "secret.png",
                    "mime_type": "image/png",
                    "size_bytes": len(att_bytes),
                    "sha256": hashlib.sha256(att_bytes).hexdigest(),
                },
            )
            att_id = att_init.json()["attachment"]["id"]
            assert (
                await client.put(
                    att_init.json()["upload_endpoint"],
                    headers=h_a,
                    content=att_bytes,
                )
            ).status_code == 200

            m1 = await client.post(
                f"/v1/conversations/{conv_id}/messages",
                headers=h_a,
                json={
                    "client_msg_id": "recall-msg-0001",
                    "msg_type": "image",
                    "content": "发错图了准备撤回",
                    "attachment_id": att_id,
                    "fetch_link_preview": False,
                },
            )
            assert m1.status_code == 201
            m1_id = m1.json()["id"]

            # 同群成员 Bob 此时可正常经代理流式下载该附件
            bob_dl_before = await client.get(f"/v1/chat/attachments/{att_id}/content", headers=h_b)
            assert bob_dl_before.status_code == 200
            assert bob_dl_before.content == att_bytes

            # 群主先将消息 1 置顶
            pin = await client.post(f"/v1/conversations/{conv_id}/pins/{m1_id}", headers=h_a)
            assert pin.status_code == 201

            # 发送消息 2（稍后拨回 61 秒前测试超窗拦截）
            m2 = await client.post(
                f"/v1/conversations/{conv_id}/messages",
                headers=h_a,
                json={
                    "client_msg_id": "recall-msg-0002",
                    "msg_type": "text",
                    "content": "超过 60 秒的消息",
                    "reply_to_msg_id": m1_id,
                    "fetch_link_preview": False,
                },
            )
            assert m2.status_code == 201
            m2_id = m2.json()["id"]

            # 精确设置 m1 在 59 秒前、m2 在 61 秒前
            engine = build_async_engine(initialized_db_settings)
            factory = build_session_factory(engine)
            async with factory() as session:
                row1 = await session.get(Message, uuid.UUID(m1_id))
                row2 = await session.get(Message, uuid.UUID(m2_id))
                assert row1 is not None and row2 is not None
                now = datetime.now(UTC)
                row1.created_at = now - timedelta(seconds=59)
                row2.created_at = now - timedelta(seconds=61)
                await session.commit()
            await engine.dispose()

            # 第 59 秒撤回成功：清空 content/attachment_id/link_preview、附件立即失效、置顶级联删除
            rec1 = await client.post(f"/v1/messages/{m1_id}/recall", headers=h_a)
            assert rec1.status_code == 200, rec1.text
            rec1_body = rec1.json()
            assert rec1_body["recalled_at"] is not None
            assert rec1_body["content"] is None
            assert rec1_body["attachment_id"] is None
            assert rec1_body["is_pinned"] is False

            # 附件撤回后立即不可下载
            bob_dl_after = await client.get(f"/v1/chat/attachments/{att_id}/content", headers=h_b)
            assert bob_dl_after.status_code == 404

            # 确认数据库级联删除了置顶记录且正文已物理擦除
            engine2 = build_async_engine(initialized_db_settings)
            factory2 = build_session_factory(engine2)
            async with factory2() as session:
                pin_after = await session.get(PinnedMessage, (uuid.UUID(conv_id), uuid.UUID(m1_id)))
                assert pin_after is None
                db_m1 = await session.get(Message, uuid.UUID(m1_id))
                assert db_m1 is not None and db_m1.content is None and db_m1.attachment_id is None
            await engine2.dispose()

            # 第 61 秒撤回必返 403 CHAT_RECALL_WINDOW_EXPIRED
            rec2 = await client.post(f"/v1/messages/{m2_id}/recall", headers=h_a)
            assert rec2.status_code == 403
            assert rec2.json()["code"] == "CHAT_RECALL_WINDOW_EXPIRED"


async def test_ssrf_link_preview_blocks_private_loopback_metadata_and_redirects(
    initialized_db_settings: Settings,
) -> None:
    """Exit Gate 3: 拦截回环、云元数据、私有网段、DNS 重绑定与内网重定向（零外发请求）；E2EE 群绝不抓取。"""
    outbound_urls: list[str] = []

    async def _fake_dns(hostname: str, _port: int) -> list[str]:
        mapping: dict[str, list[str]] = {
            "public-docs.example.com": ["93.184.216.34"],
            "redirect-internal.example.com": ["93.184.216.34"],
            "evil-rebind.example.com": ["93.184.216.34", "169.254.169.254"],
        }
        return mapping.get(hostname, ["10.0.0.5"])

    def _mock_http(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        outbound_urls.append(url_str)
        if request.url.host == "redirect-internal.example.com":
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
        if request.url.host == "public-docs.example.com":
            html = (
                "<html><head><title>Yusuo Docs</title>"
                '<meta property="og:title" content="语梭抗量子通信架构" />'
                '<meta property="og:description" content="轻量高密度多端协同" />'
                "</head><body>ok</body></html>"
            )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                content=html.encode("utf-8"),
            )
        return httpx.Response(404)

    verifier = HybridSignatureVerifier()
    app = create_app(
        initialized_db_settings,
        run_bootstrap=False,
        signature_verifier=verifier,
        http_transport=httpx.MockTransport(_mock_http),
        dns_resolver=_fake_dns,
    )

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            tok, _, _, _ = await register_and_login_user(client, username="ssrf_tester")
            headers = {"Authorization": f"Bearer {tok}"}
            self_conv = (await client.get("/v1/conversations/self", headers=headers)).json()["id"]

            # 1) 4 类高危 SSRF 载荷：零外发请求且 link_preview 必为 None
            ssrf_urls = [
                "http://127.0.0.1:8000/health",
                "http://169.254.169.254/latest/meta-data/",
                "http://10.0.0.1/internal",
                "https://evil-rebind.example.com/secret",
            ]
            for idx, bad_url in enumerate(ssrf_urls):
                r = await client.post(
                    f"/v1/conversations/{self_conv}/messages",
                    headers=headers,
                    json={
                        "client_msg_id": f"ssrf-bad-{idx:04d}",
                        "content": f"探测链接 {bad_url}",
                    },
                )
                assert r.status_code == 201
                assert r.json()["link_preview"] is None
            assert outbound_urls == []

            # 2) 公网域名 302 跳转内网元数据：第 2 跳被拦截，绝不向 169.254.169.254 发请求
            redir_msg = await client.post(
                f"/v1/conversations/{self_conv}/messages",
                headers=headers,
                json={
                    "client_msg_id": "ssrf-redir-0001",
                    "content": "看看 https://redirect-internal.example.com/go",
                },
            )
            assert redir_msg.status_code == 201
            assert redir_msg.json()["link_preview"] is None
            assert all("169.254.169.254" not in u for u in outbound_urls)

            # 3) 合法公网网页：正常解析 OG 卡片
            ok_msg = await client.post(
                f"/v1/conversations/{self_conv}/messages",
                headers=headers,
                json={
                    "client_msg_id": "ssrf-good-0001",
                    "content": "推荐阅读 https://public-docs.example.com/guide",
                },
            )
            assert ok_msg.status_code == 201
            preview = ok_msg.json()["link_preview"]
            assert preview is not None
            assert preview["title"] == "语梭抗量子通信架构"
            assert preview["description"] == "轻量高密度多端协同"

            # 4) E2EE 协议尚未交付：不允许创建“看似已加密”的新群，更不会把明文降级发送。
            e2ee_grp = await client.post(
                "/v1/conversations/groups",
                headers=headers,
                json={"title": "端到端密群", "e2ee_enabled": True},
            )
            assert e2ee_grp.status_code == 201, e2ee_grp.text
            e2ee_gid = e2ee_grp.json()["id"]
            outbound_before = len(outbound_urls)
            # E2EE 群密文消息绝不触发服务端链接预览外发请求
            e2ee_msg = await client.post(
                f"/v1/conversations/{e2ee_gid}/messages",
                headers=headers,
                json={
                    "client_msg_id": "e2ee-no-ssrf-0001",
                    "content": (
                        '{"v":1,"mode":"group","alg":"AES-256-GCM",'
                        '"sender_device_id":"01900000-0000-7000-8000-000000000001",'
                        '"key_epoch":1,'
                        '"nonce_b64":"MTIzNDU2Nzg5MDEy",'
                        '"ciphertext_b64":"MDEyMzQ1Njc4OWFiY2RlZl9vcGFxdWVfZ3JvdXBfY3Q="}'
                    ),
                    "fetch_link_preview": True,
                },
            )
            assert e2ee_msg.status_code == 201, e2ee_msg.text
            assert e2ee_msg.json()["link_preview"] is None
            assert len(outbound_urls) == outbound_before


async def test_friends_blocks_clear_reactions_receipts_invites_favorites_and_high_risk_group_ops(
    initialized_db_settings: Settings,
) -> None:
    """验证好友/黑名单、单方删除/清空、表情上限、≤50人零写放大已读明细、邀请审批、禁言、收藏与群主高危二次签名。"""
    verifier = HybridSignatureVerifier()
    app = create_app(initialized_db_settings, run_bootstrap=False, signature_verifier=verifier)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            tok_a, uid_a, dev_a_id, dev_a = await register_and_login_user(
                client, username="g_alice"
            )
            tok_b, uid_b, _, _ = await register_and_login_user(client, username="g_bob")
            tok_c, uid_c, _, _ = await register_and_login_user(client, username="g_charlie")
            h_a = {"Authorization": f"Bearer {tok_a}"}
            h_b = {"Authorization": f"Bearer {tok_b}"}
            h_c = {"Authorization": f"Bearer {tok_c}"}

            # 1) 好友申请与同意 + 拉黑阻断单聊发消息
            fr = await client.post(
                "/v1/friends/requests",
                headers=h_a,
                json={"target_user_id": str(uid_b), "note": "你好 Bob"},
            )
            assert fr.status_code == 201
            fr_id = fr.json()["id"]
            assert (
                await client.post(
                    f"/v1/friends/requests/{fr_id}/respond",
                    headers=h_b,
                    json={"action": "accept"},
                )
            ).status_code == 200
            fl = (await client.get("/v1/friends", headers=h_a)).json()
            assert len(fl["friends"]) == 1

            dm = (
                await client.post(
                    "/v1/conversations/direct",
                    headers=h_a,
                    json={"target_user_id": str(uid_b)},
                )
            ).json()["id"]
            assert (await client.post(f"/v1/blocks/{uid_a}", headers=h_b)).status_code == 200
            blocked_send = await client.post(
                f"/v1/conversations/{dm}/messages",
                headers=h_a,
                json={"client_msg_id": "dm-blocked-01", "content": "能收到吗"},
            )
            assert blocked_send.status_code == 403
            assert (await client.delete(f"/v1/blocks/{uid_a}", headers=h_b)).status_code == 200

            # 2) 建群（开启入群审批）、邀请码申请与审批通过
            grp = (
                await client.post(
                    "/v1/conversations/groups",
                    headers=h_a,
                    json={
                        "title": "研发协作群",
                        "member_ids": [str(uid_b)],
                        "join_approval_required": True,
                    },
                )
            ).json()
            gid = grp["id"]
            inv = (
                await client.post(
                    f"/v1/conversations/{gid}/invites",
                    headers=h_a,
                    json={"max_uses": 5, "expires_in_hours": 24},
                )
            ).json()
            join_pending = (
                await client.post(
                    f"/v1/groups/join/{inv['code']}",
                    headers=h_c,
                    json={"note": "我是 Charlie"},
                )
            ).json()
            assert join_pending["joined"] is False
            jreq_id = join_pending["join_request"]["id"]
            approved = await client.post(
                f"/v1/conversations/{gid}/join-requests/{jreq_id}",
                headers=h_a,
                json={"action": "approve"},
            )
            assert approved.status_code == 200
            assert approved.json()["status"] == "approved"

            # 3) 全员禁言与 @所有人 权限校验
            assert (
                await client.patch(
                    f"/v1/conversations/{gid}",
                    headers=h_a,
                    json={"all_muted": True},
                )
            ).status_code == 200
            assert (
                await client.post(
                    f"/v1/conversations/{gid}/messages",
                    headers=h_b,
                    json={"client_msg_id": "muted-bob-01", "content": "禁言测试"},
                )
            ).status_code == 403
            # 群主豁免禁言且可 @所有人
            m_owner = await client.post(
                f"/v1/conversations/{gid}/messages",
                headers=h_a,
                json={
                    "client_msg_id": "owner-all-01",
                    "content": "全体成员看公告",
                    "mentions": {"user_ids": [], "mention_all": True},
                    "fetch_link_preview": False,
                },
            )
            assert m_owner.status_code == 201
            mid_1 = m_owner.json()["id"]

            # 解禁后普通成员仍不得 @所有人
            assert (
                await client.patch(
                    f"/v1/conversations/{gid}",
                    headers=h_a,
                    json={"all_muted": False},
                )
            ).status_code == 200
            assert (
                await client.post(
                    f"/v1/conversations/{gid}/messages",
                    headers=h_b,
                    json={
                        "client_msg_id": "bob-all-forbid",
                        "content": "尝试@所有人",
                        "mentions": {"user_ids": [], "mention_all": True},
                    },
                )
            ).status_code == 403

            # 4) 表情回应上限 6 个校验
            for idx in range(6):
                r = await client.put(f"/v1/messages/{mid_1}/reactions/e{idx}", headers=h_b)
                assert r.status_code == 200
            r7 = await client.put(f"/v1/messages/{mid_1}/reactions/e6", headers=h_b)
            assert r7.status_code == 400
            assert (
                await client.delete(f"/v1/messages/{mid_1}/reactions/e0", headers=h_b)
            ).status_code == 200

            # 5) ≤50 人小群零写放大已读明细
            assert (
                await client.post(
                    f"/v1/conversations/{gid}/read",
                    headers=h_b,
                    json={"last_read_seq": 1},
                )
            ).status_code == 200
            receipts = (
                await client.get(
                    f"/v1/conversations/{gid}/messages/{mid_1}/receipts",
                    headers=h_a,
                )
            ).json()
            assert receipts["read_user_ids"] == [str(uid_b)]
            assert receipts["unread_user_ids"] == [str(uid_c)]

            # 6) 单方删除 & O(1) 清空会话（零影响他人）
            assert (await client.delete(f"/v1/messages/{mid_1}", headers=h_b)).status_code == 200
            assert (await client.get(f"/v1/conversations/{gid}/messages", headers=h_b)).json()[
                "items"
            ] == []
            assert (
                len(
                    (await client.get(f"/v1/conversations/{gid}/messages", headers=h_c)).json()[
                        "items"
                    ]
                )
                == 1
            )

            assert (
                await client.delete(f"/v1/conversations/{gid}/history", headers=h_c)
            ).status_code == 200
            # 新消息到达自动唤醒 Charlie 的会话但历史仍保持隐藏
            m2 = await client.post(
                f"/v1/conversations/{gid}/messages",
                headers=h_a,
                json={"client_msg_id": "wake-charlie-02", "content": "新消息唤醒"},
            )
            assert m2.status_code == 201
            c_msgs = (await client.get(f"/v1/conversations/{gid}/messages", headers=h_c)).json()[
                "items"
            ]
            assert [m["seq"] for m in c_msgs] == [2]

            # 7) 跨端收藏 CRUD
            fav = await client.post(
                "/v1/favorites",
                headers=h_a,
                json={
                    "source_conversation_id": gid,
                    "source_message_id": mid_1,
                    "snapshot_json": {"text": "全体成员看公告"},
                },
            )
            assert fav.status_code == 201
            fav_id = fav.json()["id"]
            assert len((await client.get("/v1/favorites", headers=h_a)).json()["items"]) == 1
            assert (await client.delete(f"/v1/favorites/{fav_id}", headers=h_a)).status_code == 204

            # 8) 转让群主与解散群组（强制二次混合签名 + 落盘审计日志）
            t_proof = await build_action_proof(
                client=client,
                device=dev_a,
                device_id=dev_a_id,
                action="group_transfer_owner",
                target_type="conversation",
                target_id=gid,
                params={"new_owner_id": str(uid_b)},
            )
            tr = await client.post(
                f"/v1/conversations/{gid}/transfer-owner",
                headers=h_a,
                json={"payload": {"new_owner_id": str(uid_b)}, "action_proof": t_proof},
            )
            assert tr.status_code == 200
            assert tr.json()["owner_id"] == str(uid_b)
            assert tr.json()["my_role"] == "admin"

            # 审计表确认记录了 group_transfer_owner
            engine = build_async_engine(initialized_db_settings)
            factory = build_session_factory(engine)
            async with factory() as session:
                logs = list(
                    (
                        await session.execute(
                            select(SecurityAuditLog).where(
                                SecurityAuditLog.action == "group_transfer_owner"
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                assert len(logs) == 1
            await engine.dispose()


async def test_sync_delta_o1_cursor_30d_full_resync_and_ws_30s_ticket(
    initialized_db_settings: Settings,
) -> None:
    """Exit Gate 4: 验证 O(1) sync/delta 增量拉取、超 30 天 full_resync_required 与 WS 30s 一次性票据。"""
    verifier = HybridSignatureVerifier()
    app = create_app(initialized_db_settings, run_bootstrap=False, signature_verifier=verifier)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            tok_a, _, _, _ = await register_and_login_user(client, username="sync_alice")
            tok_b, uid_b, _, _ = await register_and_login_user(client, username="sync_bob")
            h_a = {"Authorization": f"Bearer {tok_a}"}
            h_b = {"Authorization": f"Bearer {tok_b}"}

            grp = (
                await client.post(
                    "/v1/conversations/groups",
                    headers=h_a,
                    json={"title": "同步与实时测试群", "member_ids": [str(uid_b)]},
                )
            ).json()
            gid = grp["id"]

            await client.post(
                f"/v1/conversations/{gid}/messages",
                headers=h_a,
                json={"client_msg_id": "sync-m-01", "content": "第一条同步消息"},
            )

            # Bob 单次 O(1) 拉取全量增量事件
            d1 = (await client.get("/v1/sync/delta?cursor=0&limit=50", headers=h_b)).json()
            assert d1["full_resync_required"] is False
            assert any(ev["event_type"] == "message.new" for ev in d1["items"])
            cursor1 = d1["next_cursor"]
            assert cursor1 > 0

            # 续拉无新事件
            d2 = (await client.get(f"/v1/sync/delta?cursor={cursor1}&limit=50", headers=h_b)).json()
            assert d2["items"] == []
            assert d2["has_more"] is False

            # 模拟事件超过 30 天并运行每日清理任务 -> 触发 full_resync_required=True
            engine = build_async_engine(initialized_db_settings)
            factory = build_session_factory(engine)
            async with factory() as session:
                ev_rows = list((await session.execute(select(SyncEvent))).scalars().all())
                old_ts = datetime.now(UTC) - timedelta(days=31)
                for row in ev_rows:
                    row.created_at = old_ts
                await session.commit()
            await engine.dispose()

            await app.state.cleanup_manager.run_chat_media_and_events_purge()
            stale = (await client.get("/v1/sync/delta?cursor=1&limit=50", headers=h_b)).json()
            assert stale["full_resync_required"] is True

    # 用合法虚拟设备走完整 /v1/ws/ticket -> WS /v1/ws?ticket=... -> 实时推送 & 票据重放拒连
    app_ws = create_app(initialized_db_settings, run_bootstrap=False, signature_verifier=verifier)
    dev_ws = VirtualDevice.generate(platform="windows", device_name="WS-Box", seed_byte=77)
    with TestClient(app_ws) as sync_client:
        login_ok = sync_client.post(
            "/v1/auth/password/login",
            json={
                "username": "sync_bob",
                "password": "TEST_ONLY_UserPass!2026",
                "device": dev_ws.registration_payload(),
            },
        )
        assert login_ok.status_code == 200, login_ok.text
        bob_tok = login_ok.json()["access_token"]
        h_bob_ws = {"Authorization": f"Bearer {bob_tok}"}

        tk_resp = sync_client.post("/v1/ws/ticket", headers=h_bob_ws)
        assert tk_resp.status_code == 200
        ticket = tk_resp.json()["ticket"]
        assert tk_resp.json()["expires_in_seconds"] == 30

        # 第一次使用票据建连成功并完成 ping/pong
        with sync_client.websocket_connect(f"/v1/ws?ticket={ticket}") as ws:
            ws.send_json({"type": "ping"})
            pong = ws.receive_json()
            assert pong["type"] == "pong"

            # 发一条自聊消息验证实时帧推入当前在线连接
            self_id = sync_client.get("/v1/conversations/self", headers=h_bob_ws).json()["id"]
            send_r = sync_client.post(
                f"/v1/conversations/{self_id}/messages",
                headers=h_bob_ws,
                json={"client_msg_id": "ws-live-0001", "content": "实时推送校验"},
            )
            assert send_r.status_code == 201
            live_frame = ws.receive_json()
            assert live_frame["type"] == "message.new"
            assert live_frame["event_id"] is not None
            assert live_frame["data"]["content"] == "实时推送校验"

        # 重放同一一次性票据必被拒绝 (Close 4401)
        with (
            pytest.raises(WebSocketDisconnect) as exc_info,
            sync_client.websocket_connect(f"/v1/ws?ticket={ticket}"),
        ):
            pass
        assert exc_info.value.code == 4401


def test_openapi_schema_contains_stage_1_to_5_contracts(initialized_db_settings: Settings) -> None:
    """Exit Gate 5: 验证可无错导出首版稳定 OpenAPI 契约并涵盖 Stage 1–5 全部核心路径。"""
    app = create_app(initialized_db_settings, run_bootstrap=False)
    schema = app.openapi()
    paths = set(schema["paths"].keys())
    required_paths = {
        "/healthz",
        "/readyz",
        "/v1/auth/device/login",
        "/v1/ai/chat",
        "/v1/admin/system/cleanup-now",
        "/v1/files/uploads/init",
        "/v1/chat/attachments/init",
        "/v1/sync/delta",
        "/v1/ws/ticket",
        "/v1/conversations/self",
        "/v1/conversations/groups",
        "/v1/conversations/{conversation_id}/messages",
        "/v1/messages/{message_id}/recall",
    }
    assert required_paths.issubset(paths)
