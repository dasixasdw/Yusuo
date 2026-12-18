"""
模块职责: Stage 8 剩余能力的端到端回归：/terminal 流式卡片与 WS、COS 快照冷启/休眠、分片上传/短效下载/附件转存。
关键依赖: httpx.AsyncClient, LocalDiskStorageGateway, FakeSandboxRunner。
安全不变量: 不允许越权/穿越；分片超限即时回滚预占；短效下载签名不可篡改；快照失败不删除本地容器。
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import inspect
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from tests.test_auth_and_audit import DeterministicTestMlDsaVerifier
from tests.test_storage_and_cleanup import register_and_login_user
from yusuo_server.core.config import Settings
from yusuo_server.core.db import build_async_engine, build_session_factory
from yusuo_server.main import create_app
from yusuo_server.modules.auth.verifier import HybridSignatureVerifier
from yusuo_server.modules.realtime.ws_manager import RealtimeHub
from yusuo_server.modules.sandbox.models import (
    GroupSandbox,
    SandboxExecLog,
    SandboxStatus,
    SandboxUpload,
)
from yusuo_server.modules.sandbox.runner import (
    SANDBOX_WORKSPACE_ROOT,
    SandboxExecResult,
    SandboxFileEntry,
    SandboxRunnerError,
)
from yusuo_server.modules.sandbox.service import (
    SandboxService,
    sandbox_snapshot_key,
    split_terminal_command,
)
from yusuo_server.modules.storage.cos_client import LocalDiskStorageGateway


class FakeSandboxRunner:
    """内存工作区 Runner：验证快照、流式输出与原子写入顺序，不依赖 Docker。"""

    name = "fake"

    def __init__(self) -> None:
        self.available = True
        self.counter = 0
        self.containers: dict[str, str] = {}
        self.files: dict[str, dict[str, bytes]] = {}
        self.restore_calls: list[dict[str, Any]] = []
        self.snapshot_calls: list[str] = []
        self.stop_calls: list[str] = []
        self.put_calls: list[tuple[str, str]] = []
        self.network_history: list[str] = []
        self.egress_calls: list[tuple[str, bool]] = []
        self.fail_snapshot = False

    async def is_available(self) -> bool:
        return self.available

    async def run(
        self,
        *,
        group_id: str,
        image_tag: str = "yusuo-sandbox:base",
        network: str = "yusuo-sandbox-net",
    ) -> str:
        _ = image_tag
        self.counter += 1
        cid = f"fake-{group_id[:8]}-{self.counter}"
        self.containers[cid] = group_id
        self.network_history.append(network)
        self.files.setdefault(group_id, {})
        return cid

    async def stop(self, container_id: str) -> None:
        self.stop_calls.append(container_id)
        self.containers.pop(container_id, None)

    async def set_egress_blocked(self, container_id: str, *, blocked: bool) -> None:
        if container_id not in self.containers:
            raise SandboxRunnerError("容器不存在")
        self.egress_calls.append((container_id, blocked))

    async def exec_stream(
        self,
        container_id: str,
        command: str,
        timeout_seconds: int = 60,
        on_chunk: Any = None,
    ) -> SandboxExecResult:
        _ = (container_id, timeout_seconds)
        if command.startswith("fail"):
            result = SandboxExecResult(
                exit_code=2,
                stdout="",
                stderr="boom\n",
                duration_ms=5,
                truncated=False,
            )
        elif command.startswith("echo "):
            out = command[5:] + "\n"
            result = SandboxExecResult(
                exit_code=0, stdout=out, stderr="", duration_ms=7, truncated=False
            )
        else:
            result = SandboxExecResult(
                exit_code=0, stdout="ok\n", stderr="", duration_ms=4, truncated=False
            )
        if on_chunk is not None:
            text = result.stdout or result.stderr
            stream = "stdout" if result.stdout else "stderr"
            for idx in range(0, len(text), 2):
                maybe = on_chunk(stream, text[idx : idx + 2])
                if inspect.isawaitable(maybe):
                    await maybe
        return result

    async def exec(
        self,
        container_id: str,
        command: str,
        timeout_seconds: int = 60,
    ) -> SandboxExecResult:
        return await self.exec_stream(container_id, command, timeout_seconds, None)

    async def list_files(self, container_id: str, directory: str) -> list[SandboxFileEntry]:
        group_id = self.containers[container_id]
        prefix = directory.rstrip("/") + "/"
        entries: dict[str, SandboxFileEntry] = {}
        for path, content in self.files.get(group_id, {}).items():
            if not path.startswith(prefix):
                continue
            rest = path[len(prefix) :]
            if not rest:
                continue
            name = rest.split("/", 1)[0]
            child = prefix + name
            is_dir = "/" in rest
            entries[child] = SandboxFileEntry(
                name=name,
                path=child,
                is_dir=is_dir,
                size_bytes=0 if is_dir else len(content),
            )
        return sorted(entries.values(), key=lambda item: (not item.is_dir, item.name))

    async def put_file(self, container_id: str, target_path: str, data: bytes) -> None:
        group_id = self.containers[container_id]
        self.put_calls.append((container_id, target_path))
        self.files.setdefault(group_id, {})[target_path] = data

    async def put_file_from_path(
        self, container_id: str, target_path: str, source_path: Path
    ) -> None:
        data = await asyncio.to_thread(source_path.read_bytes)
        await self.put_file(container_id, target_path, data)

    async def read_file(self, container_id: str, target_path: str) -> bytes:
        group_id = self.containers[container_id]
        try:
            return self.files[group_id][target_path]
        except KeyError as exc:
            raise SandboxRunnerError("文件不存在") from exc

    async def delete_file(self, container_id: str, target_path: str) -> None:
        group_id = self.containers[container_id]
        bucket = self.files.get(group_id, {})
        for path in [p for p in bucket if p == target_path or p.startswith(target_path + "/")]:
            bucket.pop(path, None)

    async def workspace_usage_bytes(self, container_id: str) -> int:
        group_id = self.containers[container_id]
        return sum(len(v) for v in self.files.get(group_id, {}).values())

    async def export_snapshot(self, container_id: str, destination_path: Path) -> int:
        if self.fail_snapshot:
            raise SandboxRunnerError("模拟快照失败")
        group_id = self.containers[container_id]
        self.snapshot_calls.append(container_id)
        payload = json.dumps(
            {
                path: base64.b64encode(data).decode("ascii")
                for path, data in self.files.get(group_id, {}).items()
            }
        ).encode()
        await asyncio.to_thread(destination_path.write_bytes, b"YSSNAP" + payload)
        return len(payload) + 6

    async def restore_snapshot(self, *, group_id: str, image_tag: str, source_path: Path) -> None:
        self.restore_calls.append(
            {
                "group_id": group_id,
                "image_tag": image_tag,
                "size": (await asyncio.to_thread(source_path.stat)).st_size,
            }
        )
        raw = await asyncio.to_thread(source_path.read_bytes)
        assert raw.startswith(b"YSSNAP")
        decoded = json.loads(raw[6:].decode())
        self.files[group_id] = {path: base64.b64decode(data) for path, data in decoded.items()}


class CapturingRealtimeHub(RealtimeHub):
    """在真实内存广播器基础上记录终端事件，供断言实时扇出。"""

    def __init__(self) -> None:
        super().__init__()
        self.chunks: list[dict[str, Any]] = []
        self.done_events: list[dict[str, Any]] = []
        self.state_events: list[dict[str, Any]] = []

    async def broadcast_sandbox_exec_chunk(self, **kwargs: Any) -> None:
        self.chunks.append(kwargs)
        await super().broadcast_sandbox_exec_chunk(**kwargs)

    async def broadcast_sandbox_exec_done(self, **kwargs: Any) -> None:
        self.done_events.append(kwargs)
        await super().broadcast_sandbox_exec_done(**kwargs)

    async def broadcast_sandbox_state_changed(self, **kwargs: Any) -> None:
        self.state_events.append(kwargs)
        await super().broadcast_sandbox_state_changed(**kwargs)


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def _create_group(
    client: AsyncClient, token: str, member_ids: list[str] | None = None
) -> str:
    resp = await client.post(
        "/v1/conversations/groups",
        headers=_headers(token),
        json={"title": "Stage8 沙箱验收群", "member_ids": member_ids or []},
    )
    assert resp.status_code == 201, resp.text
    return str(resp.json()["id"])


async def _enable_sandbox(client: AsyncClient, token: str, group_id: str) -> None:
    resp = await client.post(f"/v1/groups/{group_id}/sandbox/enable", headers=_headers(token))
    assert resp.status_code == 200, resp.text


async def test_terminal_slash_message_streams_chunks_and_persists_log(
    initialized_db_settings: Settings,
) -> None:
    verifier = HybridSignatureVerifier(DeterministicTestMlDsaVerifier())
    app = create_app(initialized_db_settings, run_bootstrap=False, signature_verifier=verifier)
    runner = FakeSandboxRunner()
    hub = CapturingRealtimeHub()
    async with app.router.lifespan_context(app):
        app.state.sandbox_runner = runner
        app.state.realtime_hub = hub
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            token, _, _, _ = await register_and_login_user(client, username="term_owner")
            group_id = await _create_group(client, token)
            await _enable_sandbox(client, token, group_id)

            resp = await client.post(
                f"/v1/conversations/{group_id}/messages",
                headers=_headers(token),
                json={
                    "client_msg_id": "terminal-msg-0001",
                    "msg_type": "text",
                    "content": "/terminal echo hello-stage8",
                    "fetch_link_preview": False,
                },
            )
            assert resp.status_code == 201, resp.text
            message = resp.json()
            assert message["msg_type"] == "terminal_exec"
            card = json.loads(message["content"])
            assert card["command"] == "echo hello-stage8"
            assert card["exit_code"] == 0
            assert card["stdout"] == "hello-stage8\n"
            assert card["status"] == "completed"
            assert card["truncated"] is False
            assert card["log_id"]
            assert "".join(c["chunk"] for c in hub.chunks) == "hello-stage8\n"
            assert all(str(c["message_id"]) == message["id"] for c in hub.chunks)
            assert str(hub.done_events[-1]["message_id"]) == message["id"]
            assert hub.done_events[-1]["exit_code"] == 0
            assert len(runner.containers) == 1

            # 相同 client_msg_id 幂等重放不得重复执行命令或生成第二条终端卡片。
            replay = await client.post(
                f"/v1/conversations/{group_id}/messages",
                headers=_headers(token),
                json={
                    "client_msg_id": "terminal-msg-0001",
                    "msg_type": "text",
                    "content": "/terminal echo should-not-run",
                    "fetch_link_preview": False,
                },
            )
            assert replay.status_code == 201, replay.text
            assert replay.json()["id"] == message["id"]
            assert json.loads(replay.json()["content"])["command"] == "echo hello-stage8"
            assert len(hub.done_events) == 1

            page = await client.get(
                f"/v1/conversations/{group_id}/messages?limit=50", headers=_headers(token)
            )
            assert page.status_code == 200
            assert page.json()["items"][-1]["msg_type"] == "terminal_exec"
            engine = build_async_engine(initialized_db_settings)
            factory = build_session_factory(engine)
            async with factory() as session:
                logs = (
                    (
                        await session.execute(
                            select(SandboxExecLog).where(
                                SandboxExecLog.group_id == uuid.UUID(group_id)
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                assert len(logs) == 1
                assert str(logs[0].message_id) == message["id"]
                assert logs[0].command == "echo hello-stage8"
                assert logs[0].exit_code == 0
            await engine.dispose()

            # 直接 REST 执行同样生成流式卡片，交互式命令在执行前被拒绝。
            direct = await client.post(
                f"/v1/groups/{group_id}/sandbox/exec",
                headers=_headers(token),
                json={"command": "echo direct"},
            )
            assert direct.status_code == 200, direct.text
            assert direct.json()["stdout"] == "direct\n"
            assert len(hub.done_events) == 2
            rejected = await client.post(
                f"/v1/groups/{group_id}/sandbox/exec",
                headers=_headers(token),
                json={"command": "vim notes.txt"},
            )
            assert rejected.status_code == 400
            assert split_terminal_command("/term   ls -la") == "ls -la"
            assert split_terminal_command("/termination") is None


async def test_cos_snapshot_roundtrip_wakes_restores_and_hibernates(
    initialized_db_settings: Settings,
) -> None:
    app = create_app(initialized_db_settings, run_bootstrap=False)
    runner = FakeSandboxRunner()
    async with app.router.lifespan_context(app):
        app.state.sandbox_runner = runner
        storage: LocalDiskStorageGateway = app.state.storage_gateway
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            token, _, _, _ = await register_and_login_user(client, username="snap_owner")
            group_id = await _create_group(client, token)
            await _enable_sandbox(client, token, group_id)
            data = b"persisted-work-content"
            upload = await client.post(
                f"/v1/groups/{group_id}/sandbox/files",
                headers=_headers(token),
                json={
                    "path": "notes/research.txt",
                    "content_base64": base64.b64encode(data).decode(),
                },
            )
            assert upload.status_code == 200, upload.text
            gid = uuid.UUID(group_id)
            target = f"{SANDBOX_WORKSPACE_ROOT}/notes/research.txt"
            assert runner.files[group_id][target] == data

            stopped = await client.post(
                f"/v1/groups/{group_id}/sandbox/stop", headers=_headers(token)
            )
            assert stopped.status_code == 200, stopped.text
            assert stopped.json()["status"] == "sleeping"
            assert stopped.json()["snapshot_key"] == sandbox_snapshot_key(gid)
            started_snapshots = await storage.head_object(sandbox_snapshot_key(gid))
            assert started_snapshots is not None
            assert started_snapshots.size_bytes == stopped.json()["used_bytes"]
            assert len(runner.containers) == 0

            # 模拟宿主重启后本地工作区被销毁，仅剩 COS 快照；下一次读取必须恢复后冷启。
            runner.files[group_id] = {}
            listed = await client.get(
                f"/v1/groups/{group_id}/sandbox/files", headers=_headers(token)
            )
            assert listed.status_code == 200, listed.text
            assert runner.restore_calls and runner.restore_calls[-1]["group_id"] == group_id
            assert runner.files[group_id][target] == data
            names = [item["name"] for item in listed.json()["items"]]
            assert names == ["notes"]

            # 空闲巡检：必须先快照回传并更新 used_bytes，再停止容器。
            engine = build_async_engine(initialized_db_settings)
            factory = build_session_factory(engine)
            async with factory() as session:
                record = await session.get(GroupSandbox, gid)
                assert record is not None
                record.last_active_at = datetime.now(UTC) - timedelta(minutes=30)
                await session.commit()
            from yusuo_server.modules.sandbox.service import hibernate_idle_sandboxes

            count = await hibernate_idle_sandboxes(
                factory,
                runner,
                storage_gateway=storage,
                settings=initialized_db_settings,
                idle_minutes=15,
            )
            assert count == 1
            assert len(runner.containers) == 0
            async with factory() as session:
                record = await session.get(GroupSandbox, gid)
                assert record is not None
                assert record.status == SandboxStatus.SLEEPING.value
                assert record.snapshot_key == sandbox_snapshot_key(gid)
            await engine.dispose()

            # 快照回传失败时保留 running 容器，避免丢弃尚未持久化的数据。
            await client.get(f"/v1/groups/{group_id}/sandbox/files", headers=_headers(token))
            runner.fail_snapshot = True
            failed = await client.post(
                f"/v1/groups/{group_id}/sandbox/stop", headers=_headers(token)
            )
            assert failed.status_code == 503
            assert len(runner.containers) == 1


async def test_admin_egress_block_isolates_running_and_next_cold_start(
    initialized_db_settings: Settings,
) -> None:
    """超管封禁必须真实断开运行中容器的网络，且后续冷启不再接入公网。"""
    app = create_app(initialized_db_settings, run_bootstrap=False)
    runner = FakeSandboxRunner()
    async with app.router.lifespan_context(app):
        app.state.sandbox_runner = runner
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            token, _, _, _ = await register_and_login_user(client, username="egress_owner")
            group_id = await _create_group(client, token)
            await _enable_sandbox(client, token, group_id)
            boot = await client.post(
                f"/v1/groups/{group_id}/sandbox/exec",
                headers=_headers(token),
                json={"command": "echo boot"},
            )
            assert boot.status_code == 200, boot.text
            first_container = next(iter(runner.containers))

            factory = app.state.session_factory
            async with factory() as session:
                service = SandboxService(
                    session=session,
                    settings=initialized_db_settings,
                    storage_gateway=app.state.storage_gateway,
                    runner=runner,
                )
                blocked = await service.admin_set_egress_policy(
                    uuid.UUID(group_id), "blocked", "redteam-stop-loss"
                )
                assert blocked.egress_policy == "blocked"
            assert runner.egress_calls == [(first_container, True)]
            status = await client.get(
                f"/v1/groups/{group_id}/sandbox/status", headers=_headers(token)
            )
            assert status.status_code == 200 and status.json()["egress_policy"] == "blocked"

            stopped = await client.post(
                f"/v1/groups/{group_id}/sandbox/stop", headers=_headers(token)
            )
            assert stopped.status_code == 200, stopped.text
            assert stopped.json()["status"] == "sleeping"
            wake = await client.post(
                f"/v1/groups/{group_id}/sandbox/exec",
                headers=_headers(token),
                json={"command": "echo offline-ok"},
            )
            assert wake.status_code == 200, wake.text
            assert runner.network_history == ["yusuo-sandbox-net", "none"]
            second_container = next(iter(runner.containers))
            async with factory() as session:
                service = SandboxService(
                    session=session,
                    settings=initialized_db_settings,
                    storage_gateway=app.state.storage_gateway,
                    runner=runner,
                )
                restored = await service.admin_set_egress_policy(
                    uuid.UUID(group_id), "public", "redteam-restore"
                )
                assert restored.egress_policy == "public"
            assert runner.egress_calls[-1] == (second_container, False)


async def test_presigned_multipart_download_url_and_attachment_transfer(
    initialized_db_settings: Settings,
) -> None:
    app = create_app(initialized_db_settings, run_bootstrap=False)
    runner = FakeSandboxRunner()
    async with app.router.lifespan_context(app):
        app.state.sandbox_runner = runner
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            token, _, _, _ = await register_and_login_user(client, username="file_owner")
            group_id = await _create_group(client, token)
            await _enable_sandbox(client, token, group_id)

            content = b"multipart-workspace-content"
            sha = hashlib.sha256(content).hexdigest()
            presign = await client.post(
                f"/v1/groups/{group_id}/sandbox/files/presign",
                headers=_headers(token),
                json={
                    "path": "reports/result.bin",
                    "size_bytes": len(content),
                    "sha256": sha,
                    "mime_type": "application/octet-stream",
                    "use_multipart": True,
                },
            )
            assert presign.status_code == 201, presign.text
            pbody = presign.json()
            assert pbody["access_mode"] == "server_proxy"
            assert pbody["upload_strategy"] == "multipart"
            assert len(pbody["parts"]) == 1
            fid = pbody["file_id"]
            assert pbody["fid"] == fid
            part_url = pbody["parts"][0]["url"]
            assert part_url.startswith(f"/v1/groups/{group_id}/sandbox/files/{fid}/parts/")

            # 预占字节在 presign 后可见，但不会越过 quota。
            engine = build_async_engine(initialized_db_settings)
            factory = build_session_factory(engine)
            async with factory() as session:
                rec = await session.get(GroupSandbox, uuid.UUID(group_id))
                assert rec is not None and rec.reserved_bytes == len(content)

            # 上传分片（服务端代理）并查询断点进度。
            part_resp = await client.put(part_url, headers=_headers(token), content=content)
            assert part_resp.status_code == 200, part_resp.text
            assert part_resp.json()["uploaded_parts"] == [1]
            assert part_resp.json()["total_uploaded_bytes"] == len(content)
            status_resp = await client.get(
                f"/v1/groups/{group_id}/sandbox/files/{fid}/upload-status",
                headers=_headers(token),
            )
            assert status_resp.status_code == 200
            assert status_resp.json()["uploaded_parts"] == [1]

            complete = await client.post(
                f"/v1/groups/{group_id}/sandbox/files/{fid}/complete",
                headers=_headers(token),
                json={},
            )
            assert complete.status_code == 200, complete.text
            assert complete.json()["size_bytes"] == len(content)
            assert complete.json()["path"] == f"{SANDBOX_WORKSPACE_ROOT}/reports/result.bin"
            assert runner.files[group_id][f"{SANDBOX_WORKSPACE_ROOT}/reports/result.bin"] == content
            async with factory() as session:
                rec = await session.get(GroupSandbox, uuid.UUID(group_id))
                assert rec is not None
                assert rec.reserved_bytes == 0
                upload = await session.get(SandboxUpload, uuid.UUID(fid))
                assert upload is not None and upload.status == "completed"
            await engine.dispose()

            # 15 分钟签名下载：无需 Bearer 即可读取，篡改签名必须 403。
            dl = await client.get(
                f"/v1/groups/{group_id}/sandbox/files/download-url",
                headers=_headers(token),
                params={"path": "reports/result.bin"},
            )
            assert dl.status_code == 200, dl.text
            dl_url = dl.json()["url"]
            assert dl.json()["download_url"] == dl_url
            assert dl.json()["expires_in_seconds"] == 900
            signed_download = await client.get(dl_url)
            assert signed_download.status_code == 200
            assert signed_download.content == content
            tampered_url = dl_url[:-1] + ("0" if dl_url[-1] != "0" else "1")
            tampered = await client.get(tampered_url)
            assert tampered.status_code == 403

            # 单次 server_proxy 上传 + 同群聊天附件内网 CopyObject 转存工作区。
            single = await client.post(
                f"/v1/groups/{group_id}/sandbox/files/presign",
                headers=_headers(token),
                json={"path": "single.txt", "size_bytes": 5},
            )
            assert single.status_code == 201, single.text
            sbody = single.json()
            assert sbody["upload_strategy"] == "single"
            put_single = await client.put(
                sbody["upload_url"], headers=_headers(token), content=b"hello"
            )
            assert put_single.status_code == 200, put_single.text
            assert runner.files[group_id][f"{SANDBOX_WORKSPACE_ROOT}/single.txt"] == b"hello"

            att_bytes = b"chat-attachment-payload"
            init = await client.post(
                "/v1/chat/attachments/init",
                headers=_headers(token),
                json={
                    "kind": "file",
                    "file_name": "brief.pdf",
                    "mime_type": "application/pdf",
                    "size_bytes": len(att_bytes),
                    "sha256": hashlib.sha256(att_bytes).hexdigest(),
                    "conversation_id": group_id,
                },
            )
            assert init.status_code == 201, init.text
            att_id = init.json()["attachment"]["id"]
            uploaded = await client.put(
                init.json()["upload_endpoint"], headers=_headers(token), content=att_bytes
            )
            assert uploaded.status_code == 200, uploaded.text
            sent = await client.post(
                f"/v1/conversations/{group_id}/messages",
                headers=_headers(token),
                json={
                    "client_msg_id": "file-message-0001",
                    "msg_type": "file",
                    "content": "brief",
                    "attachment_id": att_id,
                    "fetch_link_preview": False,
                },
            )
            assert sent.status_code == 201, sent.text
            saved = await client.post(
                f"/v1/chat/attachments/{att_id}/save-to-sandbox",
                headers=_headers(token),
                json={"path": "docs/brief.pdf"},
            )
            assert saved.status_code == 201, saved.text
            assert saved.json()["path"] == f"{SANDBOX_WORKSPACE_ROOT}/docs/brief.pdf"
            assert runner.files[group_id][f"{SANDBOX_WORKSPACE_ROOT}/docs/brief.pdf"] == att_bytes


async def test_upload_oversize_and_checksum_failures_release_reservation(
    initialized_db_settings: Settings,
) -> None:
    app = create_app(initialized_db_settings, run_bootstrap=False)
    runner = FakeSandboxRunner()
    async with app.router.lifespan_context(app):
        app.state.sandbox_runner = runner
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            token, _, _, _ = await register_and_login_user(client, username="bad_upload")
            group_id = await _create_group(client, token)
            await _enable_sandbox(client, token, group_id)

            presign = await client.post(
                f"/v1/groups/{group_id}/sandbox/files/presign",
                headers=_headers(token),
                json={"path": "bad.bin", "size_bytes": 10, "sha256": "0" * 64},
            )
            assert presign.status_code == 201
            body = presign.json()
            failed = await client.put(
                body["upload_url"], headers=_headers(token), content=b"A" * 20
            )
            assert failed.status_code == 400
            assert failed.json()["code"] == "STORAGE_SIZE_MISMATCH"
            status_resp = await client.get(
                f"/v1/groups/{group_id}/sandbox/files/{body['file_id']}/upload-status",
                headers=_headers(token),
            )
            assert status_resp.json()["status"] == "failed"
            engine = build_async_engine(initialized_db_settings)
            factory = build_session_factory(engine)
            async with factory() as session:
                rec = await session.get(GroupSandbox, uuid.UUID(group_id))
                assert rec is not None and rec.reserved_bytes == 0
            await engine.dispose()

            mismatch = await client.post(
                f"/v1/groups/{group_id}/sandbox/files/presign",
                headers=_headers(token),
                json={"path": "mismatch.bin", "size_bytes": 10, "sha256": "f" * 64},
            )
            mbody = mismatch.json()
            bad_hash = await client.put(
                mbody["upload_url"], headers=_headers(token), content=b"1234567890"
            )
            assert bad_hash.status_code == 400
            assert bad_hash.json()["code"] == "STORAGE_CHECKSUM_MISMATCH"

            too_large = await client.post(
                f"/v1/groups/{group_id}/sandbox/files/presign",
                headers=_headers(token),
                json={"path": "huge.bin", "size_bytes": 5 * 1024**3},
            )
            assert too_large.status_code == 400
            assert too_large.json()["code"] == "COMMON_VALIDATION_ERROR"

            traversal = await client.post(
                f"/v1/groups/{group_id}/sandbox/files/presign",
                headers=_headers(token),
                json={"path": "../etc/passwd", "size_bytes": 5},
            )
            assert traversal.status_code == 400
