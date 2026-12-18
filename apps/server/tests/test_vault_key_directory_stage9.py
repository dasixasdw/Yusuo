"""
模块职责: 验证 Stage 9 已签名保险箱 KEM 公钥目录：真实双签名发布、好友可见性、撤销设备过滤、防降级与全量篡改拒绝。
关键依赖: httpx.AsyncClient, SQLAlchemy 2.0, 真实 Ed25519 + ML-DSA-65 + X25519 + ML-KEM-768。
安全不变量: 未知字段/非规范编码/指纹或公钥不一致/签名篡改/身份不符/未来时间/旧版本回滚一律拒绝且不改变既有行。
运维关联: 对应 Stage 9 保险箱公钥分发服务端闭环；仅公开公钥，不涉及私钥或 DEK。
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import time
import uuid
from datetime import UTC, datetime
from typing import Any, NamedTuple

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import func, select

from tests.test_auth_and_audit import VirtualDevice
from tests.test_storage_and_cleanup import register_and_login_user
from yusuo_server.core.config import Settings
from yusuo_server.core.db import build_async_engine, build_session_factory
from yusuo_server.main import create_app
from yusuo_server.modules.auth.models import UserDevice
from yusuo_server.modules.storage.models import VaultKeyBundle
from yusuo_server.modules.users.models import User

PASSWORD = "TEST_ONLY_VaultDirectoryPass!2026"
VAULT_FP_DOMAIN = b"YUSUO-VAULT-KEM-PUB-V1|"
HYBRID_FP_DOMAIN = b"YUSUO-HYBRID-PUB-V1|"
BUNDLE_SIGNING_DOMAIN = b"YUSUO-VAULT-KEM-BUNDLE-V1|"
_B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


class _RowSnapshot(NamedTuple):
    """隔离数据库中公钥包行的完整不可变快照（用于断言拒绝/幂等时零变更）。"""

    bundle: dict[str, Any]
    vault_fingerprint: str
    signer_fingerprint: str
    issued_at_ms: int
    updated_at: datetime


def _b64(raw: bytes) -> str:
    """返回规范带填充标准 Base64。"""
    return base64.b64encode(raw).decode("ascii")


def _now_ms() -> int:
    """返回当前 UTC 毫秒时间戳（与服务器使用同一系统时钟）。"""
    return time.time_ns() // 1_000_000


def _auth(token: str) -> dict[str, str]:
    """构造 Bearer 鉴权头。"""
    return {"Authorization": f"Bearer {token}"}


def _new_kem_public_keys() -> tuple[bytes, bytes]:
    """生成真实 X25519 与 ML-KEM-768 公钥字节。"""
    x25519_pub = X25519PrivateKey.generate().public_key().public_bytes_raw()
    mlkem_pub = MLKEM768PrivateKey.generate().public_key().public_bytes_raw()
    return x25519_pub, mlkem_pub


def _vault_fingerprint(x25519_pub: bytes, mlkem_pub: bytes) -> str:
    """按 Rust 域分离格式计算保险箱 KEM 公钥指纹。"""
    return hashlib.sha256(VAULT_FP_DOMAIN + x25519_pub + mlkem_pub).hexdigest()


def _signer_fingerprint(ed25519_pub: bytes, mldsa65_pub: bytes) -> str:
    """按 Rust 域分离格式计算设备混合公钥指纹。"""
    return hashlib.sha256(HYBRID_FP_DOMAIN + ed25519_pub + mldsa65_pub).hexdigest()


def _noncanonical_b64(raw: bytes) -> str:
    """构造解码得到相同字节、但未清零填充位的非规范 Base64（用于规范编码拒绝测试）。"""
    canonical = _b64(raw)
    assert "=" in canonical
    index = canonical.index("=") - 1
    replacement = _B64_ALPHABET[(_B64_ALPHABET.index(canonical[index]) + 1) % 64]
    return canonical[:index] + replacement + canonical[index + 1 :]


def _flip_first_byte_b64(value: str) -> str:
    """将 Base64 编码二进制的首字节翻转 1 bit，保持规范编码与原始长度。"""
    raw = bytearray(base64.b64decode(value))
    raw[0] ^= 0x01
    return _b64(bytes(raw))


def _signing_message(bundle: dict[str, Any]) -> bytes:
    """按公开契约独立构造签名原文，避免直接复用服务端构造函数而掩盖偏差。"""
    inner = bundle["bundle"]
    return (
        BUNDLE_SIGNING_DOMAIN
        + str(bundle["user_id"]).encode("ascii")
        + b"|"
        + str(bundle["device_id"]).encode("ascii")
        + b"|"
        + str(int(bundle["issued_at_ms"])).encode("ascii")
        + b"|"
        + str(inner["x25519_public_key_b64"]).encode("ascii")
        + b"|"
        + str(inner["mlkem768_public_key_b64"]).encode("ascii")
        + b"|"
        + str(inner["fingerprint_sha256"]).encode("ascii")
    )


def _resign(bundle: dict[str, Any], device: VirtualDevice) -> dict[str, Any]:
    """使用指定真实设备私钥重签当前 bundle 字段（用于制造“签名有效但策略/身份非法”的负例）。"""
    ed_sig, ml_sig = device.sign_hybrid(_signing_message(bundle))
    bundle["signature_ed25519_b64"] = ed_sig
    bundle["signature_mldsa65_b64"] = ml_sig
    return bundle


def _build_signed_bundle(
    *,
    device: VirtualDevice,
    user_id: uuid.UUID,
    device_id: uuid.UUID,
    issued_at_ms: int,
    kem_public: tuple[bytes, bytes] | None = None,
    signer_device: VirtualDevice | None = None,
    signing_device: VirtualDevice | None = None,
    fingerprint_override: str | None = None,
) -> dict[str, Any]:
    """构造严格符合公开格式的真实双签名公钥包（可注入非法公钥/错误签名者/错误指纹）。"""
    x25519_pub, mlkem_pub = kem_public or _new_kem_public_keys()
    fingerprint = (
        fingerprint_override
        if fingerprint_override is not None
        else _vault_fingerprint(x25519_pub, mlkem_pub)
    )
    signer = signer_device or device
    bundle: dict[str, Any] = {
        "format": "yusuo-vault-kem-signed-bundle",
        "version": 1,
        "bundle": {
            "format": "yusuo-vault-kem-public",
            "version": 1,
            "algorithm": "X25519+ML-KEM-768",
            "x25519_public_key_b64": _b64(x25519_pub),
            "mlkem768_public_key_b64": _b64(mlkem_pub),
            "fingerprint_sha256": fingerprint,
        },
        "user_id": str(user_id),
        "device_id": str(device_id),
        "issued_at_ms": issued_at_ms,
        "signer_ed25519_pub_b64": _b64(signer.ed25519_pub),
        "signer_mldsa65_pub_b64": _b64(signer.mldsa65_pub),
        "signer_fingerprint_sha256": _signer_fingerprint(
            signer.ed25519_pub,
            signer.mldsa65_pub,
        ),
        "signature_ed25519_b64": "",
        "signature_mldsa65_b64": "",
    }
    return _resign(bundle, signing_device or signer)


async def _publish(client: AsyncClient, token: str, bundle: dict[str, Any]) -> Response:
    """调用当前设备公钥包发布端点。"""
    return await client.put("/v1/vault/keys/me", headers=_auth(token), json=bundle)


async def _get_keys(
    client: AsyncClient,
    token: str,
    target_user_id: uuid.UUID | None = None,
) -> Response:
    """调用本人或指定用户的公钥目录查询端点。"""
    path = "/v1/vault/keys/me" if target_user_id is None else f"/v1/vault/keys/{target_user_id}"
    return await client.get(path, headers=_auth(token))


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
        json={"target_user_id": str(target_user_id), "note": "vault key directory test"},
    )
    assert requested.status_code == 201, requested.text
    accepted = await client.post(
        f"/v1/friends/requests/{requested.json()['id']}/respond",
        headers=_auth(target_token),
        json={"action": "accept"},
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["status"] == "accepted"


async def _login_existing_user(
    client: AsyncClient,
    *,
    username: str,
    device: VirtualDevice,
) -> tuple[str, uuid.UUID]:
    """为既有用户登录第二台真实密钥设备并返回 (access_token, device_id)。"""
    login = await client.post(
        "/v1/auth/password/login",
        json={
            "username": username,
            "password": PASSWORD,
            "device": device.registration_payload(),
        },
    )
    assert login.status_code == 200, login.text
    body = login.json()
    return body["access_token"], uuid.UUID(body["device"]["device_id"])


async def _db_snapshot(settings: Settings, device_id: uuid.UUID) -> _RowSnapshot | None:
    """读取隔离库中指定设备公钥包行的完整快照。"""
    engine = build_async_engine(settings)
    factory = build_session_factory(engine)
    try:
        async with factory() as session:
            row = await session.get(VaultKeyBundle, device_id)
            if row is None:
                return None
            return _RowSnapshot(
                bundle=copy.deepcopy(row.bundle_json),
                vault_fingerprint=row.vault_fingerprint_sha256,
                signer_fingerprint=row.signer_fingerprint_sha256,
                issued_at_ms=row.issued_at_ms,
                updated_at=row.updated_at,
            )
    finally:
        await engine.dispose()


async def _db_count_for_user(settings: Settings, user_id: uuid.UUID) -> int:
    """统计指定用户已落库的公钥包行数。"""
    engine = build_async_engine(settings)
    factory = build_session_factory(engine)
    try:
        async with factory() as session:
            count = await session.scalar(
                select(func.count())
                .select_from(VaultKeyBundle)
                .where(VaultKeyBundle.user_id == user_id)
            )
            return int(count or 0)
    finally:
        await engine.dispose()


async def _revoke_device(settings: Settings, device_id: uuid.UUID) -> None:
    """测试辅助：在隔离库中直接把设备标记为已吊销。"""
    engine = build_async_engine(settings)
    factory = build_session_factory(engine)
    try:
        async with factory() as session:
            device = await session.get(UserDevice, device_id)
            assert device is not None
            device.revoked_at = datetime.now(UTC)
            await session.commit()
    finally:
        await engine.dispose()


async def _set_user_status(settings: Settings, user_id: uuid.UUID, status: str) -> None:
    """测试辅助：在隔离库中切换用户 active/disabled 状态。"""
    engine = build_async_engine(settings)
    factory = build_session_factory(engine)
    try:
        async with factory() as session:
            user = await session.get(User, user_id)
            assert user is not None
            user.status = status
            await session.commit()
    finally:
        await engine.dispose()


async def test_publish_friend_visibility_blocking_revocation_and_ordering(
    initialized_db_settings: Settings,
) -> None:
    """验证发布/自读、好友可见性、陌生人/被拉黑/停用用户统一 404、多设备排序与吊销过滤。"""
    app = create_app(initialized_db_settings, run_bootstrap=False)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            unauthenticated = await client.get("/v1/vault/keys/me")
            assert unauthenticated.status_code == 401
            assert unauthenticated.json()["code"] == "AUTH_UNAUTHORIZED"

            alice_token, alice_id, alice_device_id, alice_device = await register_and_login_user(
                client, username="vkey_alice", password=PASSWORD
            )
            bob_token, bob_id, bob_device_id, bob_device = await register_and_login_user(
                client, username="vkey_bob", password=PASSWORD
            )
            carol_token, carol_id, _carol_device_id, _carol_device = await register_and_login_user(
                client, username="vkey_carol", password=PASSWORD
            )

            now_ms = _now_ms()
            alice_t1 = now_ms - 60_000
            alice_bundle = _build_signed_bundle(
                device=alice_device,
                user_id=alice_id,
                device_id=alice_device_id,
                issued_at_ms=alice_t1,
            )
            bob_bundle = _build_signed_bundle(
                device=bob_device,
                user_id=bob_id,
                device_id=bob_device_id,
                issued_at_ms=now_ms - 50_000,
            )
            anonymous_publish = await client.put(
                "/v1/vault/keys/me",
                json=alice_bundle,
            )
            assert anonymous_publish.status_code == 401
            assert anonymous_publish.json()["code"] == "AUTH_UNAUTHORIZED"

            published = await _publish(client, alice_token, alice_bundle)
            assert published.status_code == 200, published.text
            assert published.headers["cache-control"] == "private, no-store"
            assert published.json() == {
                "user_id": str(alice_id),
                "device_id": str(alice_device_id),
                "vault_fingerprint_sha256": alice_bundle["bundle"]["fingerprint_sha256"],
                "signer_fingerprint_sha256": alice_bundle["signer_fingerprint_sha256"],
                "issued_at_ms": alice_t1,
                "bundle": alice_bundle,
            }

            published_bob = await _publish(client, bob_token, bob_bundle)
            assert published_bob.status_code == 200, published_bob.text
            assert published_bob.json()["bundle"] == bob_bundle

            own = await _get_keys(client, alice_token)
            assert own.status_code == 200, own.text
            assert own.headers["cache-control"] == "private, no-store"
            assert own.json() == {"user_id": str(alice_id), "items": [alice_bundle]}
            own_bob = await _get_keys(client, bob_token)
            assert own_bob.status_code == 200
            assert own_bob.json() == {"user_id": str(bob_id), "items": [bob_bundle]}

            # /me 必须先于 /{user_id} 匹配；通过 /{自己的 UUID} 读取结果必须与 /me 完全一致。
            self_via_id = await _get_keys(client, alice_token, alice_id)
            assert self_via_id.status_code == 200
            assert self_via_id.json() == own.json()

            # 非好友、陌生人、不存在用户必须返回完全一致的 404 通用错误，不泄露用户存在性。
            nonfriend = await _get_keys(client, bob_token, alice_id)
            stranger = await _get_keys(client, carol_token, alice_id)
            missing = await _get_keys(client, bob_token, uuid.uuid4())
            for denied in (nonfriend, stranger, missing):
                assert denied.status_code == 404, denied.text
                assert denied.json()["code"] == "COMMON_NOT_FOUND"
            assert (
                nonfriend.json()["message"]
                == stranger.json()["message"]
                == missing.json()["message"]
            )

            # 仅有待处理好友申请（尚未 accepted）仍属于非好友，继续统一 404。
            pending_request = await client.post(
                "/v1/friends/requests",
                headers=_auth(alice_token),
                json={"target_user_id": str(bob_id), "note": "pending visibility test"},
            )
            assert pending_request.status_code == 201, pending_request.text
            pending_view = await _get_keys(client, bob_token, alice_id)
            assert pending_view.status_code == 404
            accepted_request = await client.post(
                f"/v1/friends/requests/{pending_request.json()['id']}/respond",
                headers=_auth(bob_token),
                json={"action": "accept"},
            )
            assert accepted_request.status_code == 200, accepted_request.text
            assert accepted_request.json()["status"] == "accepted"
            bob_reads_alice = await _get_keys(client, bob_token, alice_id)
            assert bob_reads_alice.status_code == 200, bob_reads_alice.text
            assert bob_reads_alice.json() == {
                "user_id": str(alice_id),
                "items": [alice_bundle],
            }
            alice_reads_bob = await _get_keys(client, alice_token, bob_id)
            assert alice_reads_bob.status_code == 200
            assert alice_reads_bob.json() == {"user_id": str(bob_id), "items": [bob_bundle]}

            # 已是好友但尚未发布公钥：允许返回空列表。
            await _make_friends(
                client,
                requester_token=alice_token,
                target_user_id=carol_id,
                target_token=carol_token,
            )
            carol_reads_alice = await _get_keys(client, carol_token, alice_id)
            assert carol_reads_alice.status_code == 200
            assert carol_reads_alice.json()["items"] == [alice_bundle]
            alice_reads_empty_carol = await _get_keys(client, alice_token, carol_id)
            assert alice_reads_empty_carol.status_code == 200
            assert alice_reads_empty_carol.json() == {"user_id": str(carol_id), "items": []}

            # 好友建立后任一方向拉黑都立即返回统一 404；解除拉黑后恢复可见。
            bob_blocks_alice = await client.post(f"/v1/blocks/{alice_id}", headers=_auth(bob_token))
            assert bob_blocks_alice.status_code == 200, bob_blocks_alice.text
            assert (await _get_keys(client, bob_token, alice_id)).status_code == 404
            assert (await _get_keys(client, alice_token, bob_id)).status_code == 404
            bob_unblocks_alice = await client.delete(
                f"/v1/blocks/{alice_id}", headers=_auth(bob_token)
            )
            assert bob_unblocks_alice.status_code == 200
            assert (await _get_keys(client, bob_token, alice_id)).status_code == 200

            alice_blocks_bob = await client.post(f"/v1/blocks/{bob_id}", headers=_auth(alice_token))
            assert alice_blocks_bob.status_code == 200, alice_blocks_bob.text
            blocked_after_friendship = await _get_keys(client, bob_token, alice_id)
            assert blocked_after_friendship.status_code == 404
            assert blocked_after_friendship.json()["code"] == "COMMON_NOT_FOUND"

            # 同一用户第二台设备发布更新版本：本人目录按 issued_at_ms 新→旧排序。
            alice_device2 = VirtualDevice.generate(
                platform="windows", device_name="vkey-alice-second", seed_byte=90
            )
            alice_token2, alice_device2_id = await _login_existing_user(
                client, username="vkey_alice", device=alice_device2
            )
            assert alice_device2_id != alice_device_id
            alice_bundle2 = _build_signed_bundle(
                device=alice_device2,
                user_id=alice_id,
                device_id=alice_device2_id,
                issued_at_ms=now_ms - 10_000,
            )
            published2 = await _publish(client, alice_token2, alice_bundle2)
            assert published2.status_code == 200, published2.text
            own_two_devices = await _get_keys(client, alice_token)
            assert own_two_devices.status_code == 200
            assert own_two_devices.json() == {
                "user_id": str(alice_id),
                "items": [alice_bundle2, alice_bundle],
            }

            # 吊销第二台设备：其已发布 bundle 从本人与好友目录中排除，旧设备仍可用。
            await _revoke_device(initialized_db_settings, alice_device2_id)
            own_after_revoke = await _get_keys(client, alice_token)
            assert own_after_revoke.status_code == 200
            assert own_after_revoke.json() == {
                "user_id": str(alice_id),
                "items": [alice_bundle],
            }
            self_via_id_after_revoke = await _get_keys(client, alice_token, alice_id)
            assert self_via_id_after_revoke.json()["items"] == [alice_bundle]
            revoked_device_token = await _get_keys(client, alice_token2)
            assert revoked_device_token.status_code == 401

            # 被停用的目标用户（即使仍是好友且无拉黑）也不可读取其公钥包。
            alice_unblocks_bob = await client.delete(
                f"/v1/blocks/{bob_id}", headers=_auth(alice_token)
            )
            assert alice_unblocks_bob.status_code == 200
            assert (await _get_keys(client, alice_token, bob_id)).status_code == 200
            await _set_user_status(initialized_db_settings, bob_id, "disabled")
            disabled_target = await _get_keys(client, alice_token, bob_id)
            assert disabled_target.status_code == 404
            assert disabled_target.json()["code"] == "COMMON_NOT_FOUND"


async def test_publish_idempotency_downgrade_and_equal_time_conflicts(
    initialized_db_settings: Settings,
) -> None:
    """验证相同包幂等、较新版本可更新、旧版本降级 409、同时间不同内容 409 且既有行不动。"""
    app = create_app(initialized_db_settings, run_bootstrap=False)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            alice_token, alice_id, alice_device_id, alice_device = await register_and_login_user(
                client, username="vkey_conflict_alice", password=PASSWORD
            )
            now_ms = _now_ms()
            t0 = now_ms - 120_000
            original = _build_signed_bundle(
                device=alice_device,
                user_id=alice_id,
                device_id=alice_device_id,
                issued_at_ms=t0,
            )
            first = await _publish(client, alice_token, original)
            assert first.status_code == 200, first.text
            baseline = await _db_snapshot(initialized_db_settings, alice_device_id)
            assert baseline is not None
            assert baseline.bundle == original
            assert baseline.issued_at_ms == t0
            assert await _db_count_for_user(initialized_db_settings, alice_id) == 1

            # 完全相同的已签名包重放必须幂等（200、同一响应、数据库零变更）。
            repeated = await _publish(client, alice_token, original)
            assert repeated.status_code == 200, repeated.text
            assert repeated.json() == first.json()
            assert await _db_snapshot(initialized_db_settings, alice_device_id) == baseline
            assert await _db_count_for_user(initialized_db_settings, alice_id) == 1

            # 更新版本必须成功覆盖同一设备行，且不新增行。
            t1 = t0 + 10_000
            newer = _build_signed_bundle(
                device=alice_device,
                user_id=alice_id,
                device_id=alice_device_id,
                issued_at_ms=t1,
            )
            updated = await _publish(client, alice_token, newer)
            assert updated.status_code == 200, updated.text
            assert updated.json()["issued_at_ms"] == t1
            assert updated.json()["bundle"] == newer
            newer_snapshot = await _db_snapshot(initialized_db_settings, alice_device_id)
            assert newer_snapshot is not None
            assert newer_snapshot.bundle == newer
            assert newer_snapshot.issued_at_ms == t1
            assert newer_snapshot != baseline
            assert await _db_count_for_user(initialized_db_settings, alice_id) == 1

            # 旧 issued_at_ms 的新有效签名包属于降级回滚，必须 409 且不改行。
            stale = _build_signed_bundle(
                device=alice_device,
                user_id=alice_id,
                device_id=alice_device_id,
                issued_at_ms=t0,
            )
            stale_response = await _publish(client, alice_token, stale)
            assert stale_response.status_code == 409, stale_response.text
            assert stale_response.json()["code"] == "COMMON_CONFLICT"
            assert await _db_snapshot(initialized_db_settings, alice_device_id) == newer_snapshot

            # 相同 issued_at_ms 但 bundle 内容不同（换 KEM 公钥）必须 409 且不改行。
            equal_time_changed = _build_signed_bundle(
                device=alice_device,
                user_id=alice_id,
                device_id=alice_device_id,
                issued_at_ms=t1,
            )
            changed_response = await _publish(client, alice_token, equal_time_changed)
            assert changed_response.status_code == 409, changed_response.text
            assert changed_response.json()["code"] == "COMMON_CONFLICT"
            assert await _db_snapshot(initialized_db_settings, alice_device_id) == newer_snapshot

            # 相同 issued_at_ms 且公开字段相同、仅重签出不同签名（ML-DSA-65 随机化）也属 JSON 不同 → 409。
            resigned = _resign(copy.deepcopy(newer), alice_device)
            assert resigned != newer
            resigned_response = await _publish(client, alice_token, resigned)
            assert resigned_response.status_code == 409, resigned_response.text
            assert resigned_response.json()["code"] == "COMMON_CONFLICT"
            assert await _db_snapshot(initialized_db_settings, alice_device_id) == newer_snapshot

            # 再次重放当前已存最新包仍幂等，再次证明同值路径不受 409 影响。
            repeat_newer = await _publish(client, alice_token, newer)
            assert repeat_newer.status_code == 200, repeat_newer.text
            assert repeat_newer.json() == updated.json()
            assert await _db_snapshot(initialized_db_settings, alice_device_id) == newer_snapshot

            # 更高 issued_at_ms 继续正常递增。
            t2 = t1 + 10_000
            newest = _build_signed_bundle(
                device=alice_device,
                user_id=alice_id,
                device_id=alice_device_id,
                issued_at_ms=t2,
            )
            newest_response = await _publish(client, alice_token, newest)
            assert newest_response.status_code == 200, newest_response.text
            newest_snapshot = await _db_snapshot(initialized_db_settings, alice_device_id)
            assert newest_snapshot is not None
            assert newest_snapshot.bundle == newest
            assert newest_snapshot.issued_at_ms == t2
            assert await _db_count_for_user(initialized_db_settings, alice_id) == 1


async def test_publish_rejects_malformed_tampered_and_untrusted_bundles(
    initialized_db_settings: Settings,
) -> None:
    """覆盖格式/编码/长度/指纹/公钥/签名/身份/时间/重复字段全部负例，断言精确拒绝且基线行零变更。"""
    app = create_app(initialized_db_settings, run_bootstrap=False)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            alice_token, alice_id, alice_device_id, alice_device = await register_and_login_user(
                client, username="vkey_tamper_alice", password=PASSWORD
            )
            now_ms = _now_ms()
            baseline_time = now_ms - 120_000
            candidate_time = baseline_time + 60_000
            baseline_bundle = _build_signed_bundle(
                device=alice_device,
                user_id=alice_id,
                device_id=alice_device_id,
                issued_at_ms=baseline_time,
            )
            published = await _publish(client, alice_token, baseline_bundle)
            assert published.status_code == 200, published.text
            baseline = await _db_snapshot(initialized_db_settings, alice_device_id)
            assert baseline is not None

            def candidate() -> dict[str, Any]:
                return _build_signed_bundle(
                    device=alice_device,
                    user_id=alice_id,
                    device_id=alice_device_id,
                    issued_at_ms=candidate_time,
                )

            validation = "COMMON_VALIDATION_ERROR"
            bad_request = "COMMON_BAD_REQUEST"
            signature_invalid = "AUTH_SIGNATURE_INVALID"
            cases: list[tuple[str, dict[str, Any], int, str]] = []

            def add(
                label: str,
                payload: dict[str, Any],
                expected_status: int,
                expected_code: str,
            ) -> None:
                cases.append((label, payload, expected_status, expected_code))

            # ---- 严格外层/内层 JSON 字段集、字面量与严格整数类型 ----
            payload = candidate()
            payload["format"] = "yusuo-vault-kem-signed-bundle-v2"
            add("bad outer format", payload, 400, validation)
            payload = candidate()
            payload["version"] = 2
            add("bad outer version", payload, 400, validation)
            payload = candidate()
            payload["version"] = True
            add("boolean outer version", payload, 400, validation)
            payload = candidate()
            payload["version"] = 1.0
            add("float outer version", payload, 400, validation)
            payload = candidate()
            payload["unexpected_outer_field"] = "must-be-rejected"
            add("unknown outer field", payload, 400, validation)
            payload = candidate()
            payload.pop("signer_fingerprint_sha256")
            add("missing outer field", payload, 400, validation)
            payload = candidate()
            inner = payload["bundle"]
            inner["format"] = "yusuo-vault-kem-public-v2"
            add("bad inner format", payload, 400, validation)
            payload = candidate()
            payload["bundle"]["algorithm"] = "X25519"
            add("bad inner algorithm", payload, 400, validation)
            payload = candidate()
            payload["bundle"]["unexpected_inner_field"] = 1
            add("unknown inner field", payload, 400, validation)
            payload = candidate()
            payload["bundle"].pop("fingerprint_sha256")
            add("missing inner field", payload, 400, validation)

            # ---- 规范带填充 Base64、精确长度、小写十六进制指纹、小写规范 UUID ----
            payload = candidate()
            payload["bundle"]["x25519_public_key_b64"] = "!!!!not-base64!!!!"
            add("invalid base64 x25519", payload, 400, validation)
            payload = candidate()
            payload["bundle"]["x25519_public_key_b64"] = _noncanonical_b64(
                base64.b64decode(payload["bundle"]["x25519_public_key_b64"])
            )
            add("noncanonical padded base64 x25519", payload, 400, validation)
            for field_name in ("x25519_public_key_b64", "mlkem768_public_key_b64"):
                payload = candidate()
                raw_len = 32 if field_name.startswith("x25519") else 1184
                payload["bundle"][field_name] = _b64(b"\x11" * (raw_len - 1))
                add(f"wrong decoded length {field_name}", payload, 400, validation)
            for field_name, raw_len in (
                ("signer_ed25519_pub_b64", 32),
                ("signer_mldsa65_pub_b64", 1952),
                ("signature_ed25519_b64", 64),
                ("signature_mldsa65_b64", 3309),
            ):
                payload = candidate()
                payload[field_name] = _b64(b"\x11" * (raw_len - 1))
                add(f"wrong decoded length {field_name}", payload, 400, validation)
            payload = candidate()
            payload["bundle"]["fingerprint_sha256"] = "A" * 64
            add("uppercase vault fingerprint", payload, 400, validation)
            payload = candidate()
            payload["signer_fingerprint_sha256"] = "A" * 64
            add("uppercase signer fingerprint", payload, 400, validation)
            payload = candidate()
            payload["user_id"] = str(alice_id).upper()
            add("uppercase user_id", payload, 400, validation)
            payload = candidate()
            payload["device_id"] = "{" + str(alice_device_id) + "}"
            add("noncanonical device_id braces", payload, 400, validation)

            # ---- issued_at_ms 严格正整数、int64 范围与时间策略 ----
            for label, bad_time in (
                ("zero", 0),
                ("negative", -1),
                ("boolean", True),
                ("float", float(candidate_time)),
                ("string", str(candidate_time)),
                ("above int64", 2**63),
            ):
                payload = candidate()
                payload["issued_at_ms"] = bad_time
                add(f"issued_at_ms {label}", payload, 400, validation)

            # ---- KEM 公钥有效性、内部指纹一致性与未来时间（均以真实有效签名构造） ----
            valid_x, valid_ml = _new_kem_public_keys()
            add(
                "all-zero x25519",
                _build_signed_bundle(
                    device=alice_device,
                    user_id=alice_id,
                    device_id=alice_device_id,
                    issued_at_ms=candidate_time,
                    kem_public=(bytes(32), valid_ml),
                ),
                400,
                bad_request,
            )
            add(
                "all-zero mlkem768",
                _build_signed_bundle(
                    device=alice_device,
                    user_id=alice_id,
                    device_id=alice_device_id,
                    issued_at_ms=candidate_time,
                    kem_public=(valid_x, bytes(1184)),
                ),
                400,
                bad_request,
            )
            add(
                "invalid mlkem768 modulus encoding",
                _build_signed_bundle(
                    device=alice_device,
                    user_id=alice_id,
                    device_id=alice_device_id,
                    issued_at_ms=candidate_time,
                    kem_public=(valid_x, b"\xff" * 1184),
                ),
                400,
                bad_request,
            )
            add(
                "vault fingerprint mismatch with matching signature",
                _build_signed_bundle(
                    device=alice_device,
                    user_id=alice_id,
                    device_id=alice_device_id,
                    issued_at_ms=candidate_time,
                    fingerprint_override="0" * 64,
                ),
                400,
                bad_request,
            )
            payload = candidate()
            payload["bundle"]["x25519_public_key_b64"] = _b64(
                X25519PrivateKey.generate().public_key().public_bytes_raw()
            )
            add("tampered KEM key leaves stale fingerprint", payload, 400, bad_request)
            payload = candidate()
            payload["bundle"]["fingerprint_sha256"] = "0" * 64
            add("tampered vault fingerprint after signing", payload, 400, bad_request)
            payload = candidate()
            payload["signer_fingerprint_sha256"] = "0" * 64
            add("signer fingerprint mismatch with valid signature", payload, 400, bad_request)

            future_time = _now_ms() + 6 * 60 * 1000
            add(
                "future issued_at signed (+6 minutes)",
                _build_signed_bundle(
                    device=alice_device,
                    user_id=alice_id,
                    device_id=alice_device_id,
                    issued_at_ms=future_time,
                ),
                400,
                bad_request,
            )
            payload = candidate()
            payload["issued_at_ms"] = future_time
            add("future issued_at tampered after signing", payload, 403, signature_invalid)

            # ---- 签名者公钥不匹配、双签名篡改、签名载荷身份/时间篡改 ----
            attacker = VirtualDevice.generate(
                platform="windows", device_name="vkey-attacker", seed_byte=91
            )
            add(
                "valid attacker signature but signer pubkey not registered device",
                _build_signed_bundle(
                    device=alice_device,
                    user_id=alice_id,
                    device_id=alice_device_id,
                    issued_at_ms=candidate_time,
                    signer_device=attacker,
                ),
                403,
                signature_invalid,
            )
            payload = candidate()
            payload["signer_ed25519_pub_b64"] = _b64(attacker.ed25519_pub)
            add(
                "Ed25519 signer public key swapped without re-signing",
                payload,
                403,
                signature_invalid,
            )
            payload = candidate()
            payload["signer_mldsa65_pub_b64"] = _b64(attacker.mldsa65_pub)
            add(
                "ML-DSA-65 signer public key swapped without re-signing",
                payload,
                403,
                signature_invalid,
            )
            payload = candidate()
            payload["signature_ed25519_b64"] = _flip_first_byte_b64(
                payload["signature_ed25519_b64"]
            )
            add("Ed25519 signature bit flip", payload, 403, signature_invalid)
            payload = candidate()
            payload["signature_mldsa65_b64"] = _flip_first_byte_b64(
                payload["signature_mldsa65_b64"]
            )
            add("ML-DSA-65 signature bit flip", payload, 403, signature_invalid)

            add(
                "signature valid but user_id belongs to another user",
                _build_signed_bundle(
                    device=alice_device,
                    user_id=uuid.uuid4(),
                    device_id=alice_device_id,
                    issued_at_ms=candidate_time,
                ),
                403,
                signature_invalid,
            )
            add(
                "signature valid but device_id belongs to another device",
                _build_signed_bundle(
                    device=alice_device,
                    user_id=alice_id,
                    device_id=uuid.uuid4(),
                    issued_at_ms=candidate_time,
                ),
                403,
                signature_invalid,
            )
            payload = candidate()
            payload["user_id"] = str(uuid.uuid4())
            add("user_id tampered after signing", payload, 403, signature_invalid)
            payload = candidate()
            payload["device_id"] = str(uuid.uuid4())
            add("device_id tampered after signing", payload, 403, signature_invalid)
            payload = candidate()
            payload["issued_at_ms"] = candidate_time + 1
            add("issued_at_ms tampered after signing", payload, 403, signature_invalid)

            for label, payload, expected_status, expected_code in cases:
                response = await _publish(client, alice_token, payload)
                assert response.status_code == expected_status, (
                    f"{label}: got {response.status_code} {response.text}"
                )
                assert response.json()["code"] == expected_code, f"{label}: {response.text}"
                assert await _db_snapshot(initialized_db_settings, alice_device_id) == baseline, (
                    f"{label}: rejected request mutated stored bundle row"
                )

            # ---- 重复 JSON key：Pydantic 会取最后一个值，必须由原始请求体级守卫额外拒绝 ----
            duplicate_candidate = candidate()
            raw_with_duplicate = (
                '{"format": "yusuo-vault-kem-signed-bundle", ' + json.dumps(duplicate_candidate)[1:]
            )
            duplicate_response = await client.put(
                "/v1/vault/keys/me",
                headers={**_auth(alice_token), "Content-Type": "application/json"},
                content=raw_with_duplicate,
            )
            assert duplicate_response.status_code == 400, duplicate_response.text
            assert duplicate_response.json()["code"] == bad_request
            assert await _db_snapshot(initialized_db_settings, alice_device_id) == baseline
