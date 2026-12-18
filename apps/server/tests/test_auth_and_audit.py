"""
模块职责: 验证 Stage 2 全链路认证与高危审计契约（注册、强制改密、挑战签名、重放拦截、篡改拦截、扫码背书、设备吊销与审计落库）。
关键依赖: cryptography (Ed25519 + ML-DSA-65), httpx.AsyncClient, SQLAlchemy 2.0。
安全不变量: 100% 覆盖 02-identity-auth-and-mldsa.md 全部 4 项验收标准。
运维关联: 直接作为 Stage 2 Exit Gate 自动化回归测试。
"""

from __future__ import annotations

import asyncio
import base64
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from yusuo_server.core.config import Settings
from yusuo_server.core.db import build_async_engine, build_session_factory
from yusuo_server.main import create_app
from yusuo_server.modules.auth.models import SecurityAuditLog
from yusuo_server.modules.auth.verifier import (
    ED25519_SIG_BYTES,
    MLDSA65_PUB_BYTES,
    MLDSA65_SIG_BYTES,
    HybridSignatureVerifier,
    MlDsa65Verifier,
    build_device_endorsement_message,
    build_device_login_message,
    build_high_risk_action_digest,
)


@dataclass
class VirtualDevice:
    """测试客户端虚拟设备（同时持有真实 Ed25519 与 ML-DSA-65 私钥）。"""

    platform: str
    device_name: str
    ed25519_priv: Ed25519PrivateKey
    ed25519_pub: bytes
    mldsa65_priv: MLDSA65PrivateKey
    mldsa65_pub: bytes

    @classmethod
    def generate(cls, *, platform: str, device_name: str, seed_byte: int) -> VirtualDevice:
        """生成一对真实 Ed25519 密钥与一对真实 FIPS 204 ML-DSA-65 密钥。"""
        # seed_byte 仅为兼容历史测试调用点保留；真实密钥必须来自操作系统 CSPRNG。
        del seed_byte
        priv = Ed25519PrivateKey.generate()
        ed_pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        mldsa_priv = MLDSA65PrivateKey.generate()
        mldsa_pub = mldsa_priv.public_key().public_bytes_raw()
        return cls(
            platform=platform,
            device_name=device_name,
            ed25519_priv=priv,
            ed25519_pub=ed_pub,
            mldsa65_priv=mldsa_priv,
            mldsa65_pub=mldsa_pub,
        )

    def registration_payload(self) -> dict[str, object]:
        """构造设备注册请求 JSON。"""
        return {
            "platform": self.platform,
            "device_name": self.device_name,
            "ed25519_pub": base64.b64encode(self.ed25519_pub).decode("ascii"),
            "mldsa65_pub": base64.b64encode(self.mldsa65_pub).decode("ascii"),
            "allow_p2p": True,
        }

    def sign_hybrid(self, message: bytes) -> tuple[str, str]:
        """返回 Base64 编码的 ``(ed25519_sig, mldsa65_sig)``。"""
        ed_sig = self.ed25519_priv.sign(message)
        mldsa_sig = self.mldsa65_priv.sign(message)
        return (
            base64.b64encode(ed_sig).decode("ascii"),
            base64.b64encode(mldsa_sig).decode("ascii"),
        )


def _flip_first_byte_b64(b64_str: str) -> str:
    """将 Base64 字节串的首字节翻转 1 bit，用于篡改测试。"""
    raw = bytearray(base64.b64decode(b64_str))
    raw[0] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def test_ml_dsa_65_verifier_requires_real_fips204_signature() -> None:
    """回归 Stage 2 结构占位漏洞：任意非零 3309B 串不得通过，真实签名与消息须强绑定。"""
    verifier = MlDsa65Verifier()
    private_key = MLDSA65PrivateKey.generate()
    public_key = private_key.public_key().public_bytes_raw()
    message = b"YUSUO-AUTH-V1|real-fips-204-regression"
    signature = private_key.sign(message)

    assert len(public_key) == MLDSA65_PUB_BYTES
    assert len(signature) == MLDSA65_SIG_BYTES
    assert verifier.verify_sync(public_key=public_key, message=message, signature=signature)

    # 旧实现会接受非零签名；真实 FIPS 204 必须拒绝填充字节。
    assert not verifier.verify_sync(
        public_key=public_key,
        message=message,
        signature=b"\x01" * MLDSA65_SIG_BYTES,
    )
    tampered_signature = bytearray(signature)
    tampered_signature[0] ^= 0x01
    assert not verifier.verify_sync(
        public_key=public_key,
        message=message,
        signature=bytes(tampered_signature),
    )
    assert not verifier.verify_sync(
        public_key=public_key,
        message=message + b"|tampered",
        signature=signature,
    )
    other_public_key = MLDSA65PrivateKey.generate().public_key().public_bytes_raw()
    assert not verifier.verify_sync(
        public_key=other_public_key,
        message=message,
        signature=signature,
    )


async def test_bootstrap_admin_forced_password_change_gate(
    initialized_db_settings: Settings,
) -> None:
    """验证默认超管首次登录未改密前访问业务接口必返 403 AUTH_PASSWORD_CHANGE_REQUIRED，改密后解锁。"""
    verifier = HybridSignatureVerifier()
    app = create_app(initialized_db_settings, run_bootstrap=True, signature_verifier=verifier)
    device = VirtualDevice.generate(platform="windows", device_name="Admin-PC", seed_byte=11)

    async with app.router.lifespan_context(app):
        assert initialized_db_settings.bootstrap_credential_file is not None
        cred_path = Path(initialized_db_settings.bootstrap_credential_file)
        cred_text = await asyncio.to_thread(cred_path.read_text, encoding="utf-8")
        creds = dict(line.split("=", 1) for line in cred_text.splitlines() if "=" in line)

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            login = await client.post(
                "/v1/auth/password/login",
                headers={"X-Yusuo-TLS-Group": "x25519mlkem768"},
                json={
                    "username": creds["account"],
                    "password": creds["initial_password"],
                    "device": device.registration_payload(),
                },
            )
            assert login.status_code == 200
            token_data = login.json()
            assert token_data["user"]["must_change_password"] is True
            assert token_data["negotiated_tls_group"] == "x25519mlkem768"
            auth_headers = {"Authorization": f"Bearer {token_data['access_token']}"}

            # 未改密访问普通受保护接口必须拦截
            blocked = await client.get("/v1/auth/devices", headers=auth_headers)
            assert blocked.status_code == 403
            assert blocked.json()["code"] == "AUTH_PASSWORD_CHANGE_REQUIRED"

            # 修改初始密码后立刻放行
            changed = await client.post(
                "/v1/auth/password/change",
                headers=auth_headers,
                json={
                    "current_password": creds["initial_password"],
                    "new_password": "TEST_ONLY_NewAdminPass!2026",
                },
            )
            assert changed.status_code == 200
            assert changed.json()["must_change_password"] is False

            unlocked = await client.get("/v1/auth/devices", headers=auth_headers)
            assert unlocked.status_code == 200
            assert len(unlocked.json()["items"]) == 1


async def test_challenge_login_replay_tamper_and_logout(
    initialized_db_settings: Settings,
) -> None:
    """验证无密码挑战登录、重放拦截、Ed25519/ML-DSA 单字节篡改拦截与登出即时失效。"""
    verifier = HybridSignatureVerifier()
    app = create_app(initialized_db_settings, run_bootstrap=False, signature_verifier=verifier)
    mobile = VirtualDevice.generate(platform="ios", device_name="Alice-iPhone", seed_byte=22)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            reg = await client.post(
                "/v1/auth/register",
                json={
                    "username": "alice_pqc",
                    "password": "TEST_ONLY_AlicePassword!99",
                    "display_name": "Alice",
                },
            )
            assert reg.status_code == 201

            # 重复注册同一用户名必须返回 409
            dup = await client.post(
                "/v1/auth/register",
                json={
                    "username": "alice_pqc",
                    "password": "TEST_ONLY_AlicePassword!99",
                    "display_name": "Alice2",
                },
            )
            assert dup.status_code == 409
            assert dup.json()["code"] == "COMMON_CONFLICT"

            # 首次口令登录绑定设备
            first_login = await client.post(
                "/v1/auth/password/login",
                headers={"X-Yusuo-TLS-Group": "x25519-polarlac"},
                json={
                    "username": "alice_pqc",
                    "password": "TEST_ONLY_AlicePassword!99",
                    "device": mobile.registration_payload(),
                },
            )
            assert first_login.status_code == 200
            device_id = uuid.UUID(first_login.json()["device"]["device_id"])

            # 申请挑战并执行无密码设备登录
            ch_resp = await client.post(
                "/v1/auth/challenge",
                json={"device_id": str(device_id), "purpose": "login"},
            )
            assert ch_resp.status_code == 200
            nonce_b64 = ch_resp.json()["nonce"]
            nonce_bytes = base64.b64decode(nonce_b64)
            ts_ms = int(time.time() * 1000)

            msg = build_device_login_message(
                nonce=nonce_bytes,
                timestamp_ms=ts_ms,
                device_id=device_id,
                tls_group="x25519-polarlac",
            )
            ed_sig_b64, mldsa_sig_b64 = mobile.sign_hybrid(msg)

            dev_login = await client.post(
                "/v1/auth/device/login",
                headers={"X-Yusuo-TLS-Group": "x25519-polarlac"},
                json={
                    "device_id": str(device_id),
                    "nonce": nonce_b64,
                    "timestamp_ms": ts_ms,
                    "ed25519_sig": ed_sig_b64,
                    "mldsa65_sig": mldsa_sig_b64,
                },
            )
            assert dev_login.status_code == 200
            dev_token = dev_login.json()["access_token"]
            assert dev_login.json()["negotiated_tls_group"] == "x25519-polarlac"

            # 1) 重放同一个 nonce 必须返回 401 AUTH_CHALLENGE_CONSUMED
            replay = await client.post(
                "/v1/auth/device/login",
                headers={"X-Yusuo-TLS-Group": "x25519-polarlac"},
                json={
                    "device_id": str(device_id),
                    "nonce": nonce_b64,
                    "timestamp_ms": ts_ms,
                    "ed25519_sig": ed_sig_b64,
                    "mldsa65_sig": mldsa_sig_b64,
                },
            )
            assert replay.status_code == 401
            assert replay.json()["code"] == "AUTH_CHALLENGE_CONSUMED"

            # 2) 篡改 Ed25519 签名 1 字节必须返回 403 AUTH_SIGNATURE_INVALID
            ch2 = await client.post(
                "/v1/auth/challenge",
                json={"device_id": str(device_id), "purpose": "refresh"},
            )
            n2_b64 = ch2.json()["nonce"]
            msg2 = build_device_login_message(
                nonce=base64.b64decode(n2_b64),
                timestamp_ms=ts_ms,
                device_id=device_id,
                tls_group="x25519mlkem768",
            )
            ed2, ml2 = mobile.sign_hybrid(msg2)
            bad_ed = await client.post(
                "/v1/auth/device/login",
                headers={"X-Yusuo-TLS-Group": "x25519mlkem768"},
                json={
                    "device_id": str(device_id),
                    "nonce": n2_b64,
                    "timestamp_ms": ts_ms,
                    "ed25519_sig": _flip_first_byte_b64(ed2),
                    "mldsa65_sig": ml2,
                },
            )
            assert bad_ed.status_code == 403
            assert bad_ed.json()["code"] == "AUTH_SIGNATURE_INVALID"

            # 3) 篡改 ML-DSA-65 签名 1 字节同样必须返回 403 AUTH_SIGNATURE_INVALID
            ch3 = await client.post(
                "/v1/auth/challenge",
                json={"device_id": str(device_id), "purpose": "refresh"},
            )
            n3_b64 = ch3.json()["nonce"]
            msg3 = build_device_login_message(
                nonce=base64.b64decode(n3_b64),
                timestamp_ms=ts_ms,
                device_id=device_id,
                tls_group="x25519mlkem768",
            )
            ed3, ml3 = mobile.sign_hybrid(msg3)
            bad_ml = await client.post(
                "/v1/auth/device/login",
                headers={"X-Yusuo-TLS-Group": "x25519mlkem768"},
                json={
                    "device_id": str(device_id),
                    "nonce": n3_b64,
                    "timestamp_ms": ts_ms,
                    "ed25519_sig": ed3,
                    "mldsa65_sig": _flip_first_byte_b64(ml3),
                },
            )
            assert bad_ml.status_code == 403
            assert bad_ml.json()["code"] == "AUTH_SIGNATURE_INVALID"

            # 4) 登出后旧 15 分钟令牌立即返回 401
            out = await client.post(
                "/v1/auth/logout",
                headers={"Authorization": f"Bearer {dev_token}"},
            )
            assert out.status_code == 204
            after_out = await client.get(
                "/v1/auth/devices",
                headers={"Authorization": f"Bearer {dev_token}"},
            )
            assert after_out.status_code == 401
            assert after_out.json()["code"] == "AUTH_UNAUTHORIZED"


async def test_qr_endorsement_and_high_risk_device_revocation_with_audit(
    initialized_db_settings: Settings,
) -> None:
    """验证移动端扫码跨设备背书、新桌面端无密码登录及高危二次签名吊销与审计落库。"""
    verifier = HybridSignatureVerifier()
    app = create_app(initialized_db_settings, run_bootstrap=False, signature_verifier=verifier)
    mobile = VirtualDevice.generate(platform="android", device_name="Bob-Phone", seed_byte=33)
    desktop = VirtualDevice.generate(platform="windows", device_name="Bob-Desktop", seed_byte=44)

    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://testserver") as client:
            await client.post(
                "/v1/auth/register",
                json={
                    "username": "bob_pqc",
                    "password": "TEST_ONLY_BobPassword!99",
                    "display_name": "Bob",
                },
            )
            mob_login = await client.post(
                "/v1/auth/password/login",
                headers={"X-Yusuo-TLS-Group": "x25519mlkem768"},
                json={
                    "username": "bob_pqc",
                    "password": "TEST_ONLY_BobPassword!99",
                    "device": mobile.registration_payload(),
                },
            )
            assert mob_login.status_code == 200
            mob_token = mob_login.json()["access_token"]
            user_id = uuid.UUID(mob_login.json()["user"]["id"])
            mob_device_id = uuid.UUID(mob_login.json()["device"]["device_id"])
            mob_headers = {
                "Authorization": f"Bearer {mob_token}",
                "X-Yusuo-TLS-Group": "x25519mlkem768",
            }

            # 1) 桌面端创建扫码待背书会话
            qr = await client.post(
                "/v1/auth/qr/create",
                json={"device": desktop.registration_payload()},
            )
            assert qr.status_code == 201
            qr_session_id = qr.json()["qr_session_id"]
            desktop_device_id = uuid.UUID(qr.json()["pending_device_id"])

            # 2) 移动端使用自身私钥签发跨设备背书证书
            issued_ms = int(time.time() * 1000)
            endorse_msg = build_device_endorsement_message(
                new_device_id=desktop_device_id,
                user_id=user_id,
                issued_at_ms=issued_ms,
                new_ed25519_pub=desktop.ed25519_pub,
                new_mldsa65_pub=desktop.mldsa65_pub,
            )
            e_ed, e_ml = mobile.sign_hybrid(endorse_msg)
            endorsed = await client.post(
                "/v1/auth/device/endorse",
                headers=mob_headers,
                json={
                    "qr_session_id": qr_session_id,
                    "issued_at_ms": issued_ms,
                    "ed25519_sig": e_ed,
                    "mldsa65_sig": e_ml,
                },
            )
            assert endorsed.status_code == 200
            assert endorsed.json()["endorsed_by_device_id"] == str(mob_device_id)

            # 3) 被背书的桌面端直接用挑战签名登录拿到 15 分钟令牌
            d_ch = await client.post(
                "/v1/auth/challenge",
                json={"device_id": str(desktop_device_id), "purpose": "login"},
            )
            d_nonce_b64 = d_ch.json()["nonce"]
            d_ts = int(time.time() * 1000)
            d_msg = build_device_login_message(
                nonce=base64.b64decode(d_nonce_b64),
                timestamp_ms=d_ts,
                device_id=desktop_device_id,
                tls_group="x25519mlkem768",
            )
            d_ed, d_ml = desktop.sign_hybrid(d_msg)
            desk_login = await client.post(
                "/v1/auth/device/login",
                headers={"X-Yusuo-TLS-Group": "x25519mlkem768"},
                json={
                    "device_id": str(desktop_device_id),
                    "nonce": d_nonce_b64,
                    "timestamp_ms": d_ts,
                    "ed25519_sig": d_ed,
                    "mldsa65_sig": d_ml,
                },
            )
            assert desk_login.status_code == 200
            desk_token = desk_login.json()["access_token"]

            # 4) 移动端通过高危二次签名吊销桌面端设备
            hr_ch = await client.post(
                "/v1/auth/challenge",
                json={"device_id": str(mob_device_id), "purpose": "high_risk_action"},
            )
            hr_nonce_b64 = hr_ch.json()["nonce"]
            hr_ts = int(time.time() * 1000)
            digest = build_high_risk_action_digest(
                action="revoke_device",
                target_type="device",
                target_id=str(desktop_device_id),
                nonce=base64.b64decode(hr_nonce_b64),
                timestamp_ms=hr_ts,
                params={"reason": "lost_laptop"},
            )
            hr_ed, hr_ml = mobile.sign_hybrid(digest)

            revoked = await client.request(
                "DELETE",
                f"/v1/auth/devices/{desktop_device_id}",
                headers=mob_headers,
                json={
                    "reason": "lost_laptop",
                    "action_proof": {
                        "nonce": hr_nonce_b64,
                        "timestamp_ms": hr_ts,
                        "device_id": str(mob_device_id),
                        "ed25519_sig": hr_ed,
                        "mldsa65_sig": hr_ml,
                    },
                },
            )
            assert revoked.status_code == 200
            assert revoked.json()["revoked_at"] is not None

            # 桌面端原本有效的 15 分钟令牌必须立刻失效
            desk_check = await client.get(
                "/v1/auth/devices",
                headers={"Authorization": f"Bearer {desk_token}"},
            )
            assert desk_check.status_code == 401

        # 核验 security_audit_logs 已持久化完整双签名与操作摘要
        engine = build_async_engine(initialized_db_settings)
        factory = build_session_factory(engine)
        async with factory() as verify_session:
            stmt = select(SecurityAuditLog).where(
                SecurityAuditLog.action == "revoke_device",
                SecurityAuditLog.target_id == str(desktop_device_id),
            )
            audit_row = await verify_session.scalar(stmt)
            assert audit_row is not None
            assert audit_row.signature is not None
            assert len(audit_row.signature) == ED25519_SIG_BYTES + MLDSA65_SIG_BYTES
            assert audit_row.target_digest["params"] == {"reason": "lost_laptop"}
        await engine.dispose()
