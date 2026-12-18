"""
模块职责: 实现 Ed25519 + ML-DSA-65 混合签名规范化消息构造与可插拔验签引擎。
关键依赖: cryptography (Ed25519 + FIPS 204 ML-DSA-65), 标准库 hashlib/json/asyncio。
安全不变量:
  1. 严格校验 FIPS 204 字节长度（Ed25519: 32B 公钥 / 64B 签名；ML-DSA-65: 1952B 公钥 / 3309B 签名）。
  2. 所有签名明文带清晰域分离前缀（YUSUO-AUTH-V1 / YUSUO-ENDORSE-V1 / YUSUO-ACTION-V1）防跨场景签名复用。
  3. 密码学验签统一通过 asyncio.to_thread 卸载，严禁阻塞 FastAPI 事件循环。
运维关联: Stage 9 已用真实 FIPS 204 ML-DSA-65 验签替换 Stage 2 结构占位；当前实现由 cryptography/OpenSSL 提供，
          不再接受任意非零 3309B 字节串作为合法签名。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

ED25519_PUB_BYTES = 32
ED25519_SIG_BYTES = 64
MLDSA65_PUB_BYTES = 1952
MLDSA65_SIG_BYTES = 3309
NONCE_BYTES = 32


class MlDsaVerifier(Protocol):
    """ML-DSA-65 验签后端抽象协议（便于替换/测试真实 FIPS 204 实现）。"""

    def verify_sync(self, *, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """同步校验 ML-DSA-65 签名。"""
        ...


class MlDsa65Verifier:
    """真实 FIPS 204 ML-DSA-65 验签器（cryptography 51+ / OpenSSL）。

    WHY: 结构占位会把任意非零的 3309B 字节串误判为有效后量子签名，不能提供任何真实性保证。
    本实现使用 OpenSSL 的 FIPS 204 ML-DSA-65 验签；长度不合法的输入先被拒绝，其余输入必须通过真实数学验签。
    # SECURITY: 生产路径不存在“仅检查长度”的降级开关；签名或消息任一比特被篡改都应验签失败。
    """

    def verify_sync(self, *, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """校验 1952B 原始公钥上的 3309B FIPS 204 ML-DSA-65 签名。"""
        if len(public_key) != MLDSA65_PUB_BYTES or len(signature) != MLDSA65_SIG_BYTES:
            return False
        if not message:
            return False
        try:
            public_obj = MLDSA65PublicKey.from_public_bytes(public_key)
            public_obj.verify(signature, message)
        except (ValueError, InvalidSignature):
            return False
        return True


def canonical_json_bytes(data: dict[str, Any]) -> bytes:
    """生成确定性规范化 JSON 字节串（按 key 排序、无多余空格），确保两端哈希完全一致。"""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def build_device_login_message(
    *,
    nonce: bytes,
    timestamp_ms: int,
    device_id: uuid.UUID,
    tls_group: str,
) -> bytes:
    """构造无密码设备登录/刷新签名的域分离明文字节串。"""
    suffix = f"|{timestamp_ms}|{device_id}|{tls_group}".encode()
    return b"YUSUO-AUTH-V1|" + nonce + suffix


def build_device_endorsement_message(
    *,
    new_device_id: uuid.UUID,
    user_id: uuid.UUID,
    issued_at_ms: int,
    new_ed25519_pub: bytes,
    new_mldsa65_pub: bytes,
) -> bytes:
    """构造移动端扫码背书新桌面端公钥的规范化签名字节串。"""
    header = f"YUSUO-ENDORSE-V1|{new_device_id}|{user_id}|{issued_at_ms}|".encode()
    return header + new_ed25519_pub + new_mldsa65_pub


def build_high_risk_action_digest(
    *,
    action: str,
    target_type: str,
    target_id: str,
    nonce: bytes,
    timestamp_ms: int,
    params: dict[str, Any],
) -> bytes:
    """构造高危操作二次签名的 SHA-256 摘要（用于安全审计存证与防参数篡改）。"""
    prefix = f"YUSUO-ACTION-V1|{action}|{target_type}|{target_id}|{timestamp_ms}|".encode()
    raw = prefix + nonce + b"|" + canonical_json_bytes(params)
    return hashlib.sha256(raw).digest()


def pack_hybrid_signature(*, ed25519_sig: bytes, mldsa65_sig: bytes) -> bytes:
    """将双签名按固定长度拼接落库（64B Ed25519 || 3309B ML-DSA-65）。"""
    return ed25519_sig + mldsa65_sig


class HybridSignatureVerifier:
    """Ed25519 + ML-DSA-65 混合签名校验器（双算法均通过才算合法）。"""

    def __init__(self, mldsa_verifier: MlDsaVerifier | None = None) -> None:
        """初始化混合验签器。

        Args:
            mldsa_verifier: 可选注入的 ML-DSA-65 验签后端，默认使用真实 FIPS 204 验签器。
        """
        self._mldsa_verifier: MlDsaVerifier = mldsa_verifier or MlDsa65Verifier()

    def _verify_sync(
        self,
        *,
        ed25519_pub: bytes,
        mldsa65_pub: bytes,
        message: bytes,
        ed25519_sig: bytes,
        mldsa65_sig: bytes,
    ) -> bool:
        """同步执行 Ed25519 真实密码学验签与 ML-DSA-65 验签。"""
        if (
            len(ed25519_pub) != ED25519_PUB_BYTES
            or len(ed25519_sig) != ED25519_SIG_BYTES
            or len(mldsa65_pub) != MLDSA65_PUB_BYTES
            or len(mldsa65_sig) != MLDSA65_SIG_BYTES
        ):
            return False

        # SECURITY: 必须同时验证经典 Ed25519 与后量子 ML-DSA-65，任一失败即整体拒绝
        try:
            pub_obj = Ed25519PublicKey.from_public_bytes(ed25519_pub)
            pub_obj.verify(ed25519_sig, message)
        except (ValueError, InvalidSignature):
            return False

        return self._mldsa_verifier.verify_sync(
            public_key=mldsa65_pub,
            message=message,
            signature=mldsa65_sig,
        )

    async def verify(
        self,
        *,
        ed25519_pub: bytes,
        mldsa65_pub: bytes,
        message: bytes,
        ed25519_sig: bytes,
        mldsa65_sig: bytes,
    ) -> bool:
        """异步卸载到线程池执行混合签名校验，避免阻塞事件循环。"""
        return await asyncio.to_thread(
            self._verify_sync,
            ed25519_pub=ed25519_pub,
            mldsa65_pub=mldsa65_pub,
            message=message,
            ed25519_sig=ed25519_sig,
            mldsa65_sig=mldsa65_sig,
        )
