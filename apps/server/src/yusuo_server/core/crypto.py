"""
模块职责: 提供服务端密码学基础原语（AES-256-GCM 高敏配置加密、Argon2id 口令哈希、高强度随机口令）。
关键依赖: cryptography, argon2-cffi, 标准库 secrets / asyncio。
安全不变量:
  1. AES-256-GCM 每次加密强制使用 os.urandom(12) 独立 nonce 并绑定非空 AAD 防跨字段密文替换。
  2. Argon2id 属于 CPU/内存密集计算，在异步路由中必须通过 asyncio.to_thread 执行以免阻塞事件循环。
运维关联: 主密钥来自环境变量 YUSUO_MASTER_KEY；Argon2id 参数遵循工程基线 (t=3, m=64MiB, p=2)。
"""

from __future__ import annotations

import asyncio
import os
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# SECURITY: 对齐 02-identity-auth-and-mldsa.md 锁定的 Argon2id 抗暴力参数
_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
)

_AES_GCM_NONCE_BYTES = 12
_AES_GCM_KEY_BYTES = 32
_AES_GCM_MIN_CIPHERTEXT_BYTES = _AES_GCM_NONCE_BYTES + 16  # 12B nonce + 16B GCM tag


class SecretDecryptionError(Exception):
    """AES-256-GCM 密文校验失败或主密钥/AAD 不匹配时抛出。"""


def encrypt_secret(plaintext: str, *, key: bytes, aad: str) -> bytes:
    """使用 AES-256-GCM 加密高敏配置字符串（如唯一 OpenAI API Key）。

    Args:
        plaintext: 待加密的 UTF-8 明文字符串。
        key: 32 字节原始对称密钥（来自 ``Settings.get_master_key_bytes()``）。
        aad: 非空关联认证数据（如 ``system_settings.key``），防止密文被搬运到其他配置项。

    Returns:
        ``nonce(12B) || ciphertext || gcm_tag(16B)`` 二进制密文。

    Raises:
        ValueError: 密钥长度非 32 字节或 AAD 为空时抛出。
    """
    if len(key) != _AES_GCM_KEY_BYTES:
        raise ValueError("AES-256-GCM 密钥必须为 32 字节")
    if not aad:
        raise ValueError("AES-256-GCM 加密必须提供非空 AAD")

    # SECURITY: 每次加密独立生成 96-bit 随机 nonce，杜绝 nonce 重用导致认证密钥泄露
    nonce = os.urandom(_AES_GCM_NONCE_BYTES)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8"))
    return nonce + ciphertext


def decrypt_secret(blob: bytes, *, key: bytes, aad: str) -> str:
    """解密由 ``encrypt_secret`` 生成的 AES-256-GCM 二进制密文。

    Args:
        blob: ``nonce(12B) || ciphertext || gcm_tag(16B)`` 密文字节串。
        key: 32 字节原始对称密钥。
        aad: 与加密时完全一致的关联认证数据。

    Returns:
        解密还原的 UTF-8 明文字符串。

    Raises:
        SecretDecryptionError: 密文截断、密钥不匹配、AAD 不匹配或数据被篡改时抛出。
    """
    if len(key) != _AES_GCM_KEY_BYTES or len(blob) < _AES_GCM_MIN_CIPHERTEXT_BYTES or not aad:
        raise SecretDecryptionError("密文格式非法或解密参数无效")

    nonce = blob[:_AES_GCM_NONCE_BYTES]
    ciphertext = blob[_AES_GCM_NONCE_BYTES:]
    try:
        plain_bytes = AESGCM(key).decrypt(nonce, ciphertext, aad.encode("utf-8"))
    except InvalidTag as exc:
        raise SecretDecryptionError("密文认证标签校验失败，可能主密钥错误或数据被篡改") from exc
    return plain_bytes.decode("utf-8")


def mask_api_key(api_key: str) -> str:
    """生成用于前端回显和运维展示的脱敏掩码（如 ``sk-****9f2a``）。

    Args:
        api_key: 原始明文 API Key。

    Returns:
        仅保留极短前缀与末 4 位字符的安全脱敏字符串。
    """
    stripped = api_key.strip()
    if len(stripped) <= 8:
        return "****"
    prefix = stripped[:3] if stripped.startswith("sk-") else stripped[:2]
    return f"{prefix}****{stripped[-4:]}"


def hash_password_sync(password: str) -> str:
    """使用 Argon2id 对明文密码进行同步哈希（供后台线程或离线脚本调用）。"""
    return _PASSWORD_HASHER.hash(password)


def verify_password_sync(password_hash: str, password: str) -> bool:
    """同步校验明文密码是否匹配 Argon2id 哈希。"""
    try:
        return _PASSWORD_HASHER.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


async def hash_password(password: str) -> str:
    """异步安全计算 Argon2id 密码哈希。

    WHY: Argon2id 单次计算消耗数十毫秒 CPU，必须卸载到线程池防止阻塞 FastAPI 主事件循环。
    """
    return await asyncio.to_thread(hash_password_sync, password)


async def verify_password(password_hash: str, password: str) -> bool:
    """异步安全校验 Argon2id 密码哈希。"""
    return await asyncio.to_thread(verify_password_sync, password_hash, password)


def generate_bootstrap_password() -> str:
    """生成 24 字符高强度 URL-safe 随机初始密码（144-bit 熵）。

    SECURITY: 用于默认超级管理员空库首次初始化，杜绝在公开仓库中写死弱默认密码。
    """
    return secrets.token_urlsafe(18)
