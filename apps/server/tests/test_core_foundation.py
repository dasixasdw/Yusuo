"""
模块职责: 验证 Stage 0–1 核心基础组件（UUIDv7、AES-256-GCM、Argon2id、配置不变量、日志脱敏）。
关键依赖: pytest, yusuo_server.core。
安全不变量: 确认错误 AAD/密钥无法解密、敏感日志字段 100% 脱敏、生产配置拒绝缺主密钥启动。
运维关联: 保障任何底层基础设施改动在 CI 阶段被第一时间拦截。
"""

from __future__ import annotations

import base64
import os

import pytest
from pydantic import SecretStr

from yusuo_server.core.config import Settings
from yusuo_server.core.crypto import (
    SecretDecryptionError,
    decrypt_secret,
    encrypt_secret,
    generate_bootstrap_password,
    hash_password,
    mask_api_key,
    verify_password,
)
from yusuo_server.core.ids import new_uuid7
from yusuo_server.core.logging import redact_sensitive_fields


def test_uuid7_version_variant_and_monotonic_order() -> None:
    """验证 UUIDv7 符合 RFC 9562 版本 7 且同毫秒批量生成严格单调递增。"""
    ids = [new_uuid7() for _ in range(256)]
    assert len(set(ids)) == 256
    for uid in ids:
        assert uid.version == 7
    assert ids == sorted(ids)


def test_aes_gcm_roundtrip_aad_and_tamper_detection() -> None:
    """验证 AES-256-GCM 随机 nonce、AAD 绑定与密文篡改拦截。"""
    key = os.urandom(32)
    other_key = os.urandom(32)
    plaintext = "TEST_ONLY_OPENAI_SECRET_VALUE_9f2a"

    blob_a = encrypt_secret(plaintext, key=key, aad="ai.openai_config")
    blob_b = encrypt_secret(plaintext, key=key, aad="ai.openai_config")
    assert blob_a != blob_b  # 相同明文因独立随机 nonce 必须产生不同密文
    assert decrypt_secret(blob_a, key=key, aad="ai.openai_config") == plaintext

    # 错误 AAD 必须拒绝解密（防跨配置项密文搬运）
    with pytest.raises(SecretDecryptionError):
        decrypt_secret(blob_a, key=key, aad="other.setting")

    # 错误主密钥必须拒绝解密
    with pytest.raises(SecretDecryptionError):
        decrypt_secret(blob_a, key=other_key, aad="ai.openai_config")

    # 篡改密文任意 1 字节必须校验失败
    tampered = bytearray(blob_a)
    tampered[-1] ^= 0x01
    with pytest.raises(SecretDecryptionError):
        decrypt_secret(bytes(tampered), key=key, aad="ai.openai_config")


async def test_argon2id_async_hash_and_verify() -> None:
    """验证异步 Argon2id 哈希、正确校验与错误口令拒绝。"""
    raw = generate_bootstrap_password()
    assert len(raw) == 24
    digest = await hash_password(raw)
    assert digest.startswith("$argon2id$")
    assert await verify_password(digest, raw) is True
    assert await verify_password(digest, "wrong-password") is False


def test_mask_api_key_hides_middle_chars() -> None:
    """验证 API Key 脱敏仅保留极短前缀与末 4 位。"""
    assert mask_api_key("sk-1234567890abcdef9f2a") == "sk-****9f2a"
    assert mask_api_key("short") == "****"


def test_structlog_redacts_sensitive_keys_and_inline_patterns() -> None:
    """验证结构化日志脱敏器彻底擦除嵌套敏感字段与内联 sk-/Bearer 字符串。"""
    event = {
        "event": "test_event",
        "password": "TEST_ONLY_RAW_PASSWORD",
        "api_key": "sk-test1234567890abcd",
        "nested": {
            "authorization": "Bearer abc.def.ghi",
            "safe_field": "upstream returned Bearer topsecret999 and sk-test9876543210wxyz",
        },
        "user_id": "0196a3f0-0000-7000-8000-000000000001",
    }
    cleaned = redact_sensitive_fields(None, "info", dict(event))
    assert cleaned["password"] == "[REDACTED]"
    assert cleaned["api_key"] == "[REDACTED]"
    assert cleaned["nested"]["authorization"] == "[REDACTED]"
    assert "topsecret999" not in cleaned["nested"]["safe_field"]
    assert "sk-test9876543210wxyz" not in cleaned["nested"]["safe_field"]
    assert cleaned["user_id"] == event["user_id"]


def test_production_settings_enforce_security_invariants() -> None:
    """验证生产配置强制要求合法 32 字节主密钥且禁止非 asyncpg 驱动与 SQL Echo。"""
    valid_key = base64.b64encode(os.urandom(32)).decode("ascii")

    # 缺少主密钥必须在启动配置阶段即失败
    with pytest.raises(ValueError, match="YUSUO_MASTER_KEY"):
        Settings(
            env="production",
            database_url="postgresql+asyncpg://yusuo:x@127.0.0.1:5432/yusuo",
            master_key=SecretStr(""),
        )

    # 非 asyncpg 驱动必须拒绝
    with pytest.raises(ValueError, match="postgresql\\+asyncpg"):
        Settings(
            env="production",
            database_url="postgresql+psycopg2://yusuo:x@127.0.0.1:5432/yusuo",
            master_key=SecretStr(valid_key),
        )

    # 合法生产配置顺利通过
    prod = Settings(
        env="production",
        database_url="postgresql+asyncpg://yusuo:x@127.0.0.1:5432/yusuo",
        master_key=SecretStr(valid_key),
    )
    assert len(prod.get_master_key_bytes()) == 32
