#!/usr/bin/env python3
"""Stage 9 量子保险箱 v1 跨语言互操作向量生成与 Rust→Python 反向验证。

本脚本仅使用 cryptography 51 的 X25519 / ML-KEM-768 / HKDF-SHA256 / AES-256-GCM
独立实现 YUSUO-VAULT v1 线格式，不调用 Rust Core，用来避免“Rust 自己加密自己解密”
的自洽证明。固定测试种子只用于公开测试向量，绝不对应任何真实设备密钥。

用法（在仓库根目录）：
  apps/server/.venv/Scripts/python.exe scripts/stage9_vault_interop.py generate
  apps/server/.venv/Scripts/python.exe scripts/stage9_vault_interop.py verify-rust \
    --fixture crates/yusuo-core/tests/data/vault-v1-cross-language.json \
    --rust-dir target/stage9-vault-interop
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import struct
import subprocess
import uuid
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CHUNK_SIZE = 4 * 1024 * 1024
HEADER_LEN = 70
ENVELOPE_LEN = 1292
ENVELOPE_MAGIC = b"YUSUVEN1"
CIPHERTEXT_MAGIC = b"YUSUVLT1"
VERSION = 1
SUITE = 1
ENVELOPE_VERSION = "x25519-mlkem768-v1"
FP_DOMAIN = b"YUSUO-VAULT-KEM-PUB-V1|"
SALT_DOMAIN = b"YUSUO-VAULT-KEM-SALT-V1|"
WRAP_INFO_DOMAIN = b"YUSUO-VAULT-WRAP-KEY-V1|"
CHUNK_AAD_DOMAIN = b"YUSUO-VAULT-CHUNK-AAD-V1|"


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def fingerprint(x25519_public: bytes, mlkem_public: bytes) -> bytes:
    return hashlib.sha256(FP_DOMAIN + x25519_public + mlkem_public).digest()


def build_public_bundle(
    x25519_public: bytes, mlkem_public: bytes
) -> dict[str, Any]:
    return {
        "format": "yusuo-vault-kem-public",
        "version": 1,
        "algorithm": "X25519+ML-KEM-768",
        "x25519_public_key_b64": b64e(x25519_public),
        "mlkem768_public_key_b64": b64e(mlkem_public),
        "fingerprint_sha256": fingerprint(x25519_public, mlkem_public).hex(),
    }


def expand_mlkem768_private_key(private_key: MLKEM768PrivateKey) -> bytes:
    """从 OpenSSL 文本导出中读取 FIPS 203 展开后的 2400B 解封装私钥。

    WHY: cryptography 51 的 ``private_bytes_raw()`` 只返回 64B 种子，而 aws-lc-rs 的
    ``DecapsulationKey::new`` 接收 FIPS 203 展开密钥（dk_pke || ek || H(ek) || z）。
    这里通过本机 OpenSSL CLI 读取同一私钥的 ``dk`` 字段，并校验其中的公钥段，确保
    两端使用同一把标准 ML-KEM-768 密钥，而不是自造种子展开算法。
    """
    openssl = shutil.which("openssl")
    if openssl is None:
        raise RuntimeError(
            "生成固定向量需要 PATH 上的 OpenSSL 3.5+（用于导出 ML-KEM-768 展开私钥）；"
            "仅验证已提交向量与 Rust→Python 反向输出不需要重新生成。"
        )
    pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    completed = subprocess.run(
        [openssl, "pkey", "-inform", "PEM", "-text", "-noout"],
        input=pem,
        capture_output=True,
        check=True,
    )
    lines = completed.stdout.decode("utf-8", errors="strict").splitlines()
    labels = [index for index, line in enumerate(lines) if line.rstrip().endswith(":") and not line.startswith(" ")]
    labels_by_name = {lines[index].strip(): index for index in labels}
    if "dk:" not in labels_by_name or "ek:" not in labels_by_name:
        raise RuntimeError("OpenSSL 输出缺少 ML-KEM-768 的 dk/ek 字段")
    dk_start = labels_by_name["dk:"] + 1
    dk_end = labels_by_name["ek:"]
    dk_hex = "".join(
        character
        for line in lines[dk_start:dk_end]
        for character in line
        if character in "0123456789abcdefABCDEF"
    )
    expanded = bytes.fromhex(dk_hex)
    public_raw = private_key.public_key().public_bytes_raw()
    if len(expanded) != 2400 or expanded[1152:2336] != public_raw:
        raise RuntimeError("OpenSSL 导出的 ML-KEM-768 dk 长度或内嵌 ek 校验失败")
    return expanded


def wrap_key(
    fp: bytes,
    vault_id: bytes,
    recipient_x25519_public: bytes,
    recipient_mlkem_public: bytes,
    dek: bytes,
    base_nonce: bytes,
    plaintext_size: int,
    plaintext_sha256: bytes,
) -> bytes:
    ephemeral_private = X25519PrivateKey.generate()
    ephemeral_public = ephemeral_private.public_key().public_bytes_raw()
    x_shared = ephemeral_private.exchange(
        X25519PublicKey.from_public_bytes(recipient_x25519_public)
    )
    mlkem_public = MLKEM768PublicKey.from_public_bytes(recipient_mlkem_public)
    # cryptography 51 返回顺序为 (shared_secret, ciphertext)，与 aws-lc-rs 的
    # (Ciphertext, SharedSecret) 相反；这里显式按长度/顺序解包并校验。
    mlkem_shared, mlkem_ciphertext = mlkem_public.encapsulate()
    assert len(mlkem_shared) == 32 and len(mlkem_ciphertext) == 1088
    wrap_nonce = os.urandom(12)

    prefix = (
        ENVELOPE_MAGIC
        + struct.pack(">HH", VERSION, SUITE)
        + fp
        + vault_id
        + ephemeral_public
        + mlkem_ciphertext
        + wrap_nonce
    )
    assert len(prefix) == 1192
    combined = x_shared + mlkem_shared
    kek = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=SALT_DOMAIN + fp + vault_id,
        info=WRAP_INFO_DOMAIN + prefix,
    ).derive(combined)
    payload = (
        dek
        + base_nonce
        + struct.pack(">Q", plaintext_size)
        + plaintext_sha256
    )
    wrapped = AESGCM(kek).encrypt(wrap_nonce, payload, prefix)
    envelope = prefix + wrapped
    assert len(envelope) == ENVELOPE_LEN
    return envelope


def unwrap_key(
    envelope: bytes,
    x25519_secret: bytes,
    mlkem_private: MLKEM768PrivateKey,
    expected_fp: bytes,
) -> tuple[bytes, bytes, int, bytes, bytes]:
    assert len(envelope) == ENVELOPE_LEN, "unexpected envelope length"
    assert envelope[:8] == ENVELOPE_MAGIC
    version, suite = struct.unpack(">HH", envelope[8:12])
    assert (version, suite) == (VERSION, SUITE)
    fp = envelope[12:44]
    assert fp == expected_fp, "recipient fingerprint mismatch"
    vault_id = envelope[44:60]
    ephemeral_public = envelope[60:92]
    mlkem_ciphertext = envelope[92:1180]
    wrap_nonce = envelope[1180:1192]
    wrapped = envelope[1192:]
    prefix = envelope[:1192]

    private = X25519PrivateKey.from_private_bytes(x25519_secret)
    x_shared = private.exchange(X25519PublicKey.from_public_bytes(ephemeral_public))
    mlkem_shared = mlkem_private.decapsulate(mlkem_ciphertext)
    kek = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=SALT_DOMAIN + fp + vault_id,
        info=WRAP_INFO_DOMAIN + prefix,
    ).derive(x_shared + mlkem_shared)
    payload = AESGCM(kek).decrypt(wrap_nonce, wrapped, prefix)
    assert len(payload) == 84
    dek = payload[:32]
    base_nonce = payload[32:44]
    plaintext_size = struct.unpack(">Q", payload[44:52])[0]
    plaintext_sha256 = payload[52:84]
    return dek, base_nonce, plaintext_size, plaintext_sha256, vault_id


def chunk_nonce(base_nonce: bytes, index: int) -> bytes:
    nonce = bytearray(base_nonce)
    counter = struct.pack(">Q", index)
    for position in range(8):
        nonce[4 + position] ^= counter[position]
    return bytes(nonce)


def chunk_aad(
    vault_id: bytes,
    index: int,
    is_final: bool,
    plaintext_len: int,
    plaintext_size: int,
    plaintext_sha256: bytes,
) -> bytes:
    return (
        CHUNK_AAD_DOMAIN
        + vault_id
        + struct.pack(">Q", index)
        + bytes([1 if is_final else 0])
        + struct.pack(">I", plaintext_len)
        + struct.pack(">Q", plaintext_size)
        + plaintext_sha256
    )


def encrypt_payload(
    plaintext: bytes,
    dek: bytes,
    base_nonce: bytes,
    vault_id: bytes,
) -> bytes:
    plaintext_sha256 = hashlib.sha256(plaintext).digest()
    ciphertext_size = len(plaintext)
    header = (
        CIPHERTEXT_MAGIC
        + struct.pack(">HI", VERSION, CHUNK_SIZE)
        + vault_id
        + struct.pack(">Q", len(plaintext))
        + plaintext_sha256
    )
    assert len(header) == HEADER_LEN
    aesgcm = AESGCM(dek)
    parts = [header]
    chunk_count = (len(plaintext) + CHUNK_SIZE - 1) // CHUNK_SIZE
    for index in range(chunk_count):
        start = index * CHUNK_SIZE
        chunk = plaintext[start : start + CHUNK_SIZE]
        is_final = index == chunk_count - 1
        aad = chunk_aad(
            vault_id,
            index,
            is_final,
            len(chunk),
            len(plaintext),
            plaintext_sha256,
        )
        parts.append(
            aesgcm.encrypt(chunk_nonce(base_nonce, index), chunk, aad)
        )
    ciphertext = b"".join(parts)
    assert len(ciphertext) == HEADER_LEN + ciphertext_size + 16 * chunk_count
    return ciphertext


def decrypt_payload(
    ciphertext: bytes,
    dek: bytes,
    base_nonce: bytes,
    vault_id: bytes,
    plaintext_size: int,
    plaintext_sha256: bytes,
) -> bytes:
    assert len(ciphertext) >= HEADER_LEN
    assert ciphertext[:8] == CIPHERTEXT_MAGIC
    version, chunk_size = struct.unpack(">HI", ciphertext[8:14])
    assert (version, chunk_size) == (VERSION, CHUNK_SIZE)
    assert ciphertext[14:30] == vault_id
    assert struct.unpack(">Q", ciphertext[30:38])[0] == plaintext_size
    assert ciphertext[38:70] == plaintext_sha256
    chunk_count = (plaintext_size + CHUNK_SIZE - 1) // CHUNK_SIZE
    expected_len = HEADER_LEN + plaintext_size + 16 * chunk_count
    assert len(ciphertext) == expected_len, "ciphertext length mismatch"

    aesgcm = AESGCM(dek)
    parts: list[bytes] = []
    offset = HEADER_LEN
    remaining = plaintext_size
    index = 0
    while remaining > 0:
        plaintext_len = min(remaining, CHUNK_SIZE)
        is_final = remaining == plaintext_len
        record_len = plaintext_len + 16
        record = ciphertext[offset : offset + record_len]
        aad = chunk_aad(
            vault_id,
            index,
            is_final,
            plaintext_len,
            plaintext_size,
            plaintext_sha256,
        )
        parts.append(
            aesgcm.decrypt(chunk_nonce(base_nonce, index), record, aad)
        )
        offset += record_len
        remaining -= plaintext_len
        index += 1
    assert offset == len(ciphertext)
    plaintext = b"".join(parts)
    assert len(plaintext) == plaintext_size
    assert hashlib.sha256(plaintext).digest() == plaintext_sha256
    return plaintext


def generate_fixture(output: Path) -> None:
    # 固定公开测试种子（非生产）：X25519 标量 + 64B ML-KEM 种子（d || z）。
    x25519_secret = hashlib.sha256(b"YUSUO-VAULT-FIXTURE-X25519-V1").digest()
    mlkem_seed = hashlib.sha256(b"YUSUO-VAULT-FIXTURE-MLKEM-D-V1").digest() + hashlib.sha256(
        b"YUSUO-VAULT-FIXTURE-MLKEM-Z-V1"
    ).digest()
    mlkem_private = MLKEM768PrivateKey.from_seed_bytes(mlkem_seed)
    mlkem_secret = expand_mlkem768_private_key(mlkem_private)
    x_public = X25519PrivateKey.from_private_bytes(x25519_secret).public_key().public_bytes_raw()
    mlkem_public = mlkem_private.public_key().public_bytes_raw()
    assert len(x_public) == 32 and len(mlkem_public) == 1184
    fp = fingerprint(x_public, mlkem_public)
    bundle = build_public_bundle(x_public, mlkem_public)

    plaintext = (
        "语梭 Yusuo 量子保险箱 v1 跨语言测试向量——AES-256-GCM 4 MiB 分块与 X25519+ML-KEM-768 信封\n"
        .encode("utf-8")
        + bytes(range(256))
    )
    vault_id = uuid.uuid4().bytes
    dek = hashlib.sha256(b"YUSUO-VAULT-FIXTURE-DEK-V1").digest()
    base_nonce = hashlib.sha256(b"YUSUO-VAULT-FIXTURE-NONCE-V1").digest()[:12]
    envelope = wrap_key(
        fp,
        vault_id,
        x_public,
        mlkem_public,
        dek,
        base_nonce,
        len(plaintext),
        hashlib.sha256(plaintext).digest(),
    )
    ciphertext = encrypt_payload(plaintext, dek, base_nonce, vault_id)

    # Python 自检：用同一份向量反向解封/解密，确保生成脚本自身一致。
    d2, n2, size2, sha2, vault2 = unwrap_key(envelope, x25519_secret, mlkem_private, fp)
    assert d2 == dek and n2 == base_nonce and vault2 == vault_id
    assert decrypt_payload(ciphertext, d2, n2, vault2, size2, sha2) == plaintext
    assert size2 == len(plaintext)

    fixture: dict[str, Any] = {
        "format": "yusuo-vault-cross-language-fixture",
        "version": 1,
        "description": "Python cryptography 51 独立生成的 YUSUO-VAULT v1 向量；种子仅用于公开测试。",
        "envelope_version": ENVELOPE_VERSION,
        "recipient": {
            "x25519_secret_b64": b64e(x25519_secret),
            "mlkem768_secret_b64": b64e(mlkem_secret),
            "mlkem768_seed_b64": b64e(mlkem_seed),
            "fingerprint_sha256": fp.hex(),
            "public_bundle": bundle,
        },
        "vault_id": str(uuid.UUID(bytes=vault_id)),
        "plaintext_size": len(plaintext),
        "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
        "ciphertext_size": len(ciphertext),
        "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
        "chunk_count": (len(plaintext) + CHUNK_SIZE - 1) // CHUNK_SIZE,
        "envelope_b64": b64e(envelope),
        "ciphertext_b64": b64e(ciphertext),
        "plaintext_b64": b64e(plaintext),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(fixture, ensure_ascii=False, indent=2, sort_keys=False) + "\n",
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "event": "generated",
                "output": str(output),
                "fingerprint_sha256": fp.hex(),
                "plaintext_size": len(plaintext),
                "ciphertext_size": len(ciphertext),
                "envelope_size": len(envelope),
                "envelope_sha256": hashlib.sha256(envelope).hexdigest(),
                "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
            },
            ensure_ascii=False,
        )
    )


def verify_rust_output(fixture_path: Path, rust_dir: Path) -> None:
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    recipient = fixture["recipient"]
    x_secret = b64d(recipient["x25519_secret_b64"])
    ml_seed = b64d(recipient["mlkem768_seed_b64"])
    mlkem_private = MLKEM768PrivateKey.from_seed_bytes(ml_seed)
    expected_fp = bytes.fromhex(recipient["fingerprint_sha256"])
    expected_plaintext = b64d(fixture["plaintext_b64"])

    envelope_doc = json.loads(
        (rust_dir / "rust-to-python.envelope.json").read_text(encoding="utf-8")
    )
    assert envelope_doc["format"] == "yusuo-vault-envelope"
    assert envelope_doc["version"] == 1
    assert envelope_doc["envelope_version"] == ENVELOPE_VERSION
    envelope = b64d(envelope_doc["envelope_b64"])
    dek, base_nonce, plaintext_size, plaintext_sha256, vault_id = unwrap_key(
        envelope, x_secret, mlkem_private, expected_fp
    )
    assert plaintext_size == len(expected_plaintext)
    assert plaintext_sha256 == hashlib.sha256(expected_plaintext).digest()

    ciphertext = (rust_dir / "rust-to-python.ciphertext").read_bytes()
    rust_plaintext = (rust_dir / "rust-to-python.plain").read_bytes()
    assert rust_plaintext == expected_plaintext
    plaintext = decrypt_payload(
        ciphertext,
        dek,
        base_nonce,
        vault_id,
        plaintext_size,
        plaintext_sha256,
    )
    assert plaintext == expected_plaintext
    print(
        json.dumps(
            {
                "event": "rust_to_python_verified",
                "rust_dir": str(rust_dir),
                "fingerprint_sha256": expected_fp.hex(),
                "vault_id": str(uuid.UUID(bytes=vault_id)),
                "plaintext_size": plaintext_size,
                "ciphertext_size": len(ciphertext),
                "chunk_count": (plaintext_size + CHUNK_SIZE - 1) // CHUNK_SIZE,
                "verified": True,
            },
            ensure_ascii=False,
        )
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    generate_parser = subparsers.add_parser("generate", help="生成 Python→Rust 固定测试向量")
    generate_parser.add_argument(
        "--output",
        type=Path,
        default=Path("crates/yusuo-core/tests/data/vault-v1-cross-language.json"),
    )
    verify_parser = subparsers.add_parser(
        "verify-rust", help="用 Python 独立实现解封/解密 Rust 生成的输出"
    )
    verify_parser.add_argument(
        "--fixture",
        type=Path,
        default=Path("crates/yusuo-core/tests/data/vault-v1-cross-language.json"),
    )
    verify_parser.add_argument("--rust-dir", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "generate":
        generate_fixture(args.output)
    elif args.command == "verify-rust":
        verify_rust_output(args.fixture, args.rust_dir)


if __name__ == "__main__":
    main()
