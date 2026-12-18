"""生成 Stage 9 `.yusuo-proof` v1 跨语言互操作固定向量（测试专用确定性种子）。

仅用于证明 Rust Core 能离线验证另一套真实 FIPS 204 实现（cryptography 51）生成的
Ed25519 + ML-DSA-65 联署存证。这里的所有种子都是公开测试常量，绝不用于任何真实设备。
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[1]
OUT_PATH = ROOT / "crates/yusuo-core/tests/data/proof-v1-cross-language.json"

CLAIM = {
    "conversation_id": "01900000-0000-7000-8000-000000000101",
    "message_id": "01900000-0000-7000-8000-000000000102",
    "content_sha256": hashlib.sha256("联署的合同正文：验收通过".encode()).hexdigest(),
    "attachment_sha256": hashlib.sha256(b"attachment-payload").hexdigest(),
    "server_timestamp": "2026-12-18T16:40:00.000Z",
}

AUTHORITIES = [
    {
        "role": "initiator",
        "user_id": "01900000-0000-7000-8000-000000000201",
        "device_id": "01900000-0000-7000-8000-000000000301",
        "ed25519_seed": bytes([0x11]) * 32,
        "mldsa65_seed": bytes([0x21]) * 32,
    },
    {
        "role": "counterparty",
        "user_id": "01900000-0000-7000-8000-000000000202",
        "device_id": "01900000-0000-7000-8000-000000000302",
        "ed25519_seed": bytes([0x31]) * 32,
        "mldsa65_seed": bytes([0x41]) * 32,
    },
    {
        "role": "server_timestamp",
        "user_id": "yusuo-server",
        "device_id": "01900000-0000-7000-8000-000000000303",
        "ed25519_seed": bytes([0x51]) * 32,
        "mldsa65_seed": bytes([0x61]) * 32,
    },
]


def b64(raw: bytes) -> str:
    """使用带填充的标准 Base64，与 Rust 侧规范编码一致。"""
    return base64.b64encode(raw).decode("ascii")


def main() -> None:
    """重算摘要并用真实 Ed25519 + ML-DSA-65 签名生成固定测试向量。"""
    concatenated = (
        "YUSUO-PROOF-V1|"
        + CLAIM["conversation_id"]
        + CLAIM["message_id"]
        + CLAIM["content_sha256"]
        + CLAIM["attachment_sha256"]
        + CLAIM["server_timestamp"]
    ).encode("utf-8")
    digest = hashlib.sha256(concatenated).hexdigest()
    signers: list[dict[str, str]] = []
    for authority in AUTHORITIES:
        ed_private = Ed25519PrivateKey.from_private_bytes(authority["ed25519_seed"])
        ml_private = MLDSA65PrivateKey.from_seed_bytes(authority["mldsa65_seed"])
        ed_pub = ed_private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        ml_pub = ml_private.public_key().public_bytes_raw()
        signer_message = (
            "YUSUO-PROOF-SIGNER-V1|"
            + authority["role"]
            + "|"
            + authority["user_id"]
            + "|"
            + authority["device_id"]
            + "|"
            + digest
        ).encode("utf-8")
        ed_sig = ed_private.sign(signer_message)
        ml_sig = ml_private.sign(signer_message)
        if len(ed_pub) != 32 or len(ed_sig) != 64:
            raise RuntimeError("Ed25519 public key or signature length mismatch")
        if len(ml_pub) != 1952 or len(ml_sig) != 3309:
            raise RuntimeError("ML-DSA-65 public key or signature length mismatch")
        # 独立自验，防止生成器本身写出错误签名。
        ed_private.public_key().verify(ed_sig, signer_message)
        ml_private.public_key().verify(ml_sig, signer_message)
        signers.append(
            {
                "role": authority["role"],
                "user_id": authority["user_id"],
                "device_id": authority["device_id"],
                "ed25519_pub": b64(ed_pub),
                "mldsa65_pub": b64(ml_pub),
                "ed25519_sig": b64(ed_sig),
                "mldsa65_sig": b64(ml_sig),
            }
        )
    document = {
        "format": "yusuo-proof",
        "version": 1,
        "digest_algorithm": "SHA-256",
        "claim": CLAIM,
        "digest": digest,
        "signers": signers,
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(
        json.dumps(document, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    sys.stdout.write(f"wrote {OUT_PATH}\ndigest={digest}\n")


if __name__ == "__main__":
    main()
