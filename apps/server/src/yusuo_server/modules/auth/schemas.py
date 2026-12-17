"""
模块职责: 定义 Stage 2 认证、设备管理、扫码背书与高危二次签名接口的 Pydantic v2 请求/响应 Schema。
关键依赖: Pydantic v2, verifier 长度常量。
安全不变量: 所有 Base64 公钥/签名/nonce 均在入参阶段强校验精确字节长度，杜绝畸形大包透传至业务层。
运维关联: 字段统一使用 snake_case，自动导出至 OpenAPI 供多端 SDK 生成。
"""

from __future__ import annotations

import base64
import uuid
from datetime import datetime

from pydantic import BaseModel, Field, field_validator

from yusuo_server.modules.auth.models import ChallengePurpose, DevicePlatform
from yusuo_server.modules.auth.verifier import (
    ED25519_PUB_BYTES,
    ED25519_SIG_BYTES,
    MLDSA65_PUB_BYTES,
    MLDSA65_SIG_BYTES,
    NONCE_BYTES,
)


def decode_exact_b64(value: str, *, expected_len: int, field_name: str) -> bytes:
    """解码 Base64 字符串并强校验精确字节长度。"""
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ValueError(f"{field_name} 必须为合法 Base64 编码") from exc
    if len(raw) != expected_len:
        raise ValueError(f"{field_name} 必须为 {expected_len} 字节，当前为 {len(raw)} 字节")
    return raw


def decode_optional_b64(value: str | None, *, max_len: int, field_name: str) -> bytes | None:
    """解码可选 Base64 字段并限制最大字节数防内存滥用。"""
    if value is None or not value.strip():
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ValueError(f"{field_name} 必须为合法 Base64 编码") from exc
    if len(raw) > max_len:
        raise ValueError(f"{field_name} 超出最大长度限制 {max_len} 字节")
    return raw


class ActionProofSchema(BaseModel):
    """高危操作二次签名凭证（对应规范 01-engineering-standards.md 三.2 契约）。"""

    nonce: str = Field(..., description="来自 /v1/auth/challenge 的 32B Base64 一次性随机挑战")
    timestamp_ms: int = Field(..., ge=0, description="客户端签名毫秒级 Unix 时间戳（容差 ±60s）")
    device_id: uuid.UUID = Field(..., description="签名来源设备 ID")
    ed25519_sig: str = Field(..., description="64B Ed25519 签名 Base64")
    mldsa65_sig: str = Field(..., description="3309B ML-DSA-65 签名 Base64")

    def decode_parts(self) -> tuple[bytes, bytes, bytes]:
        """校验并返回 ``(nonce_bytes, ed25519_sig_bytes, mldsa65_sig_bytes)``。"""
        return (
            decode_exact_b64(self.nonce, expected_len=NONCE_BYTES, field_name="nonce"),
            decode_exact_b64(
                self.ed25519_sig,
                expected_len=ED25519_SIG_BYTES,
                field_name="ed25519_sig",
            ),
            decode_exact_b64(
                self.mldsa65_sig,
                expected_len=MLDSA65_SIG_BYTES,
                field_name="mldsa65_sig",
            ),
        )


class DeviceRegistrationInput(BaseModel):
    """首次登录或扫码创建会话时上报的设备公钥信息。"""

    device_id: uuid.UUID | None = Field(default=None, description="可选客户端预生成 UUIDv7 设备 ID")
    platform: DevicePlatform
    device_name: str = Field(..., min_length=1, max_length=64)
    ed25519_pub: str = Field(..., description="32B Ed25519 公钥 Base64")
    mldsa65_pub: str = Field(..., description="1952B ML-DSA-65 公钥 Base64")
    kem_pub: str | None = Field(default=None, description="可选混合 KEM 公钥 Base64")
    allow_p2p: bool = Field(default=True)

    @field_validator("ed25519_pub")
    @classmethod
    def _validate_ed25519_pub(cls, value: str) -> str:
        decode_exact_b64(value, expected_len=ED25519_PUB_BYTES, field_name="ed25519_pub")
        return value

    @field_validator("mldsa65_pub")
    @classmethod
    def _validate_mldsa65_pub(cls, value: str) -> str:
        decode_exact_b64(value, expected_len=MLDSA65_PUB_BYTES, field_name="mldsa65_pub")
        return value

    @field_validator("kem_pub")
    @classmethod
    def _validate_kem_pub(cls, value: str | None) -> str | None:
        decode_optional_b64(value, max_len=4096, field_name="kem_pub")
        return value


class RegisterRequest(BaseModel):
    """新用户注册请求。"""

    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(..., min_length=10, max_length=128)
    display_name: str = Field(..., min_length=1, max_length=64)
    email: str | None = Field(default=None, max_length=255)
    phone: str | None = Field(default=None, max_length=32)


class UserSummaryResponse(BaseModel):
    """对外安全展示的用户基础信息（不含 password_hash）。"""

    id: uuid.UUID
    username: str
    display_name: str
    role: str
    status: str
    must_change_password: bool
    drive_quota_bytes: int
    drive_used_bytes: int


class DeviceSummaryResponse(BaseModel):
    """用户设备列表项。"""

    device_id: uuid.UUID
    platform: str
    device_name: str
    allow_p2p: bool
    endorsed_by_device_id: uuid.UUID | None
    last_seen_at: datetime | None
    revoked_at: datetime | None
    created_at: datetime


class PasswordLoginRequest(BaseModel):
    """账号口令登录并绑定首台/新设备公钥的请求。"""

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)
    device: DeviceRegistrationInput


class AuthTokenResponse(BaseModel):
    """登录/刷新成功后签发的 15 分钟短效 256-bit 对称会话响应。"""

    access_token: str = Field(..., description="15 分钟短效 256-bit 抗量子对称会话令牌")
    token_type: str = Field(default="Bearer")
    expires_in_seconds: int = Field(..., description="距离过期的秒数（默认 900）")
    expires_at: datetime
    negotiated_tls_group: str = Field(
        ..., description="网关实测 TLS 1.3 协商组，供客户端安全面板校验"
    )
    user: UserSummaryResponse
    device: DeviceSummaryResponse


class ChangePasswordRequest(BaseModel):
    """已登录用户修改主账号密码请求。"""

    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=10, max_length=128)


class ChallengeRequest(BaseModel):
    """申请 32 字节一次性挑战 nonce 的请求。"""

    device_id: uuid.UUID
    purpose: ChallengePurpose = Field(default=ChallengePurpose.LOGIN)


class ChallengeResponse(BaseModel):
    """60 秒一次性挑战响应。"""

    nonce: str = Field(..., description="32B 一次性随机挑战 Base64")
    purpose: ChallengePurpose
    expires_at: datetime


class DeviceChallengeLoginRequest(BaseModel):
    """使用 Ed25519 + ML-DSA-65 设备挑战签名进行无密码登录或静默续期。"""

    device_id: uuid.UUID
    nonce: str = Field(..., description="32B Base64 一次性随机挑战")
    timestamp_ms: int = Field(..., ge=0)
    ed25519_sig: str = Field(..., description="64B Ed25519 签名 Base64")
    mldsa65_sig: str = Field(..., description="3309B ML-DSA-65 签名 Base64")


class QrCreateRequest(BaseModel):
    """新桌面端发起扫码登录临时会话请求。"""

    device: DeviceRegistrationInput


class QrCreateResponse(BaseModel):
    """扫码会话响应（前端据此生成二维码）。"""

    qr_session_id: uuid.UUID
    pending_device_id: uuid.UUID
    expires_at: datetime


class DeviceEndorseRequest(BaseModel):
    """已登录移动端扫码为新桌面端签发 ML-DSA 跨设备背书证书请求。"""

    qr_session_id: uuid.UUID
    issued_at_ms: int = Field(..., ge=0)
    ed25519_sig: str = Field(..., description="64B Ed25519 背书签名 Base64")
    mldsa65_sig: str = Field(..., description="3309B ML-DSA-65 背书签名 Base64")


class DeviceListResponse(BaseModel):
    """当前账号下所有设备的列表响应。"""

    items: list[DeviceSummaryResponse]


class RevokeDeviceRequest(BaseModel):
    """吊销指定设备的高危请求体（必须附带二次签名 action_proof）。"""

    reason: str = Field(default="user_revoked", max_length=128)
    action_proof: ActionProofSchema
