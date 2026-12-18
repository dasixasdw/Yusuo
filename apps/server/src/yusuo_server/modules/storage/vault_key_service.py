"""
模块职责: 实现 Stage 9 保险箱 KEM 公钥目录：严格校验设备混合签名的公钥包、防降级更新与好友可见性查询。
关键依赖: SQLAlchemy 2.0, auth.verifier (真实 Ed25519 + ML-DSA-65), cryptography X25519/ML-KEM-768, chat 好友/黑名单模型。
安全不变量:
  1. 只接受严格字段集、规范 Base64、小写规范 UUID 与精确长度；任何未知字段/非规范编码/指纹不一致均拒绝。
  2. 签名公钥必须逐字节匹配当前认证设备在 user_devices 的注册公钥，且 Ed25519 与 ML-DSA-65 双签名均须验证通过。
  3. 同设备公钥包 issued_at_ms 单调递增；旧版本与同时间不同内容一律 409，相同内容幂等；不泄露非好友/被拉黑用户是否存在。
运维关联: 配合 Stage 9 保险箱好友分享；仅分发公开 KEM 公钥，绝不接触私钥、DEK 或明文。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.errors import AppError, ErrorCode
from yusuo_server.modules.auth.models import UserDevice
from yusuo_server.modules.auth.verifier import (
    ED25519_PUB_BYTES,
    ED25519_SIG_BYTES,
    MLDSA65_PUB_BYTES,
    MLDSA65_SIG_BYTES,
    HybridSignatureVerifier,
)
from yusuo_server.modules.chat.models import Friendship, UserBlock
from yusuo_server.modules.storage.models import VaultKeyBundle
from yusuo_server.modules.storage.schemas import (
    VAULT_MLKEM768_PUBLIC_KEY_BYTES,
    VAULT_X25519_PUBLIC_KEY_BYTES,
    VaultKemSignedBundle,
    VaultKeyListResponse,
    VaultKeyPublishResponse,
    decode_canonical_padded_base64,
)
from yusuo_server.modules.users.models import User, UserStatus

VAULT_KEM_FINGERPRINT_DOMAIN = b"YUSUO-VAULT-KEM-PUB-V1|"
HYBRID_PUBLIC_FINGERPRINT_DOMAIN = b"YUSUO-HYBRID-PUB-V1|"
VAULT_KEM_BUNDLE_SIGNING_DOMAIN = b"YUSUO-VAULT-KEM-BUNDLE-V1|"
VAULT_KEM_BUNDLE_MAX_FUTURE_SKEW_MS = 5 * 60 * 1000


def _duplicate_rejecting_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """JSON 对象解析回调：出现重复 key 立即拒绝，避免“解析取最后一个值”的签名歧义。"""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def ensure_no_duplicate_json_keys(raw_body: bytes) -> None:
    """在 Pydantic 结构校验之外额外拒绝重复 JSON key（顶层与任意嵌套对象）。"""
    try:
        json.loads(raw_body, object_pairs_hook=_duplicate_rejecting_object_pairs)
    except ValueError as exc:
        raise AppError(
            code=ErrorCode.BAD_REQUEST,
            message="请求 JSON 含重复字段或格式非法，已拒绝。",
            status_code=400,
        ) from exc


def compute_vault_kem_fingerprint(x25519_public: bytes, mlkem768_public: bytes) -> str:
    """计算与 Rust VaultPublicKey 一致的 64 位小写十六进制指纹。"""
    return hashlib.sha256(
        VAULT_KEM_FINGERPRINT_DOMAIN + x25519_public + mlkem768_public
    ).hexdigest()


def compute_hybrid_public_fingerprint(ed25519_public: bytes, mldsa65_public: bytes) -> str:
    """计算与 Rust HybridPublicKey 一致的设备混合公钥指纹。"""
    return hashlib.sha256(
        HYBRID_PUBLIC_FINGERPRINT_DOMAIN + ed25519_public + mldsa65_public
    ).hexdigest()


def build_vault_kem_bundle_message(payload: VaultKemSignedBundle) -> bytes:
    """构造严格域分离的签名原文字节串（ASCII、无尾随换行，绑定公钥与签发身份/时间）。"""
    return (
        VAULT_KEM_BUNDLE_SIGNING_DOMAIN
        + payload.user_id.encode("ascii")
        + b"|"
        + payload.device_id.encode("ascii")
        + b"|"
        + str(payload.issued_at_ms).encode("ascii")
        + b"|"
        + payload.bundle.x25519_public_key_b64.encode("ascii")
        + b"|"
        + payload.bundle.mlkem768_public_key_b64.encode("ascii")
        + b"|"
        + payload.bundle.fingerprint_sha256.encode("ascii")
    )


def _decode_exact_field(value: str, *, expected_len: int, field_name: str) -> bytes:
    """解码已校验的规范字段；即使绕过 Pydantic 直接调用服务也返回统一 400。"""
    try:
        return decode_canonical_padded_base64(
            value,
            expected_len=expected_len,
            field_name=field_name,
        )
    except ValueError as exc:
        raise AppError(
            code=ErrorCode.BAD_REQUEST,
            message=str(exc),
            status_code=400,
        ) from exc


def _parse_canonical_uuid(value: str, *, field_name: str) -> uuid.UUID:
    """严格解析小写规范 UUID；非规范输入返回 400 而非静默归一化。"""
    try:
        parsed = uuid.UUID(value)
    except ValueError as exc:
        raise AppError(
            code=ErrorCode.BAD_REQUEST,
            message=f"{field_name} 必须为小写规范 UUID。",
            status_code=400,
        ) from exc
    if str(parsed) != value:
        raise AppError(
            code=ErrorCode.BAD_REQUEST,
            message=f"{field_name} 必须为小写规范 UUID。",
            status_code=400,
        )
    return parsed


class VaultKeyService:
    """设备签名保险箱 KEM 公钥包的发布、防降级更新与好友可见目录服务。"""

    def __init__(
        self,
        *,
        session: AsyncSession,
        verifier: HybridSignatureVerifier,
    ) -> None:
        """注入请求作用域数据库会话与 Ed25519 + ML-DSA-65 混合验签器。"""
        self._session = session
        self._verifier = verifier

    async def _get_by_device_for_update(self, device_id: uuid.UUID) -> VaultKeyBundle | None:
        """按设备主键读取现有公钥包并锁行，串行化同设备并发更新。"""
        stmt = select(VaultKeyBundle).where(VaultKeyBundle.device_id == device_id).with_for_update()
        return (await self._session.execute(stmt)).scalar_one_or_none()

    @staticmethod
    def _to_publish_response(record: VaultKeyBundle) -> VaultKeyPublishResponse:
        """把落库记录投影为发布响应；bundle 返回数据库中保存的完整签名外层对象。"""
        return VaultKeyPublishResponse(
            user_id=record.user_id,
            device_id=record.device_id,
            vault_fingerprint_sha256=record.vault_fingerprint_sha256,
            signer_fingerprint_sha256=record.signer_fingerprint_sha256,
            issued_at_ms=record.issued_at_ms,
            bundle=VaultKemSignedBundle.model_validate(record.bundle_json),
        )

    @staticmethod
    def _to_list_response(
        user_id: uuid.UUID,
        records: list[VaultKeyBundle],
    ) -> VaultKeyListResponse:
        """把按签发时间降序的行投影为签名公钥包列表响应。"""
        return VaultKeyListResponse(
            user_id=user_id,
            items=[VaultKemSignedBundle.model_validate(record.bundle_json) for record in records],
        )

    async def publish_bundle(
        self,
        *,
        user_id: uuid.UUID,
        device: UserDevice,
        payload: VaultKemSignedBundle,
    ) -> VaultKeyPublishResponse:
        """校验签名公钥包并 upsert 当前设备的最新版本（单调递增、防降级、同值幂等）。"""
        if device.user_id != user_id or device.revoked_at is not None:
            raise AppError(
                code=ErrorCode.SIGNATURE_INVALID,
                message="当前认证设备不属于该用户或已被吊销，无法发布保险箱公钥包。",
                status_code=403,
            )

        x25519_public = _decode_exact_field(
            payload.bundle.x25519_public_key_b64,
            expected_len=VAULT_X25519_PUBLIC_KEY_BYTES,
            field_name="x25519_public_key_b64",
        )
        mlkem768_public = _decode_exact_field(
            payload.bundle.mlkem768_public_key_b64,
            expected_len=VAULT_MLKEM768_PUBLIC_KEY_BYTES,
            field_name="mlkem768_public_key_b64",
        )
        if not any(x25519_public) or not any(mlkem768_public):
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="保险箱 X25519 与 ML-KEM-768 公钥均不得为全零。",
                status_code=400,
            )
        try:
            X25519PublicKey.from_public_bytes(x25519_public)
            MLKEM768PublicKey.from_public_bytes(mlkem768_public)
        except ValueError as exc:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="保险箱 KEM 公钥编码无效（X25519 或 ML-KEM-768 模数校验失败）。",
                status_code=400,
            ) from exc
        vault_fingerprint = compute_vault_kem_fingerprint(x25519_public, mlkem768_public)
        if not hmac.compare_digest(
            vault_fingerprint,
            payload.bundle.fingerprint_sha256,
        ):
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="bundle.fingerprint_sha256 与 KEM 公钥内容不一致。",
                status_code=400,
            )

        signer_ed25519 = _decode_exact_field(
            payload.signer_ed25519_pub_b64,
            expected_len=ED25519_PUB_BYTES,
            field_name="signer_ed25519_pub_b64",
        )
        signer_mldsa65 = _decode_exact_field(
            payload.signer_mldsa65_pub_b64,
            expected_len=MLDSA65_PUB_BYTES,
            field_name="signer_mldsa65_pub_b64",
        )
        claimed_user_id = _parse_canonical_uuid(payload.user_id, field_name="user_id")
        claimed_device_id = _parse_canonical_uuid(payload.device_id, field_name="device_id")
        if claimed_user_id != user_id or claimed_device_id != device.device_id:
            raise AppError(
                code=ErrorCode.SIGNATURE_INVALID,
                message="签名载荷 user_id/device_id 与当前认证用户或设备不一致。",
                status_code=403,
            )
        if not hmac.compare_digest(signer_ed25519, device.ed25519_pub) or not hmac.compare_digest(
            signer_mldsa65,
            device.mldsa65_pub,
        ):
            raise AppError(
                code=ErrorCode.SIGNATURE_INVALID,
                message="签名公钥与当前认证设备在 user_devices 登记的混合公钥不一致。",
                status_code=403,
            )
        signer_fingerprint = compute_hybrid_public_fingerprint(signer_ed25519, signer_mldsa65)
        if not hmac.compare_digest(
            signer_fingerprint,
            payload.signer_fingerprint_sha256,
        ):
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="signer_fingerprint_sha256 与签名公钥内容不一致。",
                status_code=400,
            )

        ed25519_signature = _decode_exact_field(
            payload.signature_ed25519_b64,
            expected_len=ED25519_SIG_BYTES,
            field_name="signature_ed25519_b64",
        )
        mldsa65_signature = _decode_exact_field(
            payload.signature_mldsa65_b64,
            expected_len=MLDSA65_SIG_BYTES,
            field_name="signature_mldsa65_b64",
        )
        message = build_vault_kem_bundle_message(payload)
        verified = await self._verifier.verify(
            ed25519_pub=signer_ed25519,
            mldsa65_pub=signer_mldsa65,
            message=message,
            ed25519_sig=ed25519_signature,
            mldsa65_sig=mldsa65_signature,
        )
        if not verified:
            raise AppError(
                code=ErrorCode.SIGNATURE_INVALID,
                message="保险箱 KEM 公钥包 Ed25519 + ML-DSA-65 混合签名校验未通过。",
                status_code=403,
            )

        now_ms = time.time_ns() // 1_000_000
        if payload.issued_at_ms > now_ms + VAULT_KEM_BUNDLE_MAX_FUTURE_SKEW_MS:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="issued_at_ms 不得超前当前 UTC 时间 5 分钟以上。",
                status_code=400,
            )

        incoming_document: dict[str, Any] = payload.model_dump(mode="json")
        # SECURITY/STABILITY: SQLAlchemy rollback expires ORM instances; capture the
        # authenticated device id before the retry loop so an IntegrityError retry
        # never touches an expired `device` attribute (MissingGreenlet -> 500).
        registered_device_id = device.device_id
        for attempt in range(2):
            try:
                existing = await self._get_by_device_for_update(registered_device_id)
                if existing is None:
                    record = VaultKeyBundle(
                        device_id=registered_device_id,
                        user_id=user_id,
                        bundle_json=incoming_document,
                        vault_fingerprint_sha256=vault_fingerprint,
                        signer_fingerprint_sha256=signer_fingerprint,
                        issued_at_ms=payload.issued_at_ms,
                    )
                    self._session.add(record)
                    await self._session.commit()
                    await self._session.refresh(record)
                    return self._to_publish_response(record)

                if existing.user_id != user_id:
                    await self._session.rollback()
                    raise AppError(
                        code=ErrorCode.SIGNATURE_INVALID,
                        message="该设备已绑定其他用户的保险箱公钥包。",
                        status_code=403,
                    )
                if existing.issued_at_ms > payload.issued_at_ms:
                    await self._session.rollback()
                    raise AppError(
                        code=ErrorCode.CONFLICT,
                        message="拒绝降级：该设备已登记更新的保险箱 KEM 公钥包。",
                        status_code=409,
                    )
                if existing.issued_at_ms == payload.issued_at_ms:
                    if existing.bundle_json == incoming_document:
                        return self._to_publish_response(existing)
                    await self._session.rollback()
                    raise AppError(
                        code=ErrorCode.CONFLICT,
                        message="同一 issued_at_ms 不允许替换为不同的保险箱 KEM 公钥包。",
                        status_code=409,
                    )

                existing.bundle_json = incoming_document
                existing.vault_fingerprint_sha256 = vault_fingerprint
                existing.signer_fingerprint_sha256 = signer_fingerprint
                existing.issued_at_ms = payload.issued_at_ms
                existing.updated_at = datetime.now(UTC)
                await self._session.commit()
                await self._session.refresh(existing)
                return self._to_publish_response(existing)
            except IntegrityError:
                await self._session.rollback()
                if attempt == 1:
                    raise AppError(
                        code=ErrorCode.CONFLICT,
                        message="保险箱 KEM 公钥包并发更新冲突，请重试。",
                        status_code=409,
                    ) from None
        raise AppError(
            code=ErrorCode.CONFLICT,
            message="保险箱 KEM 公钥包更新失败，请重试。",
            status_code=409,
        )

    async def _list_active_bundles(self, target_user_id: uuid.UUID) -> list[VaultKeyBundle]:
        """列出目标用户所有未吊销设备的公钥包，按 issued_at_ms 最新优先。"""
        stmt = (
            select(VaultKeyBundle)
            .join(UserDevice, UserDevice.device_id == VaultKeyBundle.device_id)
            .where(
                VaultKeyBundle.user_id == target_user_id,
                UserDevice.user_id == target_user_id,
                UserDevice.revoked_at.is_(None),
            )
            .order_by(
                VaultKeyBundle.issued_at_ms.desc(),
                VaultKeyBundle.device_id.asc(),
            )
        )
        return list((await self._session.execute(stmt)).scalars().all())

    async def list_own_bundles(self, *, user_id: uuid.UUID) -> VaultKeyListResponse:
        """返回当前用户全部未吊销设备的最新已签名 KEM 公钥包。"""
        records = await self._list_active_bundles(user_id)
        return self._to_list_response(user_id, records)

    async def list_visible_bundles(
        self,
        *,
        requester_id: uuid.UUID,
        target_user_id: uuid.UUID,
    ) -> VaultKeyListResponse:
        """查询本人或已接受且双向无拉黑好友的公钥包；其余一律统一 404 不泄露存在性。"""
        if target_user_id == requester_id:
            return await self.list_own_bundles(user_id=requester_id)

        target = await self._session.get(User, target_user_id)
        if target is None or target.status != UserStatus.ACTIVE.value:
            raise self._not_found()
        if await self._is_blocked_between(requester_id, target_user_id):
            raise self._not_found()
        if not await self._are_accepted_friends(requester_id, target_user_id):
            raise self._not_found()

        records = await self._list_active_bundles(target_user_id)
        return self._to_list_response(target_user_id, records)

    @staticmethod
    def _not_found() -> AppError:
        """统一的不可见/不存在错误，绝不区分用户不存在、非好友或已被拉黑。"""
        return AppError(
            code=ErrorCode.NOT_FOUND,
            message="目标用户不存在或无权查看其保险箱公钥包。",
            status_code=404,
        )

    async def _is_blocked_between(self, user_a: uuid.UUID, user_b: uuid.UUID) -> bool:
        """检查双方任一方向是否存在拉黑关系（好友关系存续期间的新拉黑也立即阻断）。"""
        stmt = select(func.count(UserBlock.blocker_id)).where(
            or_(
                and_(UserBlock.blocker_id == user_a, UserBlock.blocked_id == user_b),
                and_(UserBlock.blocker_id == user_b, UserBlock.blocked_id == user_a),
            )
        )
        return int((await self._session.execute(stmt)).scalar_one()) > 0

    async def _are_accepted_friends(self, user_a: uuid.UUID, user_b: uuid.UUID) -> bool:
        """仅接受 accepted 状态的好友关系；pending/rejected/陌生人一律不可见。"""
        stmt = select(func.count(Friendship.id)).where(
            Friendship.status == "accepted",
            or_(
                and_(Friendship.requester_id == user_a, Friendship.addressee_id == user_b),
                and_(Friendship.requester_id == user_b, Friendship.addressee_id == user_a),
            ),
        )
        return int((await self._session.execute(stmt)).scalar_one()) > 0
