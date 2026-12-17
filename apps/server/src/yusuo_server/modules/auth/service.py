"""
模块职责: 实现 Stage 2 认证业务编排（注册、口令绑定设备、挑战签名登录、扫码背书、设备吊销与高危审计）。
关键依赖: AuthRepository, UserRepository, HybridSignatureVerifier, yusuo_server.core.crypto。
安全不变量:
  1. 会话令牌固定 256-bit 熵与 15 分钟 TTL，存库仅存 SHA-256 哈希。
  2. 挑战签名与高危操作严格校验 ±60 秒时钟窗口与原子一次性 nonce 消费。
  3. 任何高危写操作（如吊销设备）必须在同一事务内验证混合签名并写入 security_audit_logs。
运维关联: 所有关键认证与吊销事件均输出结构化 INFO/WARNING 日志，绝不打印令牌或口令明文。
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.core.crypto import hash_password, verify_password
from yusuo_server.core.errors import AppError, ErrorCode
from yusuo_server.core.logging import get_logger
from yusuo_server.modules.auth.models import (
    ChallengePurpose,
    QrSessionStatus,
    UserDevice,
)
from yusuo_server.modules.auth.repo import AuthRepository
from yusuo_server.modules.auth.schemas import (
    ActionProofSchema,
    AuthTokenResponse,
    ChallengeRequest,
    ChallengeResponse,
    ChangePasswordRequest,
    DeviceChallengeLoginRequest,
    DeviceEndorseRequest,
    DeviceSummaryResponse,
    PasswordLoginRequest,
    QrCreateRequest,
    QrCreateResponse,
    RegisterRequest,
    RevokeDeviceRequest,
    UserSummaryResponse,
    decode_exact_b64,
    decode_optional_b64,
)
from yusuo_server.modules.auth.verifier import (
    ED25519_PUB_BYTES,
    ED25519_SIG_BYTES,
    MLDSA65_PUB_BYTES,
    MLDSA65_SIG_BYTES,
    NONCE_BYTES,
    HybridSignatureVerifier,
    build_device_endorsement_message,
    build_device_login_message,
    build_high_risk_action_digest,
    pack_hybrid_signature,
)
from yusuo_server.modules.users.models import User, UserRole, UserStatus
from yusuo_server.modules.users.repo import UserRepository

_LOGGER = get_logger(__name__)

SESSION_TTL_SECONDS = 15 * 60  # 15 分钟短效抗量子对称会话令牌
CHALLENGE_TTL_SECONDS = 60
QR_SESSION_TTL_SECONDS = 180
CLOCK_SKEW_TOLERANCE_MS = 60_000


def _utc_now() -> datetime:
    """返回 UTC 当前时间戳。"""
    return datetime.now(UTC)


def _as_utc(dt: datetime) -> datetime:
    """兼容 PostgreSQL aware TIMESTAMPTZ 与 SQLite 单测 naive datetime。"""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def hash_access_token(raw_token: str) -> bytes:
    """计算 256-bit 会话令牌的 32 字节 SHA-256 摘要用于数据库索引查找。"""
    return hashlib.sha256(raw_token.encode("ascii")).digest()


def _to_user_summary(user: User) -> UserSummaryResponse:
    """将 User ORM 实例安全投影为对外响应 Schema。"""
    return UserSummaryResponse(
        id=user.id,
        username=user.username,
        display_name=user.display_name,
        role=user.role,
        status=user.status,
        must_change_password=user.must_change_password,
        drive_quota_bytes=user.drive_quota_bytes,
        drive_used_bytes=user.drive_used_bytes,
    )


def _to_device_summary(device: UserDevice) -> DeviceSummaryResponse:
    """将 UserDevice ORM 实例投影为对外响应 Schema。"""
    return DeviceSummaryResponse(
        device_id=device.device_id,
        platform=device.platform,
        device_name=device.device_name,
        allow_p2p=device.allow_p2p,
        endorsed_by_device_id=device.endorsed_by_device_id,
        last_seen_at=device.last_seen_at,
        revoked_at=device.revoked_at,
        created_at=device.created_at,
    )


class AuthService:
    """认证、设备信任链与高危审计核心业务服务。"""

    def __init__(
        self,
        session: AsyncSession,
        verifier: HybridSignatureVerifier,
    ) -> None:
        """初始化认证服务。

        Args:
            session: 当前请求作用域异步数据库会话。
            verifier: Ed25519 + ML-DSA-65 混合签名校验器。
        """
        self._session = session
        self._users = UserRepository(session)
        self._auth = AuthRepository(session)
        self._verifier = verifier

    async def _issue_session_token(
        self,
        *,
        user: User,
        device: UserDevice,
        tls_group: str,
    ) -> AuthTokenResponse:
        """签发 15 分钟短效 256-bit 抗量子对称令牌并更新设备活跃时间。"""
        now = _utc_now()
        expires_at = now + timedelta(seconds=SESSION_TTL_SECONDS)
        # SECURITY: 32 字节密码学随机不透明令牌，在 Grover 算法下仍保有 128-bit 抗量子强度
        raw_token = secrets.token_urlsafe(32)
        token_hash = hash_access_token(raw_token)

        device.last_seen_at = now
        await self._auth.create_session(
            token_hash=token_hash,
            user_id=user.id,
            device_id=device.device_id,
            tls_group=tls_group,
            expires_at=expires_at,
        )
        return AuthTokenResponse(
            access_token=raw_token,
            expires_in_seconds=SESSION_TTL_SECONDS,
            expires_at=expires_at,
            negotiated_tls_group=tls_group,
            user=_to_user_summary(user),
            device=_to_device_summary(device),
        )

    async def register_user(self, payload: RegisterRequest) -> UserSummaryResponse:
        """注册普通用户账号（Argon2id 哈希口令 + 默认 5 GiB 个人云盘配额）。

        Raises:
            AppError: 用户名/邮箱/手机号冲突时抛出 409 COMMON_CONFLICT。
        """
        password_hash = await hash_password(payload.password)
        try:
            user = await self._users.create(
                username=payload.username.strip(),
                password_hash=password_hash,
                display_name=payload.display_name.strip(),
                role=UserRole.USER,
                must_change_password=False,
                email=payload.email.strip() if payload.email else None,
                phone=payload.phone.strip() if payload.phone else None,
            )
            await self._session.commit()
        except IntegrityError as exc:
            await self._session.rollback()
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="用户名、邮箱或手机号已被注册。",
                status_code=409,
            ) from exc

        _LOGGER.info("user_registered", user_id=str(user.id), username=user.username)
        return _to_user_summary(user)

    async def password_login(
        self,
        payload: PasswordLoginRequest,
        *,
        tls_group: str,
        client_ip: str | None,
    ) -> AuthTokenResponse:
        """主账号口令登录并注册/验证当前设备公钥，签发 15 分钟对称会话令牌。

        Raises:
            AppError: 凭证错误返回 401；账号被禁用或设备归属冲突返回 403。
        """
        user = await self._users.get_by_username(payload.username.strip())
        if user is None or not await verify_password(user.password_hash, payload.password):
            raise AppError(
                code=ErrorCode.UNAUTHORIZED,
                message="用户名或密码错误。",
                status_code=401,
            )
        if user.status != UserStatus.ACTIVE.value:
            raise AppError(
                code=ErrorCode.FORBIDDEN,
                message="该账号已被冻结，请联系超级管理员处理。",
                status_code=403,
            )

        ed25519_pub = decode_exact_b64(
            payload.device.ed25519_pub,
            expected_len=ED25519_PUB_BYTES,
            field_name="ed25519_pub",
        )
        mldsa65_pub = decode_exact_b64(
            payload.device.mldsa65_pub,
            expected_len=MLDSA65_PUB_BYTES,
            field_name="mldsa65_pub",
        )
        kem_pub = decode_optional_b64(payload.device.kem_pub, max_len=4096, field_name="kem_pub")

        device: UserDevice | None = None
        if payload.device.device_id is not None:
            existing = await self._auth.get_device_by_id(payload.device.device_id)
            if existing is not None:
                if existing.user_id != user.id:
                    raise AppError(
                        code=ErrorCode.FORBIDDEN,
                        message="设备标识与当前账号不匹配。",
                        status_code=403,
                    )
                if existing.revoked_at is not None:
                    raise AppError(
                        code=ErrorCode.DEVICE_REVOKED,
                        message="该设备已被吊销，请重新生成新设备密钥对。",
                        status_code=403,
                    )
                if existing.ed25519_pub != ed25519_pub or existing.mldsa65_pub != mldsa65_pub:
                    raise AppError(
                        code=ErrorCode.FORBIDDEN,
                        message="设备公钥与首次注册指纹不一致，拒绝静默覆写。",
                        status_code=403,
                    )
                device = existing

        if device is None:
            device = await self._auth.create_device(
                user_id=user.id,
                platform=payload.device.platform.value,
                device_name=payload.device.device_name.strip(),
                ed25519_pub=ed25519_pub,
                mldsa65_pub=mldsa65_pub,
                kem_pub=kem_pub,
                allow_p2p=payload.device.allow_p2p,
                device_id=payload.device.device_id,
            )

        token_resp = await self._issue_session_token(user=user, device=device, tls_group=tls_group)
        await self._auth.add_audit_log(
            actor_user_id=user.id,
            actor_device_id=device.device_id,
            action="password_login",
            target_type="device",
            target_id=str(device.device_id),
            target_digest={"platform": device.platform, "device_name": device.device_name},
            signature=None,
            client_ip=client_ip,
            tls_group=tls_group,
        )
        await self._session.commit()

        _LOGGER.info(
            "password_login_succeeded",
            user_id=str(user.id),
            device_id=str(device.device_id),
            must_change_password=user.must_change_password,
        )
        return token_resp

    async def change_password(
        self,
        *,
        user: User,
        device: UserDevice,
        payload: ChangePasswordRequest,
        tls_group: str,
        client_ip: str | None,
    ) -> UserSummaryResponse:
        """修改主账号密码并解除首次强制改密限制。"""
        if not await verify_password(user.password_hash, payload.current_password):
            raise AppError(
                code=ErrorCode.UNAUTHORIZED,
                message="当前密码不正确。",
                status_code=401,
            )
        if payload.current_password == payload.new_password:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="新密码不得与当前密码相同。",
                status_code=400,
            )

        user.password_hash = await hash_password(payload.new_password)
        user.must_change_password = False
        user.updated_at = _utc_now()

        await self._auth.add_audit_log(
            actor_user_id=user.id,
            actor_device_id=device.device_id,
            action="password_changed",
            target_type="user",
            target_id=str(user.id),
            target_digest={"cleared_must_change_password": True},
            signature=None,
            client_ip=client_ip,
            tls_group=tls_group,
        )
        await self._session.commit()

        _LOGGER.info("password_changed", user_id=str(user.id), device_id=str(device.device_id))
        return _to_user_summary(user)

    async def issue_challenge(self, payload: ChallengeRequest) -> ChallengeResponse:
        """为已注册且未吊销的设备签发 32 字节 60 秒一次性挑战 nonce。"""
        device = await self._auth.get_device_by_id(payload.device_id)
        if device is None:
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="目标设备未注册。",
                status_code=404,
            )
        if device.revoked_at is not None:
            raise AppError(
                code=ErrorCode.DEVICE_REVOKED,
                message="该设备已被吊销，无法申请挑战。",
                status_code=403,
            )

        nonce = os.urandom(NONCE_BYTES)
        expires_at = _utc_now() + timedelta(seconds=CHALLENGE_TTL_SECONDS)
        await self._auth.create_challenge(
            nonce=nonce,
            device_id=device.device_id,
            purpose=payload.purpose,
            expires_at=expires_at,
        )
        await self._session.commit()
        return ChallengeResponse(
            nonce=base64.b64encode(nonce).decode("ascii"),
            purpose=payload.purpose,
            expires_at=expires_at,
        )

    async def device_challenge_login(
        self,
        payload: DeviceChallengeLoginRequest,
        *,
        tls_group: str,
    ) -> AuthTokenResponse:
        """无密码设备登录或 15 分钟静默续期（Ed25519 + ML-DSA-65 混合挑战签名）。"""
        now = _utc_now()
        now_ms = int(now.timestamp() * 1000)
        if abs(now_ms - payload.timestamp_ms) > CLOCK_SKEW_TOLERANCE_MS:
            raise AppError(
                code=ErrorCode.UNAUTHORIZED,
                message="设备签名时间偏差超出 ±60 秒允许范围，请校准本机时钟。",
                status_code=401,
            )

        device = await self._auth.get_device_by_id(payload.device_id)
        if device is None:
            raise AppError(code=ErrorCode.UNAUTHORIZED, message="设备未注册。", status_code=401)
        if device.revoked_at is not None:
            raise AppError(
                code=ErrorCode.DEVICE_REVOKED,
                message="该设备已被吊销。",
                status_code=403,
            )

        user = await self._users.get_by_id(device.user_id)
        if user is None or user.status != UserStatus.ACTIVE.value:
            raise AppError(
                code=ErrorCode.FORBIDDEN, message="账号不可用或已被冻结。", status_code=403
            )

        nonce = decode_exact_b64(payload.nonce, expected_len=NONCE_BYTES, field_name="nonce")
        ed25519_sig = decode_exact_b64(
            payload.ed25519_sig,
            expected_len=ED25519_SIG_BYTES,
            field_name="ed25519_sig",
        )
        mldsa65_sig = decode_exact_b64(
            payload.mldsa65_sig,
            expected_len=MLDSA65_SIG_BYTES,
            field_name="mldsa65_sig",
        )

        # SECURITY: 原子消费 nonce（先锁死一次性使用权），确保并发重放绝对被拦在验签之前
        consumed = await self._auth.consume_challenge_atomically(
            nonce=nonce,
            device_id=device.device_id,
            allowed_purposes=(ChallengePurpose.LOGIN, ChallengePurpose.REFRESH),
            now=now,
        )
        if not consumed:
            await self._session.rollback()
            raise AppError(
                code=ErrorCode.CHALLENGE_CONSUMED,
                message="挑战凭证无效、已过期或已被使用，请重新申请挑战。",
                status_code=401,
            )

        message = build_device_login_message(
            nonce=nonce,
            timestamp_ms=payload.timestamp_ms,
            device_id=device.device_id,
            tls_group=tls_group,
        )
        verified = await self._verifier.verify(
            ed25519_pub=device.ed25519_pub,
            mldsa65_pub=device.mldsa65_pub,
            message=message,
            ed25519_sig=ed25519_sig,
            mldsa65_sig=mldsa65_sig,
        )
        if not verified:
            # 即使签名失败也提交 nonce 已消费状态，防止攻击者反复探测同一挑战
            await self._session.commit()
            _LOGGER.warning(
                "device_challenge_signature_invalid",
                user_id=str(user.id),
                device_id=str(device.device_id),
            )
            raise AppError(
                code=ErrorCode.SIGNATURE_INVALID,
                message="设备混合抗量子签名校验未通过。",
                status_code=403,
            )

        token_resp = await self._issue_session_token(user=user, device=device, tls_group=tls_group)
        await self._session.commit()
        _LOGGER.info(
            "device_challenge_login_succeeded",
            user_id=str(user.id),
            device_id=str(device.device_id),
        )
        return token_resp

    async def logout(self, *, token_hash: bytes, user_id: uuid.UUID, device_id: uuid.UUID) -> None:
        """主动吊销当前 15 分钟会话令牌（供手动登出与软件内切换 TLS 算法自动排空调用）。"""
        await self._auth.revoke_session(token_hash, revoked_at=_utc_now())
        await self._session.commit()
        _LOGGER.info("session_logged_out", user_id=str(user_id), device_id=str(device_id))

    async def create_qr_session(self, payload: QrCreateRequest) -> QrCreateResponse:
        """桌面端发起扫码登录临时会话并暂存待背书公钥。"""
        ed25519_pub = decode_exact_b64(
            payload.device.ed25519_pub,
            expected_len=ED25519_PUB_BYTES,
            field_name="ed25519_pub",
        )
        mldsa65_pub = decode_exact_b64(
            payload.device.mldsa65_pub,
            expected_len=MLDSA65_PUB_BYTES,
            field_name="mldsa65_pub",
        )
        kem_pub = decode_optional_b64(payload.device.kem_pub, max_len=4096, field_name="kem_pub")

        expires_at = _utc_now() + timedelta(seconds=QR_SESSION_TTL_SECONDS)
        qr = await self._auth.create_qr_session(
            platform=payload.device.platform.value,
            device_name=payload.device.device_name.strip(),
            ed25519_pub=ed25519_pub,
            mldsa65_pub=mldsa65_pub,
            kem_pub=kem_pub,
            expires_at=expires_at,
            pending_device_id=payload.device.device_id,
        )
        await self._session.commit()
        return QrCreateResponse(
            qr_session_id=qr.qr_session_id,
            pending_device_id=qr.pending_device_id,
            expires_at=qr.expires_at,
        )

    async def endorse_qr_device(
        self,
        *,
        actor_user: User,
        actor_device: UserDevice,
        payload: DeviceEndorseRequest,
        tls_group: str,
        client_ip: str | None,
    ) -> DeviceSummaryResponse:
        """已登录设备扫码校验并签发跨设备 ML-DSA 背书证书，正式激活新桌面端公钥。"""
        now = _utc_now()
        qr = await self._auth.get_qr_session(payload.qr_session_id)
        if qr is None:
            raise AppError(code=ErrorCode.NOT_FOUND, message="扫码会话不存在。", status_code=404)
        if qr.status != QrSessionStatus.PENDING.value or _as_utc(qr.expires_at) <= now:
            raise AppError(
                code=ErrorCode.CONFLICT,
                message="扫码会话已过期或已被处理，请刷新二维码。",
                status_code=409,
            )

        ed25519_sig = decode_exact_b64(
            payload.ed25519_sig,
            expected_len=ED25519_SIG_BYTES,
            field_name="ed25519_sig",
        )
        mldsa65_sig = decode_exact_b64(
            payload.mldsa65_sig,
            expected_len=MLDSA65_SIG_BYTES,
            field_name="mldsa65_sig",
        )
        message = build_device_endorsement_message(
            new_device_id=qr.pending_device_id,
            user_id=actor_user.id,
            issued_at_ms=payload.issued_at_ms,
            new_ed25519_pub=qr.ed25519_pub,
            new_mldsa65_pub=qr.mldsa65_pub,
        )
        verified = await self._verifier.verify(
            ed25519_pub=actor_device.ed25519_pub,
            mldsa65_pub=actor_device.mldsa65_pub,
            message=message,
            ed25519_sig=ed25519_sig,
            mldsa65_sig=mldsa65_sig,
        )
        if not verified:
            raise AppError(
                code=ErrorCode.SIGNATURE_INVALID,
                message="跨设备背书签名校验失败。",
                status_code=403,
            )

        packed_sig = pack_hybrid_signature(ed25519_sig=ed25519_sig, mldsa65_sig=mldsa65_sig)
        new_device = await self._auth.create_device(
            user_id=actor_user.id,
            platform=qr.platform,
            device_name=qr.device_name,
            ed25519_pub=qr.ed25519_pub,
            mldsa65_pub=qr.mldsa65_pub,
            kem_pub=qr.kem_pub,
            device_id=qr.pending_device_id,
            endorsement_sig=packed_sig,
            endorsed_by_device_id=actor_device.device_id,
        )
        qr.status = QrSessionStatus.ENDORSED.value
        qr.endorsed_user_id = actor_user.id
        qr.endorsed_by_device_id = actor_device.device_id
        qr.endorsement_sig = packed_sig

        await self._auth.add_audit_log(
            actor_user_id=actor_user.id,
            actor_device_id=actor_device.device_id,
            action="device_endorsed",
            target_type="device",
            target_id=str(new_device.device_id),
            target_digest={
                "qr_session_id": str(qr.qr_session_id),
                "platform": new_device.platform,
                "device_name": new_device.device_name,
            },
            signature=packed_sig,
            client_ip=client_ip,
            tls_group=tls_group,
        )
        await self._session.commit()
        _LOGGER.info(
            "device_endorsed",
            user_id=str(actor_user.id),
            actor_device_id=str(actor_device.device_id),
            new_device_id=str(new_device.device_id),
        )
        return _to_device_summary(new_device)

    async def verify_and_audit_high_risk_action(
        self,
        *,
        actor_user: User,
        actor_device: UserDevice,
        action: str,
        target_type: str,
        target_id: str,
        params: dict[str, Any],
        action_proof: ActionProofSchema,
        tls_group: str,
        client_ip: str | None,
    ) -> bytes:
        """校验高危操作的 Ed25519 + ML-DSA-65 二次签名并在当前事务写入审计日志。

        SECURITY: 供吊销设备、群主转让/解散、重置沙箱与全部 /v1/admin/* 写接口统一复用。
        """
        now = _utc_now()
        now_ms = int(now.timestamp() * 1000)
        if action_proof.device_id != actor_device.device_id:
            raise AppError(
                code=ErrorCode.SIGNATURE_INVALID,
                message="高危签名来源设备与当前会话设备不一致。",
                status_code=403,
            )
        if abs(now_ms - action_proof.timestamp_ms) > CLOCK_SKEW_TOLERANCE_MS:
            raise AppError(
                code=ErrorCode.SIGNATURE_INVALID,
                message="高危签名时间戳超出 ±60 秒允许范围。",
                status_code=403,
            )

        nonce, ed25519_sig, mldsa65_sig = action_proof.decode_parts()
        consumed = await self._auth.consume_challenge_atomically(
            nonce=nonce,
            device_id=actor_device.device_id,
            allowed_purposes=(ChallengePurpose.HIGH_RISK_ACTION,),
            now=now,
        )
        if not consumed:
            raise AppError(
                code=ErrorCode.CHALLENGE_CONSUMED,
                message="高危操作挑战凭证无效、已过期或已被使用。",
                status_code=401,
            )

        digest = build_high_risk_action_digest(
            action=action,
            target_type=target_type,
            target_id=target_id,
            nonce=nonce,
            timestamp_ms=action_proof.timestamp_ms,
            params=params,
        )
        verified = await self._verifier.verify(
            ed25519_pub=actor_device.ed25519_pub,
            mldsa65_pub=actor_device.mldsa65_pub,
            message=digest,
            ed25519_sig=ed25519_sig,
            mldsa65_sig=mldsa65_sig,
        )
        if not verified:
            await self._session.commit()
            raise AppError(
                code=ErrorCode.SIGNATURE_INVALID,
                message="高危操作二次混合签名校验失败。",
                status_code=403,
            )

        packed_sig = pack_hybrid_signature(ed25519_sig=ed25519_sig, mldsa65_sig=mldsa65_sig)
        await self._auth.add_audit_log(
            actor_user_id=actor_user.id,
            actor_device_id=actor_device.device_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            target_digest={
                "sha256_hex": digest.hex(),
                "params": params,
            },
            signature=packed_sig,
            client_ip=client_ip,
            tls_group=tls_group,
        )
        return packed_sig

    async def list_devices(self, user_id: uuid.UUID) -> list[DeviceSummaryResponse]:
        """列出当前用户全部设备摘要。"""
        devices = await self._auth.list_user_devices(user_id)
        return [_to_device_summary(item) for item in devices]

    async def revoke_device(
        self,
        *,
        actor_user: User,
        actor_device: UserDevice,
        target_device_id: uuid.UUID,
        payload: RevokeDeviceRequest,
        tls_group: str,
        client_ip: str | None,
    ) -> DeviceSummaryResponse:
        """吊销指定设备公钥并立即失效该设备名下全部活跃会话（强制二次签名审计）。"""
        target = await self._auth.get_device_by_id(target_device_id)
        if target is None or target.user_id != actor_user.id:
            raise AppError(code=ErrorCode.NOT_FOUND, message="目标设备不存在。", status_code=404)

        await self.verify_and_audit_high_risk_action(
            actor_user=actor_user,
            actor_device=actor_device,
            action="revoke_device",
            target_type="device",
            target_id=str(target_device_id),
            params={"reason": payload.reason},
            action_proof=payload.action_proof,
            tls_group=tls_group,
            client_ip=client_ip,
        )

        now = _utc_now()
        if target.revoked_at is None:
            target.revoked_at = now
        revoked_sessions = await self._auth.revoke_all_device_sessions(
            target.device_id,
            revoked_at=now,
        )
        await self._session.commit()

        _LOGGER.warning(
            "device_revoked",
            user_id=str(actor_user.id),
            actor_device_id=str(actor_device.device_id),
            target_device_id=str(target.device_id),
            revoked_sessions=revoked_sessions,
        )
        return _to_device_summary(target)
