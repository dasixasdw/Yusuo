"""
模块职责: 提供 Stage 2 认证与审计表的异步仓储操作（设备、会话、原子挑战消费、扫码会话与审计落库）。
关键依赖: SQLAlchemy 2.0 AsyncSession, auth ORM 模型。
安全不变量:
  1. auth_challenges.nonce 必须通过单条 SQL UPDATE ... WHERE consumed_at IS NULL RETURNING 原子消费。
  2. 设备吊销时须在同一事务内吊销该设备下全部活跃对称会话。
运维关联: 全部高频查询均命中 0002 迁移建立的复合索引。
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from yusuo_server.modules.auth.models import (
    AuthChallenge,
    ChallengePurpose,
    DeviceSession,
    QrLoginSession,
    QrSessionStatus,
    SecurityAuditLog,
    UserDevice,
)


def _utc_now() -> datetime:
    """返回 UTC 当前时间戳。"""
    return datetime.now(UTC)


class AuthRepository:
    """认证与安全审计异步仓储层。"""

    def __init__(self, session: AsyncSession) -> None:
        """绑定当前请求作用域的异步数据库会话。"""
        self._session = session

    async def get_device_by_id(self, device_id: uuid.UUID) -> UserDevice | None:
        """按设备 UUIDv7 查询设备记录。"""
        stmt = select(UserDevice).where(UserDevice.device_id == device_id)
        return await self._session.scalar(stmt)

    async def list_user_devices(self, user_id: uuid.UUID) -> list[UserDevice]:
        """按创建时间倒序列出指定账号的全部设备（含已吊销以便安全审计）。"""
        stmt = (
            select(UserDevice)
            .where(UserDevice.user_id == user_id)
            .order_by(UserDevice.created_at.desc())
        )
        rows = await self._session.scalars(stmt)
        return list(rows.all())

    async def create_device(
        self,
        *,
        user_id: uuid.UUID,
        platform: str,
        device_name: str,
        ed25519_pub: bytes,
        mldsa65_pub: bytes,
        kem_pub: bytes | None = None,
        allow_p2p: bool = True,
        device_id: uuid.UUID | None = None,
        endorsement_sig: bytes | None = None,
        endorsed_by_device_id: uuid.UUID | None = None,
    ) -> UserDevice:
        """向会话添加新设备公钥记录。"""
        device = UserDevice(
            user_id=user_id,
            platform=platform,
            device_name=device_name,
            ed25519_pub=ed25519_pub,
            mldsa65_pub=mldsa65_pub,
            kem_pub=kem_pub,
            allow_p2p=allow_p2p,
            endorsement_sig=endorsement_sig,
            endorsed_by_device_id=endorsed_by_device_id,
            last_seen_at=_utc_now(),
        )
        if device_id is not None:
            device.device_id = device_id
        self._session.add(device)
        await self._session.flush()
        return device

    async def create_session(
        self,
        *,
        token_hash: bytes,
        user_id: uuid.UUID,
        device_id: uuid.UUID,
        tls_group: str,
        expires_at: datetime,
    ) -> DeviceSession:
        """写入 15 分钟短效 256-bit 对称会话令牌摘要。"""
        session_row = DeviceSession(
            token_hash=token_hash,
            user_id=user_id,
            device_id=device_id,
            tls_group=tls_group,
            expires_at=expires_at,
        )
        self._session.add(session_row)
        await self._session.flush()
        return session_row

    async def get_session_by_token_hash(self, token_hash: bytes) -> DeviceSession | None:
        """按 32 字节 SHA-256 令牌摘要查询会话。"""
        stmt = select(DeviceSession).where(DeviceSession.token_hash == token_hash)
        return await self._session.scalar(stmt)

    async def revoke_session(self, token_hash: bytes, *, revoked_at: datetime) -> None:
        """立即吊销单个对称会话令牌（登出或切换 TLS 算法时调用）。"""
        stmt = (
            update(DeviceSession)
            .where(DeviceSession.token_hash == token_hash, DeviceSession.revoked_at.is_(None))
            .values(revoked_at=revoked_at)
        )
        await self._session.execute(stmt)

    async def revoke_all_device_sessions(
        self, device_id: uuid.UUID, *, revoked_at: datetime
    ) -> int:
        """立即吊销指定设备名下的全部活跃会话并返回受影响条数。"""
        stmt = (
            update(DeviceSession)
            .where(DeviceSession.device_id == device_id, DeviceSession.revoked_at.is_(None))
            .values(revoked_at=revoked_at)
        )
        result = await self._session.execute(stmt)
        return int(result.rowcount or 0)  # type: ignore[attr-defined]

    async def revoke_all_user_sessions(self, user_id: uuid.UUID, *, revoked_at: datetime) -> int:
        """立即吊销指定用户全部设备的活跃会话（账号冻结/强制踢下线时使用）。"""
        stmt = (
            update(DeviceSession)
            .where(DeviceSession.user_id == user_id, DeviceSession.revoked_at.is_(None))
            .values(revoked_at=revoked_at)
        )
        result = await self._session.execute(stmt)
        return int(result.rowcount or 0)  # type: ignore[attr-defined]

    async def create_challenge(
        self,
        *,
        nonce: bytes,
        device_id: uuid.UUID,
        purpose: ChallengePurpose,
        expires_at: datetime,
    ) -> AuthChallenge:
        """写入 60 秒一次性挑战记录。"""
        challenge = AuthChallenge(
            nonce=nonce,
            device_id=device_id,
            purpose=purpose.value,
            expires_at=expires_at,
        )
        self._session.add(challenge)
        await self._session.flush()
        return challenge

    async def consume_challenge_atomically(
        self,
        *,
        nonce: bytes,
        device_id: uuid.UUID,
        allowed_purposes: tuple[ChallengePurpose, ...],
        now: datetime,
    ) -> bool:
        """原子消费一次性随机挑战 nonce，彻底杜绝并发重放攻击。

        INVARIANT: 仅当 nonce 存在、匹配设备与用途、未过期且 consumed_at IS NULL 时更新成功。
        Returns:
            成功原子消费返回 True；已消费、已过期或不匹配返回 False。
        """
        purpose_values = [p.value for p in allowed_purposes]
        stmt = (
            update(AuthChallenge)
            .where(
                AuthChallenge.nonce == nonce,
                AuthChallenge.device_id == device_id,
                AuthChallenge.purpose.in_(purpose_values),
                AuthChallenge.consumed_at.is_(None),
                AuthChallenge.expires_at > now,
            )
            .values(consumed_at=now)
            .returning(AuthChallenge.nonce)
        )
        consumed = await self._session.scalar(stmt)
        return consumed is not None

    async def create_qr_session(
        self,
        *,
        platform: str,
        device_name: str,
        ed25519_pub: bytes,
        mldsa65_pub: bytes,
        kem_pub: bytes | None,
        expires_at: datetime,
        pending_device_id: uuid.UUID | None = None,
    ) -> QrLoginSession:
        """创建桌面端扫码登录待背书临时会话。"""
        qr = QrLoginSession(
            platform=platform,
            device_name=device_name,
            ed25519_pub=ed25519_pub,
            mldsa65_pub=mldsa65_pub,
            kem_pub=kem_pub,
            status=QrSessionStatus.PENDING.value,
            expires_at=expires_at,
        )
        if pending_device_id is not None:
            qr.pending_device_id = pending_device_id
        self._session.add(qr)
        await self._session.flush()
        return qr

    async def get_qr_session(self, qr_session_id: uuid.UUID) -> QrLoginSession | None:
        """查询扫码登录临时会话。"""
        stmt = select(QrLoginSession).where(QrLoginSession.qr_session_id == qr_session_id)
        return await self._session.scalar(stmt)

    async def add_audit_log(
        self,
        *,
        actor_user_id: uuid.UUID,
        actor_device_id: uuid.UUID | None,
        action: str,
        target_type: str,
        target_id: str,
        target_digest: dict[str, Any],
        signature: bytes | None,
        client_ip: str | None,
        tls_group: str | None,
    ) -> SecurityAuditLog:
        """追加写入不可抵赖安全审计日志记录。"""
        log_row = SecurityAuditLog(
            actor_user_id=actor_user_id,
            actor_device_id=actor_device_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            target_digest=target_digest,
            signature=signature,
            client_ip=client_ip,
            tls_group=tls_group,
        )
        self._session.add(log_row)
        await self._session.flush()
        return log_row
