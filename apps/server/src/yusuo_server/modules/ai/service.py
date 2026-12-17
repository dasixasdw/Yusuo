"""
模块职责: 实现唯一云端 OpenAI 兼容网关核心服务（热加载内存快照、内容安全审核、SSE 流式转发、一键测通与日配额管控）。
关键依赖: httpx.AsyncClient, yusuo_server.core.crypto, AiRepository。
安全不变量:
  1. 解密后的明文 api_key 仅在进程内存快照与单次 httpx 请求头中瞬时使用，严禁写入日志、审计摘要或异常文本。
  2. 内容安全审核开启时，用户输入必须先通过合规检查再发往上游大模型。
运维关联: 超管保存新配置后原子替换 AiRuntimeConfigCache，实现零重启热切换 AI 提供商与 API Key。
"""

from __future__ import annotations

import json
import time
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol

import httpx
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from yusuo_server.core.config import Settings
from yusuo_server.core.crypto import (
    SecretDecryptionError,
    decrypt_secret,
    encrypt_secret,
    mask_api_key,
)
from yusuo_server.core.errors import AppError, ErrorCode
from yusuo_server.core.logging import get_logger
from yusuo_server.modules.ai.repo import AI_CONFIG_SETTING_KEY, AiRepository
from yusuo_server.modules.ai.schemas import (
    AiChatRequest,
    AiConfigPublicResponse,
    AiConfigSettingsData,
    AiConfigTestRequest,
    AiConfigTestResponse,
    AiConfigUpdatePayload,
    AiQuotaResponse,
)

_LOGGER = get_logger(__name__)


class ContentModerator(Protocol):
    """内容安全审核抽象协议（预留接入腾讯云 TMS 文本审核 SDK）。"""

    async def check_text(self, text: str) -> tuple[bool, str | None]:
        """校验文本是否合规。

        Returns:
            ``(is_allowed, reject_reason)`` 二元组。
        """
        ...


class DefaultAllowModerator:
    """默认开发/本地放行审核器（生产接入腾讯云 TMS 时经 DI 替换）。

    # TODO(Stage 4/Ops): 接入腾讯云 TMS 文本内容安全 SDK（通过 asyncio.to_thread 调用）。
    """

    async def check_text(self, text: str) -> tuple[bool, str | None]:
        """默认放行非空文本。"""
        _ = text
        return True, None


@dataclass(frozen=True, slots=True)
class AiRuntimeConfig:
    """进程内存中原子替换的已解密 AI 运行态快照。"""

    settings_data: AiConfigSettingsData
    api_key_plain: str | None
    api_key_masked: str | None
    updated_at: datetime | None


class AiRuntimeConfigCache:
    """进程级唯一 AI 配置热缓存（超管更新后毫秒生效，无需重启容器）。"""

    def __init__(self) -> None:
        self._snapshot: AiRuntimeConfig | None = None

    def get(self) -> AiRuntimeConfig | None:
        """读取当前进程内存快照。"""
        return self._snapshot

    def set(self, snapshot: AiRuntimeConfig) -> None:
        """原子替换当前进程内存快照。"""
        self._snapshot = snapshot

    def invalidate(self) -> None:
        """清空内存缓存，强制下次请求重新从 PostgreSQL 加载。"""
        self._snapshot = None


def _format_sse(event_name: str, data: dict[str, object]) -> str:
    """按标准 SSE 帧格式编码事件字符串。"""
    encoded = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    return f"event: {event_name}\ndata: {encoded}\n\n"


class AiService:
    """唯一云端 OpenAI 兼容网关业务服务。"""

    def __init__(
        self,
        *,
        session: AsyncSession,
        session_factory: async_sessionmaker[AsyncSession],
        settings: Settings,
        cache: AiRuntimeConfigCache,
        http_client: httpx.AsyncClient,
        moderator: ContentModerator,
    ) -> None:
        """初始化 AI 网关服务。"""
        self._session = session
        self._session_factory = session_factory
        self._settings = settings
        self._cache = cache
        self._repo = AiRepository(session)
        self._http = http_client
        self._moderator = moderator

    async def load_runtime_config(self, *, force_reload: bool = False) -> AiRuntimeConfig:
        """加载并解密当前唯一云端 OpenAI 运行态配置（优先命中内存热缓存）。"""
        if not force_reload:
            cached = self._cache.get()
            if cached is not None:
                return cached

        row = await self._repo.get_ai_setting_row()
        if row is None:
            empty_snapshot = AiRuntimeConfig(
                settings_data=AiConfigSettingsData(),
                api_key_plain=None,
                api_key_masked=None,
                updated_at=None,
            )
            self._cache.set(empty_snapshot)
            return empty_snapshot

        parsed_settings = AiConfigSettingsData.model_validate(row.value_json)
        api_key_plain: str | None = None
        api_key_masked: str | None = None

        if row.encrypted_secret is not None:
            try:
                master_key = self._settings.get_master_key_bytes()
                api_key_plain = decrypt_secret(
                    row.encrypted_secret,
                    key=master_key,
                    aad=AI_CONFIG_SETTING_KEY,
                )
                api_key_masked = mask_api_key(api_key_plain)
            except (ValueError, SecretDecryptionError) as exc:
                # OPS: 主密钥变更或密文损坏时记录明确错误事件但不泄露任何密钥材料
                _LOGGER.error("ai_secret_decrypt_failed", error_type=type(exc).__name__)
                raise AppError(
                    code=ErrorCode.INTERNAL_ERROR,
                    message="云端 AI 密钥解密失败，请检查宿主机 YUSUO_MASTER_KEY 配置。",
                    status_code=500,
                ) from exc

        snapshot = AiRuntimeConfig(
            settings_data=parsed_settings,
            api_key_plain=api_key_plain,
            api_key_masked=api_key_masked,
            updated_at=row.updated_at,
        )
        self._cache.set(snapshot)
        return snapshot

    async def get_public_config(self) -> AiConfigPublicResponse:
        """返回面向超级管理员控制台的脱敏 AI 配置。"""
        cfg = await self.load_runtime_config()
        return AiConfigPublicResponse(
            **cfg.settings_data.model_dump(),
            has_api_key=cfg.api_key_plain is not None,
            api_key_masked=cfg.api_key_masked,
            updated_at=cfg.updated_at,
        )

    async def update_config(
        self,
        *,
        payload: AiConfigUpdatePayload,
        actor_user_id: uuid.UUID,
    ) -> tuple[AiConfigPublicResponse, bool]:
        """加密保存唯一云端 OpenAI 配置并立即热刷新内存缓存（不提交事务，由调用方统一提交审计事务）。

        Returns:
            ``(脱敏配置响应, 是否轮换了 API Key)``。
        """
        existing_row = await self._repo.get_ai_setting_row()
        encrypted_secret = existing_row.encrypted_secret if existing_row is not None else None
        key_rotated = False

        if payload.api_key is not None:
            # SECURITY: 强制使用 YUSUO_MASTER_KEY + AAD='ai.openai_config' 经 AES-256-GCM 加密存库
            try:
                master_key = self._settings.get_master_key_bytes()
            except ValueError as exc:
                raise AppError(
                    code=ErrorCode.SERVICE_UNAVAILABLE,
                    message="服务端未配置合法的 32 字节 YUSUO_MASTER_KEY，无法保存加密 API Key。",
                    status_code=503,
                ) from exc
            encrypted_secret = encrypt_secret(
                payload.api_key.strip(),
                key=master_key,
                aad=AI_CONFIG_SETTING_KEY,
            )
            key_rotated = True

        settings_data = AiConfigSettingsData.model_validate(payload.model_dump(exclude={"api_key"}))
        row = await self._repo.upsert_ai_setting(
            value_json=settings_data.model_dump(mode="json"),
            encrypted_secret=encrypted_secret,
            updated_by=actor_user_id,
        )

        # OPS: 立即刷新进程内存快照实现热生效，无需重启 FastAPI
        plain_key: str | None = None
        masked_key: str | None = None
        if payload.api_key is not None:
            plain_key = payload.api_key.strip()
            masked_key = mask_api_key(plain_key)
        elif encrypted_secret is not None:
            plain_key = decrypt_secret(
                encrypted_secret,
                key=self._settings.get_master_key_bytes(),
                aad=AI_CONFIG_SETTING_KEY,
            )
            masked_key = mask_api_key(plain_key)

        snapshot = AiRuntimeConfig(
            settings_data=settings_data,
            api_key_plain=plain_key,
            api_key_masked=masked_key,
            updated_at=row.updated_at,
        )
        self._cache.set(snapshot)

        public_resp = AiConfigPublicResponse(
            **settings_data.model_dump(),
            has_api_key=plain_key is not None,
            api_key_masked=masked_key,
            updated_at=row.updated_at,
        )
        return public_resp, key_rotated

    async def test_connectivity(self, payload: AiConfigTestRequest) -> AiConfigTestResponse:
        """向当前或候选 OpenAI 兼容接口发起 1-token 连通性探测（10 秒超时）。"""
        current = await self.load_runtime_config()
        target_base = (payload.base_url or current.settings_data.base_url).strip().rstrip("/")
        target_model = (payload.default_model or current.settings_data.default_model).strip()
        target_key = (
            payload.api_key.strip()
            if payload.api_key and payload.api_key.strip()
            else current.api_key_plain
        )

        if not target_key:
            return AiConfigTestResponse(
                ok=False,
                base_url=target_base,
                model=target_model,
                latency_ms=0,
                error_message="尚未配置 OpenAI 格式 API Key。",
            )

        start_ns = time.perf_counter_ns()
        try:
            resp = await self._http.post(
                f"{target_base}/chat/completions",
                headers={
                    "Authorization": f"Bearer {target_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": target_model,
                    "messages": [{"role": "user", "content": "ping"}],
                    "max_tokens": 1,
                    "stream": False,
                },
                timeout=10.0,
            )
            latency_ms = int((time.perf_counter_ns() - start_ns) / 1_000_000)
            if resp.status_code >= 400:
                return AiConfigTestResponse(
                    ok=False,
                    base_url=target_base,
                    model=target_model,
                    latency_ms=latency_ms,
                    error_message=f"上游接口返回 HTTP {resp.status_code}",
                )
            body = resp.json()
            preview = (
                str(body.get("choices", [{}])[0].get("message", {}).get("content", ""))[:120]
                if isinstance(body, dict)
                else ""
            )
            return AiConfigTestResponse(
                ok=True,
                base_url=target_base,
                model=target_model,
                latency_ms=latency_ms,
                reply_preview=preview or "ok",
            )
        except Exception as exc:
            latency_ms = int((time.perf_counter_ns() - start_ns) / 1_000_000)
            # SECURITY: 仅返回异常类型，杜绝把底层请求头中的 Bearer API Key 暴露出去
            _LOGGER.warning("ai_connectivity_test_failed", error_type=type(exc).__name__)
            return AiConfigTestResponse(
                ok=False,
                base_url=target_base,
                model=target_model,
                latency_ms=latency_ms,
                error_message=f"上游连接异常（{type(exc).__name__}）",
            )

    async def get_user_quota(self, user_id: uuid.UUID) -> AiQuotaResponse:
        """查询当前用户当日 AI 额度消耗与全局启用状态。"""
        cfg = await self.load_runtime_config()
        today = datetime.now(UTC).date()
        usage = await self._repo.get_daily_usage(user_id=user_id, usage_date=today)
        return AiQuotaResponse(
            enabled=cfg.settings_data.enabled and cfg.api_key_plain is not None,
            default_model=cfg.settings_data.default_model,
            requests_used=usage.request_count if usage else 0,
            requests_limit=cfg.settings_data.daily_user_request_limit,
            tokens_used=usage.total_tokens if usage else 0,
            tokens_limit=cfg.settings_data.daily_user_token_limit,
        )

    async def prepare_chat_stream(
        self,
        *,
        user_id: uuid.UUID,
        payload: AiChatRequest,
    ) -> AsyncIterator[str]:
        """校验 AI 开关、日配额与内容安全后，返回上游 OpenAI SSE 流式转发迭代器。

        Raises:
            AppError: 未开启返回 503，超日额度返回 429，内容违规返回 400。
        """
        cfg = await self.load_runtime_config()
        if not cfg.settings_data.enabled or not cfg.api_key_plain:
            raise AppError(
                code=ErrorCode.SERVICE_UNAVAILABLE,
                message="云端 AI 对话暂未启用或尚未由超级管理员配置模型密钥。",
                status_code=503,
            )

        today = datetime.now(UTC).date()
        usage = await self._repo.get_daily_usage(user_id=user_id, usage_date=today)
        if usage is not None and (
            usage.request_count >= cfg.settings_data.daily_user_request_limit
            or usage.total_tokens >= cfg.settings_data.daily_user_token_limit
        ):
            raise AppError(
                code=ErrorCode.RATE_LIMITED,
                message="今日 AI 对话额度已达上限，请明日再试或联系管理员调整。",
                status_code=429,
                details={
                    "requests_used": usage.request_count,
                    "requests_limit": cfg.settings_data.daily_user_request_limit,
                    "tokens_used": usage.total_tokens,
                    "tokens_limit": cfg.settings_data.daily_user_token_limit,
                },
            )

        if cfg.settings_data.content_moderation_enabled:
            # SECURITY: 开启合规审核时，用户输入发往上游大模型前必须先通过内容安全检测
            user_prompt_text = "\n".join(
                msg.content for msg in payload.messages if msg.role == "user"
            )
            allowed, reject_reason = await self._moderator.check_text(user_prompt_text)
            if not allowed:
                raise AppError(
                    code=ErrorCode.BAD_REQUEST,
                    message=reject_reason or "输入内容未通过安全合规审核。",
                    status_code=400,
                )

        request_body = {
            "model": cfg.settings_data.default_model,
            "messages": [msg.model_dump() for msg in payload.messages],
            "temperature": (
                payload.temperature
                if payload.temperature is not None
                else cfg.settings_data.temperature
            ),
            "max_tokens": min(
                payload.max_tokens or cfg.settings_data.max_tokens,
                cfg.settings_data.max_tokens,
            ),
            "stream": True,
        }
        api_key_plain = cfg.api_key_plain
        base_url = cfg.settings_data.base_url
        model_name = cfg.settings_data.default_model
        timeout_sec = float(cfg.settings_data.timeout_seconds)

        async def _stream_generator() -> AsyncIterator[str]:
            total_tokens = 0
            emitted_chars = 0
            try:
                async with self._http.stream(
                    "POST",
                    f"{base_url}/chat/completions",
                    headers={
                        "Authorization": f"Bearer {api_key_plain}",
                        "Content-Type": "application/json",
                    },
                    json=request_body,
                    timeout=timeout_sec,
                ) as upstream_resp:
                    if upstream_resp.status_code >= 400:
                        yield _format_sse(
                            "error",
                            {
                                "code": ErrorCode.SERVICE_UNAVAILABLE.value,
                                "message": f"上游模型服务异常（HTTP {upstream_resp.status_code}）。",
                            },
                        )
                        return

                    async for raw_line in upstream_resp.aiter_lines():
                        line = raw_line.strip()
                        if not line or not line.startswith("data:"):
                            continue
                        data_part = line[len("data:") :].strip()
                        if data_part == "[DONE]":
                            break
                        try:
                            chunk_obj = json.loads(data_part)
                        except json.JSONDecodeError:
                            continue

                        usage_obj = chunk_obj.get("usage")
                        if isinstance(usage_obj, dict) and isinstance(
                            usage_obj.get("total_tokens"), int
                        ):
                            total_tokens = int(usage_obj["total_tokens"])

                        choices = chunk_obj.get("choices")
                        if isinstance(choices, list) and choices:
                            delta = choices[0].get("delta")
                            if isinstance(delta, dict):
                                content = delta.get("content")
                                if isinstance(content, str) and content:
                                    emitted_chars += len(content)
                                    yield _format_sse("delta", {"content": content})

                # WHY: 若上游流式接口未回传精确 usage，按保守估算计入 Token 避免配额绕过
                if total_tokens <= 0:
                    prompt_chars = sum(len(m.content) for m in payload.messages)
                    total_tokens = max(1, (prompt_chars + emitted_chars) // 2)

                # WHY: 流式响应执行期请求级 DB Session 可能已关闭，使用独立短事务落库计量
                async with self._session_factory() as usage_session:
                    usage_repo = AiRepository(usage_session)
                    await usage_repo.increment_daily_usage(
                        user_id=user_id,
                        usage_date=today,
                        requests_delta=1,
                        tokens_delta=total_tokens,
                    )
                    await usage_session.commit()

                yield _format_sse(
                    "done",
                    {"model": model_name, "total_tokens": total_tokens},
                )
            except Exception as exc:
                _LOGGER.warning("ai_stream_interrupted", error_type=type(exc).__name__)
                yield _format_sse(
                    "error",
                    {
                        "code": ErrorCode.SERVICE_UNAVAILABLE.value,
                        "message": "AI 流式传输意外中断，请稍后重试。",
                    },
                )

        return _stream_generator()
