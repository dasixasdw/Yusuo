"""
模块职责: 定义唯一云端 OpenAI 兼容网关的配置、测试、对话与配额 Pydantic v2 Schema。
关键依赖: Pydantic v2。
安全不变量: 所有响应模型仅返回脱敏掩码 api_key_masked，严禁包含明文 api_key 字段。
运维关联: 预设供应商与 docs/05-sandbox-ai-and-admin/02-ai-gateway-and-super-admin.md 保持一致。
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class AiProviderPreset(StrEnum):
    """超管后台可选的 OpenAI 兼容供应商预设。"""

    OPENAI = "openai"
    DEEPSEEK = "deepseek"
    HUNYUAN = "hunyuan"
    QWEN = "qwen"
    SILICONFLOW = "siliconflow"
    CUSTOM = "custom"


class AiConfigSettingsData(BaseModel):
    """写入 system_settings.value_json 的非敏感 AI 配置结构。"""

    enabled: bool = Field(default=False, description="全局 AI 功能总开关")
    provider_preset: AiProviderPreset = Field(default=AiProviderPreset.DEEPSEEK)
    base_url: str = Field(
        default="https://api.deepseek.com/v1",
        max_length=512,
        description="OpenAI 兼容 API 根地址",
    )
    default_model: str = Field(default="deepseek-chat", min_length=1, max_length=128)
    temperature: float = Field(default=0.7, ge=0.0, le=2.0)
    max_tokens: int = Field(default=4096, ge=64, le=128000)
    timeout_seconds: int = Field(default=60, ge=5, le=300)
    daily_user_request_limit: int = Field(default=200, ge=1, le=100000)
    daily_user_token_limit: int = Field(default=200000, ge=1000, le=50000000)
    content_moderation_enabled: bool = Field(default=True)

    @field_validator("base_url")
    @classmethod
    def _validate_base_url(cls, value: str) -> str:
        """校验上游根地址必须使用 HTTP/HTTPS 且去除尾部多余斜杠。"""
        cleaned = value.strip().rstrip("/")
        if not cleaned.startswith(("https://", "http://")):
            raise ValueError("base_url 必须以 https:// 或 http:// 开头")
        return cleaned


class AiConfigPublicResponse(AiConfigSettingsData):
    """超级管理员查看 AI 配置的脱敏响应模型。"""

    has_api_key: bool = Field(..., description="是否已配置加密 API Key")
    api_key_masked: str | None = Field(default=None, description="脱敏掩码（如 sk-****9f2a）")
    updated_at: datetime | None = None


class AiConfigUpdatePayload(AiConfigSettingsData):
    """超级管理员更新唯一 OpenAI 兼容配置的业务参数。"""

    api_key: str | None = Field(
        default=None,
        min_length=4,
        max_length=512,
        description="新的明文 API Key；留空则保留当前已加密存储的密钥不变",
    )


class AiConfigTestRequest(BaseModel):
    """超管连通性探测请求（可留空测当前生效配置，或传入候选参数保存前预检）。"""

    base_url: str | None = Field(default=None, max_length=512)
    default_model: str | None = Field(default=None, max_length=128)
    api_key: str | None = Field(default=None, max_length=512)


class AiConfigTestResponse(BaseModel):
    """超管一键连通性测试结果。"""

    ok: bool
    base_url: str
    model: str
    latency_ms: int
    reply_preview: str | None = None
    error_message: str | None = None


class ChatMessageItem(BaseModel):
    """OpenAI 兼容单条对话消息。"""

    role: Literal["system", "user", "assistant"]
    content: str = Field(..., min_length=1, max_length=32000)


class AiChatRequest(BaseModel):
    """客户端发起 SSE 流式 AI 对话的请求体。"""

    messages: list[ChatMessageItem] = Field(..., min_length=1, max_length=64)
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    max_tokens: int | None = Field(default=None, ge=16, le=32768)


class AiQuotaResponse(BaseModel):
    """当前用户当日 AI 额度与启用模型状态响应。"""

    enabled: bool
    default_model: str
    requests_used: int
    requests_limit: int
    tokens_used: int
    tokens_limit: int
