"""
模块职责: 配置全量 JSON 结构化运维日志（structlog）及敏感字段递归脱敏过滤器。
关键依赖: structlog, 标准库 logging/re。
安全不变量: 任何日志事件输出前必须经过脱敏处理器，彻底屏蔽密码、令牌、API Key、主密钥与聊天明文。
运维关联: 统一输出 ts/level/event/request_id/user_id/device_id/tls_group/duration_ms 便于 CLS 与 grep 检索。
"""

from __future__ import annotations

import logging
import re
import sys
from collections.abc import Mapping, MutableMapping
from typing import Any

import structlog

# SECURITY: 命中以下关键词（大小写不敏感）的日志键名一律强制替换为 [REDACTED]
_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "api_key",
    "apikey",
    "master_key",
    "private_key",
    "cookie",
    "message_plaintext",
)

# SECURITY: 即使混入自由文本字符串中的常见凭据模式也进行正则擦除
_SENSITIVE_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\bAKID[A-Za-z0-9]{16,}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"),
)

_REDACTED = "[REDACTED]"


def _is_sensitive_key(key: str) -> bool:
    """判断日志字段键名是否属于敏感凭据范畴。"""
    lowered = key.lower()
    return any(token in lowered for token in _SENSITIVE_KEY_TOKENS)


def _sanitize_value(value: Any) -> Any:
    """递归清洗字典、列表与字符串中的高敏凭据内容。"""
    if isinstance(value, Mapping):
        return {
            str(k): (_REDACTED if _is_sensitive_key(str(k)) else _sanitize_value(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_sanitize_value(item) for item in value)
    if isinstance(value, str):
        cleaned = value
        for pattern in _SENSITIVE_VALUE_PATTERNS:
            cleaned = pattern.sub(_REDACTED, cleaned)
        return cleaned
    return value


def redact_sensitive_fields(
    _logger: Any,
    _method_name: str,
    event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    """structlog 处理器：在序列化输出前对全量事件字典执行递归脱敏。

    SECURITY: 作为渲染前的强制关卡，杜绝因异常捕获或研发误打日志导致的凭据泄露。
    """
    for key in list(event_dict.keys()):
        if _is_sensitive_key(str(key)):
            event_dict[key] = _REDACTED
        else:
            event_dict[key] = _sanitize_value(event_dict[key])
    return event_dict


def _ensure_ops_envelope(
    _logger: Any,
    _method_name: str,
    event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    """确保每条日志均包含基础运维字段，便于日志平台统一建索引。"""
    event_dict.setdefault("request_id", None)
    event_dict.setdefault("user_id", None)
    event_dict.setdefault("device_id", None)
    event_dict.setdefault("tls_group", None)
    return event_dict


def configure_logging(log_level: str = "INFO") -> None:
    """初始化全局 JSON 结构化日志管道。

    Args:
        log_level: 日志级别字符串（DEBUG / INFO / WARNING / ERROR）。
    """
    numeric_level = getattr(logging, log_level.upper(), logging.INFO)

    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=numeric_level,
        force=True,
    )

    # 降低高频第三方库噪声，避免淹没核心业务与安全审计日志
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True, key="ts"),
            _ensure_ops_envelope,
            redact_sensitive_fields,
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(ensure_ascii=False),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(numeric_level),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(file=sys.stdout),
        cache_logger_on_first_use=True,
    )


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    """获取绑定模块名称的结构化日志记录器。"""
    return structlog.get_logger(name)
