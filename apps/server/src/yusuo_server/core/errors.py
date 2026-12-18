"""
模块职责: 定义全局唯一业务错误码枚举、异常基类与标准错误响应信封。
关键依赖: Pydantic v2。
安全不变量: 5xx 未知错误绝不向外部客户端泄露内部堆栈、SQL 或配置详情。
运维关联: 所有错误响应必带 request_id，可直接按 request_id 在 structlog 日志中 1 秒定位根因。
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class ErrorCode(StrEnum):
    """全局统一业务错误码目录（严格遵循 <模块前缀>_<具体原因> 全大写规范）。"""

    # 通用与系统
    BAD_REQUEST = "COMMON_BAD_REQUEST"
    VALIDATION_ERROR = "COMMON_VALIDATION_ERROR"
    NOT_FOUND = "COMMON_NOT_FOUND"
    CONFLICT = "COMMON_CONFLICT"
    RATE_LIMITED = "COMMON_RATE_LIMITED"
    INTERNAL_ERROR = "COMMON_INTERNAL_ERROR"
    SERVICE_UNAVAILABLE = "COMMON_SERVICE_UNAVAILABLE"

    # 认证、授权与抗量子签名
    UNAUTHORIZED = "AUTH_UNAUTHORIZED"
    FORBIDDEN = "AUTH_FORBIDDEN"
    CHALLENGE_CONSUMED = "AUTH_CHALLENGE_CONSUMED"
    PASSWORD_CHANGE_REQUIRED = "AUTH_PASSWORD_CHANGE_REQUIRED"  # noqa: S105
    SIGNATURE_REQUIRED = "AUTH_SIGNATURE_REQUIRED"
    SIGNATURE_INVALID = "AUTH_SIGNATURE_INVALID"
    DEVICE_REVOKED = "AUTH_DEVICE_REVOKED"

    # 存储与配额
    QUOTA_EXCEEDED = "STORAGE_QUOTA_EXCEEDED"
    SIZE_MISMATCH = "STORAGE_SIZE_MISMATCH"
    CHECKSUM_MISMATCH = "STORAGE_CHECKSUM_MISMATCH"
    WATERMARK_CRITICAL = "STORAGE_WATERMARK_CRITICAL"
    STORAGE_BACKEND_ERROR = "STORAGE_BACKEND_ERROR"

    # 聊天与群组
    RECALL_WINDOW_EXPIRED = "CHAT_RECALL_WINDOW_EXPIRED"
    E2EE_PROTOCOL_UNAVAILABLE = "CHAT_E2EE_PROTOCOL_UNAVAILABLE"
    E2EE_CIPHERTEXT_REQUIRED = "CHAT_E2EE_CIPHERTEXT_REQUIRED"

    # 群组远程沙箱
    SANDBOX_E2EE_CONFLICT = "SANDBOX_E2EE_CONFLICT"
    SANDBOX_CAPACITY_REJECTED = "SANDBOX_CAPACITY_REJECTED"


class ErrorResponse(BaseModel):
    """全局标准 REST 错误响应信封。"""

    code: str = Field(..., description="机器可读的全局唯一业务错误码")
    message: str = Field(..., description="面向终端用户或调用方的简洁中文错误说明")
    request_id: str = Field(..., description="本次请求唯一追踪 ID，对应 X-Yusuo-Request-Id")
    details: dict[str, Any] = Field(default_factory=dict, description="可选结构化错误上下文")


class AppError(Exception):
    """全业务域统一可预期异常基类。

    在 service 层抛出本异常后，由全局异常处理器统一转换为 ``ErrorResponse`` JSON。
    """

    def __init__(
        self,
        *,
        code: ErrorCode,
        message: str,
        status_code: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        """初始化业务异常。

        Args:
            code: 标准业务错误码。
            message: 人类可读错误说明（严禁包含敏感密钥或内部 SQL）。
            status_code: 语义化 HTTP 状态码（如 400/401/403/404/409/429/503）。
            details: 可选结构化附加信息（如配额数值、重试秒数）。
        """
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.details = details or {}
