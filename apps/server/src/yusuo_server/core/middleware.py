"""
模块职责: 提供请求追踪中间件（X-Yusuo-Request-Id / TLS 协商组 / 访问耗时日志）与全局异常规范化处理。
关键依赖: FastAPI, Starlette, structlog。
安全不变量: 未知 500 异常对外只返回固定脱敏错误码与 request_id，绝不暴露内部异常信息或堆栈。
运维关联: 每次请求响应头均回传 X-Yusuo-Request-Id 与 X-Yusuo-TLS-Group 便于端到端排障。
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable

import structlog
from fastapi import FastAPI, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from yusuo_server.core.config import Settings
from yusuo_server.core.errors import AppError, ErrorCode, ErrorResponse
from yusuo_server.core.ids import new_uuid7
from yusuo_server.core.logging import get_logger

_LOGGER = get_logger(__name__)


def _get_request_id(request: Request) -> str:
    """从请求状态读取或兜底生成当前请求的唯一追踪 ID。"""
    req_id = getattr(request.state, "request_id", None)
    if isinstance(req_id, str) and req_id:
        return req_id
    generated = f"req_{new_uuid7().hex[:16]}"
    request.state.request_id = generated
    return generated


def register_middleware_and_handlers(app: FastAPI, settings: Settings) -> None:
    """向 FastAPI 应用挂载请求上下文中间件与全局统一异常处理器。

    Args:
        app: 目标 FastAPI 应用实例。
        settings: 全局运行时配置。
    """

    @app.middleware("http")
    async def request_context_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """为每个请求绑定唯一追踪 ID、可信 TLS 组上下文并输出结构化访问耗时日志。"""
        incoming_id = request.headers.get("X-Yusuo-Request-Id", "").strip()
        # SECURITY: 限制客户端传入的追踪 ID 长度与字符集，防止日志注入攻击
        if incoming_id and len(incoming_id) <= 64 and incoming_id.isascii():
            request_id = incoming_id
        else:
            request_id = f"req_{new_uuid7().hex[:16]}"

        # SECURITY: 该头仅在生产环境由同机 Caddy / openHiTLS 剥离外部伪造头后注入
        tls_group = request.headers.get(settings.trusted_tls_header, "unknown").strip() or "unknown"

        request.state.request_id = request_id
        request.state.tls_group = tls_group

        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(
            request_id=request_id,
            tls_group=tls_group,
        )

        start_ns = time.perf_counter_ns()
        response = await call_next(request)
        duration_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 2)

        response.headers["X-Yusuo-Request-Id"] = request_id
        response.headers["X-Yusuo-TLS-Group"] = tls_group

        # WHY: 跳过高频 /healthz 探针的 INFO 刷屏日志，仅记录异常探针或业务请求
        if request.url.path != "/healthz" or response.status_code >= 400:
            _LOGGER.info(
                "http_request_completed",
                method=request.method,
                path=request.url.path,
                status_code=response.status_code,
                duration_ms=duration_ms,
            )
        return response

    @app.exception_handler(AppError)
    async def handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        """将可预期业务异常转换为全局标准错误信封。"""
        request_id = _get_request_id(request)
        _LOGGER.warning(
            "app_error_raised",
            error_code=exc.code.value,
            status_code=exc.status_code,
            path=request.url.path,
        )
        payload = ErrorResponse(
            code=exc.code.value,
            message=exc.message,
            request_id=request_id,
            details=exc.details,
        )
        return JSONResponse(status_code=exc.status_code, content=payload.model_dump())

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request,
        exc: RequestValidationError,
    ) -> JSONResponse:
        """将 Pydantic 请求校验错误归一化为 COMMON_VALIDATION_ERROR 信封。"""
        request_id = _get_request_id(request)
        fields = [
            {
                "loc": ".".join(str(part) for part in err.get("loc", ())),
                "msg": str(err.get("msg", "")),
            }
            for err in exc.errors()
        ]
        payload = ErrorResponse(
            code=ErrorCode.VALIDATION_ERROR.value,
            message="请求参数校验未通过，请检查输入字段。",
            request_id=request_id,
            details={"fields": fields},
        )
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content=payload.model_dump(),
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(
        request: Request,
        exc: StarletteHTTPException,
    ) -> JSONResponse:
        """统一包装框架级 HTTP 异常（如 404/405）以保持响应结构一致。"""
        request_id = _get_request_id(request)
        code = (
            ErrorCode.NOT_FOUND.value
            if exc.status_code == status.HTTP_404_NOT_FOUND
            else ErrorCode.BAD_REQUEST.value
        )
        payload = ErrorResponse(
            code=code,
            message=str(exc.detail) if exc.detail else "请求无法完成。",
            request_id=request_id,
            details={},
        )
        return JSONResponse(status_code=exc.status_code, content=payload.model_dump())

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        """兜底拦截未处理异常：记录完整结构化错误日志，对外仅返回脱敏信封。"""
        request_id = _get_request_id(request)
        _LOGGER.error(
            "unhandled_server_exception",
            path=request.url.path,
            exc_info=exc,
        )
        payload = ErrorResponse(
            code=ErrorCode.INTERNAL_ERROR.value,
            message="服务内部发生意外错误，请携带 request_id 联系管理员排查。",
            request_id=request_id,
            details={},
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=payload.model_dump(),
        )
