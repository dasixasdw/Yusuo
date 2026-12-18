"""
模块职责: 封装腾讯云 100 GB 私有读写对象存储网关 (cos-python-sdk-v5) 与本地开发测试网关。
关键依赖: cos-python-sdk-v5 (qcloud_cos), asyncio.to_thread, core.config。
安全不变量:
  1. 默认 server_proxy 模式下严禁向客户端暴露私有桶名、COS 内外网端点或任何签名直链。
  2. 生产 COS 强制经同地域 HTTPS 内网端点 (cos-internal.<region>.myqcloud.com) 读写，0 公网流量费。
  3. 所有对象 Key 必须通过严格归一化与路径穿越校验，严禁 ../ 或前导 /。
运维关联: 支撑 /readyz 存储探针、超管后台四级桶水位 (70%/75%/85%/95%) 监控与全量定时清理任务。
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import shutil
import uuid
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from qcloud_cos import CosConfig, CosS3Client  # type: ignore[import-untyped]
from qcloud_cos.cos_exception import CosClientError, CosServiceError  # type: ignore[import-untyped]

from yusuo_server.core.config import Settings, StorageAccessMode
from yusuo_server.core.errors import AppError, ErrorCode
from yusuo_server.core.logging import get_logger
from yusuo_server.modules.storage.schemas import WatermarkLevel

_LOGGER = get_logger(__name__)

DEFAULT_STREAM_CHUNK_BYTES = 64 * 1024  # 64 KiB 异步流式缓冲块，防止 2C4G 内存堆积
_OBJECT_KEY_PATTERN = re.compile(r"^[A-Za-z0-9._/\-]{1,512}$")
_RANGE_HEADER_PATTERN = re.compile(r"^bytes=(\d*)-(\d*)$")

# 100 GB 总桶一级业务前缀（与 docs/04-storage-and-media/01-storage-drive-and-cleanup.md 保持严格一致）
KNOWN_BUCKET_PREFIXES: tuple[str, ...] = (
    "users/",
    "sandboxes/",
    "chat-media/",
    "releases/",
    "cache/",
    "backups/",
)


@dataclass(frozen=True, slots=True)
class ObjectMeta:
    """私有对象存储中单个对象的真实元数据快照。"""

    object_key: str
    size_bytes: int
    etag: str
    content_type: str = "application/octet-stream"


@dataclass(frozen=True, slots=True)
class CompletedPart:
    """分片上传合并时的单片序号与 ETag。"""

    part_number: int
    etag: str


@dataclass(frozen=True, slots=True)
class StoredObjectSummary:
    """列举桶内对象时返回的基础元数据。"""

    object_key: str
    size_bytes: int


@dataclass(frozen=True, slots=True)
class BucketUsageSnapshot:
    """100 GB 对象存储桶全量占用与四级水位评估结果。"""

    total_bytes: int
    capacity_bytes: int
    usage_ratio: float
    watermark_level: WatermarkLevel
    object_count: int
    prefix_bytes: dict[str, int] = field(default_factory=dict)


def sanitize_object_key(object_key: str) -> str:
    """规范化并严格校验对象存储 Key，彻底阻断路径穿越与非法字符。

    Raises:
        AppError: Key 为空、包含 ``..``、前导 ``/`` 或非法字符时抛出 400。
    """
    cleaned = object_key.strip()
    if (
        not cleaned
        or cleaned.startswith("/")
        or cleaned.endswith("/")
        or "//" in cleaned
        or ".." in cleaned.split("/")
        or not _OBJECT_KEY_PATTERN.match(cleaned)
    ):
        raise AppError(
            code=ErrorCode.BAD_REQUEST,
            message="非法对象存储路径标识",
            status_code=400,
        )
    return cleaned


def parse_http_range_header(range_header: str, total_size: int) -> tuple[int, int]:
    """解析标准单区间 HTTP ``Range: bytes=start-end`` 请求头。

    Args:
        range_header: 客户端传入的 Range 请求头值。
        total_size: 对象真实总字节数。

    Returns:
        闭区间 ``(start, end)``（含两端字节，满足 ``0 <= start <= end < total_size``）。

    Raises:
        AppError: Range 语法不合法或区间越界时抛出 416。
    """
    if total_size <= 0:
        raise AppError(
            code=ErrorCode.BAD_REQUEST,
            message="空对象不支持字节范围请求",
            status_code=416,
        )
    match = _RANGE_HEADER_PATTERN.match(range_header.strip())
    if match is None:
        raise AppError(
            code=ErrorCode.BAD_REQUEST,
            message="仅支持单区间 bytes Range 请求头",
            status_code=416,
        )
    start_raw, end_raw = match.group(1), match.group(2)
    if not start_raw and not end_raw:
        raise AppError(
            code=ErrorCode.BAD_REQUEST,
            message="无效的 Range 字节范围",
            status_code=416,
        )
    if not start_raw:
        # 后缀区间 bytes=-N
        suffix_len = int(end_raw)
        if suffix_len <= 0:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="无效的后缀 Range 字节数",
                status_code=416,
            )
        start = max(total_size - suffix_len, 0)
        end = total_size - 1
    else:
        start = int(start_raw)
        end = int(end_raw) if end_raw else total_size - 1
        if start >= total_size or end < start:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="请求的 Range 字节区间超出对象大小",
                status_code=416,
            )
        end = min(end, total_size - 1)
    return start, end


def evaluate_watermark_level(total_bytes: int, capacity_bytes: int) -> tuple[float, WatermarkLevel]:
    """按 70% / 75% / 85% / 95% 四级防线评估对象存储总桶水位。

    OPS:
      - ``warning_70`` (>=70%): 超管后台标黄提醒。
      - ``sandbox_warning_75`` (>=75%): 新开 5 GB 群组沙箱触发黄色预警。
      - ``critical_85`` (>=85%): 拒绝新开群组沙箱并触发紧急缓存清理。
      - ``freeze_95`` (>=95%): 暂停非关键大文件上传，死守最后 5 GB 保障每日 pg_dump 备份。
    """
    safe_cap = max(capacity_bytes, 1)
    ratio = min(max(total_bytes / safe_cap, 0.0), 10.0)
    if ratio >= 0.95:
        return round(ratio, 4), "freeze_95"
    if ratio >= 0.85:
        return round(ratio, 4), "critical_85"
    if ratio >= 0.75:
        return round(ratio, 4), "sandbox_warning_75"
    if ratio >= 0.70:
        return round(ratio, 4), "warning_70"
    return round(ratio, 4), "normal"


class StorageGateway(Protocol):
    """全站私有对象存储统一异步抽象接口。"""

    @property
    def backend_name(self) -> str:
        """返回底层实现标识（``tencent_cos`` 或 ``local_fs``）。"""
        ...

    @property
    def access_mode(self) -> StorageAccessMode:
        """返回当前对外访问模式（默认 ``server_proxy``）。"""
        ...

    async def is_ready(self) -> bool:
        """探测私有对象存储连通性（供 /readyz 与超管健康面板使用）。"""
        ...

    async def put_object(
        self,
        object_key: str,
        data: bytes,
        *,
        content_type: str = "application/octet-stream",
    ) -> ObjectMeta:
        """将内存字节块写入私有桶。"""
        ...

    async def put_object_file(
        self,
        object_key: str,
        file_path: Path,
        *,
        content_type: str = "application/octet-stream",
    ) -> ObjectMeta:
        """将宿主机临时缓冲文件流式上传至私有桶（零大内存占用）。"""
        ...

    async def create_multipart_upload(
        self,
        object_key: str,
        *,
        content_type: str = "application/octet-stream",
    ) -> str:
        """在私有桶初始化分片上传会话并返回 upload_id。"""
        ...

    async def upload_part(
        self,
        object_key: str,
        upload_id: str,
        part_number: int,
        data: bytes,
    ) -> str:
        """上传单个分片并返回 ETag。"""
        ...

    async def complete_multipart_upload(
        self,
        object_key: str,
        upload_id: str,
        parts: Sequence[CompletedPart],
    ) -> ObjectMeta:
        """按分片序号合并分片并落盘为完整对象。"""
        ...

    async def abort_multipart_upload(self, object_key: str, upload_id: str) -> None:
        """中止未完成分片上传并回收私有桶碎片。"""
        ...

    async def head_object(self, object_key: str) -> ObjectMeta | None:
        """查询私有桶内对象真实字节数与 ETag；不存在时返回 None。"""
        ...

    def open_object_stream(
        self,
        object_key: str,
        *,
        byte_range: tuple[int, int] | None = None,
        chunk_size: int = DEFAULT_STREAM_CHUNK_BYTES,
    ) -> AsyncIterator[bytes]:
        """以 64 KiB 异步块流式读取私有桶对象，支持 Range 断点续下。"""
        ...

    async def copy_object(self, source_key: str, dest_key: str) -> ObjectMeta:
        """在同桶内执行零外网流量服务端 CopyObject。"""
        ...

    async def generate_presigned_url(
        self,
        object_key: str,
        *,
        method: str = "GET",
        expires_seconds: int = 900,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> str:
        """生成仅限单一对象 Key 的短效预签名 URL（仅 presigned_direct 模式使用）。"""
        ...

    async def delete_object(self, object_key: str) -> None:
        """幂等物理删除私有桶单个对象。"""
        ...

    async def delete_objects(self, object_keys: Sequence[str]) -> int:
        """批量物理删除私有桶对象并返回处理条数。"""
        ...

    async def list_objects(self, prefix: str = "") -> list[StoredObjectSummary]:
        """按前缀列举私有桶对象（供水位统计与备份轮转使用）。"""
        ...

    async def compute_bucket_usage(self, capacity_bytes: int) -> BucketUsageSnapshot:
        """汇总 100 GB 私有桶总占用、各一级前缀字节占比及四级水位等级。"""
        ...


def _build_usage_snapshot(
    objects: Sequence[StoredObjectSummary],
    capacity_bytes: int,
) -> BucketUsageSnapshot:
    """将全桶对象列表聚合为一级前缀占比与四级水位快照。"""
    prefix_totals: dict[str, int] = {p: 0 for p in KNOWN_BUCKET_PREFIXES}
    prefix_totals["other/"] = 0
    total_bytes = 0
    for item in objects:
        total_bytes += item.size_bytes
        matched = False
        for prefix in KNOWN_BUCKET_PREFIXES:
            if item.object_key.startswith(prefix):
                prefix_totals[prefix] += item.size_bytes
                matched = True
                break
        if not matched:
            prefix_totals["other/"] += item.size_bytes
    ratio, level = evaluate_watermark_level(total_bytes, capacity_bytes)
    return BucketUsageSnapshot(
        total_bytes=total_bytes,
        capacity_bytes=capacity_bytes,
        usage_ratio=ratio,
        watermark_level=level,
        object_count=len(objects),
        prefix_bytes=prefix_totals,
    )


class TencentCosStorageGateway:
    """腾讯云 100 GB 私有读写对象存储网关（仅服务端经同地域 HTTPS 内网调用）。

    SECURITY:
      - 桶 ACL 强制私有读写，仅本服务端持有 SecretId/SecretKey；
      - 默认 ``server_proxy`` 模式下不向任何外部响应泄露桶名、内网 Endpoint 或预签名直链；
      - 所有同步 SDK 调用均经 ``asyncio.to_thread`` 卸载到工作线程，严禁阻塞 FastAPI 事件循环。
    """

    def __init__(
        self,
        *,
        bucket: str,
        region: str,
        secret_id: str,
        secret_key: str,
        use_internal: bool = True,
        access_mode: StorageAccessMode = "server_proxy",
        client: Any | None = None,
    ) -> None:
        """初始化腾讯云私有 COS 客户端。"""
        self._bucket = bucket.strip()
        self._region = region.strip()
        self._use_internal = use_internal
        self._access_mode: StorageAccessMode = access_mode
        # SECURITY & OPS: 同地域轻量服务器优先走 HTTPS 内网端点，0 公网流量费且全程加密传输
        self._endpoint = (
            f"cos-internal.{self._region}.myqcloud.com"
            if self._use_internal
            else f"cos.{self._region}.myqcloud.com"
        )
        if client is not None:
            self._client: Any = client
        else:
            cos_config = CosConfig(
                Region=self._region,
                SecretId=secret_id,
                SecretKey=secret_key,
                Scheme="https",
                Endpoint=self._endpoint,
                Timeout=30,
            )
            self._client = CosS3Client(cos_config)

    @property
    def backend_name(self) -> str:
        """返回底层后端名称。"""
        return "tencent_cos"

    @property
    def access_mode(self) -> StorageAccessMode:
        """返回对外访问隔离模式。"""
        return self._access_mode

    @property
    def internal_endpoint(self) -> str:
        """返回当前配置的腾讯云服务端内网/外网访问端点（仅限内部自检与测试断言）。"""
        return self._endpoint

    def _handle_cos_error(self, action: str, exc: Exception) -> AppError:
        """将 COS 底层异常收敛为安全错误信封，严禁对外暴露桶名或凭据细节。"""
        _LOGGER.error("cos_operation_failed", action=action, error_type=type(exc).__name__)
        return AppError(
            code=ErrorCode.STORAGE_BACKEND_ERROR,
            message="对象存储后端暂时不可用，请稍后重试",
            status_code=503,
        )

    async def is_ready(self) -> bool:
        """通过 HeadBucket 探测私有桶凭据与同地域内网连通性。"""

        def _probe() -> bool:
            try:
                self._client.head_bucket(Bucket=self._bucket)
                return True
            except (CosServiceError, CosClientError, Exception):
                return False

        return await asyncio.to_thread(_probe)

    async def put_object(
        self,
        object_key: str,
        data: bytes,
        *,
        content_type: str = "application/octet-stream",
    ) -> ObjectMeta:
        """将字节块写入私有桶。"""
        safe_key = sanitize_object_key(object_key)

        def _put() -> ObjectMeta:
            resp = self._client.put_object(
                Bucket=self._bucket,
                Body=data,
                Key=safe_key,
                ContentType=content_type,
            )
            etag = str(resp.get("ETag", "")).strip('"')
            return ObjectMeta(
                object_key=safe_key,
                size_bytes=len(data),
                etag=etag,
                content_type=content_type,
            )

        try:
            return await asyncio.to_thread(_put)
        except (CosServiceError, CosClientError) as exc:
            raise self._handle_cos_error("put_object", exc) from exc

    async def put_object_file(
        self,
        object_key: str,
        file_path: Path,
        *,
        content_type: str = "application/octet-stream",
    ) -> ObjectMeta:
        """从宿主机临时缓冲文件流式上传至私有桶（避免整文件载入内存）。"""
        safe_key = sanitize_object_key(object_key)

        def _put_file() -> ObjectMeta:
            size = file_path.stat().st_size
            with file_path.open("rb") as fp:
                resp = self._client.put_object(
                    Bucket=self._bucket,
                    Body=fp,
                    Key=safe_key,
                    ContentType=content_type,
                )
            etag = str(resp.get("ETag", "")).strip('"')
            return ObjectMeta(
                object_key=safe_key,
                size_bytes=size,
                etag=etag,
                content_type=content_type,
            )

        try:
            return await asyncio.to_thread(_put_file)
        except (CosServiceError, CosClientError) as exc:
            raise self._handle_cos_error("put_object_file", exc) from exc

    async def create_multipart_upload(
        self,
        object_key: str,
        *,
        content_type: str = "application/octet-stream",
    ) -> str:
        """在私有桶创建分片上传会话。"""
        safe_key = sanitize_object_key(object_key)

        def _init() -> str:
            resp = self._client.create_multipart_upload(
                Bucket=self._bucket,
                Key=safe_key,
                ContentType=content_type,
            )
            return str(resp["UploadId"])

        try:
            return await asyncio.to_thread(_init)
        except (CosServiceError, CosClientError) as exc:
            raise self._handle_cos_error("create_multipart_upload", exc) from exc

    async def upload_part(
        self,
        object_key: str,
        upload_id: str,
        part_number: int,
        data: bytes,
    ) -> str:
        """向私有桶上传单个分片。"""
        safe_key = sanitize_object_key(object_key)

        def _upload() -> str:
            resp = self._client.upload_part(
                Bucket=self._bucket,
                Key=safe_key,
                UploadId=upload_id,
                PartNumber=part_number,
                Body=data,
            )
            return str(resp.get("ETag", "")).strip('"')

        try:
            return await asyncio.to_thread(_upload)
        except (CosServiceError, CosClientError) as exc:
            raise self._handle_cos_error("upload_part", exc) from exc

    async def complete_multipart_upload(
        self,
        object_key: str,
        upload_id: str,
        parts: Sequence[CompletedPart],
    ) -> ObjectMeta:
        """合并所有分片并经 HEAD 回读私有桶真实字节大小。"""
        safe_key = sanitize_object_key(object_key)
        ordered = sorted(parts, key=lambda p: p.part_number)
        part_payload = {
            "Part": [{"PartNumber": p.part_number, "ETag": f'"{p.etag}"'} for p in ordered]
        }

        def _complete() -> str:
            resp = self._client.complete_multipart_upload(
                Bucket=self._bucket,
                Key=safe_key,
                UploadId=upload_id,
                MultipartUpload=part_payload,
            )
            return str(resp.get("ETag", "")).strip('"')

        try:
            etag = await asyncio.to_thread(_complete)
        except (CosServiceError, CosClientError) as exc:
            raise self._handle_cos_error("complete_multipart_upload", exc) from exc

        meta = await self.head_object(safe_key)
        if meta is None:
            raise AppError(
                code=ErrorCode.STORAGE_BACKEND_ERROR,
                message="分片合并后对象元数据校验失败",
                status_code=503,
            )
        return ObjectMeta(
            object_key=safe_key,
            size_bytes=meta.size_bytes,
            etag=meta.etag or etag,
            content_type=meta.content_type,
        )

    async def abort_multipart_upload(self, object_key: str, upload_id: str) -> None:
        """中止私有桶分片上传并释放未合并碎片。"""
        safe_key = sanitize_object_key(object_key)

        def _abort() -> None:
            try:
                self._client.abort_multipart_upload(
                    Bucket=self._bucket,
                    Key=safe_key,
                    UploadId=upload_id,
                )
            except CosServiceError as exc:
                if exc.get_status_code() == 404:
                    return
                raise

        try:
            await asyncio.to_thread(_abort)
        except (CosServiceError, CosClientError) as exc:
            raise self._handle_cos_error("abort_multipart_upload", exc) from exc

    async def head_object(self, object_key: str) -> ObjectMeta | None:
        """通过内网 HEAD 获取对象真实大小与 ETag。"""
        safe_key = sanitize_object_key(object_key)

        def _head() -> ObjectMeta | None:
            try:
                resp = self._client.head_object(Bucket=self._bucket, Key=safe_key)
            except CosServiceError as exc:
                if exc.get_status_code() == 404:
                    return None
                raise
            return ObjectMeta(
                object_key=safe_key,
                size_bytes=int(resp.get("Content-Length", 0)),
                etag=str(resp.get("ETag", "")).strip('"'),
                content_type=str(resp.get("Content-Type", "application/octet-stream")),
            )

        try:
            return await asyncio.to_thread(_head)
        except (CosServiceError, CosClientError) as exc:
            raise self._handle_cos_error("head_object", exc) from exc

    async def open_object_stream(
        self,
        object_key: str,
        *,
        byte_range: tuple[int, int] | None = None,
        chunk_size: int = DEFAULT_STREAM_CHUNK_BYTES,
    ) -> AsyncIterator[bytes]:
        """以 64 KiB 块异步流式读取私有桶对象，支持 Range 区间读取。"""
        safe_key = sanitize_object_key(object_key)

        def _open() -> Any:
            kwargs: dict[str, Any] = {"Bucket": self._bucket, "Key": safe_key}
            if byte_range is not None:
                kwargs["Range"] = f"bytes={byte_range[0]}-{byte_range[1]}"
            resp = self._client.get_object(**kwargs)
            return resp["Body"].get_raw_stream()

        try:
            raw_stream = await asyncio.to_thread(_open)
        except CosServiceError as exc:
            if exc.get_status_code() == 404:
                raise AppError(
                    code=ErrorCode.NOT_FOUND,
                    message="请求的文件内容不存在",
                    status_code=404,
                ) from exc
            raise self._handle_cos_error("get_object", exc) from exc
        except CosClientError as exc:
            raise self._handle_cos_error("get_object", exc) from exc

        try:
            while True:
                chunk: bytes = await asyncio.to_thread(raw_stream.read, chunk_size)
                if not chunk:
                    break
                yield chunk
        finally:
            await asyncio.to_thread(raw_stream.close)

    async def copy_object(self, source_key: str, dest_key: str) -> ObjectMeta:
        """同地域免费内网 CopyObject，用于聊天附件一键转存 5 GB 云盘或群沙箱。"""
        safe_src = sanitize_object_key(source_key)
        safe_dst = sanitize_object_key(dest_key)

        def _copy() -> str:
            resp = self._client.copy_object(
                Bucket=self._bucket,
                Key=safe_dst,
                CopySource={
                    "Bucket": self._bucket,
                    "Key": safe_src,
                    "Region": self._region,
                },
            )
            return str(resp.get("ETag", "")).strip('"')

        try:
            etag = await asyncio.to_thread(_copy)
        except (CosServiceError, CosClientError) as exc:
            raise self._handle_cos_error("copy_object", exc) from exc

        meta = await self.head_object(safe_dst)
        if meta is None:
            raise AppError(
                code=ErrorCode.STORAGE_BACKEND_ERROR,
                message="内网复制对象后元数据校验失败",
                status_code=503,
            )
        return ObjectMeta(
            object_key=safe_dst,
            size_bytes=meta.size_bytes,
            etag=meta.etag or etag,
            content_type=meta.content_type,
        )

    async def generate_presigned_url(
        self,
        object_key: str,
        *,
        method: str = "GET",
        expires_seconds: int = 900,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> str:
        """调用 COS SDK 生成短效预签名 URL；同步 SDK 始终在 worker 线程中执行。"""
        safe_key = sanitize_object_key(object_key)
        http_method = method.upper()
        if http_method not in {"GET", "PUT", "HEAD"}:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="不支持的预签名请求方法",
                status_code=400,
            )
        expires = max(1, min(int(expires_seconds), 7 * 24 * 3600))
        sign_params = dict(params or {})
        sign_headers = dict(headers or {})

        def _sign() -> str:
            return str(
                self._client.get_presigned_url(
                    Bucket=self._bucket,
                    Key=safe_key,
                    Method=http_method,
                    Expired=expires,
                    Params=sign_params,
                    Headers=sign_headers,
                )
            )

        try:
            return await asyncio.to_thread(_sign)
        except (CosServiceError, CosClientError) as exc:
            raise self._handle_cos_error("generate_presigned_url", exc) from exc

    async def delete_object(self, object_key: str) -> None:
        """幂等删除私有桶对象。"""
        safe_key = sanitize_object_key(object_key)

        def _delete() -> None:
            try:
                self._client.delete_object(Bucket=self._bucket, Key=safe_key)
            except CosServiceError as exc:
                if exc.get_status_code() == 404:
                    return
                raise

        try:
            await asyncio.to_thread(_delete)
        except (CosServiceError, CosClientError) as exc:
            raise self._handle_cos_error("delete_object", exc) from exc

    async def delete_objects(self, object_keys: Sequence[str]) -> int:
        """分批（每批最多 1000 个）执行私有桶批量物理删除。"""
        keys = [sanitize_object_key(k) for k in object_keys]
        if not keys:
            return 0

        def _batch_delete() -> int:
            deleted = 0
            for idx in range(0, len(keys), 1000):
                batch = keys[idx : idx + 1000]
                self._client.delete_objects(
                    Bucket=self._bucket,
                    Delete={"Object": [{"Key": k} for k in batch], "Quiet": "true"},
                )
                deleted += len(batch)
            return deleted

        try:
            return await asyncio.to_thread(_batch_delete)
        except (CosServiceError, CosClientError) as exc:
            raise self._handle_cos_error("delete_objects", exc) from exc

    async def list_objects(self, prefix: str = "") -> list[StoredObjectSummary]:
        """分页列举私有桶对象列表。"""
        cleaned_prefix = prefix.lstrip("/")

        def _list() -> list[StoredObjectSummary]:
            results: list[StoredObjectSummary] = []
            marker = ""
            while True:
                resp = self._client.list_objects(
                    Bucket=self._bucket,
                    Prefix=cleaned_prefix,
                    Marker=marker,
                    MaxKeys=1000,
                )
                for item in resp.get("Contents", []) or []:
                    results.append(
                        StoredObjectSummary(
                            object_key=str(item["Key"]),
                            size_bytes=int(item.get("Size", 0)),
                        )
                    )
                if str(resp.get("IsTruncated", "false")).lower() != "true":
                    break
                marker = str(resp.get("NextMarker") or results[-1].object_key)
            return results

        try:
            return await asyncio.to_thread(_list)
        except (CosServiceError, CosClientError) as exc:
            raise self._handle_cos_error("list_objects", exc) from exc

    async def compute_bucket_usage(self, capacity_bytes: int) -> BucketUsageSnapshot:
        """统计 100 GB 私有桶总占用、一级前缀明细与四级水位等级。"""
        objects = await self.list_objects(prefix="")
        return _build_usage_snapshot(objects, capacity_bytes)


class LocalDiskStorageGateway:
    """本地开发与自动化测试专用对象存储网关（与私有 COS 语义 100% 对齐）。

    SECURITY: 所有读写路径均经 ``resolve().is_relative_to(root)`` 二次防御，杜绝目录穿越。
    """

    def __init__(
        self,
        root_dir: Path,
        *,
        access_mode: StorageAccessMode = "server_proxy",
    ) -> None:
        """初始化本地模拟私有桶根目录。"""
        self._root = root_dir.resolve()
        self._objects_dir = self._root / "objects"
        self._multipart_dir = self._root / ".multipart"
        self._access_mode: StorageAccessMode = access_mode
        self._objects_dir.mkdir(parents=True, exist_ok=True)
        self._multipart_dir.mkdir(parents=True, exist_ok=True)

    @property
    def backend_name(self) -> str:
        """返回底层后端名称。"""
        return "local_fs"

    @property
    def access_mode(self) -> StorageAccessMode:
        """返回对外访问隔离模式。"""
        return self._access_mode

    def _resolve_object_path(self, object_key: str) -> Path:
        """将已校验的 object_key 映射到本地受限目录内路径。"""
        safe_key = sanitize_object_key(object_key)
        candidate = (self._objects_dir / safe_key).resolve()
        if not candidate.is_relative_to(self._objects_dir):
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="检测到非法对象存储路径穿越",
                status_code=400,
            )
        return candidate

    def _resolve_multipart_dir(self, upload_id: str) -> Path:
        """映射单个分片上传会话暂存目录。"""
        cleaned = upload_id.strip()
        if not cleaned or "/" in cleaned or "\\" in cleaned or ".." in cleaned:
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="无效的分片上传会话标识",
                status_code=400,
            )
        candidate = (self._multipart_dir / cleaned).resolve()
        if not candidate.is_relative_to(self._multipart_dir):
            raise AppError(
                code=ErrorCode.BAD_REQUEST,
                message="非法的分片会话路径",
                status_code=400,
            )
        return candidate

    async def is_ready(self) -> bool:
        """校验本地存储根目录存在且可写。"""

        def _check() -> bool:
            self._objects_dir.mkdir(parents=True, exist_ok=True)
            return os.access(self._objects_dir, os.W_OK)

        return await asyncio.to_thread(_check)

    async def put_object(
        self,
        object_key: str,
        data: bytes,
        *,
        content_type: str = "application/octet-stream",
    ) -> ObjectMeta:
        """原子写入字节块到本地模拟桶。"""
        safe_key = sanitize_object_key(object_key)
        target = self._resolve_object_path(safe_key)

        def _write() -> ObjectMeta:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
            tmp.write_bytes(data)
            tmp.replace(target)
            etag = hashlib.sha256(data).hexdigest()[:32]
            return ObjectMeta(
                object_key=safe_key,
                size_bytes=len(data),
                etag=etag,
                content_type=content_type,
            )

        return await asyncio.to_thread(_write)

    async def put_object_file(
        self,
        object_key: str,
        file_path: Path,
        *,
        content_type: str = "application/octet-stream",
    ) -> ObjectMeta:
        """从临时缓冲文件流式复制到本地模拟桶。"""
        safe_key = sanitize_object_key(object_key)
        target = self._resolve_object_path(safe_key)

        def _copy_in() -> ObjectMeta:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
            hasher = hashlib.sha256()
            size = 0
            with file_path.open("rb") as src, tmp.open("wb") as dst:
                while True:
                    chunk = src.read(DEFAULT_STREAM_CHUNK_BYTES)
                    if not chunk:
                        break
                    dst.write(chunk)
                    hasher.update(chunk)
                    size += len(chunk)
            tmp.replace(target)
            return ObjectMeta(
                object_key=safe_key,
                size_bytes=size,
                etag=hasher.hexdigest()[:32],
                content_type=content_type,
            )

        return await asyncio.to_thread(_copy_in)

    async def create_multipart_upload(
        self,
        object_key: str,
        *,
        content_type: str = "application/octet-stream",
    ) -> str:
        """创建本地分片暂存目录并返回 upload_id。"""
        _ = sanitize_object_key(object_key), content_type
        upload_id = f"mp_{uuid.uuid4().hex}"
        mp_dir = self._resolve_multipart_dir(upload_id)
        await asyncio.to_thread(mp_dir.mkdir, parents=True, exist_ok=True)
        return upload_id

    async def upload_part(
        self,
        object_key: str,
        upload_id: str,
        part_number: int,
        data: bytes,
    ) -> str:
        """写入单个分片文件并返回 ETag。"""
        _ = sanitize_object_key(object_key)
        mp_dir = self._resolve_multipart_dir(upload_id)

        def _write_part() -> str:
            if not mp_dir.exists():
                raise AppError(
                    code=ErrorCode.NOT_FOUND,
                    message="分片上传会话不存在或已被清理",
                    status_code=404,
                )
            part_path = mp_dir / f"part_{part_number:06d}.bin"
            part_path.write_bytes(data)
            return hashlib.sha256(data).hexdigest()[:32]

        return await asyncio.to_thread(_write_part)

    async def complete_multipart_upload(
        self,
        object_key: str,
        upload_id: str,
        parts: Sequence[CompletedPart],
    ) -> ObjectMeta:
        """按分片序号流式合并分片为最终对象并清理暂存目录。"""
        safe_key = sanitize_object_key(object_key)
        target = self._resolve_object_path(safe_key)
        mp_dir = self._resolve_multipart_dir(upload_id)
        ordered = sorted(parts, key=lambda p: p.part_number)

        def _merge() -> ObjectMeta:
            if not mp_dir.exists():
                raise AppError(
                    code=ErrorCode.NOT_FOUND,
                    message="分片上传会话不存在或已被清理",
                    status_code=404,
                )
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
            hasher = hashlib.sha256()
            total_size = 0
            with tmp.open("wb") as out_fp:
                for part in ordered:
                    part_path = mp_dir / f"part_{part.part_number:06d}.bin"
                    if not part_path.exists():
                        raise AppError(
                            code=ErrorCode.BAD_REQUEST,
                            message=f"缺少第 {part.part_number} 个分片，无法合并",
                            status_code=400,
                        )
                    with part_path.open("rb") as part_fp:
                        while True:
                            chunk = part_fp.read(DEFAULT_STREAM_CHUNK_BYTES)
                            if not chunk:
                                break
                            out_fp.write(chunk)
                            hasher.update(chunk)
                            total_size += len(chunk)
            tmp.replace(target)
            shutil.rmtree(mp_dir, ignore_errors=True)
            return ObjectMeta(
                object_key=safe_key,
                size_bytes=total_size,
                etag=hasher.hexdigest()[:32],
            )

        return await asyncio.to_thread(_merge)

    async def abort_multipart_upload(self, object_key: str, upload_id: str) -> None:
        """移除未完成的分片暂存目录。"""
        _ = sanitize_object_key(object_key)
        mp_dir = self._resolve_multipart_dir(upload_id)
        await asyncio.to_thread(shutil.rmtree, mp_dir, True)

    async def head_object(self, object_key: str) -> ObjectMeta | None:
        """读取本地对象真实字节数与校验摘要。"""
        safe_key = sanitize_object_key(object_key)
        target = self._resolve_object_path(safe_key)

        def _stat() -> ObjectMeta | None:
            if not target.is_file():
                return None
            stat = target.stat()
            hasher = hashlib.sha256()
            with target.open("rb") as fp:
                while True:
                    chunk = fp.read(DEFAULT_STREAM_CHUNK_BYTES)
                    if not chunk:
                        break
                    hasher.update(chunk)
            return ObjectMeta(
                object_key=safe_key,
                size_bytes=stat.st_size,
                etag=hasher.hexdigest()[:32],
            )

        return await asyncio.to_thread(_stat)

    async def open_object_stream(
        self,
        object_key: str,
        *,
        byte_range: tuple[int, int] | None = None,
        chunk_size: int = DEFAULT_STREAM_CHUNK_BYTES,
    ) -> AsyncIterator[bytes]:
        """以 64 KiB 块异步流式读取本地对象，支持 Range 区间读取。"""
        target = self._resolve_object_path(object_key)
        if not await asyncio.to_thread(target.is_file):
            raise AppError(
                code=ErrorCode.NOT_FOUND,
                message="请求的文件内容不存在",
                status_code=404,
            )

        def _open_file() -> Any:
            fp = target.open("rb")
            if byte_range is not None:
                fp.seek(byte_range[0])
            return fp

        fp = await asyncio.to_thread(_open_file)
        remaining: int | None = (
            (byte_range[1] - byte_range[0] + 1) if byte_range is not None else None
        )
        try:
            while True:
                to_read = chunk_size if remaining is None else min(chunk_size, remaining)
                if to_read <= 0:
                    break
                chunk: bytes = await asyncio.to_thread(fp.read, to_read)
                if not chunk:
                    break
                if remaining is not None:
                    remaining -= len(chunk)
                yield chunk
        finally:
            await asyncio.to_thread(fp.close)

    async def copy_object(self, source_key: str, dest_key: str) -> ObjectMeta:
        """本地零外网流量复制对象。"""
        src_path = self._resolve_object_path(source_key)
        safe_dst = sanitize_object_key(dest_key)
        dst_path = self._resolve_object_path(safe_dst)

        def _copy() -> ObjectMeta:
            if not src_path.is_file():
                raise AppError(
                    code=ErrorCode.NOT_FOUND,
                    message="源对象不存在，无法执行内网转存",
                    status_code=404,
                )
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = dst_path.with_name(f".{dst_path.name}.{uuid.uuid4().hex}.tmp")
            shutil.copy2(src_path, tmp)
            tmp.replace(dst_path)
            stat = dst_path.stat()
            etag = hashlib.sha256(dst_path.read_bytes()).hexdigest()[:32]
            return ObjectMeta(
                object_key=safe_dst,
                size_bytes=stat.st_size,
                etag=etag,
            )

        return await asyncio.to_thread(_copy)

    async def generate_presigned_url(
        self,
        object_key: str,
        *,
        method: str = "GET",
        expires_seconds: int = 900,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> str:
        """本地开发网关无公网直传端点，显式拒绝以免误暴露本地文件。"""
        _ = (object_key, method, expires_seconds, params, headers)
        raise AppError(
            code=ErrorCode.BAD_REQUEST,
            message="本地对象存储不支持预签名直传，请使用 server_proxy 模式",
            status_code=400,
        )

    async def delete_object(self, object_key: str) -> None:
        """幂等删除本地模拟桶对象。"""
        target = self._resolve_object_path(object_key)

        def _unlink() -> None:
            if target.is_file():
                target.unlink(missing_ok=True)

        await asyncio.to_thread(_unlink)

    async def delete_objects(self, object_keys: Sequence[str]) -> int:
        """批量删除本地模拟桶对象。"""
        count = 0
        for key in object_keys:
            await self.delete_object(key)
            count += 1
        return count

    async def list_objects(self, prefix: str = "") -> list[StoredObjectSummary]:
        """扫描本地模拟桶对象列表。"""
        cleaned_prefix = prefix.lstrip("/")

        def _walk() -> list[StoredObjectSummary]:
            results: list[StoredObjectSummary] = []
            if not self._objects_dir.exists():
                return results
            for path in self._objects_dir.rglob("*"):
                if not path.is_file() or path.name.startswith("."):
                    continue
                rel = path.relative_to(self._objects_dir).as_posix()
                if cleaned_prefix and not rel.startswith(cleaned_prefix):
                    continue
                results.append(
                    StoredObjectSummary(
                        object_key=rel,
                        size_bytes=path.stat().st_size,
                    )
                )
            return results

        return await asyncio.to_thread(_walk)

    async def compute_bucket_usage(self, capacity_bytes: int) -> BucketUsageSnapshot:
        """计算本地模拟桶总占用与四级水位等级。"""
        objects = await self.list_objects(prefix="")
        return _build_usage_snapshot(objects, capacity_bytes)


def build_storage_gateway(settings: Settings) -> StorageGateway:
    """根据环境配置构造对象存储网关实例。

    OPS: 配置了 ``YUSUO_COS_BUCKET`` 时启用真实腾讯云私有桶内网网关；
    否则自动降级为 ``LocalDiskStorageGateway`` 方便本地研发与单测。
    """
    if settings.cos_bucket.strip():
        return TencentCosStorageGateway(
            bucket=settings.cos_bucket,
            region=settings.cos_region,
            secret_id=settings.cos_secret_id.get_secret_value(),
            secret_key=settings.cos_secret_key.get_secret_value(),
            use_internal=settings.cos_use_internal,
            access_mode=settings.storage_access_mode,
        )
    return LocalDiskStorageGateway(
        Path(settings.local_storage_dir),
        access_mode=settings.storage_access_mode,
    )
