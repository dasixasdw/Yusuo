"""
模块职责: 服务端强类型环境配置加载与主密钥格式校验。
关键依赖: pydantic-settings (读取 YUSUO_* 环境变量与可选本地 .env)。
安全不变量: 生产环境必须显式提供合法 32 字节 Base64 的 YUSUO_MASTER_KEY；绝不设置硬编码弱默认密码。
运维关联: 全部环境变量名称与 docs/00-linear-dev-guide/03-operations-and-maintenance-runbook.md 严格一致。
"""

from __future__ import annotations

import base64
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

AppEnv = Literal["development", "test", "production"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR"]
StorageAccessMode = Literal["server_proxy", "presigned_direct"]


class Settings(BaseSettings):
    """服务端运行时配置对象。

    所有配置均从以 ``YUSUO_`` 为前缀的环境变量读取，并由 Pydantic v2 在启动时强校验。
    """

    model_config = SettingsConfigDict(
        env_prefix="YUSUO_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    env: AppEnv = Field(default="development", description="运行环境标识")
    log_level: LogLevel = Field(default="INFO", description="全局结构化日志级别")
    app_version: str = Field(default="1.1.2", description="当前构建版本或短 Git SHA")

    database_url: str = Field(
        default="postgresql+asyncpg://yusuo:yusuo@127.0.0.1:5432/yusuo",
        description="异步数据库连接串（生产仅支持 postgresql+asyncpg）",
    )
    db_pool_size: int = Field(default=10, ge=1, le=50, description="SQLAlchemy 连接池常驻连接数")
    db_max_overflow: int = Field(default=10, ge=0, le=50, description="连接池峰值弹性连接数")
    db_echo: bool = Field(default=False, description="是否打印 SQL 语句（生产严禁开启）")

    # SECURITY: 用于 AES-256-GCM 加密数据库高敏凭据（如唯一 OpenAI API Key）
    # OPS: 必须离线加密备份；更换或丢失将导致已落库密文无法解密
    master_key: SecretStr = Field(
        default=SecretStr(""),
        description="32 字节 Base64 编码的 AES-256-GCM 主密钥",
    )

    # SECURITY: 默认超级管理员账号仅在空库首次启动生效；密码默认留空触发 24 位强随机生成
    bootstrap_admin_account: str = Field(
        default="admin",
        min_length=3,
        max_length=64,
        description="首次空库启动自动创建的默认超级管理员用户名",
    )
    bootstrap_admin_password: SecretStr | None = Field(
        default=None,
        description="可选环境变量注入的超管初始密码；留空时自动生成强随机密码并写入受限初始凭证文件",
    )
    bootstrap_credential_file: str | None = Field(
        default=None,
        description="随机生成超管密码时的单次落盘路径（POSIX 强制 0600 权限；留空则仅返回给调用方）",
    )

    trusted_tls_header: str = Field(
        default="X-Yusuo-TLS-Group",
        description="宿主机 Caddy / openHiTLS 网关剥离伪造头后注入的可信 TLS 协商组请求头",
    )

    # SECURITY: 默认 server_proxy 模式严格保证仅服务端持私有桶凭据经同地域内网调用 COS，客户端零直连暴露
    storage_access_mode: StorageAccessMode = Field(
        default="server_proxy",
        description="对象存储访问模式：默认 server_proxy（私有桶仅服务端访问）；可选 presigned_direct",
    )
    cos_secret_id: SecretStr = Field(
        default=SecretStr(""),
        description="腾讯云对象存储最小权限子账号或管理员 SecretId（仅服务端持有）",
    )
    cos_secret_key: SecretStr = Field(
        default=SecretStr(""),
        description="腾讯云对象存储最小权限子账号或管理员 SecretKey（仅服务端持有）",
    )
    cos_bucket: str = Field(
        default="",
        description="腾讯云 100 GB 轻量对象存储桶名称（留空则自动降级为本地开发/测试目录网关）",
    )
    cos_region: str = Field(
        default="ap-guangzhou",
        description="对象存储地域（生产须与轻量服务器同地域以使用免费内网）",
    )
    cos_use_internal: bool = Field(
        default=True,
        description="是否强制经腾讯云同地域内网 HTTPS 端点访问（0 外网流量费）",
    )
    cos_bucket_capacity_gb: int = Field(
        default=100,
        ge=1,
        le=100000,
        description="对象存储总容量上限（GiB），用于 70%/75%/85%/95% 四级水位计算",
    )
    local_storage_dir: str = Field(
        default="./.local_storage",
        description="未配置 COS 桶时的本地开发/测试存储根目录",
    )
    host_cache_dir: str = Field(
        default="./.yusuo_cache",
        description="宿主机临时流式缓冲目录（容器内建议挂载 /app/cache，由 30 分钟任务自动清理）",
    )
    host_cache_max_bytes: int = Field(
        default=2 * 1024 * 1024 * 1024,
        ge=1024 * 1024,
        description="宿主机临时缓存目录 LRU 淘汰上限（默认 2 GiB）",
    )
    host_cache_ttl_seconds: int = Field(
        default=7200,
        ge=60,
        description="宿主机临时缓存文件最大保留秒数（默认 2 小时）",
    )
    storage_proxy_max_concurrency: int = Field(
        default=16,
        ge=1,
        le=128,
        description="服务端流式代理读写私有桶的最大并发信号量（防止 2C4G 内存与 FD 抖动）",
    )
    storage_enable_scheduler: bool = Field(
        default=True,
        description="是否随 FastAPI 生命周期启动 APScheduler 双层定时清理任务",
    )

    @field_validator("bootstrap_admin_password", mode="before")
    @classmethod
    def _normalize_empty_password(cls, value: str | SecretStr | None) -> str | SecretStr | None:
        """将空字符串环境变量统一归一化为 None，以触发自动生成强随机密码。"""
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @model_validator(mode="after")
    def _validate_security_invariants(self) -> Settings:
        """校验生产环境与对象存储必须满足的安全配置不变量。

        Raises:
            ValueError: 生产环境缺少合法主密钥、开启 SQL Echo、使用非 asyncpg 驱动，
                或配置了 COS 桶名却缺失 SecretId/SecretKey 时抛出。
        """
        # SECURITY: 私有读写桶一旦启用，必须成对提供 SecretId 与 SecretKey，拒绝匿名降级访问
        if self.cos_bucket.strip() and (
            not self.cos_secret_id.get_secret_value().strip()
            or not self.cos_secret_key.get_secret_value().strip()
        ):
            raise ValueError(
                "已配置 YUSUO_COS_BUCKET 时必须同时提供 YUSUO_COS_SECRET_ID 与 YUSUO_COS_SECRET_KEY"
            )
        if self.env == "production":
            # SECURITY: 生产环境强校验驱动、日志开关与 32 字节主密钥，拒绝带病启动
            if not self.database_url.startswith("postgresql+asyncpg://"):
                raise ValueError(
                    "生产环境 YUSUO_DATABASE_URL 必须使用 postgresql+asyncpg:// 异步驱动"
                )
            if self.db_echo:
                raise ValueError("生产环境禁止开启 YUSUO_DB_ECHO")
            self.get_master_key_bytes()
        return self

    def get_master_key_bytes(self) -> bytes:
        """解码并校验 32 字节 AES-256-GCM 主密钥。

        Returns:
            32 字节原始对称密钥。

        Raises:
            ValueError: 主密钥缺失、非合法 Base64 或解码后长度不等于 32 字节。
        """
        raw = self.master_key.get_secret_value().strip()
        if not raw:
            raise ValueError("YUSUO_MASTER_KEY 未配置，无法执行高敏凭据加解密")
        try:
            decoded = base64.b64decode(raw, validate=True)
        except Exception as exc:
            raise ValueError("YUSUO_MASTER_KEY 必须为合法 Base64 字符串") from exc
        if len(decoded) != 32:
            raise ValueError(f"YUSUO_MASTER_KEY 解码后必须为 32 字节，当前为 {len(decoded)} 字节")
        return decoded


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """获取进程级缓存的配置单例。"""
    return Settings()
