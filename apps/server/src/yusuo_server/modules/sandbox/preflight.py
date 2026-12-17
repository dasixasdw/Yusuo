"""
模块职责: 群组沙箱三维容量预检（对象存储水位 / 宿主机系统盘 / 活跃并发槽位）纯函数评估器。
关键依赖: 无（纯 Python，可在无数据库、无 Docker 环境毫秒级测试）。
安全不变量: 任一维度达到拒绝阈值即返回 allowed=False 与结构化原因码，绝不放行可能写爆宿主机的请求。
运维关联: 阈值：桶水位 75%/85%、宿主盘 12GB/8GB、活跃槽位上限与可用内存 768MB。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

#: 对象存储桶水位预警 / 拒绝阈值（百分比）。
BUCKET_WARNING_PCT = 75.0
BUCKET_REJECT_PCT = 85.0
#: 宿主机系统盘剩余空间预警 / 拒绝阈值（GiB）。
HOST_DISK_WARNING_GB = 12.0
HOST_DISK_REJECT_GB = 8.0
#: 启动一个新沙箱所需的最低可用内存（MiB）。
MIN_AVAILABLE_MEMORY_MB = 768.0
#: 2C4G 轻量服务器默认最大活跃沙箱槽位。
MAX_ACTIVE_SANDBOXES = 3


@dataclass(frozen=True)
class PreflightInputs:
    """预检评估所需的全部只读输入快照。"""

    e2ee_enabled: bool
    bucket_used_bytes: int
    bucket_capacity_bytes: int
    host_disk_free_gb: float
    active_sandboxes: int
    max_active_sandboxes: int
    available_memory_mb: float
    group_quota_bytes: int


@dataclass(frozen=True)
class PreflightResult:
    """三维预检的结构化结果（直接映射为 API 响应）。"""

    allowed: bool
    level: str
    reason_code: str
    message: str
    metrics: dict[str, Any]


def evaluate_sandbox_preflight(inputs: PreflightInputs) -> PreflightResult:
    """按 E2EE 互斥 → 硬拒绝 → 预警 → 正常的优先级评估沙箱准入。

    Args:
        inputs: 预检输入快照（均为只读测量值）。

    Returns:
        ``PreflightResult``；达到任一拒绝条件时 ``allowed=False`` 且 ``level='rejected'``。
    """
    capacity = max(1, inputs.bucket_capacity_bytes)
    usage_pct = round(inputs.bucket_used_bytes / capacity * 100.0, 1)
    quota_bytes = max(0, inputs.group_quota_bytes)
    metrics: dict[str, Any] = {
        "group_quota_gb": round(quota_bytes / 1024**3, 2),
        "bucket_total_gb": round(capacity / 1024**3, 2),
        "bucket_used_gb": round(inputs.bucket_used_bytes / 1024**3, 2),
        "bucket_usage_pct": usage_pct,
        "host_disk_free_gb": round(inputs.host_disk_free_gb, 2),
        "active_sandboxes": inputs.active_sandboxes,
        "max_active_sandboxes": inputs.max_active_sandboxes,
        "available_memory_mb": round(inputs.available_memory_mb, 1),
    }

    # SECURITY: E2EE 群与云端明文沙箱严格互斥，优先于一切容量判断直接拒绝。
    if inputs.e2ee_enabled:
        return PreflightResult(
            allowed=False,
            level="rejected",
            reason_code="E2EE_CONFLICT",
            message="该群已开启端到端加密（E2EE），与群组远程沙箱互斥，请先关闭 E2EE。",
            metrics=metrics,
        )
    if usage_pct >= BUCKET_REJECT_PCT:
        return PreflightResult(
            allowed=False,
            level="rejected",
            reason_code="BUCKET_USAGE_CRITICAL",
            message=(
                f"对象存储桶已用 {usage_pct:.1f}%，达到 85% 保护阈值；"
                "请清理闲置大文件或扩容后再开启群组沙箱。"
            ),
            metrics=metrics,
        )
    if inputs.host_disk_free_gb < HOST_DISK_REJECT_GB:
        return PreflightResult(
            allowed=False,
            level="rejected",
            reason_code="HOST_DISK_INSUFFICIENT",
            message=(
                f"宿主机系统盘仅剩 {inputs.host_disk_free_gb:.1f} GiB，"
                "低于挂载 5 GB 稀疏镜像所需的 8 GiB 最低剩余空间。"
            ),
            metrics=metrics,
        )
    if inputs.active_sandboxes >= inputs.max_active_sandboxes:
        return PreflightResult(
            allowed=False,
            level="rejected",
            reason_code="SANDBOX_SLOTS_FULL",
            message=(
                f"活跃沙箱已达并发上限 {inputs.max_active_sandboxes} 个，"
                "请等待空闲容器自动休眠或升级配额后重试。"
            ),
            metrics=metrics,
        )
    if inputs.available_memory_mb < MIN_AVAILABLE_MEMORY_MB:
        return PreflightResult(
            allowed=False,
            level="rejected",
            reason_code="MEMORY_INSUFFICIENT",
            message="宿主机可用内存不足 768 MB，暂无法启动新的沙箱容器。",
            metrics=metrics,
        )
    if usage_pct >= BUCKET_WARNING_PCT:
        return PreflightResult(
            allowed=True,
            level="warning",
            reason_code="BUCKET_USAGE_HIGH",
            message=(
                f"服务器对象存储已用 {usage_pct:.1f}%，仍可开启 5 GB 群组沙箱，"
                "请及时清理闲置大文件。"
            ),
            metrics=metrics,
        )
    if inputs.host_disk_free_gb < HOST_DISK_WARNING_GB:
        return PreflightResult(
            allowed=True,
            level="warning",
            reason_code="HOST_DISK_LOW",
            message=(
                f"宿主机系统盘剩余 {inputs.host_disk_free_gb:.1f} GiB，空间偏紧，"
                "建议先回收休眠镜像。"
            ),
            metrics=metrics,
        )
    return PreflightResult(
        allowed=True,
        level="ok",
        reason_code="OK",
        message="三维容量评估通过，可开启 5 GB 群组沙箱。",
        metrics=metrics,
    )
