"""
模块职责: Stage 8 群组远程沙箱预检阈值、路径清洗与 Docker 硬隔离参数回归测试。
关键依赖: pytest（纯函数，无需 Docker 或 PostgreSQL）。
安全不变量: 86% 桶水位必须拒绝、E2EE 必须拒绝、路径穿越必须拒绝、硬件红线参数不得缺失。
运维关联: 对应 docs/05-sandbox-ai-and-admin/01-group-remote-sandbox.md 第七节验收标准。
"""

from __future__ import annotations

from pathlib import Path

import pytest

from yusuo_server.modules.sandbox.preflight import (
    PreflightInputs,
    evaluate_sandbox_preflight,
)
from yusuo_server.modules.sandbox.pty import build_pty_docker_args
from yusuo_server.modules.sandbox.runner import (
    BLOCKED_EGRESS_CIDRS,
    build_container_name,
    build_docker_run_args,
    is_interactive_command,
    sanitize_workspace_path,
)
from yusuo_server.modules.sandbox.service import (
    DEFAULT_AVAILABLE_MEMORY_MB,
    read_available_memory_mb_sync,
)

GB = 1024**3


def _inputs(**overrides: object) -> PreflightInputs:
    """构造默认健康的预检输入快照（桶 18%、磁盘 40 GiB、1 个活跃槽位）。"""
    base: dict[str, object] = {
        "e2ee_enabled": False,
        "bucket_used_bytes": 18 * GB,
        "bucket_capacity_bytes": 100 * GB,
        "host_disk_free_gb": 40.0,
        "active_sandboxes": 1,
        "max_active_sandboxes": 3,
        "available_memory_mb": 2048.0,
        "group_quota_bytes": 5 * GB,
    }
    base.update(overrides)
    return PreflightInputs(**base)  # type: ignore[arg-type]


def test_healthy_capacity_is_allowed_ok() -> None:
    """健康容量返回 allowed ok，并带完整 8 项指标。"""
    result = evaluate_sandbox_preflight(_inputs())
    assert result.allowed is True
    assert result.level == "ok"
    assert result.reason_code == "OK"
    assert result.metrics["bucket_usage_pct"] == 18.0
    assert result.metrics["max_active_sandboxes"] == 3


def test_available_memory_reads_linux_memavailable(tmp_path: Path) -> None:
    """真实 Linux 预检必须读取内核 MemAvailable，而不是固定返回 4 GiB 常量。"""
    meminfo = tmp_path / "meminfo"
    meminfo.write_text(
        "MemTotal:       3891200 kB\nMemFree:         100000 kB\nMemAvailable:    1572864 kB\n",
        encoding="ascii",
    )
    assert read_available_memory_mb_sync(meminfo) == 1536.0
    assert read_available_memory_mb_sync(tmp_path / "missing") == DEFAULT_AVAILABLE_MEMORY_MB


def test_bucket_usage_86_percent_is_rejected_with_precise_feedback() -> None:
    """验收标准：桶水位 86% 时 preflight 必须拒绝并返回精确指标。"""
    result = evaluate_sandbox_preflight(_inputs(bucket_used_bytes=86 * GB))
    assert result.allowed is False
    assert result.level == "rejected"
    assert result.reason_code == "BUCKET_USAGE_CRITICAL"
    assert result.metrics["bucket_usage_pct"] == 86.0
    assert "85%" in result.message


def test_bucket_usage_warning_band_still_allowed() -> None:
    """桶水位 75%–85% 为 warning 放行区。"""
    result = evaluate_sandbox_preflight(_inputs(bucket_used_bytes=78 * GB))
    assert result.allowed is True
    assert result.level == "warning"
    assert result.reason_code == "BUCKET_USAGE_HIGH"


def test_e2ee_group_is_rejected_before_capacity_checks() -> None:
    """E2EE 群与沙箱互斥：即使容量充足也直接拒绝。"""
    result = evaluate_sandbox_preflight(_inputs(e2ee_enabled=True))
    assert result.allowed is False
    assert result.reason_code == "E2EE_CONFLICT"


def test_host_disk_and_slot_and_memory_rejections() -> None:
    """宿主盘 <8GiB、槽位满与内存不足均拒绝；警戒区返回 warning。"""
    disk_reject = evaluate_sandbox_preflight(_inputs(host_disk_free_gb=7.5))
    assert (disk_reject.allowed, disk_reject.reason_code) == (False, "HOST_DISK_INSUFFICIENT")
    disk_warn = evaluate_sandbox_preflight(_inputs(host_disk_free_gb=10.0))
    assert (disk_warn.allowed, disk_warn.level, disk_warn.reason_code) == (
        True,
        "warning",
        "HOST_DISK_LOW",
    )
    slots = evaluate_sandbox_preflight(_inputs(active_sandboxes=3, max_active_sandboxes=3))
    assert (slots.allowed, slots.reason_code) == (False, "SANDBOX_SLOTS_FULL")
    memory = evaluate_sandbox_preflight(_inputs(available_memory_mb=512.0))
    assert (memory.allowed, memory.reason_code) == (False, "MEMORY_INSUFFICIENT")


def test_workspace_path_sanitizer_blocks_traversal_and_normalizes() -> None:
    """工作区路径清洗：规范化合法路径并拒绝一切逃逸尝试。"""
    assert sanitize_workspace_path("") == "/workspace"
    assert sanitize_workspace_path("/") == "/workspace"
    assert sanitize_workspace_path("src/./main.py") == "/workspace/src/main.py"
    assert sanitize_workspace_path("/docs/readme.md") == "/workspace/docs/readme.md"
    for bad in (
        "../etc/passwd",
        "a/../../etc/shadow",
        "/../root/.ssh",
        "C:/Windows/System32",
        "bad\x00name",
        "win\\path",
    ):
        with pytest.raises(ValueError):
            sanitize_workspace_path(bad)


def test_docker_run_args_enforce_all_hard_isolation_redlines() -> None:
    """Docker 硬隔离参数必须包含全部不可妥协的资源与权限红线。"""
    args = build_docker_run_args(group_id="0196a3f0-1234-7000-8000-abcdefabcdef")
    joined = " ".join(args)
    for required in (
        "--init",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user 1000:1000",
        "--cpus=0.5",
        "--memory=512m",
        "--memory-swap=512m",
        "--pids-limit=128",
        "--tmpfs /tmp:rw,noexec,nosuid,size=256m",
        "--network yusuo-sandbox-net",
        "target=/workspace",
    ):
        assert required in joined, f"缺少硬隔离参数: {required}"
    assert "docker.sock" not in joined
    assert "--privileged" not in args
    assert not any(arg.startswith("-p") or arg.startswith("--publish") for arg in args)
    assert build_container_name("0196a3f0-1234-7000-8000-abcdef") == "yusuo-sbx-0196a3f01234"
    # 宿主机防火墙需要阻断回环、整段链路本地/云元数据与 RFC1918。
    for cidr in (
        "127.0.0.0/8",
        "169.254.0.0/16",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    ):
        assert cidr in BLOCKED_EGRESS_CIDRS
    # 腾讯云真实元数据地址 169.254.0.23 必须同样落在拒绝网段内。
    assert "169.254.169.254/32" not in BLOCKED_EGRESS_CIDRS


def test_interactive_commands_are_detected() -> None:
    """交互式全屏程序应引导使用本地 PTY 终端。"""
    assert is_interactive_command("vim notes.txt") is True
    assert is_interactive_command("htop") is True
    assert is_interactive_command("/usr/bin/tmux attach") is True
    assert is_interactive_command("ls -la") is False
    assert is_interactive_command("echo vim") is False
    assert is_interactive_command("   ") is False


def test_pty_uses_container_script_allocator_not_docker_cli_tty() -> None:
    """API stdin 非 TTY 时 docker exec -t 会立即失败；必须由容器内 script 分配真 PTY。"""
    shell = build_pty_docker_args("container-id", "shell", "main")
    assert shell[:3] == ["exec", "-i", "-e"]
    assert "-t" not in shell and "--tty" not in shell
    assert "TERM=xterm-256color" in shell and shell[-4] == "/usr/bin/script"
    assert shell[-3] == "-qefc" and shell[-2] == "exec bash -l" and shell[-1] == "/dev/null"
    pair = build_pty_docker_args("container-id", "pair", "pair_dev_1")
    assert pair[-2] == "exec tmux new-session -A -s pair_dev_1"
    watch = build_pty_docker_args("container-id", "watch", "pair_dev_1")
    assert watch[-2] == "exec tmux attach -r -t pair_dev_1"
    with pytest.raises(ValueError):
        build_pty_docker_args("container-id", "pair", "bad;rm -rf /")
    with pytest.raises(ValueError):
        build_pty_docker_args("container-id", "invalid", "main")
