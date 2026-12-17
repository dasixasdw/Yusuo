"""
模块职责: 群组沙箱容器调度抽象 ``SandboxRunner``、硬隔离 Docker 实现与工作区路径清洗。
关键依赖: Docker Engine CLI (docker)、asyncio 子进程、posixpath。
安全不变量（6 条沙箱红线）:
  1. 容器只可加入独立沙箱网桥 ``yusuo-sandbox-net``，绝不暴露宿主机端口或挂载 Docker Socket；
  2. 运行参数强制 ``--read-only --cap-drop=ALL --security-opt=no-new-privileges:true``；
  3. 资源硬限额 0.5 vCPU / 512MB / pids=128 / 5 GiB 工作区 / tmpfs 256MB；
  4. 容器内禁止出现 OpenAI Key、COS 凭据与数据库口令；
  5. 出网默认公网可用但必须由宿主机 DOCKER-USER 防火墙阻断回环、元数据与私有网段；
  6. 单次 exec 默认 60s 超时、输出上限 1 MiB，所有命令留痕进入 sandbox_exec_logs。
运维关联: 宿主机需预置 ``yusuo-sandbox-net`` 网桥、``yusuo-sandbox:base`` 镜像与 DOCKER-USER 规则。
"""

from __future__ import annotations

import asyncio
import posixpath
import time
from dataclasses import dataclass
from typing import Protocol

SANDBOX_NETWORK = "yusuo-sandbox-net"
SANDBOX_BASE_IMAGE = "yusuo-sandbox:base"
SANDBOX_MAX_OUTPUT_BYTES = 1024 * 1024
SANDBOX_DEFAULT_EXEC_TIMEOUT_SECONDS = 60
SANDBOX_WORKSPACE_ROOT = "/workspace"

#: 沙箱网段必须被 DOCKER-USER / nftables 强制 DROP 的目标网段（允许公网出网）。
BLOCKED_EGRESS_CIDRS: tuple[str, ...] = (
    "127.0.0.0/8",
    "169.254.169.254/32",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
)

#: 交互式全屏程序：检测到后引导用户使用本地终端，而不是阻塞 /terminal 卡片。
INTERACTIVE_COMMANDS: frozenset[str] = frozenset(
    {"vim", "vi", "nano", "emacs", "htop", "top", "less", "more", "man", "tmux", "screen"}
)


class SandboxRunnerError(RuntimeError):
    """容器运行时不可用或 Docker 命令执行失败。"""


@dataclass(frozen=True)
class SandboxExecResult:
    """单次沙箱命令执行结果（用于流式终端卡片与审计留痕）。"""

    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    truncated: bool


class SandboxRunner(Protocol):
    """容器运行时抽象层（便于测试 FakeRunner 与增长期切换 gVisor / Worker 集群）。"""

    name: str

    async def is_available(self) -> bool:
        """返回容器运行时是否可用。"""
        ...

    async def run(self, *, group_id: str, image_tag: str = SANDBOX_BASE_IMAGE) -> str:
        """创建并启动一个隔离容器，返回 container_id。"""
        ...

    async def stop(self, container_id: str) -> None:
        """停止并删除指定容器。"""
        ...

    async def exec(
        self, container_id: str, command: str, timeout_seconds: int = SANDBOX_DEFAULT_EXEC_TIMEOUT_SECONDS
    ) -> SandboxExecResult:
        """在运行中的容器内执行非交互式命令。"""
        ...


def build_container_name(group_id: str) -> str:
    """生成 ``yusuo-sbx-<group_id_short>`` 容器名（仅保留安全字符）。"""
    safe = "".join(ch for ch in group_id if ch.isalnum())
    if not safe:
        raise ValueError("group_id 不合法")
    return f"yusuo-sbx-{safe[:12]}"


def build_docker_run_args(
    *,
    group_id: str,
    image_tag: str = SANDBOX_BASE_IMAGE,
    network: str = SANDBOX_NETWORK,
) -> list[str]:
    """构造硬隔离 ``docker run`` 参数列表（纯函数便于安全验收回归）。

    Args:
        group_id: 群组 UUID 字符串。
        image_tag: 沙箱基础镜像标签。
        network: 独立沙箱网桥名（禁止 host/bridge 默认网络）。

    Returns:
        ``docker`` 可执行文件后的完整参数列表。
    """
    name = build_container_name(group_id)
    volume = f"yusuo-ws-{name.removeprefix('yusuo-sbx-')}"
    return [
        "run",
        "-d",
        "--name",
        name,
        "--hostname",
        name,
        "--user",
        "1000:1000",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--cpus=0.5",
        "--memory=512m",
        "--memory-swap=512m",
        "--pids-limit=128",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=256m",  # noqa: S108
        "--network",
        network,
        "--mount",
        f"type=volume,source={volume},target={SANDBOX_WORKSPACE_ROOT}",
        "--workdir",
        SANDBOX_WORKSPACE_ROOT,
        "--label",
        f"yusuo.group_id={group_id}",
        image_tag,
        "sleep",
        "infinity",
    ]


def sanitize_workspace_path(raw_path: str) -> str:
    """把用户提供的相对路径规范化为容器内 ``/workspace/...`` 绝对路径。

    SECURITY: 拒绝空字节、反斜杠、驱动器盘符、超长路径与任意 ``..`` 段，
    彻底阻断从 ``/workspace`` 根目录逃逸的路径穿越。

    Args:
        raw_path: 用户输入的工作区相对路径（允许前导 ``/``，``""`` 或 ``"/"`` 表示根）。

    Returns:
        规范化后的容器内绝对路径（根恒为 ``/workspace``）。

    Raises:
        ValueError: 路径包含非法字符或试图穿越工作区根目录。
    """
    if "\x00" in raw_path or "\\" in raw_path:
        raise ValueError("工作区路径包含非法字符")
    if len(raw_path) > 512:
        raise ValueError("工作区路径过长")
    stripped = raw_path.strip()
    if len(stripped) >= 2 and stripped[1] == ":":
        raise ValueError("工作区路径不得包含驱动器盘符")
    stripped = stripped.lstrip("/")
    if stripped in ("", "."):
        return SANDBOX_WORKSPACE_ROOT
    parts = stripped.split("/")
    if any(part == ".." for part in parts):
        raise ValueError("工作区路径不得包含 .. 路径穿越")
    normalized = posixpath.normpath(stripped)
    if normalized in (".", ""):
        return SANDBOX_WORKSPACE_ROOT
    if normalized == ".." or normalized.startswith("../") or normalized.startswith("/"):
        raise ValueError("工作区路径越界")
    return f"{SANDBOX_WORKSPACE_ROOT}/{normalized}"


def is_interactive_command(command: str) -> bool:
    """粗略判断命令是否为交互式全屏程序（vim/htop/tmux 等）。"""
    tokens = command.strip().split()
    if not tokens:
        return False
    program = posixpath.basename(tokens[0])
    return program in INTERACTIVE_COMMANDS


def _decode_clipped(raw: bytes, limit: int) -> tuple[str, bool]:
    """按字节上限解码子进程输出（超限截断并标记）。"""
    truncated = len(raw) > limit
    return raw[:limit].decode("utf-8", errors="replace"), truncated


class DockerSandboxRunner:
    """基于本机 Docker Engine CLI 的默认 ``SandboxRunner`` 实现。"""

    name = "docker"

    def __init__(
        self,
        *,
        docker_binary: str = "docker",
        network: str = SANDBOX_NETWORK,
        max_output_bytes: int = SANDBOX_MAX_OUTPUT_BYTES,
    ) -> None:
        self._docker_binary = docker_binary
        self._network = network
        self._max_output_bytes = max_output_bytes

    async def _invoke(
        self, args: list[str], *, timeout_seconds: float
    ) -> tuple[int, bytes, bytes]:
        """执行 docker CLI 子命令并返回 (exit_code, stdout_bytes, stderr_bytes)。"""
        try:
            process = await asyncio.create_subprocess_exec(
                self._docker_binary,
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except (FileNotFoundError, PermissionError) as exc:
            raise SandboxRunnerError("Docker Engine 不可用（未安装或守护进程未启动）") from exc
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout_seconds)
        except TimeoutError as exc:
            process.kill()
            await process.wait()
            raise SandboxRunnerError(f"docker 命令超时（>{timeout_seconds:.0f}s）") from exc
        return int(process.returncode or 0), stdout, stderr

    async def is_available(self) -> bool:
        """探测 Docker 守护进程是否就绪（5 秒超时，不抛异常）。"""
        try:
            code, _, _ = await self._invoke(["info", "--format", "{{.ServerVersion}}"], timeout_seconds=5)
        except SandboxRunnerError:
            return False
        return code == 0

    async def run(self, *, group_id: str, image_tag: str = SANDBOX_BASE_IMAGE) -> str:
        """创建并启动隔离容器，返回容器 ID（失败抛出 SandboxRunnerError）。"""
        args = build_docker_run_args(group_id=group_id, image_tag=image_tag, network=self._network)
        code, stdout, stderr = await self._invoke(args, timeout_seconds=45)
        if code != 0:
            reason = stderr[:400].decode("utf-8", errors="replace").strip()
            raise SandboxRunnerError(f"启动沙箱容器失败：{reason or 'docker run 返回非零退出码'}")
        container_id = stdout.decode("utf-8", errors="replace").strip()
        if not container_id:
            raise SandboxRunnerError("启动沙箱容器失败：未返回容器 ID")
        return container_id

    async def stop(self, container_id: str) -> None:
        """强制停止并移除容器（不存在时静默忽略）。"""
        code, _, stderr = await self._invoke(["rm", "-f", container_id], timeout_seconds=30)
        if code != 0 and b"No such container" not in stderr:
            raise SandboxRunnerError("停止沙箱容器失败")

    async def exec(
        self,
        container_id: str,
        command: str,
        timeout_seconds: int = SANDBOX_DEFAULT_EXEC_TIMEOUT_SECONDS,
    ) -> SandboxExecResult:
        """在容器内以非特权用户执行命令，带超时与 1 MiB 输出截断。"""
        started = time.monotonic()
        args = [
            "exec",
            "--user",
            "1000:1000",
            "--workdir",
            SANDBOX_WORKSPACE_ROOT,
            container_id,
            "/bin/sh",
            "-lc",
            command,
        ]
        try:
            code, stdout_raw, stderr_raw = await self._invoke(args, timeout_seconds=timeout_seconds)
        except SandboxRunnerError as exc:
            if "超时" in str(exc):
                duration_ms = int((time.monotonic() - started) * 1000)
                return SandboxExecResult(
                    exit_code=124,
                    stdout="",
                    stderr=f"命令执行超时（{timeout_seconds}s）已被终止",
                    duration_ms=duration_ms,
                    truncated=False,
                )
            raise
        stdout, out_truncated = _decode_clipped(stdout_raw, self._max_output_bytes)
        stderr, err_truncated = _decode_clipped(stderr_raw, self._max_output_bytes)
        return SandboxExecResult(
            exit_code=code,
            stdout=stdout,
            stderr=stderr,
            duration_ms=int((time.monotonic() - started) * 1000),
            truncated=out_truncated or err_truncated,
        )
