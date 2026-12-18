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
import base64
import codecs
import json
import os
import posixpath
import shlex
import time
import uuid
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

SANDBOX_NETWORK = "yusuo-sandbox-net"
SANDBOX_BASE_IMAGE = "yusuo-sandbox:base"
SANDBOX_MAX_OUTPUT_BYTES = 1024 * 1024
SANDBOX_DEFAULT_EXEC_TIMEOUT_SECONDS = 60
SANDBOX_WORKSPACE_ROOT = "/workspace"
#: Linux 宿主机沙箱环回镜像数据根目录（每个群一个 5 GiB 稀疏 ext4 镜像 + loop 挂载点）。
SANDBOX_HOST_WORKSPACE_ROOT = "/var/lib/yusuo/sandboxes"

#: 沙箱网段必须被 DOCKER-USER / nftables 强制 DROP 的目标网段（允许公网出网）。
BLOCKED_EGRESS_CIDRS: tuple[str, ...] = (
    "127.0.0.0/8",
    # WHY: 169.254.0.0/16 覆盖整段链路本地地址；腾讯云实际元数据地址为
    # 169.254.0.23（metadata.tencentyun.com），只封 169.254.169.254 会留下绕过路径。
    "169.254.0.0/16",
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


SandboxChunkHandler = Callable[[str, str], Awaitable[None] | None]


@dataclass(frozen=True)
class SandboxFileEntry:
    """工作区目录项（只读元数据）。"""

    name: str
    path: str
    is_dir: bool
    size_bytes: int


class SandboxRunner(Protocol):
    """容器运行时抽象层（便于测试 FakeRunner 与增长期切换 gVisor / Worker 集群）。"""

    name: str

    async def is_available(self) -> bool:
        """返回容器运行时是否可用。"""
        ...

    async def run(
        self,
        *,
        group_id: str,
        image_tag: str = SANDBOX_BASE_IMAGE,
        network: str = SANDBOX_NETWORK,
    ) -> str:
        """创建并启动一个隔离容器，返回 container_id。

        Args:
            network: 容器接入的 Docker 网络；超管禁止出网时传 ``none``。
        """
        ...

    async def stop(self, container_id: str) -> None:
        """停止并删除指定容器。"""
        ...

    async def set_egress_blocked(self, container_id: str, *, blocked: bool) -> None:
        """在运行中容器上即时切换出网：True 断开沙箱网络，False 重新接入。"""
        ...

    async def exec(
        self,
        container_id: str,
        command: str,
        timeout_seconds: int = SANDBOX_DEFAULT_EXEC_TIMEOUT_SECONDS,
    ) -> SandboxExecResult:
        """在运行中的容器内执行非交互式命令。"""
        ...

    async def exec_stream(
        self,
        container_id: str,
        command: str,
        timeout_seconds: int = SANDBOX_DEFAULT_EXEC_TIMEOUT_SECONDS,
        on_chunk: SandboxChunkHandler | None = None,
    ) -> SandboxExecResult:
        """流式执行非交互式命令，把 stdout/stderr 增量块回调给调用方。"""
        ...

    async def list_files(self, container_id: str, directory: str) -> list[SandboxFileEntry]:
        """列出工作区某个目录的直接子项。"""
        ...

    async def put_file(self, container_id: str, target_path: str, data: bytes) -> None:
        """原子写入工作区文件（覆盖同名文件）。"""
        ...

    async def read_file(self, container_id: str, target_path: str) -> bytes:
        """读取工作区文件原始字节。"""
        ...

    async def delete_file(self, container_id: str, target_path: str) -> None:
        """删除工作区内的文件或目录（工作区根目录受保护）。"""
        ...

    async def put_file_from_path(
        self, container_id: str, target_path: str, source_path: Path
    ) -> None:
        """从宿主机临时文件原子写入工作区文件。"""
        ...

    async def export_snapshot(self, container_id: str, destination_path: Path) -> int:
        """将 /workspace 打包为 tar.zst 并写入宿主机临时文件，返回字节数。"""
        ...

    async def restore_snapshot(self, *, group_id: str, image_tag: str, source_path: Path) -> None:
        """把 tar.zst 快照解压回该群新建的 5 GiB 工作区（应在 run 之前调用）。"""
        ...

    async def workspace_usage_bytes(self, container_id: str) -> int:
        """统计 /workspace 内普通文件的实际字节总数。"""
        ...


def build_container_name(group_id: str) -> str:
    """生成 ``yusuo-sbx-<group_id_short>`` 容器名（仅保留安全字符）。"""
    safe = "".join(ch for ch in group_id if ch.isalnum())
    if not safe:
        raise ValueError("group_id 不合法")
    return f"yusuo-sbx-{safe[:12]}"


def workspace_host_path(group_id: str, root: str = SANDBOX_HOST_WORKSPACE_ROOT) -> str:
    """返回某群 5 GiB ext4 环回镜像在宿主机上的挂载目录。"""
    safe = "".join(ch for ch in group_id if ch.isalnum())
    if not safe:
        raise ValueError("group_id 不合法")
    return f"{root.rstrip('/')}/{safe[:12]}/workspace"


def build_docker_run_args(
    *,
    group_id: str,
    image_tag: str = SANDBOX_BASE_IMAGE,
    network: str = SANDBOX_NETWORK,
    workspace_path: str | None = None,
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
    mount_source = workspace_path or workspace_host_path(group_id)
    return [
        "run",
        "-d",
        # WHY: Docker 默认的 sleep infinity 不回收 zombies；Fork Bomb 触发后若无 init，
        # 孤儿僵尸会长期占满 pids-limit，令沙箱永久不可再用。--init 由 tini 收养并回收孤儿进程。
        "--init",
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
        f"type=bind,source={mount_source},target={SANDBOX_WORKSPACE_ROOT}",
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
    # WHY: 目录浏览/上传响应返回容器绝对路径 /workspace/...，客户端原样回传时必须可幂等规范化，
    # 不能把 /workspace 前缀再次拼成 /workspace/workspace/...。
    if stripped == SANDBOX_WORKSPACE_ROOT or stripped.startswith(f"{SANDBOX_WORKSPACE_ROOT}/"):
        stripped = stripped[len(SANDBOX_WORKSPACE_ROOT) :].lstrip("/")
    else:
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
        workspace_root: str | None = None,
        host_setup_script: str | None = None,
    ) -> None:
        self._docker_binary = docker_binary
        self._network = network
        self._max_output_bytes = max_output_bytes
        self._workspace_root = (
            workspace_root or os.environ.get("YUSUO_SANDBOX_ROOT") or SANDBOX_HOST_WORKSPACE_ROOT
        )
        self._host_setup_script = host_setup_script or os.environ.get("YUSUO_SANDBOX_HOST_SCRIPT")

    async def _run_host_setup(self, action: str, group_id: str) -> None:
        """调用 root 授权的宿主 helper 准备/卸载 5 GiB ext4 环回镜像挂载。"""
        if not self._host_setup_script:
            return
        try:
            process = await asyncio.create_subprocess_exec(
                "sudo",
                "-n",
                "bash",
                self._host_setup_script,
                action,
                group_id,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=30)
        except FileNotFoundError as exc:
            raise SandboxRunnerError("宿主沙箱存储 helper 不可用") from exc
        except TimeoutError as exc:
            raise SandboxRunnerError("宿主沙箱存储 helper 超时") from exc
        if int(process.returncode or 0) != 0:
            reason = (stderr or stdout)[:300].decode("utf-8", errors="replace").strip()
            raise SandboxRunnerError(f"宿主存储 {action} 失败：{reason}")

    async def _invoke(
        self,
        args: list[str],
        *,
        timeout_seconds: float,
        input_bytes: bytes | None = None,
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
            stdout, stderr = await asyncio.wait_for(
                process.communicate(input=input_bytes), timeout=timeout_seconds
            )
        except TimeoutError as exc:
            process.kill()
            await process.wait()
            raise SandboxRunnerError(f"docker 命令超时（>{timeout_seconds:.0f}s）") from exc
        return int(process.returncode or 0), stdout, stderr

    async def is_available(self) -> bool:
        """探测 Docker 守护进程是否就绪（5 秒超时，不抛异常）。"""
        try:
            code, _, _ = await self._invoke(
                ["info", "--format", "{{.ServerVersion}}"], timeout_seconds=5
            )
        except SandboxRunnerError:
            return False
        return code == 0

    async def run(
        self,
        *,
        group_id: str,
        image_tag: str = SANDBOX_BASE_IMAGE,
        network: str = SANDBOX_NETWORK,
    ) -> str:
        """创建并启动隔离容器，返回容器 ID（失败抛出 SandboxRunnerError）。"""
        await self._run_host_setup("prepare", group_id)
        # 清理异常退出后遗留的同名容器，避免 docker run 名称冲突导致沙箱无法恢复。
        with suppress(SandboxRunnerError):
            await self._invoke(["rm", "-f", build_container_name(group_id)], timeout_seconds=20)
        args = build_docker_run_args(
            group_id=group_id,
            image_tag=image_tag,
            network=network,
            workspace_path=workspace_host_path(group_id, self._workspace_root),
        )
        code, stdout, stderr = await self._invoke(args, timeout_seconds=45)
        if code != 0:
            reason = stderr[:400].decode("utf-8", errors="replace").strip()
            raise SandboxRunnerError(f"启动沙箱容器失败：{reason or 'docker run 返回非零退出码'}")
        container_id = stdout.decode("utf-8", errors="replace").strip()
        if not container_id:
            raise SandboxRunnerError("启动沙箱容器失败：未返回容器 ID")
        return container_id

    async def set_egress_blocked(self, container_id: str, *, blocked: bool) -> None:
        """即时断开/恢复沙箱的可路由网络，令超管出网止损真正作用于运行中容器。

        SECURITY: 只操作显式挂载 ``yusuo-sandbox-net`` 的连接，不停止容器或
        docker exec 通道，因此断网后仍可检查现场、导出快照，且不会影响宿主机网络。
        """

        async def _connected_networks() -> dict[str, object]:
            code, stdout, _ = await self._invoke(
                ["inspect", "-f", "{{json .NetworkSettings.Networks}}", container_id],
                timeout_seconds=10,
            )
            if code != 0:
                raise SandboxRunnerError("读取沙箱网络状态失败")
            try:
                parsed = json.loads(stdout.decode("utf-8", errors="replace").strip() or "{}")
            except json.JSONDecodeError as exc:
                raise SandboxRunnerError("读取沙箱网络状态失败：Docker 返回非法 JSON") from exc
            if not isinstance(parsed, dict):
                raise SandboxRunnerError("读取沙箱网络状态失败：返回格式异常")
            return parsed

        networks = await _connected_networks()
        already_desired = (self._network in networks) != blocked
        if not already_desired:
            if blocked:
                action = ["network", "disconnect", "--force", self._network, container_id]
                failure = "断开沙箱公网失败"
            else:
                action = ["network", "connect", self._network, container_id]
                failure = "恢复沙箱公网失败"
            code, _, stderr = await self._invoke(action, timeout_seconds=20)
            if code != 0:
                reason = stderr[:300].decode("utf-8", errors="replace").strip()
                raise SandboxRunnerError(f"{failure}：{reason or 'docker network 返回非零退出码'}")

        # 不信命令返回码本身：切换后重新探测，防止数据库已标记 blocked 而容器仍在公网。
        networks_after = await _connected_networks()
        if (self._network in networks_after) == blocked:
            raise SandboxRunnerError("切换沙箱出网策略后校验网络状态失败")

    async def stop(self, container_id: str) -> None:
        """强制停止并移除容器（不存在时静默忽略）。"""
        group_id = ""
        try:
            inspect_code, inspect_out, _ = await self._invoke(
                [
                    "inspect",
                    "-f",
                    '{{index .Config.Labels "yusuo.group_id"}}',
                    container_id,
                ],
                timeout_seconds=10,
            )
            if inspect_code == 0:
                group_id = inspect_out.decode("utf-8", errors="replace").strip()
        except SandboxRunnerError:
            group_id = ""
        code, _, stderr = await self._invoke(["rm", "-f", container_id], timeout_seconds=30)
        if code != 0 and b"No such container" not in stderr:
            raise SandboxRunnerError("停止沙箱容器失败")
        if group_id:
            # 容器移除后卸载并删除本地 ext4 镜像；持久化数据已在停止前写入对象存储快照。
            await self._run_host_setup("teardown", group_id)

    async def exec(
        self,
        container_id: str,
        command: str,
        timeout_seconds: int = SANDBOX_DEFAULT_EXEC_TIMEOUT_SECONDS,
    ) -> SandboxExecResult:
        """在容器内以非特权用户执行命令，带超时与 1 MiB 输出截断。"""
        return await self.exec_stream(container_id, command, timeout_seconds, None)

    async def exec_stream(
        self,
        container_id: str,
        command: str,
        timeout_seconds: int = SANDBOX_DEFAULT_EXEC_TIMEOUT_SECONDS,
        on_chunk: SandboxChunkHandler | None = None,
    ) -> SandboxExecResult:
        """实时读取子进程 stdout/stderr 并逐块回调，同时保留原有超时与截断语义。"""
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
            process = await asyncio.create_subprocess_exec(
                self._docker_binary,
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except (FileNotFoundError, PermissionError) as exc:
            raise SandboxRunnerError("Docker Engine 不可用（未安装或守护进程未启动）") from exc

        buffers: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
        truncated_flag = {"value": False}

        async def _emit(stream_name: str, text: str) -> None:
            if not text or on_chunk is None:
                return
            try:
                maybe = on_chunk(stream_name, text)
                if maybe is not None:
                    await maybe
            except Exception:  # noqa: S110
                # 实时卡片推送失败不应中断沙箱内命令，最终结果仍会落库。
                pass

        async def _pump(stream: asyncio.StreamReader | None, stream_name: str) -> None:
            if stream is None:
                return
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            buf = buffers[stream_name]
            while True:
                chunk = await stream.read(4096)
                if not chunk:
                    break
                remaining = self._max_output_bytes - len(buf)
                if remaining <= 0:
                    truncated_flag["value"] = True
                    continue
                piece = chunk[:remaining]
                if len(piece) < len(chunk):
                    truncated_flag["value"] = True
                buf.extend(piece)
                await _emit(stream_name, decoder.decode(piece, final=False))
            await _emit(stream_name, decoder.decode(b"", final=True))

        stdout_task = asyncio.create_task(_pump(process.stdout, "stdout"))
        stderr_task = asyncio.create_task(_pump(process.stderr, "stderr"))
        timed_out = False
        try:
            async with asyncio.timeout(timeout_seconds):
                await asyncio.gather(stdout_task, stderr_task)
                await process.wait()
        except TimeoutError:
            timed_out = True
            with suppress(ProcessLookupError):
                process.kill()
            await process.wait()
            for task in (stdout_task, stderr_task):
                task.cancel()
            await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
        code = int(process.returncode or 0)
        if timed_out:
            code = 124
            timeout_message = f"命令执行超时（{timeout_seconds}s）已被终止"
            err_buf = buffers["stderr"]
            remaining = max(self._max_output_bytes - len(err_buf), 0)
            piece = timeout_message.encode("utf-8")[:remaining]
            err_buf.extend(piece)
            await _emit("stderr", timeout_message[: len(piece.decode("utf-8", errors="ignore"))])

        stdout = bytes(buffers["stdout"]).decode("utf-8", errors="replace")
        stderr = bytes(buffers["stderr"]).decode("utf-8", errors="replace")
        return SandboxExecResult(
            exit_code=code,
            stdout=stdout,
            stderr=stderr,
            duration_ms=int((time.monotonic() - started) * 1000),
            truncated=truncated_flag["value"],
        )

    async def list_files(self, container_id: str, directory: str) -> list[SandboxFileEntry]:
        """通过容器内 GNU find 列出目录子项（仅限 /workspace 根内路径）。"""
        if (
            not directory.startswith(f"{SANDBOX_WORKSPACE_ROOT}/")
            and directory != SANDBOX_WORKSPACE_ROOT
        ):
            raise SandboxRunnerError("工作区路径越界")
        script = (
            f"find {shlex.quote(directory)} -mindepth 1 -maxdepth 1 "
            "-printf '%y\\t%s\\t%f\\n' 2>/dev/null | head -c 262144"
        )
        code, stdout, stderr = await self._invoke(
            [
                "exec",
                "--user",
                "1000:1000",
                "--workdir",
                SANDBOX_WORKSPACE_ROOT,
                container_id,
                "/bin/sh",
                "-lc",
                script,
            ],
            timeout_seconds=20,
        )
        if code != 0:
            reason = stderr[:200].decode("utf-8", errors="replace").strip()
            raise SandboxRunnerError(f"读取工作区目录失败：{reason or 'exec 返回非零退出码'}")
        entries: list[SandboxFileEntry] = []
        for line in stdout.decode("utf-8", errors="replace").splitlines():
            parts = line.split("\t", 2)
            if len(parts) != 3 or not parts[2]:
                continue
            kind, size_text, name = parts
            try:
                size_bytes = int(size_text)
            except ValueError:
                size_bytes = 0
            child_path = posixpath.join(directory, name)
            entries.append(
                SandboxFileEntry(
                    name=name, path=child_path, is_dir=kind == "d", size_bytes=size_bytes
                )
            )
        return sorted(entries, key=lambda item: (not item.is_dir, item.name))

    async def put_file(self, container_id: str, target_path: str, data: bytes) -> None:
        """把字节原子写入容器工作区文件。

        WHY: 不使用 ``docker exec -i`` 的 stdin 管道（在部分 Docker CLI 版本上会等待 EOF 挂起），
        改为按 96 KiB Base64 分块作为参数传给容器内 ``base64 -d`` 追加写入临时文件，最后 rename。
        """
        if not target_path.startswith(f"{SANDBOX_WORKSPACE_ROOT}/"):
            raise SandboxRunnerError("工作区目标路径越界")
        temp_path = posixpath.join(
            posixpath.dirname(target_path), f".yusuo-upload-{uuid.uuid4().hex}.part"
        )
        code, _, stderr = await self._invoke(
            [
                "exec",
                "--user",
                "1000:1000",
                "--workdir",
                SANDBOX_WORKSPACE_ROOT,
                container_id,
                "/bin/sh",
                "-c",
                'mkdir -p "$(dirname "$1")" && : > "$2" && chmod 600 "$2"',
                "sh",
                target_path,
                temp_path,
            ],
            timeout_seconds=20,
        )
        if code != 0:
            reason = stderr[:200].decode("utf-8", errors="replace").strip()
            raise SandboxRunnerError(f"写入工作区文件失败：{reason}")
        try:
            encoded = base64.b64encode(data).decode("ascii")
            chunk_size = 96 * 1024  # 必须为 4 的倍数，保证每块可独立 base64 解码
            for offset in range(0, len(encoded), chunk_size):
                chunk = encoded[offset : offset + chunk_size]
                append_code, _, append_err = await self._invoke(
                    [
                        "exec",
                        "--user",
                        "1000:1000",
                        "--workdir",
                        SANDBOX_WORKSPACE_ROOT,
                        container_id,
                        "/bin/sh",
                        "-c",
                        'printf %s "$1" | base64 -d >> "$2"',
                        "sh",
                        chunk,
                        temp_path,
                    ],
                    timeout_seconds=20,
                )
                if append_code != 0:
                    reason = append_err[:200].decode("utf-8", errors="replace").strip()
                    raise SandboxRunnerError(f"写入工作区文件失败：{reason}")
            move_code, _, move_err = await self._invoke(
                [
                    "exec",
                    "--user",
                    "1000:1000",
                    "--workdir",
                    SANDBOX_WORKSPACE_ROOT,
                    container_id,
                    "mv",
                    "-f",
                    "--",
                    temp_path,
                    target_path,
                ],
                timeout_seconds=20,
            )
            if move_code != 0:
                reason = move_err[:200].decode("utf-8", errors="replace").strip()
                raise SandboxRunnerError(f"原子落盘失败：{reason}")
        except Exception:
            with suppress(Exception):
                await self._invoke(
                    [
                        "exec",
                        "--user",
                        "1000:1000",
                        "--workdir",
                        SANDBOX_WORKSPACE_ROOT,
                        container_id,
                        "rm",
                        "-f",
                        "--",
                        temp_path,
                    ],
                    timeout_seconds=10,
                )
            raise

    async def put_file_from_path(
        self, container_id: str, target_path: str, source_path: Path
    ) -> None:
        """从宿主机临时文件分块写入容器工作区，避免将 GB 级对象整体读入内存。"""
        if not target_path.startswith(f"{SANDBOX_WORKSPACE_ROOT}/"):
            raise SandboxRunnerError("工作区目标路径越界")
        temp_path = posixpath.join(
            posixpath.dirname(target_path), f".yusuo-upload-{uuid.uuid4().hex}.part"
        )
        code, _, stderr = await self._invoke(
            [
                "exec",
                "--user",
                "1000:1000",
                "--workdir",
                SANDBOX_WORKSPACE_ROOT,
                container_id,
                "/bin/sh",
                "-c",
                'mkdir -p "$(dirname "$1")" && : > "$2" && chmod 600 "$2"',
                "sh",
                target_path,
                temp_path,
            ],
            timeout_seconds=20,
        )
        if code != 0:
            reason = stderr[:200].decode("utf-8", errors="replace").strip()
            raise SandboxRunnerError(f"写入工作区文件失败：{reason}")
        try:
            with source_path.open("rb") as fp:
                while True:
                    raw = await asyncio.to_thread(fp.read, 72 * 1024)
                    if not raw:
                        break
                    chunk = base64.b64encode(raw).decode("ascii")
                    append_code, _, append_err = await self._invoke(
                        [
                            "exec",
                            "--user",
                            "1000:1000",
                            "--workdir",
                            SANDBOX_WORKSPACE_ROOT,
                            container_id,
                            "/bin/sh",
                            "-c",
                            'printf %s "$1" | base64 -d >> "$2"',
                            "sh",
                            chunk,
                            temp_path,
                        ],
                        timeout_seconds=30,
                    )
                    if append_code != 0:
                        reason = append_err[:200].decode("utf-8", errors="replace").strip()
                        raise SandboxRunnerError(f"写入工作区文件失败：{reason}")
            move_code, _, move_err = await self._invoke(
                [
                    "exec",
                    "--user",
                    "1000:1000",
                    "--workdir",
                    SANDBOX_WORKSPACE_ROOT,
                    container_id,
                    "mv",
                    "-f",
                    "--",
                    temp_path,
                    target_path,
                ],
                timeout_seconds=20,
            )
            if move_code != 0:
                reason = move_err[:200].decode("utf-8", errors="replace").strip()
                raise SandboxRunnerError(f"原子落盘失败：{reason}")
        except Exception:
            with suppress(Exception):
                await self._invoke(
                    [
                        "exec",
                        "--user",
                        "1000:1000",
                        "--workdir",
                        SANDBOX_WORKSPACE_ROOT,
                        container_id,
                        "rm",
                        "-f",
                        "--",
                        temp_path,
                    ],
                    timeout_seconds=10,
                )
            raise

    async def read_file(self, container_id: str, target_path: str) -> bytes:
        """读取工作区文件原始字节。"""
        if not target_path.startswith(f"{SANDBOX_WORKSPACE_ROOT}/"):
            raise SandboxRunnerError("工作区目标路径越界")
        code, stdout, stderr = await self._invoke(
            [
                "exec",
                "--user",
                "1000:1000",
                "--workdir",
                SANDBOX_WORKSPACE_ROOT,
                container_id,
                "cat",
                target_path,
            ],
            timeout_seconds=30,
        )
        if code != 0:
            reason = stderr[:200].decode("utf-8", errors="replace").strip()
            raise SandboxRunnerError(f"读取工作区文件失败：{reason}")
        return stdout

    async def delete_file(self, container_id: str, target_path: str) -> None:
        """删除工作区文件或目录；SECURITY: 绝不允许删除 /workspace 根目录。"""
        if (
            not target_path.startswith(f"{SANDBOX_WORKSPACE_ROOT}/")
            or target_path == SANDBOX_WORKSPACE_ROOT
        ):
            raise SandboxRunnerError("受保护的工作区路径不可删除")
        code, _, stderr = await self._invoke(
            [
                "exec",
                "--user",
                "1000:1000",
                "--workdir",
                SANDBOX_WORKSPACE_ROOT,
                container_id,
                "rm",
                "-rf",
                "--",
                target_path,
            ],
            timeout_seconds=30,
        )
        if code != 0:
            reason = stderr[:200].decode("utf-8", errors="replace").strip()
            raise SandboxRunnerError(f"删除工作区文件失败：{reason}")

    async def workspace_usage_bytes(self, container_id: str) -> int:
        """通过容器内 find 汇总 /workspace 实际文件字节数（排除 lost+found 目录）。"""
        script = (
            "find /workspace -mindepth 1 -path /workspace/lost+found -prune -o "
            "-type f -printf '%s\\n' 2>/dev/null | awk '{s+=$1} END {print s+0}'"
        )
        code, stdout, _ = await self._invoke(
            [
                "exec",
                "--user",
                "1000:1000",
                "--workdir",
                SANDBOX_WORKSPACE_ROOT,
                container_id,
                "/bin/sh",
                "-lc",
                script,
            ],
            timeout_seconds=20,
        )
        if code != 0:
            return 0
        try:
            return max(int(stdout.decode("utf-8", errors="replace").strip().splitlines()[-1]), 0)
        except (ValueError, IndexError):
            return 0

    async def export_snapshot(self, container_id: str, destination_path: Path) -> int:
        """在容器内用 tar+zstd 流式导出 /workspace；归档只经进程管道，不进入内存。"""
        args = [
            "exec",
            "--user",
            "1000:1000",
            "--workdir",
            SANDBOX_WORKSPACE_ROOT,
            container_id,
            "/bin/sh",
            "-lc",
            "tar --exclude=./lost+found -cf - . | zstd -T0 -3 -q -c",
        ]
        try:
            process = await asyncio.create_subprocess_exec(
                self._docker_binary,
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except (FileNotFoundError, PermissionError) as exc:
            raise SandboxRunnerError("Docker Engine 不可用") from exc

        async def _drain_stderr() -> bytes:
            if process.stderr is None:
                return b""
            return await process.stderr.read()

        stderr_task = asyncio.create_task(_drain_stderr())
        try:
            async with asyncio.timeout(300):
                fp = await asyncio.to_thread(destination_path.open, "wb")
                try:
                    while process.stdout is not None:
                        chunk = await process.stdout.read(64 * 1024)
                        if not chunk:
                            break
                        await asyncio.to_thread(fp.write, chunk)
                finally:
                    await asyncio.to_thread(fp.close)
                code = await process.wait()
                stderr = await stderr_task
        except TimeoutError as exc:
            with suppress(ProcessLookupError):
                process.kill()
            await process.wait()
            stderr_task.cancel()
            raise SandboxRunnerError("导出工作区快照超时") from exc
        if code != 0:
            reason = stderr[:400].decode("utf-8", errors="replace").strip()
            raise SandboxRunnerError(f"导出工作区快照失败：{reason or 'docker exec 返回非零'}")
        size = (await asyncio.to_thread(destination_path.stat)).st_size
        if size <= 0:
            raise SandboxRunnerError("导出工作区快照失败：归档为空")
        return size

    async def restore_snapshot(self, *, group_id: str, image_tag: str, source_path: Path) -> None:
        """准备并挂载群工作区后，用受限一次性容器把快照解压回 /workspace。"""
        await self._run_host_setup("prepare", group_id)
        mount_source = workspace_host_path(group_id, self._workspace_root)
        args = [
            "run",
            "--rm",
            "-i",
            "--user",
            "1000:1000",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--network",
            "none",
            "--pids-limit=64",
            "--memory=512m",
            "--mount",
            f"type=bind,source={mount_source},target={SANDBOX_WORKSPACE_ROOT}",
            "--workdir",
            SANDBOX_WORKSPACE_ROOT,
            image_tag,
            "/bin/sh",
            "-lc",
            "find /workspace -mindepth 1 -maxdepth 1 ! -name lost+found -exec rm -rf -- {} + "
            "&& zstd -d -q -c | tar -C /workspace --no-same-owner --no-same-permissions -xf -",
        ]
        try:
            process = await asyncio.create_subprocess_exec(
                self._docker_binary,
                *args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
        except (FileNotFoundError, PermissionError) as exc:
            raise SandboxRunnerError("Docker Engine 不可用") from exc

        async def _drain_stderr() -> bytes:
            if process.stderr is None:
                return b""
            return await process.stderr.read()

        stderr_task = asyncio.create_task(_drain_stderr())
        try:
            async with asyncio.timeout(300):
                with source_path.open("rb") as fp:
                    while True:
                        chunk = await asyncio.to_thread(fp.read, 64 * 1024)
                        if not chunk:
                            break
                        if process.stdin is None:
                            break
                        process.stdin.write(chunk)
                        await process.stdin.drain()
                if process.stdin is not None:
                    process.stdin.close()
                    with suppress(Exception):
                        await process.stdin.wait_closed()
                code = await process.wait()
                stderr = await stderr_task
        except TimeoutError as exc:
            with suppress(ProcessLookupError):
                process.kill()
            await process.wait()
            stderr_task.cancel()
            raise SandboxRunnerError("恢复工作区快照超时") from exc
        if code != 0:
            reason = stderr[:400].decode("utf-8", errors="replace").strip()
            raise SandboxRunnerError(f"恢复工作区快照失败：{reason or 'docker run 返回非零'}")
