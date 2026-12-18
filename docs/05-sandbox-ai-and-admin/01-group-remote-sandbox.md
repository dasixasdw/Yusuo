# 05-01 群组 5 GB 远程办公沙箱与本地终端协同设计

## 一、定位与技术栈选型

本模块为 Yusuo 群组提供**真正可用于远程协同办公的隔离 Linux 工作区沙箱**：任意群主均可自助开启（开启前由服务端实时评估存储与算力给出明确反馈），成员既可以在群聊对话框直接敲 `/terminal ls` 等指令协作执行，也可以上传工作区文件，更可以通过**本地终端（PowerShell 7；macOS Terminal 支持计划已取消）、`tmux` 结对共享终端或 VS Code / Cursor Remote-SSH**直连远程 5 GB 工作区——全程复用 `:443` / `:8443` 抗量子 TLS 网关，**零额外公网端口**。

| 层次 | 选型 | 说明 |
| :--- | :--- | :--- |
| **容器运行时** | **Docker Engine（非特权模式）** + `SandboxRunner` 抽象层 | 宿主机 2C4G 起步可控并发，增长期无缝切换 **gVisor（`runsc`）** 或独立沙箱 Worker 集群 |
| **磁盘硬封顶** | 宿主机 **5 GB 稀疏 ext4 环回镜像**（`truncate -s 5G` + `mkfs.ext4`）+ `/tmp` 256 MB `tmpfs` | 物理占用只按实际写入计，内核级硬性封顶 5 GB（超写即报 `ENOSPC`），杜绝写爆宿主机 |
| **镜像基础环境** | 定制轻量 Debian/Ubuntu 办公镜像（`yusuo-sandbox:base`） | 预装 `git`、`curl`、`python3`、`uv`、`node`/`pnpm`、`ripgrep`、`jq`、`tmux`、非特权内置 `sshd` |
| **快照持久化** | **腾讯云 100 GB 轻量对象存储**（`sandboxes/{group_id}/`，`tar + zstd` 压缩） | 同地域免费内网冷启拉取（1–3s）与 15 分钟空闲自动休眠回传 |
| **终端隧道协议** | **WebSocket 二进制 PTY 帧** + **OpenSSH `ProxyCommand` 隧道** | 30 秒一次性短期票据鉴权，全双工支持 ANSI 颜色、Tab 补全、Ctrl+C 与窗口 `resize` |
| **出网与内网隔离** | 独立 Docker 网桥（`enable_icc=false`）+ `DOCKER-USER` 防火墙规则 | **默认允许公网出网**（方便 `git clone`/`pip`/`npm`），强制封禁宿主机回环、云元数据与所有私有内网段 |

---

## 二、总体架构图

```mermaid
flowchart LR
    subgraph Clients["客户端与本地终端入口"]
        ChatUI["群聊界面 (/terminal 指令 + 工作区文件上传)"]
        LocalTerm["本地终端 (yusuo sandbox shell / tmux 结对与围观)"]
        IDE["VS Code / Cursor Remote-SSH (ProxyCommand)"]
    end

    subgraph Gateway["抗量子 TLS 1.3 网关 (零新增公网端口)"]
        Caddy["Caddy :443 (X25519MLKEM768)"]
        HiTLS["openHiTLS :8443 (X25519 + Polar-LAC)"]
    end

    subgraph Server["FastAPI 沙箱子系统 (127.0.0.1:8000)"]
        Admission["三维容量准入评估器 (preflight)"]
        Runner["SandboxRunner 容器调度器 + 15min 休眠巡检"]
        Tunnel["WebSocket PTY & SSH 隧道桥接"]
    end

    subgraph Runtime["宿主机隔离沙箱容器 (允许公网 / 封禁内网)"]
        Box["群组容器 (0.5 vCPU / 512MB / pids=128 / 5GB ext4 / tmux / 内置 sshd)"]
    end

    PG[("PostgreSQL 17 (配额/权限/审计)")]
    LHCOS[("腾讯云 100 GB 对象存储 (sandboxes/{group_id}/)")]

    ChatUI --> Caddy
    LocalTerm --> Caddy
    IDE --> Caddy
    ChatUI -. "实验模式" .-> HiTLS
    LocalTerm -. "实验模式" .-> HiTLS
    Caddy --> Admission
    Caddy --> Runner
    Caddy --> Tunnel
    HiTLS --> Runner
    HiTLS --> Tunnel
    Admission --> PG
    Admission --> LHCOS
    Runner --> Box
    Runner --> PG
    Runner -. "同地域内网: 冷启拉取 / 休眠快照 / 文件落盘" .-> LHCOS
    Tunnel --> Box
```

---

## 三、任意群主自助开启与三维容量实时评估（Admission Control）

**规则**：**任意群主均可直接为本群开启沙箱**；服务端在开启前与每次唤醒前必须实时评估服务器存储与算力，并向客户端返回明确结构化反馈。

### 1. 三维实时评估阈值（`GET /v1/groups/{id}/sandbox/preflight`）
| 维度 | `ok`（正常放行） | `warning`（预警放行） | `rejected`（拒绝并给出明确原因） | 自动自愈策略 |
| :--- | :--- | :--- | :--- | :--- |
| **100 GB 对象存储水位** | 已用 + 预占 < **75%** | **75% – 85%**（弹窗提示空间偏紧） | **≥ 85%**（保护 DB 备份与核心服务） | 提示超管执行紧急清理或扩容 |
| **宿主机系统盘剩余** | 剩余 ≥ **12 GB** | **8 GB – 12 GB** | **< 8 GB**（不足挂载 5 GB 稀疏镜像） | 先自动回收超时休眠镜像与宿主机临时缓存再重算 |
| **2C4G 活跃并发槽位** | 活跃容器 < `MAX_ACTIVE`（默认 **3**）且可用内存 ≥ 768 MB | 满槽但存在可回收空闲容器 | 全槽活跃使用中或内存不足 | 自动休眠最久空闲容器腾位；全忙则返回排队提示 |

- **E2EE 互斥拦截**：若 `conversations.e2ee_enabled = true`，直接返回 `rejected`（`reason_code = "E2EE_CONFLICT"`）。

### 2. 标准预检响应示例
```json
{
  "allowed": true,
  "level": "warning",
  "reason_code": "BUCKET_USAGE_HIGH",
  "message": "服务器对象存储已用 78.4%，仍可开启 5 GB 群组沙箱，请及时清理闲置大文件。",
  "metrics": {
    "group_quota_gb": 5.0,
    "bucket_total_gb": 100.0,
    "bucket_used_gb": 78.4,
    "bucket_usage_pct": 78.4,
    "host_disk_free_gb": 24.6,
    "active_sandboxes": 2,
    "max_active_sandboxes": 3
  }
}
```

---

## 四、沙箱生命周期、工作区上传与对话框 `/terminal` 指令

### 1. 冷启、运行与 15 分钟空闲休眠
1. **冷启动（1–3 秒）**：收到 `/terminal` 或终端接入请求 → 若状态为 `sleeping`，通过 `preflight` 后经同地域内网拉取 `sandboxes/{group_id}/snapshot.tar.zst` 解压至新建的 5 GB 稀疏 ext4 环回镜像并挂载到容器 `/workspace`，以非特权用户启动容器。
2. **空闲自动休眠**：15 分钟无指令与活跃终端连接 → 打包 `/workspace` 同步回 `sandboxes/{group_id}/` → 核对实际字节更新 PostgreSQL `used_bytes` → 销毁本地容器并删除本地环回镜像，完全释放内存与磁盘。

### 2. 工作区文件上传与双向联动
- **事务预占 + 分片断点续传**：走与 5 GB 云盘一致的 `SELECT ... FOR UPDATE` 预占 + 4–8 MB 分片直传 + 内网 `HEAD` 验真；
- **路径安全清洗**：将目标路径规范化为 `/workspace/<rel_path>`，严格拦截 `..` 路径穿越、绝对路径逃逸、空字节与符号链接越界；
- **运行态实时落盘**：校验通过后，若容器正在运行，服务端经同地域内网将文件原子写入容器 `/workspace/<rel_path>` 并在群内推送动态；支持把群聊附件经免费内网 `CopyObject` **一键转存到群工作区**，并支持目录树浏览、15 分钟签名下载单文件或打包 ZIP 导出。

### 3. 对话框 `/terminal` 斜杠指令与群内细分权限
群成员按 `conversation_members.sandbox_perms` 细分为 `read`（浏览/下载/看状态）、`write`（上传/删除工作区文件）、`exec`（执行指令/连本地终端），群主与管理员默认全权：
- `/terminal <cmd>`（简写 `/term <cmd>`）：需 `exec`；在 `/workspace` 执行命令，在群聊生成一条 **`msg_type = "terminal_exec"` 实时流式终端卡片**（WS `sandbox.exec_chunk` 边跑边推 `stdout`/`stderr`，默认 60s 超时、单次输出上限 1 MB、折叠首尾 30 行并展示退出码与耗时；检测交互式命令如 `vim`/`htop` 自动引导使用本地终端）。
- `/terminal status`：需 `read`；展示状态、CPU/内存与 `已用 / 5 GB` 进度条。
- `/terminal stop`：群主/管理员立即保存快照并休眠容器。
- `/terminal reset`：仅群主，需**二次确认 + `Ed25519 + ML-DSA-65` 签名审计**，清空工作区重建干净环境。

---

## 五、本地终端接入与进阶协同（PTY + `tmux` + Remote-SSH）

### 1. 本地终端交互（WebSocket PTY）
- 服务端提供 `POST /v1/groups/{id}/sandbox/pty-ticket`（30 秒一次性短期票据）与 `WSS /v1/groups/{id}/sandbox/pty?ticket=...`；
- 本地执行 `yusuo sandbox shell <group_id>`（或 Windows 桌面端群工具栏一键唤起 Windows Terminal `wt.exe pwsh -NoExit -Command "yusuo sandbox shell <group_id>"`；macOS Terminal 支持计划已取消），全双工透传二进制终端流与 JSON `resize` 帧。

### 2. 进阶协同 A：`tmux` 多人结对与只读围观
- **独立 Shell（默认）**：`yusuo sandbox shell <group_id>` — 各成员独立终端，共享 `/workspace` 文件；
- **多人实时结对（`--pair`）**：`yusuo sandbox shell <group_id> --pair [name]` — 具备 `exec` 权限的成员共同 `attach` 同一 `tmux` 会话，同步输入与排障；
- **只读围观（`--watch`）**：`yusuo sandbox shell <group_id> --watch [name]` — 仅需 `read` 权限即可实时观看终端操作演示，无法误触键盘。

### 3. 进阶协同 B：OpenSSH `ProxyCommand` 对接 VS Code / Cursor Remote-SSH
- 沙箱容器内运行非特权 `sshd`（仅监听容器内回环或 Unix Socket，**绝不映射宿主机端口**）；
- 服务端通过 `WSS /v1/groups/{id}/sandbox/ssh-tunnel?ticket=...` 转发至容器内部 `sshd`；
- 本地 `~/.ssh/config` 加入（支持桌面端一键写入）：
  ```sshconfig
  Host yusuo-group-*
      User yusuo
      ProxyCommand yusuo sandbox proxy %h
      StrictHostKeyChecking no
  ```
- 直接使用原生 `ssh`、`sftp`、**VS Code Remote-SSH** 或 **Cursor Remote-SSH** 获得完整远程 IDE 开发体验，流量全程受抗量子 TLS 1.3 加密保护。

---

## 六、默认允许公网出网与 6 条硬安全隔离红线

1. **Docker 容器硬隔离参数**：
   ```text
   --init --user 1000:1000 --read-only --cap-drop=ALL --security-opt=no-new-privileges:true
   --cpus=0.5 --memory=512m --memory-swap=512m --pids-limit=128
   --tmpfs /tmp:rw,noexec,nosuid,size=256m --network yusuo-sandbox-net
   ```
2. **宿主机出站防火墙黑名单（`DOCKER-USER` / `nftables`）**：允许访问公网（`git`/`pip`/`npm`），但**强制 DROP** 沙箱网段流向 `127.0.0.0/8`、Docker 宿主机网关、PostgreSQL `:5432`、FastAPI `:8000`、Caddy Admin `:2019`、整段链路本地/云元数据 `169.254.0.0/16`（包含 AWS `169.254.169.254` 与腾讯云实际元数据地址 `169.254.0.23`）、所有 RFC1918/CGNAT 私有段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`100.64.0.0/10`）以及容器间横向互通（`enable_icc=false`）。
3. **零凭据注入**：容器内绝不出现唯一 OpenAI API Key、对象存储 `SecretId/SecretKey`、数据库密码或 Docker Socket。
4. **防挖矿与防爆盘**：`0.5 vCPU`、`512 MB` 无无限 Swap、`128` 进程上限、5 GB 稀疏 ext4 硬盘封顶、15 分钟自动休眠。
5. **超管逐群止损**：超级管理员可对任意异常群组一键切换为「禁止出网（`egress_policy = blocked`）」或立即强制销毁休眠。
6. **高危重置与执行留痕**：所有 `/terminal` 指令记入 `sandbox_exec_logs`，重置操作强制 `ML-DSA-65` 二次签名。

---

## 七、核心 DDL、接口与验收标准

```sql
CREATE TABLE group_sandboxes (
    group_id           UUID PRIMARY KEY REFERENCES conversations(id) ON DELETE CASCADE,
    status             VARCHAR(16) NOT NULL DEFAULT 'disabled'
                       CHECK (status IN ('disabled', 'sleeping', 'starting', 'running', 'suspended')),
    image_tag          VARCHAR(128) NOT NULL DEFAULT 'yusuo-sandbox:base',
    quota_bytes        BIGINT NOT NULL DEFAULT 5368709120,     -- 5 GiB
    used_bytes         BIGINT NOT NULL DEFAULT 0,
    reserved_bytes     BIGINT NOT NULL DEFAULT 0,
    egress_policy      VARCHAR(16) NOT NULL DEFAULT 'public'
                       CHECK (egress_policy IN ('public', 'blocked')),
    container_id       VARCHAR(128),
    snapshot_key       TEXT,
    last_active_at     TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE sandbox_exec_logs (
    id                 UUID PRIMARY KEY,                       -- UUIDv7
    group_id           UUID NOT NULL REFERENCES conversations(id),
    actor_user_id      UUID NOT NULL REFERENCES users(id),
    message_id         UUID REFERENCES messages(id),
    command            TEXT NOT NULL,
    exit_code          INT,
    duration_ms        INT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

### 接口清单
```text
GET    /v1/groups/{id}/sandbox/preflight            # 三维存储/磁盘/并发槽位实时评估
POST   /v1/groups/{id}/sandbox/enable               # 群主自助开启 5 GB 沙箱
GET    /v1/groups/{id}/sandbox/status               # 查看运行状态与 5 GB 用量
POST   /v1/groups/{id}/sandbox/stop                 # 手动快照并休眠
POST   /v1/groups/{id}/sandbox/reset                # 群主重置工作区 (ML-DSA 二次签名)
POST   /v1/groups/{id}/sandbox/exec                 # 执行 /terminal 指令并生成流式终端卡片
GET    /v1/groups/{id}/sandbox/files                # 浏览工作区目录树 (?path=/)
POST   /v1/groups/{id}/sandbox/files/presign        # 申请工作区文件直传/分片预签名 URL
POST   /v1/groups/{id}/sandbox/files/{fid}/complete # 校验并原子落盘至容器 /workspace
GET    /v1/groups/{id}/sandbox/files/download-url   # 签发 15min 短效下载 URL
DELETE /v1/groups/{id}/sandbox/files                # 删除工作区文件并释放配额
POST   /v1/chat/attachments/{aid}/save-to-sandbox   # 聊天附件零流量内网转存工作区
POST   /v1/groups/{id}/sandbox/pty-ticket           # 签发 30s 一次性终端/SSH 隧道票据
WSS    /v1/groups/{id}/sandbox/pty?ticket=...       # 本地终端全双工 PTY (支持 tmux)
WSS    /v1/groups/{id}/sandbox/ssh-tunnel?ticket=.. # OpenSSH ProxyCommand 隧道
```

**测试验收标准（红队安全必过）**：
1. 沙箱内执行 `curl http://169.254.169.254/latest/meta-data/`、`curl http://169.254.0.23/latest/meta-data/`、`curl http://172.17.0.1:8000/health`、`curl http://127.0.0.1:5432` 必须全部被网络层丢弃超时，但 `git clone https://github.com/...` 正常通畅。
2. 沙箱内执行 `dd if=/dev/zero of=/workspace/big bs=1M count=6000` 必须在写入 5 GB 处被内核报 `No space left on device` 中断，宿主机系统盘丝毫不受影响。
3. 沙箱内执行 Fork Bomb `:(){ :|:& };:` 必须被 `pids-limit=128` 截停，宿主机与 FastAPI 保持正常响应。
4. 模拟对象存储水位 86% 时调用 `preflight` 与 `enable`，必须返回 `allowed: false` 与精确剩余 GB 反馈。
