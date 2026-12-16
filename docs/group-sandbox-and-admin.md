# Yusuo 群组远程沙箱、唯一云端 AI 网关与超级管理员设计

本文档定义 Yusuo 面向远程协同办公的 **群组远程沙箱（5 GB 工作区 + `/terminal` 对话框指令 + 工作区文件上传 + 本地终端 PTY / `tmux` / Remote-SSH 进阶协同）**、**全系统唯一云端 OpenAI 格式 API Key** 以及 **默认超级管理员控制台** 的完整架构与安全规范。

> [!NOTE]
> 关联设计文档：
> - 轻量化服务端基线（2C4G + 100 GB 轻量对象存储）：[backend-stack-lite.md](./backend-stack-lite.md)
> - 聊天、群组与媒体传输：[chat-module-design.md](./chat-module-design.md)
> - 跨端本地核心、CLI 与桌面 API：[client-api-architecture.md](./client-api-architecture.md)
> - 抗量子特色功能与 TLS 切换：[pqc-roadmap.md](./pqc-roadmap.md)

---

## 一、总体架构（零额外公网端口，全程复用抗量子 TLS 网关）

```mermaid
flowchart LR
    subgraph Clients["客户端与本地终端"]
        ChatUI["群聊界面 (/terminal 指令 + 工作区文件上传)"]
        LocalTerm["本地终端 (yusuo sandbox shell / tmux 结对)"]
        IDE["VS Code / Cursor Remote-SSH (ProxyCommand)"]
        AdminUI["桌面端超级管理员控制台"]
    end

    subgraph Gateway["现有抗量子 TLS 1.3 网关 (零新增公网端口)"]
        Caddy["Caddy :443 (X25519MLKEM768)"]
        HiTLS["openHiTLS :8443 (X25519 + Polar-LAC)"]
    end

    subgraph Server["FastAPI 核心服务 (127.0.0.1:8000)"]
        Admission["存储与资源准入评估器 (preflight)"]
        SandboxSvc["沙箱调度器 (SandboxRunner + WS PTY/SSH 隧道)"]
        AdminSvc["超级管理员服务 (/v1/admin/* + ML-DSA 审计)"]
        AISvc["唯一 OpenAI 兼容 AI 代理 (/v1/ai/chat)"]
    end

    subgraph Runtime["宿主机隔离容器运行时 (默认允许公网出网，封禁云内网)"]
        Box["群组沙箱容器 (0.5 vCPU / 512MB / 5GB ext4 镜像 / tmux / 内置 sshd)"]
    end

    PG[("PostgreSQL 17 (配置/配额/权限/审计)")]
    LHCOS[("腾讯云 100 GB 轻量对象存储 (sandboxes/{group_id}/)")]
    LLM["唯一云端 OpenAI 格式大模型 API"]

    ChatUI --> Caddy
    LocalTerm --> Caddy
    IDE --> Caddy
    AdminUI --> Caddy
    ChatUI -. "可选实验模式" .-> HiTLS
    LocalTerm -. "可选实验模式" .-> HiTLS
    Caddy --> Admission
    Caddy --> SandboxSvc
    Caddy --> AdminSvc
    Caddy --> AISvc
    HiTLS --> SandboxSvc
    HiTLS --> AISvc
    Admission --> PG
    Admission --> LHCOS
    SandboxSvc --> Box
    SandboxSvc --> PG
    SandboxSvc -. "内网免流量: 冷启拉取 / 休眠回传 / 文件同步" .-> LHCOS
    AdminSvc --> PG
    AISvc --> PG
    AISvc --> LLM
```

---

## 二、群组沙箱自助开通与服务器容量实时评估（Admission Control）

**开通策略**：**任意群主均可直接为本群开启沙箱**（无需人工等待审批）；但受限于起步阶段 **2C4G 轻量服务器**与 **100 GB 轻量对象存储** 物理预算，服务端必须在开启前与唤醒前实时评估自身存储与算力状态，向群主和客户端返回明确诊断结果。

### 1. 三维实时评估标准（`GET /v1/groups/{id}/sandbox/preflight`）

| 评估维度 | 正常放行（`ok`） | 预警放行（`warning`） | 拒绝开通/唤醒（`rejected`） | 自动自愈动作 |
| :--- | :--- | :--- | :--- | :--- |
| **100 GB 对象存储桶水位** | 已用 + 预占 < **75%** | **75% – 85%**（允许开启，弹窗提示空间偏紧） | **≥ 85%**（保护数据库备份与核心业务不断链） | 建议超管触发紧急缓存清理或扩容存储包 |
| **宿主机系统盘剩余空间** | 本地剩余 ≥ **12 GB** | **8 GB – 12 GB**（提示宿主机磁盘紧张） | **< 8 GB**（无法安全挂载 5 GB 稀疏镜像与容器层） | 先尝试自动清理本地超过 TTL 的休眠沙箱镜像与临时缓存后再重算 |
| **宿主机并发活跃沙箱槽位** | 活跃数 < `MAX_ACTIVE`（2C4G 默认 **3**）且可用内存 ≥ 768 MB | 槽位已满，但存在可立即回收的空闲沙箱 | 全部槽位均为实时活跃连接或宿主机可用内存不足 | 优先将空闲最久的沙箱回传对象存储并休眠腾位；仍满时返回繁忙与预计等待提示 |

> [!IMPORTANT]
> **与 E2EE 互斥校验**：若该群组已开启端到端加密（`conversations.e2ee_enabled = true`），`preflight` 直接返回 `rejected`（原因码 `E2EE_CONFLICT`），因为云端沙箱需要在服务端容器内读取 `/workspace` 明文并执行命令。

### 2. 结构化评估反馈示例

```json
{
  "allowed": true,
  "level": "warning",
  "reason_code": "BUCKET_USAGE_HIGH",
  "message": "服务器对象存储已用 78.4%，当前仍可开启 5 GB 群组沙箱，建议及时清理闲置大文件。",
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

前端在群主点击「开启群组沙箱」弹窗中直接展示该评估结果（绿/黄/红进度条 + 明确原因），做到透明、可预期。

---

## 三、沙箱生命周期、5 GB 双重封顶与工作区文件上传

### 1. 按需冷启 + 15 分钟空闲自动休眠
- **冷启动（1–3 秒）**：当群成员发送 `/terminal` 指令或打开本地终端时，若容器处于 `sleeping` 状态，服务端先执行算力/磁盘预检，随后从腾讯云同地域免费内网拉取 `sandboxes/{group_id}/snapshot.tar.zst`（或增量同步对象）解压到该群组的 5 GB ext4 稀疏镜像并启动隔离容器。
- **运行态（`running`）**：每次 `/terminal` 执行、工作区文件写入或活跃 WebSocket PTY 心跳均刷新 `last_active_at`。
- **空闲自动休眠（`sleeping`）**：连续 **15 分钟** 无指令且无终端连接时，服务端将 `/workspace` 增量同步回 100 GB 对象存储，校验 `used_bytes` 更新至 PostgreSQL 后停止并销毁本地容器及临时镜像，**彻底释放 2C4G 内存与宿主机系统盘**。
- **解散群组回收**：群组解散或群主主动销毁沙箱时，立即停止容器，并在对象存储标记清理，回收全部占用空间。

### 2. 每个群组 5 GB 双重上限
1. **逻辑配额层（PostgreSQL）**：`group_sandboxes` 表维护 `quota_bytes = 5 GiB`、`used_bytes`、`reserved_bytes`；所有上传走 `SELECT ... FOR UPDATE` 事务预占 + 内网 `HEAD Object` 真实字节校验。
2. **内核磁盘硬上限（防容器内脚本写爆宿主机）**：
   - 活跃沙箱的 `/workspace` 挂载由宿主机创建的 **5 GB 稀疏 ext4 环回镜像**（`truncate -s 5G` + `mkfs.ext4`；物理仅占实际写入大小，写入超 5 GB 内核直接报 `ENOSPC`）；
   - 容器内 `/tmp` 单独挂载 **256 MB `tmpfs`**，根文件系统设为 `--read-only`，杜绝任何命令撑爆宿主机磁盘。

### 3. 工作区文件上传与双向流转
- **单文件与大文件分片上传**：复用现有 4–8 MB COS 分片断点续传机制；上传目标路径严格清洗（禁止 `..`、绝对路径越界与符号链接逃逸，统一规范化到 `/workspace/<rel_path>`）。
- **运行态实时落盘**：文件校验转正落入 `sandboxes/{group_id}/files/<rel_path>` 后，若容器正在运行，服务端通过同地域免费内网流式同步进容器 `/workspace/<rel_path>` 并向群聊广播轻量事件（如 `Alice 上传了 src/app.py (18 KB) 至工作区`）。
- **双向联动**：
  - **聊天附件 → 工作区**：群聊中的图片/文件支持「一键转存到群工作区」，后端通过腾讯云同地域免费内网 `CopyObject` 毫秒完成（0 流量费）；
  - **工作区 → 下载 / 分享**：支持在桌面端与移动端浏览 `/workspace` 文件树、下载单个文件（15 分钟短效签名 URL）或将目录打包 ZIP 导出。

---

## 四、对话框 `/terminal` 指令与群内权限体系

### 1. 群成员沙箱细分权限
在 `conversation_members` 表增加 `sandbox_perms` 权限位（群主与管理员默认全权，普通成员默认 `read`，可由群主/管理员按人勾选）：

| 权限 | 允许操作 |
| :--- | :--- |
| `sandbox:read` | 查看沙箱状态、浏览与下载 `/workspace` 文件、查看 `/terminal` 执行结果 |
| `sandbox:write` | 向 `/workspace` 上传、重命名或删除工作区文件 |
| `sandbox:exec` | 在群聊执行 `/terminal <cmd>`、通过本地终端连入沙箱或加入 `tmux` 结对会话 |

### 2. 对话框斜杠指令规范
群聊输入框识别以 `/terminal`（简写 `/term`）开头的指令，走专用鉴权接口而非普通纯文本消息：

| 指令 | 权限要求 | 行为 |
| :--- | :--- | :--- |
| `/terminal <shell_cmd>`（如 `/terminal ls -la`） | `sandbox:exec` | 自动唤醒沙箱并在 `/workspace` 下执行命令，在群聊中生成一条 `msg_type = "terminal_exec"` **实时流式终端卡片**，边跑边推 `stdout`/`stderr`，结束展示退出码与耗时 |
| `/terminal status` | `sandbox:read` | 返回沙箱运行状态、活跃时长、CPU/内存占用与 `已用 / 5 GB` 工作区空间 |
| `/terminal stop` | 群主 / 管理员 | 立即同步 `/workspace` 到对象存储并休眠释放容器 |
| `/terminal reset` | 仅群主（高危二次确认 + `ML-DSA-65` 签名） | 清空工作区并重置为干净镜像环境，记录审计日志 |

**防卡死与输出护栏**：
- 单条 `/terminal` 命令默认超时 **60 秒**（可配置），单条消息卡片流式回传上限 **1 MB**（卡片默认折叠展示首尾 30 行，超出部分可展开或保存为工作区日志文件）；
- 检测到需要全屏交互的命令（如 `vim`、`top`、`htop`、`less`）或需持久交互会话时，卡片提示点击「在本地终端打开」。

---

## 五、本地终端访问与进阶协同（PTY + `tmux` + Remote-SSH）

所有终端接入均**复用现有 `:443`（`X25519MLKEM768`）或 `:8443`（`X25519 + Polar-LAC`）抗量子 TLS 网关**，云服务器**无需额外开放 SSH 22 或随机容器端口**。

### 1. 原生本地终端交互（WebSocket PTY 隧道）
- 服务端提供 `WSS /v1/groups/{id}/sandbox/pty?ticket=<30s一次性票据>`，后端对接容器伪终端（`tty=True`），支持二进制标准输入/输出流与 JSON 窗口尺寸调整帧（`{"type":"resize","cols":120,"rows":36}`）。
- 用户在 Windows（PowerShell 7 / Windows Terminal）或 macOS Terminal 执行：
  ```powershell
  yusuo sandbox shell <group_id>
  ```
  `yusuo` CLI 通过本地 `127.0.0.1` Rust Core 自动获取登录态并换取 30 秒一次性票据，建立加密 PTY 通道，完整支持颜色、Tab 补全、Ctrl+C、`vim`、`git` 与窗口自适应缩放。
- 桌面端群组顶部提供**「在本地终端打开」**按钮，一键拉起 Windows Terminal（`wt.exe pwsh -NoExit -Command "yusuo sandbox shell <group_id>"`）或 macOS Terminal。

### 2. 进阶协同 A：`tmux` 多成员共享终端（结对排障 / 远程演示）
- 沙箱默认镜像预装 `tmux`，同一群组内具备 `sandbox:exec` 权限的成员支持三种终端接入模式：
  - **独立会话（默认）**：`yusuo sandbox shell <group_id>` — 每人独立 Shell，共享 `/workspace` 文件系统，互不干扰光标；
  - **多人结对共享会话**：`yusuo sandbox shell <group_id> --pair [session_name]` — 多名成员实时 `attach` 到同一个 `tmux` 会话，同步看到彼此敲下的命令与实时输出，适合远程结对编程、线上排错与代码评审；
  - **只读围观模式**：`yusuo sandbox shell <group_id> --watch [session_name]`（仅需 `sandbox:read` 权限）— 成员以只读方式实时观看当前排障终端，无法误触按键。

### 3. 进阶协同 B：OpenSSH `ProxyCommand` 接入 VS Code / Cursor Remote-SSH
- 沙箱容器内部以非特权用户运行轻量 `sshd`（**仅监听容器内部回环或 Unix Socket，绝不映射宿主机端口**），认证复用 Yusuo 当次下发的短期临时会话公钥或一次性令牌；
- 服务端暴露受控隧道 `WSS /v1/groups/{id}/sandbox/ssh-tunnel?ticket=<30s一次性票据>`，仅限具备 `sandbox:exec` 的群成员接入；
- `yusuo` CLI 提供 `yusuo sandbox proxy <group_id>` 子命令，用户只需在本地 `~/.ssh/config` 加入配置（或由桌面端一键写入）：
  ```sshconfig
  Host yusuo-group-*
      User yusuo
      ProxyCommand yusuo sandbox proxy %h
      StrictHostKeyChecking no
  ```
- 配置完成后，可直接使用原生 `ssh`、`scp` / `sftp`、**VS Code Remote-SSH** 或 **Cursor Remote-SSH** 直连群组 5 GB 远程沙箱，获得完整的远程 IDE 补全、断点调试、端口预览与多人共享工作区体验，且全程受抗量子 TLS 1.3 加密保护。

---

## 六、默认允许公网出网与 6 条安全红线

根据远程办公需求，沙箱容器**默认允许访问公网**（支持 `git clone`、`pip install`、`npm install`、`apt`/`apk`、拉取开发依赖等），通过以下 6 条硬性隔离防滥用与逃逸：

1. **严禁触达宿主机与云内网（网络层强制黑名单）**：所有群组沙箱挂在独立的 Docker 自定义网桥（如 `yusuo-sandbox-net`），宿主机防火墙（`DOCKER-USER` / `nftables`）强制 `DROP` 沙箱网段流向以下地址的流量：
   - 宿主机回环与网关地址（`127.0.0.0/8`、Docker 网桥宿主机 IP）、PostgreSQL、FastAPI `:8000`、Caddy Admin `:2019`；
   - 云服务器元数据服务（`169.254.169.254`）；
   - 全部 RFC1918 / CGNAT 私有内网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`100.64.0.0/10`）及容器间横向互通（`--opt com.docker.network.bridge.enable_icc=false`）。
2. **绝不向容器注入宿主机敏感凭据**：沙箱容器内不挂载任何 `.env`、不注入唯一 OpenAI API Key、不注入对象存储 `SecretId/SecretKey` 或数据库密码；文件同步由宿主机侧调度器单向完成。
3. **非特权最小内核能力**：禁止 `--privileged`、禁止挂载 `/var/run/docker.sock`、强制 `--cap-drop=ALL`、`--security-opt=no-new-privileges`、自定义 `seccomp` 策略、非 root UID 运行、`--read-only` 根文件系统。
4. **资源与防挖矿硬限流**：单容器 `0.5 vCPU`、`512 MB RAM`（禁止 Swap 无限膨胀）、`--pids-limit=128`、5 GB ext4 稀疏磁盘硬封顶、15 分钟无交互自动休眠。
5. **超管逐群风控开关**：默认允许公网出网，但超级管理员可随时在控制台针对单个群组一键切换为「禁止出网（离线沙箱）」或「暂停/封禁沙箱」，阻断异常滥用。
6. **运行时可升级**：代码层通过 `SandboxRunner` 抽象接口解耦 Docker 执行细节，后续单机压力增大或需更强内核隔离时，可零业务改动切换至 **gVisor（`runsc`）** 或独立沙箱 Worker 宿主机。

---

## 七、唯一云端 OpenAI 格式 API Key 与默认超级管理员账号

### 1. 收口为唯一一套云端 OpenAI 兼容配置
全系统不再引入多套复杂用户自带 Key（BYOK），仅在服务端 `system_settings` 表保存**一套全局唯一的云端 OpenAI 格式配置**：

| 配置项 | 说明 |
| :--- | :--- |
| `provider_preset` | 预设选项：`openai` / `deepseek` / `hunyuan`（腾讯混元）/ `qwen`（通义千问）/ `custom` |
| `base_url` | OpenAI 兼容根地址（如 `https://api.deepseek.com/v1`） |
| `api_key_encrypted` | 使用宿主机环境变量 `YUSUO_MASTER_KEY` 经 **`AES-256-GCM`** 加密后存库；接口仅回显脱敏掩码（如 `sk-****9f2a`），绝不明文下发给任何客户端 |
| `default_model` | 默认对话模型 ID（如 `deepseek-chat`、`gpt-4o-mini` 等） |
| `daily_user_quota` | 单用户每日 AI 请求/Token 软限额（防单人刷爆账单） |
| `content_moderation_enabled` | 是否启用腾讯云内容安全前置审核 |
| `enabled` | 全局 AI 功能总开关 |

- **热更新与连通性测试**：超级管理员保存配置后即时更新内存缓存生效（无需重启 FastAPI），并提供 `POST /v1/admin/ai-config/test` 一键验证新配置连通性。

### 2. 默认超级管理员账号（安全初始化）
- **角色模型**：在 `users` 表新增 `role` 字段（`super_admin` | `admin` | `user`）与 `status`（`active` | `disabled`），系统约束至少存在 1 个启用中的 `super_admin` 不可自我降权或禁用。
- **零硬编码默认密码初始化**：
  1. 服务端首次启动检查是否存在 `super_admin`；若不存在，则自动创建默认超级管理员账号（用户名读 `YUSUO_BOOTSTRAP_ADMIN_ACCOUNT`，默认 `admin`）。
  2. 初始密码优先读取部署环境变量 `YUSUO_BOOTSTRAP_ADMIN_PASSWORD`；若未设置，则自动生成 **24 位高强度随机密码**，仅在首次启动日志输出一次（或写入仅 root 可读的 `/run/yusuo/bootstrap-admin.txt`），**绝不在公开代码中写死默认弱密码**。
  3. 初始账号自动标记 `must_change_password = true`，首次登录必须立即修改密码并完成本机 **`Ed25519 + ML-DSA-65`** 管理设备绑定。

### 3. 超级管理员管理控制台能力矩阵
管理能力集成在桌面端「管理控制台」视图（仅 `super_admin` 可见）及 `/v1/admin/*` 接口；**所有高危写操作必须附带 `Ed25519 + ML-DSA-65` 二次签名并落库 `security_audit_logs`**：

| 管理模块 | 核心功能 |
| :--- | :--- |
| **AI 提供商与唯一 API Key** | 切换 AI 供应商预设或自定义 `base_url`、设置/轮换唯一 OpenAI 格式 API Key、指定默认模型、一键测试连通性、设置全局开关与单用户日限额 |
| **全部用户管理** | 搜索/分页查看全部用户、创建用户、冻结/解封账号、强制踢下线与吊销任意用户设备公钥、重置密码、调整任意用户个人云盘配额（默认 5 GB） |
| **群组与沙箱治理** | 查看所有群组及 5 GB 沙箱状态/用量、实时查看宿主机活跃沙箱 CPU/内存、一键强制休眠/重启/销毁沙箱、切换单群出网策略（允许出网 / 禁止出网）、调整全局并发槽位上限 `MAX_ACTIVE_SANDBOXES` |
| **存储水位与安全审计** | 查看 100 GB 轻量对象存储分区占用与宿主机系统盘水位、手动触发定时清理任务、检索与导出全站 `security_audit_logs`（含管理操作与沙箱异常事件） |

---

## 八、数据模型扩展与接口清单

### 1. 新增 / 扩展核心表（PostgreSQL）

| 表名 | 关键字段 | 用途 |
| :--- | :--- | :--- |
| `users`（扩展） | `role`（`super_admin`/`admin`/`user`）、`status`、`must_change_password`、`drive_quota_bytes` | 超级管理员与全站用户治理 |
| `conversation_members`（扩展） | `sandbox_perms`（`read`/`write`/`exec` 位掩码或数组） | 群内沙箱操作细分授权 |
| `group_sandboxes`（新增） | `group_id (PK)`、`status`（`disabled`/`sleeping`/`starting`/`running`/`suspended`）、`image_tag`、`quota_bytes (5 GiB)`、`used_bytes`、`reserved_bytes`、`egress_policy`（`public`/`blocked`）、`container_id`、`last_active_at` | 群组 5 GB 沙箱元信息、配额与休眠调度 |
| `sandbox_exec_logs`（新增） | `id (UUIDv7)`、`group_id`、`actor_user_id`、`message_id`、`command`、`exit_code`、`duration_ms`、`created_at` | `/terminal` 执行留痕与审计 |
| `system_settings`（新增） | `key (PK)`、`value_json`、`encrypted_secret`、`updated_by`、`updated_at` | 存储唯一云端 OpenAI 配置与全局沙箱参数（`MAX_ACTIVE_SANDBOXES`、空闲休眠时长等） |

### 2. 新增核心接口清单

```text
# 群组沙箱生命周期与容量准入评估
GET    /v1/groups/{id}/sandbox/preflight            # 实时评估 100 GB 桶、宿主机磁盘与活跃槽位
POST   /v1/groups/{id}/sandbox/enable               # 群主自助开启 5 GB 群组沙箱（先过 preflight）
GET    /v1/groups/{id}/sandbox/status               # 查看运行状态、CPU/内存与 5 GB 空间用量
POST   /v1/groups/{id}/sandbox/stop                 # 手动同步快照并休眠容器
POST   /v1/groups/{id}/sandbox/reset                # 群主清空重置工作区（需 ML-DSA-65 二次签名）

# 对话框指令执行与工作区文件管理
POST   /v1/groups/{id}/sandbox/exec                 # 执行 /terminal 指令（流式输出并生成群终端卡片）
GET    /v1/groups/{id}/sandbox/files                # 浏览工作区目录树 (?path=/)
POST   /v1/groups/{id}/sandbox/files/presign        # 申请工作区文件直传/分片预签名 URL（5 GB 事务预占）
POST   /v1/groups/{id}/sandbox/files/{fid}/complete # 校验并同步落盘至容器 /workspace
GET    /v1/groups/{id}/sandbox/files/download-url   # 签发 15 分钟短效下载 URL
DELETE /v1/groups/{id}/sandbox/files                # 删除工作区文件并释放群组配额
POST   /v1/chat/attachments/{aid}/save-to-sandbox   # 内网 CopyObject 一键把聊天附件转存到群工作区

# 本地终端与进阶协同（全部复用 30 秒一次性短期票据）
POST   /v1/groups/{id}/sandbox/pty-ticket           # 签发 30s 一次性终端/SSH 隧道票据
WSS    /v1/groups/{id}/sandbox/pty?ticket=...       # 本地终端全双工 PTY（支持 --pair / --watch tmux）
WSS    /v1/groups/{id}/sandbox/ssh-tunnel?ticket=.. # OpenSSH ProxyCommand 隧道（支持 VS Code/Cursor Remote-SSH）

# 超级管理员控制台（强制 super_admin + 写操作 ML-DSA-65 二次签名）
GET    /v1/admin/system/health                      # 100 GB 对象存储水位、宿主机磁盘/内存、活跃沙箱概览
GET    /v1/admin/ai-config                          # 查看唯一云端 OpenAI 配置（API Key 脱敏）
PUT    /v1/admin/ai-config                          # 更新 AI 提供商、base_url、唯一 API Key、默认模型（热生效）
POST   /v1/admin/ai-config/test                     # 一键测试当前 OpenAI 接口连通性
GET    /v1/admin/users                              # 全站用户检索与分页列表
PATCH  /v1/admin/users/{uid}                        # 冻结/解封、调整个人 5 GB 云盘配额、角色管理
POST   /v1/admin/users/{uid}/revoke-devices         # 强制下线并吊销指定用户全部设备公钥
GET    /v1/admin/sandboxes                          # 查看全站群组沙箱列表与资源消耗
PATCH  /v1/admin/sandboxes/{group_id}               # 强制休眠/销毁、切换单群出网策略
GET    /v1/admin/audit-logs                         # 查询全站安全与管理审计日志
```
