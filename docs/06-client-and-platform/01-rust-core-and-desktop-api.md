# 06-01 共享 Rust 本地核心、客户端选型与可编程桌面端 API

> **平台范围决定（2026-12-18）**：iOS 与 macOS 支持计划已取消；后续客户端交付与 CI 仅覆盖 **Windows 桌面端 + Android 移动端**。文中保留的 iOS/macOS 兼容 cfg、代码注释与历史选型仅作沿革，不再作为开发/验收目标。

> **实现进展（2026-12-18）**：桌面本地 API 已具备真实 AWS-LC Ed25519 + ML-DSA-65 能力令牌（`yscap1`）、精确 Scope 强制（含 6 个可委派 Vault Scope；原始路径文件操作、物理核验与信任放宽仅 Owner）、Owner-only 管理 API 与 CLI。签发种子已迁入 `SecureSecretStore`，同一 `kid` 跨重启复用、撤销持续生效；V1.0 新增 Owner-only `POST /v1/auth/login|logout`，使 `yusuo vault login` 可登录无界面 Core 并由在线 CLI 操作完整 Vault 云端流程。Vault 已接入 `YusuoCore`、11 条本地 API 路由、11 个 Tauri 命令与云盘 UI；设备身份为真实混合密钥并用于签发 Vault 公钥包。**Android Keystore（V1.0）**：`android-keystore-aes-gcm` 保护设备身份/能力/Vault 私钥，失败关闭，非 TPM；Windows 仍为 DPAPI，Linux 为本地/CI 回退。**P2P（V1.0）**：`yusuo-core::p2p` + `yusuo p2p listen/send` 实现手动邀请的经认证 QUIC 单文件直传（通道绑定、混合签名、流式 SHA-256、不覆盖发布）。仍缺多设备扇出、真实 Tauri 人工点验、远端 COS、P2P mDNS/STUN/WAN/聊天、真机 Keystore 运行与 TPM。详见 [Stage 9 进展记录](../07-roadmap-and-testing/03-stage9-progress-2026-12-18.md) 第十三/十四节及 [V1.0 发布说明](../07-roadmap-and-testing/04-v1.0-release-notes.md)。

## 一、定位与核心设计

为了同时满足 **Android 移动端不拉起外部 Sidecar 子进程/不开放本地监听** 与 **Windows 桌面端提供类 Antigravity 可编程能力（本地 HTTP API / CLI / 内置 MCP Server）** 两个目标，Yusuo 采用**Windows 桌面 + Android 移动共享 Rust 本地核心（`crates/yusuo-core`）**架构（iOS/macOS 支持计划已取消）：

- **桌面端（Windows）**：内嵌共享 Rust Core 并在后台常驻，监听 **`127.0.0.1:<随机端口>`** 对外暴露本地 HTTP API、SSE 事件流与内置 MCP Server；**桌面图形界面本身也是这套本地 API 的客户端**，确保 UI 能做的全部操作都能被脚本和 AI Agent 自动化调用。
- **移动端（Android）**：以静态库方式链接完全相同的 `crates/yusuo-core`（无外部子进程、不开放本地监听端口），零重复开发同步、缓存、P2P 与密码学逻辑。

---

## 二、总体交互架构图

```mermaid
flowchart TB
    subgraph DesktopClients["桌面端入口 (Windows)"]
        UI["桌面界面 (含群聊 / 沙箱面板 / 超级管理员控制台)"]
        CLI["yusuo CLI (chat / files / sandbox shell & proxy)"]
        Script["用户自动化脚本 (Python / TS SDK)"]
        Agent["外部 AI Agent (Antigravity / Cursor 等)"]
    end

    subgraph DesktopCore["桌面本地核心 (crates/yusuo-core 进程内 / 托盘常驻)"]
        API["本地 HTTP API & SSE 事件流 (127.0.0.1:随机端口)"]
        MCP["内置 MCP Server"]
        Domain["业务引擎 / 增量同步 / FTS5 检索 / ML-DSA / 双 TLS 栈 / P2P QUIC"]
        Local[("本地 SQLite (消息 + FTS5 + 草稿 + Peer 缓存) + 5 GB LRU")]
    end

    subgraph Mobile["移动端 (Android)"]
        MUI["移动界面 (Tauri v2 / Flutter)"]
        MCore["共享 Rust 核心 (静态链接): SQLite + FTS5 / Peer 缓存 / ML-DSA / 双 TLS / P2P"]
    end

    subgraph Cloud["云端 (腾讯云轻量服务器)"]
        CloudAPI["api.yusuo.online :443 (X25519MLKEM768) + :8443 (Polar-LAC TLS)"]
        OpenAPI["云端开放 API (PAT / OAuth, P4)"]
        Site["yusuo.online (静态发布页 + 开发日志)"]
    end

    Browser["浏览器访客"]

    UI --> API
    CLI --> API
    Script --> API
    Agent --> MCP
    API --> Domain
    MCP --> Domain
    Domain --> Local
    Domain --> CloudAPI
    MUI --> MCore
    MCore --> CloudAPI
    Domain -. "LAN / 打洞直连" .-> MCore
    OpenAPI --> CloudAPI
    Browser --> Site
```

---

## 三、共享 Rust Core 技术栈与跨端 UI 框架选型

### 1. `crates/yusuo-core` 核心 Crate 选型
| 职责 | 选型 Crate | 说明 |
| :--- | :--- | :--- |
| **异步运行时** | `tokio`（多线程） | 驱动同步、WS、QUIC、本地 `axum` 与上传下载并发 |
| **本地数据库与搜索** | `rusqlite`（捆绑 SQLite + **`FTS5`** + `WAL`） | 本地消息镜像、草稿、`peer_cache`、全离线中文全文检索 |
| **标准 TLS / HTTP / WS** | `reqwest`（`rustls` + `aws-lc-rs`）+ `tokio-tungstenite` | 默认走 TLS 1.3 `X25519MLKEM768`，支持流式 SSE 与 WebSocket PTY |
| **抗量子算法 FFI** | `openhitls-sys`（自建薄 C FFI 绑定） | 调用 `openHiTLS + PQCP` 的 `X25519 + Polar-LAC` TLS、`ML-DSA-65`、`ML-KEM-768`、`SLH-DSA` |
| **P2P 局域网/公网直连** | `quinn`（QUIC）+ `mdns-sd` | 无服务器局域网高速互通与 STUN 打洞直连 |
| **桌面本地服务** | `axum` + `tower`（仅桌面编译 feature `desktop-api`） | 提供 `127.0.0.1` HTTP API、SSE 与内置 MCP Server |
| **系统安全存储** | `yusuo-platform` + `SecureSecretStore`：Windows 当前用户 DPAPI 已实现；Android Keystore 待接入（iOS/macOS 支持计划已取消） | 已保护 Vault KEM 主私钥、设备身份 Ed25519+ML-DSA-65 种子、能力签发种子；Windows 以外当前为经属主/权限/非 symlink 校验的 0600 软件回退，未宣称 Android 硬件安全区验收 |

### 2. 客户端 UI 框架正式选型（已锁定：**Tauri v2 统一桌面端 + 移动端**）
- **最终决策**：采用 **Tauri v2（Rust + TypeScript + Vite）** 一体化架构支撑 **Windows 桌面端** 与 **Android 移动端**；iOS 与 macOS 支持计划已取消。Linux 仅保留本地/CI 构建兼容，不作为交付平台；历史 `cfg` 中的 iOS/macOS 分支保留但不再验证或发布。
- **双平台差异化编译护栏**：
  - **桌面目标**（现有 `cfg(not(any(target_os = "android", target_os = "ios")))`，交付平台为 Windows）：启用 `yusuo-core` 的 `desktop-api` feature，自动拉起 `127.0.0.1:<随机端口>` 本地 HTTP API / SSE / MCP Server 并写入受限 `server.json`，本地媒体 LRU 上限默认 **5 GB**；
  - **移动目标**（现有 `cfg(any(target_os = "android", target_os = "ios"))`，交付平台为 Android）：通过 `#[cfg_attr(mobile, tauri::mobile_entry_point)]` 与 `crate-type = ["staticlib", "cdylib", "rlib"]` 静态链接**不含 `desktop-api`** 的 `yusuo-core`（零子进程、零本地监听端口），本地媒体 LRU 上限默认 **1 GB**，适配 Android `viewport-fit=cover`、`env(safe-area-inset-*)` 与 44×44 触控目标。

---

## 四、桌面本地 API、服务发现、CLI 与内置 MCP Server 细节

### 1. 本地 REST + SSE 端点（与云端 OpenAPI 契约对齐）
```text
GET    /v1/system/status                      # 版本、登录态、同步游标、实测 negotiated_tls_group
GET    /v1/conversations                      # 本地 SQLite 秒返会话列表
GET    /v1/search?q=...&type=...              # 调用本地 SQLite FTS5 全文搜索
POST   /v1/conversations/{id}/messages        # 发送消息（自动选择 P2P 直连或云端中转）
POST   /v1/messages/{id}/recall               # 60 秒内撤回
POST   /v1/groups/{id}/sandbox/exec           # 执行 /terminal 指令（SSE 流式返回）
POST   /v1/groups/{id}/sandbox/files/presign  # 上传文件至群 5 GB 工作区
GET    /v1/files                              # 浏览个人 5 GB 云盘
POST   /v1/ai/chat                            # SSE 流式对话（经云端唯一 OpenAI 网关）
GET    /v1/events                             # SSE 事件流（新消息/撤回/终端输出/同步状态）
```

### 2. 服务发现与无界面模式
- **子进程环境变量**：由 Core 拉起的内置终端/Hooks 自动注入 `YUSUO_API_ADDRESS`、`YUSUO_API_TOKEN`。
- **运行时发现文件**（权限设为仅当前用户 `0600` / Windows ACL 仅当前用户可读）：
  - Windows：`%APPDATA%\Yusuo\runtime\server.json`
  - macOS 支持计划已取消；不再提供 macOS 发现文件路径或发布目标。
  - 内容：`{"pid": 12345, "host": "127.0.0.1", "port": 54321, "token": "...", "mcp_endpoint": "http://127.0.0.1:54321/mcp"}`
- **无界面模式**：`yusuo serve --headless` 仅启动 Rust Core 不弹 GUI；`yusuo` CLI / SDK 在检测到 Core 未运行时可自动以 `--headless` 拉起。

### 3. `yusuo` CLI 核心命令集（PowerShell 7 / Bash 友好，`--json` 可管道化）
```text
yusuo status --json
yusuo chat list --json
yusuo chat send <conversation_id> "构建完成"
yusuo search "部署脚本" --json
yusuo files upload ./report.pdf --vault
yusuo --json vault keygen --data-dir .\vault-data --public-out .\vault-pub.json
yusuo --json vault encrypt .\report.pdf --output .\report.yvlt --envelope-out .\owner-envelope.json --data-dir .\vault-data
yusuo --json vault decrypt .\report.yvlt --envelope .\owner-envelope.json --output .\report.restored.pdf --data-dir .\vault-data
yusuo --json vault rewrap --envelope .\owner-envelope.json --recipient-public-key .\bob-vault-pub.json --expected-recipient-fingerprint <64位hex> --output .\bob-envelope.json
yusuo vault login --username <name> --password-stdin
yusuo vault key publish
yusuo vault peers refresh --user-id <uuid>
yusuo vault peers verify --user-id <uuid> --device-id <uuid> --kem-fingerprint <hex> [--signer-fingerprint <hex>]
yusuo vault upload <absolute-path> [--name <name>]
yusuo vault download <file-id> <new-output-path>
yusuo vault share <file-id> --recipient-user-id <uuid> [--ttl-seconds 3600]
yusuo vault shares [--direction received|sent]
yusuo vault download-share <grant-id> <new-output-path>
yusuo vault revoke <grant-id>
yusuo vault logout
yusuo p2p listen --data-dir <dir> --root <receive-dir> --invite-out <new-invite.json> [--max-files 1]
yusuo p2p send <file> --data-dir <dir> --invite <invite.json> [--addr host:port]
yusuo sandbox shell <group_id> [--pair [name] | --watch [name]]
yusuo sandbox proxy <group_id>                 # OpenSSH ProxyCommand (VS Code / Cursor Remote-SSH)
yusuo serve --headless
```
- **说明（在线 Vault CLI，V1.0）**：`yusuo vault upload/download/share/...` 通过运行中的本机 Core 本地 API 执行，需先 `yusuo vault login --username <name> --password-stdin`（Tauri 已登录时无需重复登录）或使用桌面 UI；`--password` 兼容但会暴露在进程参数中。登录后 `upload/download/share/shares/revoke/download-share/key/peers` 覆盖完整云端加密流程；未登录或云端令牌过期返回 401；`shares` 默认 received；在线/离线命令共用 `--discovery-file` 与 `--data-dir` 语义但默认目录仍不同（Tauri `app_local_data_dir()` 与 CLI `dirs::data_local_dir()/Yusuo/data`），离线 CLI 操作 Tauri 同一密钥库时需显式 `--data-dir`。上面 `files upload --vault` 仍是规划中的独立快捷入口，实际在线入口为 `yusuo vault upload`。本地 API 11 条 Vault 路由保持：原始路径上传/下载、物理核验、接受公钥变更、允许未核验分享仅 Owner；受限能力令牌只有 6 个可委派 Vault Scope。`POST /v1/auth/login|logout` 同样仅 Owner，能力令牌一律 403 owner-only；密码进入 `Zeroizing<String>`、不进审计/日志、不输出 access token。
- **说明（P2P，V1.0）**：`yusuo p2p listen` 绑定 UDP/QUIC 后输出手动邀请 JSON（`--invite-out` 可落盘）；`yusuo p2p send` 读取邀请直连接收方，单文件、无云端参与。双方必须已在 `peer_cache` 中物理核验、未吊销且允许 P2P；身份由 Ed25519+ML-DSA-65 双向证书式签名与 TLS exporter 通道绑定保证，文件流式落盘 SHA-256 校验且绝不覆盖已有文件。V1.0 仅支持手动邀请/局域网或可达直连地址，不支持 mDNS、STUN/WAN 打洞、聊天消息、自动刷新/回退、断点续传或 UI；共享静态 TLS 证书不是身份锚点。详见进展记录第十四节与 `crates/yusuo-core/src/p2p/README.md`。
- **桌面端一键唤起本地终端**：Windows 桌面界面点击群组「在本地终端打开」，默认拉起 `wt.exe pwsh -NoExit -Command "yusuo sandbox shell <group_id>"`（无 Windows Terminal 时回退 `pwsh.exe`）；macOS 支持计划已取消。

### 4. 内置 MCP Server 工具清单（面向 Antigravity / Cursor 等 AI Agent）
Rust Core 直接暴露 MCP 端点（Streamable HTTP / stdio 桥接），在用户弹窗授权对应 Scope 后提供标准化 Tool：
- `yusuo_list_conversations` / `yusuo_search_messages`（走本地 FTS5）
- `yusuo_send_message` / `yusuo_recall_message`
- `yusuo_list_files` / `yusuo_upload_sandbox_file`
- `yusuo_sandbox_exec`（向指定群组沙箱执行 `/terminal` 命令并取回输出）

### 5. 本地 API 五层安全防线
1. **仅监听 `127.0.0.1`**，绝不绑定 `0.0.0.0`；
2. **防 CSRF 与 DNS 重绑定**：强制校验 `X-Yusuo-Token`、强制 `Host` 必须为 `127.0.0.1:<port>` 或 `localhost:<port>`、拒绝带任意非白名单 `Origin` 的浏览器请求且不开放 CORS；
3. **首次弹窗授权 + 分级最小权限 Scope**：第三方脚本/Agent 首次连接弹窗让用户勾选细粒度权限（如 `chat:read`、`chat:send:conv_xxx`、`sandbox:exec:group_xxx`）；
4. **P3 抗量子能力令牌（#6）**：由本机 `ML-DSA-65` 私钥签发带精确作用域和过期时间的可离线验签 Capability Token，设置面板一键吊销；
5. **本地审计日志**：所有通过本地 API / MCP 发起的写操作完整落入本地 SQLite `local_api_audit_logs`。

### 6. 云端开放 API（P4，桌面端离线兜底）
当用户电脑关机时，云端提供 **PAT（个人访问令牌）** 与 **OAuth 应用** 访问 `https://api.yusuo.online`（签发高危 PAT 必须由已登录设备附带 `Ed25519 + ML-DSA-65` 二次签名入云端审计表）。

---

## 五、本地 SQLite 核心镜像表结构（`crates/yusuo-core`）

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE app_config (
    key   TEXT PRIMARY KEY,          -- tls_profile / local_sync_cursor / hide_ip / lru_cap_bytes
    value TEXT NOT NULL
);

CREATE TABLE local_messages (
    id              TEXT PRIMARY KEY, -- UUIDv7
    conversation_id TEXT NOT NULL,
    seq             INTEGER,
    client_msg_id   TEXT NOT NULL,
    sender_id       TEXT NOT NULL,
    msg_type        TEXT NOT NULL,
    delivery_origin TEXT NOT NULL,    -- server / p2p_lan / p2p_wan
    hlc_ts          TEXT NOT NULL,
    local_status    TEXT NOT NULL,    -- sending / sent / failed
    content_plain   TEXT,             -- 解密后明文供本地渲染与 FTS5 检索
    mentions_json   TEXT,
    recalled_at     INTEGER,
    created_at      INTEGER NOT NULL
);

CREATE VIRTUAL TABLE local_messages_fts USING fts5(
    content_plain,
    content='local_messages',
    content_rowid='rowid',
    tokenize='trigram'
);

CREATE TABLE conversation_drafts (
    conversation_id TEXT PRIMARY KEY,
    draft_text      TEXT NOT NULL,
    updated_at      INTEGER NOT NULL
);
```
