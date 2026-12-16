# Yusuo 跨端本地核心与可编程桌面端架构（桌面 + 移动版）

> [!IMPORTANT]
> 由于已**取消 Web 通信端、新增移动端（iOS / Android）**（Web 仅做静态发布页与开发日志），本架构采用：**桌面端与移动端共享同一套 Rust 本地核心库**（本地 SQLite、用户层 Peer 缓存、LRU 文件缓存、`Ed25519 + ML-DSA-65` 设备密钥与背书、双 TLS 1.3 传输栈含可选 `X25519 + Polar-LAC`、局域网/P2P 加密 QUIC 直连以及可选 E2EE），解决 iOS 无法拉起外部 Sidecar 子进程的限制；同时**桌面端继续对外暴露类 Antigravity 的本地 HTTP API、CLI 与内置 MCP Server**。

## 一、设计灵感（本地核心服务模式）

借鉴本地 Language Server 模式，桌面端并不是“界面直接读写数据库”，而是拆成两层：

1. **本地核心服务**：常驻后台，监听 `127.0.0.1` 上的随机端口，对外提供 HTTP+JSON 接口。
2. **界面 / CLI / 脚本 / AI Agent**：全部是这个本地服务的客户端，每个请求都必须带令牌。

**关键点**：图形界面自己也走这套 API，所以 API 天然是完整的——界面能做的事，脚本与经授权的 Agent 都能做。

---

## 二、Yusuo 的目标架构

```mermaid
flowchart TB
    subgraph DesktopClients["桌面端入口 (Windows / macOS)"]
        UI["桌面界面 (Tauri v2 / Flutter)"]
        CLI["yusuo CLI"]
        Script["用户脚本 / 自动化 (Python / TS SDK)"]
        Agent["AI Agent (Antigravity / Cursor 等)"]
    end

    subgraph DesktopCore["桌面本地核心 (Rust 进程内 / 托盘常驻)"]
        API["本地 HTTP API & SSE 事件流 (127.0.0.1:随机端口)"]
        MCP["内置 MCP Server"]
        Domain["业务逻辑 / 统一增量同步 / ML-DSA 身份 / 双 TLS 栈 / P2P QUIC"]
        Local[("本地 SQLite (消息 + Peer 缓存) + LRU 缓存 (5 GB)")]
    end

    subgraph Mobile["移动端 (iOS / Android)"]
        MUI["移动界面 (Tauri v2 / Flutter)"]
        MCore["共享 Rust 核心 (静态链接): SQLite / Peer 缓存 / ML-DSA / 双 TLS / P2P QUIC"]
    end

    subgraph Cloud["云端 (腾讯云轻量服务器)"]
        CloudAPI["api.yusuo.online :443 (Caddy X25519MLKEM768) + :8443 (openHiTLS Polar-LAC TLS)"]
        OpenAPI["云端开放 API (PAT / OAuth)"]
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

| 端 | 职责与扩展能力 |
| :--- | :--- |
| **桌面端（Win / macOS）** | 内嵌共享 Rust 核心；对外暴露 `127.0.0.1` 本地 HTTP API、SSE 事件流、`yusuo` CLI、内置 MCP Server、无界面模式 |
| **移动端（iOS / Android）** | 静态链接同一套 Rust 核心（无外部子进程，符合 iOS 审核规范）；支持系统分享扩展（Share Extension）、`yusuo://` 深度链接、扫码授权桌面端登录 |
| **网页端（`yusuo.online`）** | 仅作静态发布页、产品介绍与开发日志，不参与通信 |
| **云端 API（`api.yusuo.online`）** | Python FastAPI + PostgreSQL；与客户端通过 OpenAPI 契约同步数据结构，提供同步中转、聊天/群组、离线推送、云端开放 API |

> [!TIP]
> **为什么把本地核心采用 Rust 共享库而非 Python Sidecar？**
> iOS 禁止应用拉起外部 Sidecar 子进程，Android 打包 CPython 也会显著膨胀体积。用 Rust 编写客户端核心（通过 Tauri v2 或 Flutter `flutter_rust_bridge` 接入），一套代码同时编译进 Win / macOS / iOS / Android，启动极快、安装包更小，且能零损耗 FFI 调用 openHiTLS/PQCP 的 `Polar-LAC` C 库。云端仍保持 Python FastAPI，前后端用 OpenAPI Schema 保持接口一致。

---

## 三、本地 API 设计

### 1. 协议选择

| 方案 | 优点 | 缺点 | 建议 |
| :--- | :--- | :--- | :--- |
| **REST + OpenAPI** | 与云端契约一致；自动生成 Python / TS SDK | 流式接口需额外用 SSE / WebSocket | **首选** |
| **Protobuf + Connect RPC** | 契约严格、多语言代码生成、原生流式 | 初期工具链成本略高 | 后期有大量第三方语言接入时再评估 |

接口命名采用面向资源的风格，与云端保持一致：

```text
GET    /v1/conversations
POST   /v1/conversations/{id}/messages
POST   /v1/messages/{id}/recall
POST   /v1/groups/{id}/sandbox/exec          (SSE 流式返回群组 /terminal 输出)
POST   /v1/groups/{id}/sandbox/files/presign (群组 5 GB 工作区文件上传)
GET    /v1/files
POST   /v1/ai/chat                           (SSE 流式返回，统一走云端唯一 OpenAI 格式网关)
GET    /v1/events                            (SSE 订阅：新消息、撤回、终端输出、同步状态)
GET    /v1/system/status                     (版本、登录状态、同步状态、当前 TLS 协商组)
```

### 2. 服务发现（脚本如何找到 Core）

| 方式 | 说明 |
| :--- | :--- |
| **环境变量** | Core 启动的子进程（插件、Hooks、内置终端）自动注入 `YUSUO_API_ADDRESS`、`YUSUO_API_TOKEN` |
| **发现文件** | 外部脚本读取 `%APPDATA%\Yusuo\runtime\server.json`（macOS：`~/Library/Application Support/Yusuo/runtime/server.json`），内容为端口、PID 和令牌；文件权限设为仅当前用户可读 |
| **CLI / SDK 封装** | `yusuo` CLI 和 SDK 自动读取发现文件；若 Core 未运行则自动以无界面模式拉起 |

### 3. 安全设计（重点）

本地 API 能操作用户全部本地数据，必须防止恶意网页与其他程序滥用：

| 风险 | 防护措施 |
| :--- | :--- |
| 局域网其他机器访问 | **只绑定 `127.0.0.1`**，绝不绑定 `0.0.0.0` |
| 恶意网页通过浏览器访问 localhost（CSRF） | 每个请求必须带 `X-Yusuo-Token` 请求头；**拒绝带非白名单 `Origin` 的请求**；不开放 CORS |
| DNS 重绑定攻击 | 校验 `Host` 头必须为 `127.0.0.1:<port>` 或 `localhost:<port>` |
| 第三方脚本权限过大 | **分级令牌**：内置令牌（界面 / CLI）拥有全部权限；第三方应用首次连接时，在界面弹窗让用户授权，并发放**带权限范围（scope）的令牌**，例如 `chat:read`、`files:write`、`ai:invoke`；可在设置中查看和吊销 |
| 事后追溯 | 本地**审计日志**：记录哪个客户端在什么时间调用了哪些写操作 |

---

## 四、对外扩展能力

| 能力 | Yusuo 实现 |
| :--- | :--- |
| **本地 HTTP API** | 桌面端 Rust Core 内置 `axum` 监听 `127.0.0.1` 随机端口 |
| **CLI** | `yusuo` 命令行，如 `yusuo chat send`、`yusuo files list`、`yusuo sandbox shell <group_id>`（含 `--pair` / `--watch` `tmux` 协同）与 `yusuo sandbox proxy <group_id>`（适配 VS Code / Cursor Remote-SSH）；支持 `--json` 输出 |
| **桌面一键本地终端** | 桌面端群组界面点击「在本地终端打开」，自动唤起 Windows Terminal（PowerShell 7）或 macOS Terminal 并接管抗量子 TLS PTY 隧道，详见 [group-sandbox-and-admin.md](./group-sandbox-and-admin.md) |
| **超级管理员控制台** | 桌面端内嵌管理视图（仅 `super_admin` 可见），支持配置全系统唯一云端 OpenAI 提供商与 API Key、全站用户/设备管理、群组沙箱治理与 100 GB 存储水位审计 |
| **SDK** | 由 OpenAPI 自动生成 **Python SDK** 与 **TypeScript SDK**，自动处理服务发现与令牌 |
| **MCP Server** | Core 内置 MCP 端点，让 Antigravity、Cursor 等 AI 助手在用户授权下操作 Yusuo |
| **事件订阅** | `GET /v1/events` SSE 事件流；可选本地 Hooks 配置 |
| **深度链接** | 注册 `yusuo://` 协议，从外部应用直接打开指定会话或文件 |
| **无界面模式** | `yusuo serve --headless`：不启动界面，只运行 Core，适合自动化场景 |
| **云端开放 API** | 云端提供**个人访问令牌（PAT）**与 **OAuth 应用**授权，客户端离线时也能远程操作账号数据 |

PowerShell 7 调用示例：

```powershell
$server = Get-Content "$env:APPDATA\Yusuo\runtime\server.json" | ConvertFrom-Json

Invoke-RestMethod -Method Get `
  -Uri "http://127.0.0.1:$($server.port)/v1/system/status" `
  -Headers @{ 'X-Yusuo-Token' = $server.token }
```

---

## 五、跨端客户端架构（桌面 + 移动）

| 环节 | 方案 A：Tauri v2（Rust + TS UI） | 方案 B：Flutter + Rust Core（`flutter_rust_bridge`） |
| :--- | :--- | :--- |
| 跨端覆盖 | Windows / macOS / Android / iOS（一套 TS 前端） | Android / iOS / Windows / macOS（一套 Dart UI，移动端体验更原生） |
| **共享核心层** | 统一 **Rust Core**（SQLite + **FTS5 本地全文搜索** + 本地草稿、Peer 缓存、统一增量同步、LRU 文件缓存、`ML-DSA-65` 设备身份与发布包验签、双 TLS 1.3 含 Polar-LAC FFI、局域网/P2P QUIC 直连、可选 E2EE） | 同左，通过 `flutter_rust_bridge` 静态链接进全四端 |
| 桌面端本地 API | 桌面端 Rust Core 内置 `axum` 监听 `127.0.0.1` 随机端口（含 SSE 与 MCP），托盘常驻 | 同左 |
| 移动端特性 | 静态链接无子进程（合规过审）；支持 `yusuo://` 深度链接、系统分享、扫码登录桌面端 | 同左 |
| 安装包分发与更新 | Win/macOS/Android 经 `yusuo.online` 同步 GitHub Releases 分发，iOS 经 App Store / TestFlight | 同左 |

---

## 六、目标 Monorepo 结构

```text
Yusuo/
├── apps/
│   ├── server/            # 云端 Python FastAPI 服务 (PostgreSQL + 轻量对象存储 + TPNS + PQCP)
│   ├── site/              # yusuo.online 静态发布页与开发日志（已落地）
│   ├── client/            # 桌面 + 移动端跨平台应用 (Tauri v2 或 Flutter)
│   └── cli/               # yusuo 命令行 (桌面端调用本地 API)
├── crates/
│   └── yusuo-core/        # 共享客户端核心 (Rust: SQLite / 同步 / 缓存 / Polar-LAC FFI / 桌面本地 HTTP API)
├── docs/                  # 架构与模块设计文档
├── packages/
│   ├── yusuo-sdk-py/      # 由云端 OpenAPI 生成的 Python SDK
│   └── yusuo-sdk-ts/      # 由云端 OpenAPI 生成的 TypeScript SDK
├── scripts/               # 同步与部署脚本
└── source/                # 品牌设计资源 (SVG 图标等)
```

---

## 七、分阶段路线

| 阶段 | 内容 |
| :--- | :--- |
| **P0** | 官网静态发布页与 GitHub Tag 自动同步（已完成）；搭起 `apps/server`（FastAPI + PostgreSQL + 默认超级管理员安全初始化 + 唯一云端 OpenAI 格式 AI 网关 + 认证/设备管理 + 5 GB 云盘 + 聊天/群组/1 分钟撤回 + 定时清理） |
| **P1** | 搭起 `crates/yusuo-core`（本地 SQLite + **FTS5 全文搜索** + 本地草稿 + 增量同步 + 本地文件缓存）与桌面端本地 API（`/v1/system/status`、令牌校验、发现文件）；落地高频聊天体验（`@提及`、会话置顶/免打扰/未读、表情回应、个人备忘/文件助手、Markdown 代码高亮、输入/在线状态）与桌面端超级管理员控制台 |
| **P2** | 接入移动推送（TPNS / APNs）、桌面与移动端聊天/图片/文件/短语音（Opus）/小群已读明细互通、群管理闭环（邀请码/审批/禁言/群消息置顶/合并转发/收藏/链接预览）、`yusuo` CLI 与内置 MCP Server；落地**群组 5 GB 远程沙箱**（三维存储/算力 `preflight` 评估、`/terminal` 流式终端卡片、工作区文件上传、`yusuo sandbox shell` 本地终端 PTY 与 `tmux` 结对协同） |
| **P3** | 搭建服务端 `openHiTLS + PQCP`（`:8443`）与客户端 FFI 双 TLS 栈（登录页/软件内切换 `X25519 + Polar-LAC` TLS 1.3 并自动退回登录页重连）；落地个人贴纸/表情包跨端收藏、`yusuo sandbox proxy`（VS Code / Cursor Remote-SSH 进阶协同）、`ML-DSA-65` 设备认证/背书/高危审计/发布包签名与本地 API 能力令牌；落地云盘量子保险箱、安全面板、抗量子联署存证及局域网/P2P QUIC 直连（详见 [pqc-roadmap.md](./pqc-roadmap.md)） |
| **P4** | 云端开放 API（PAT / OAuth / Webhook）、国内 APP 备案与应用商店上架 |
