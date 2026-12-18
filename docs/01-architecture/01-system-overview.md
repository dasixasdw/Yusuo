# 01-01 全局系统架构与技术栈总览

## 一、定位与核心设计原则

**语梭 Yusuo** 是一款面向 **Windows 桌面端** 与 **Android 移动端** 的本地优先抗量子安全通信与远程办公平台（**iOS 与 macOS 支持计划已于 2026-12-18 取消**；下文历史提及仅作沿革）。网页端（`yusuo.online`）**不承载实时通信会话**，仅作为零依赖静态发布页、安装包分发入口与开发日志站。

### 四条架构基线原则
1. **单机轻量化起步、可平滑扩容**：初期仅部署在 **1 台腾讯云轻量应用服务器（2C4G）+ 同地域 100 GB 轻量对象存储**，不盲目引入微服务、Kafka 或独立向量库；代码层采用**模块化单体（Modular Monolith）**，为增长期预留无痛扩容边界（见 [02-growth-evolution.md](./02-growth-evolution.md)）。
2. **本地优先（Local-First）**：服务端使用 **PostgreSQL 17** 作为全局唯一权威真相源；桌面端与移动端共享同一套 **Rust Core + 本地 SQLite（含 FTS5）**，消息、媒体 LRU 缓存与对端公钥/端点缓存全部本地化，离线可读可搜、弱网幂等重传、局域网/公网 P2P 可脱网直连。
3. **传输与身份双抗量子**：传输层支持 **Caddy `:443`（TLS 1.3 `X25519MLKEM768`）** 与 **openHiTLS + PQCP `:8443`（实验 `X25519 + Polar-LAC` TLS 1.3）** 双网关；身份认证、设备背书、高危审计与发版验签采用 **`Ed25519 + ML-DSA-65`**，日常高频请求使用 **15 分钟 256-bit 抗量子对称令牌**。
4. **远程办公与可编程能力并重**：桌面端通过 `127.0.0.1` 本地 HTTP API、CLI 与内置 MCP Server 对接外部 AI Agent；群组支持 **5 GB 隔离远程沙箱**（`/terminal` 指令 + 工作区文件上传 + 本地终端 PTY / `tmux` / Remote-SSH）；云端收敛为**唯一一套 OpenAI 格式 AI 网关**并由**默认超级管理员**统一治理。

---

## 二、总体系统拓扑（当前基线）

```mermaid
flowchart LR
    Web["浏览器访客 (yusuo.online)"]
    Peer["好友对端设备 (同局域网 / 公网在线)"]

    subgraph Clients["通信客户端 (Windows / Android)"]
        Core["共享 Rust Core (SQLite + FTS5 / Peer缓存 / ML-DSA / P2P QUIC)"]
        StdTLS["标准 TLS 1.3 栈 (X25519MLKEM768)"]
        PqcTLS["实验 openHiTLS 栈 (X25519 + Polar-LAC)"]
    end

    subgraph Host["腾讯云轻量应用服务器 (2C4G 起步)"]
        Caddy["Caddy :443 (静态站 + TLS 1.3 X25519MLKEM768)"]
        HiTLS["openHiTLS + PQCP 终结网关 :8443 (X25519 + Polar-LAC)"]
        Site["静态官网 /var/www/yusuo-site"]
        API["FastAPI 模块化单体 (127.0.0.1:8000)"]
        Sandbox["群组隔离沙箱容器 (0.5 vCPU / 512MB / 5GB ext4)"]
        PG[("PostgreSQL 17 (同机 Docker)")]
        TmpCache["宿主机临时缓存 /app/cache (定期清理)"]
    end

    LHCOS[("腾讯云 100 GB 轻量对象存储 (同地域免费内网)")]
    Push["离线推送 (腾讯云 TPNS Android)"]
    LLM["唯一云端 OpenAI 兼容大模型 + 腾讯云内容安全"]

    Web --> Caddy
    Core --> StdTLS
    Core --> PqcTLS
    StdTLS --> Caddy
    PqcTLS --> HiTLS
    Caddy --> Site
    Caddy --> API
    HiTLS -- "透明转发 + X-Yusuo-TLS-Group" --> API
    Caddy -. "共享只读 Let's Encrypt 证书" .-> HiTLS
    API --> Sandbox
    API --> PG
    API --> TmpCache
    API --> Push
    API --> LLM
    PG -. "每日 pg_dump 压缩备份" .-> LHCOS
    API -. "内网免流量: HEAD/CopyObject/沙箱快照/清理" .-> LHCOS
    Core -. "预签名分片直传 / LRU 缓存" .-> LHCOS
    Core -. "LAN / 打洞直连 (ML-DSA + 加密 QUIC)" .-> Peer
```

---

## 三、域名、端口与入口矩阵

| 入口 | 协议 / 套件 | 用途 | 后端承载 |
| :--- | :--- | :--- | :--- |
| `yusuo.online` / `www.yusuo.online`（`:443`） | TLS 1.3 `X25519MLKEM768` | 官方静态发布页、安装包清单、开发日志 | 宿主机 Caddy 直接托管 `/var/www/yusuo-site` |
| `1.12.238.52`（`:443`，备案过渡/IP 兜底） | Let's Encrypt `shortlived` IP 证书 + `X25519MLKEM768` | IP 直连访问官网与过渡期 API | 宿主机 Caddy（`default_sni 1.12.238.52`） |
| `api.yusuo.online`（`:443`） | TLS 1.3 `X25519MLKEM768`（自动回退 `X25519`） | 客户端默认通信入口（REST / WS / SSE / PTY / SSH 隧道） | Caddy 反代 → `127.0.0.1:8000` FastAPI |
| `pqc.yusuo.online` / `1.12.238.52`（`:8443`） | 实验 TLS 1.3 `X25519 + Polar-LAC` | 客户端切换实验抗量子模式后的专属通信入口 | `openHiTLS + PQCP` 终结代理 → `127.0.0.1:8000` |
| `dl.yusuo.online`（可选） | 标准 HTTPS | 客户端安装包高速分发 | 轻量对象存储 + CDN |
| `127.0.0.1:<随机端口>`（仅桌面端本机） | 本地 HTTP + SSE + MCP | 桌面 UI、CLI、脚本与外部 AI Agent 控制接口 | 桌面端 Rust Core 内置 `axum` |

> [!IMPORTANT]
> 云服务器防火墙仅对外开放 **`:80`（ACME + HTTPS 跳转）、`:443`（标准抗量子 TLS）与 `:8443`（实验 Polar-LAC TLS）**；PostgreSQL `:5432`、FastAPI `:8000`、Caddy Admin `:2019` 以及群组沙箱容器绝不直接暴露公网端口。

---

## 四、全栈技术选型总表

| 层次 | 选型与版本基线 | 职责与选型理由 |
| :--- | :--- | :--- |
| **边缘网关** | **Caddy 2.9+（Go 1.24+）** + **openHiTLS + PQCP** | Caddy 原生自动续期 Let's Encrypt（含 IP 短命证书）与 TLS 1.3 `X25519MLKEM768`；openHiTLS 提供国产实验算法 `Polar-LAC` 及 NIST `ML-DSA-65`/`ML-KEM-768`/`SLH-DSA` |
| **云端应用** | **Python 3.12+** + **FastAPI 0.115+** + **Pydantic v2** + **Uvicorn** | 原生 `async/await` 适配 WebSocket、SSE 与并发 PTY 隧道；自动生成 OpenAPI 契约驱动多端 SDK |
| **Python 工程工具** | **uv** + **Ruff** + **basedpyright** + **pytest / testcontainers** + **SonarQube** | 极速锁依赖、严格静态类型检查、真实 PostgreSQL 容器集成测试 |
| **云端主库** | **PostgreSQL 17**（同机 Docker）+ **SQLAlchemy 2.0 (asyncpg)** + **Alembic** | 强事务行锁（`SELECT ... FOR UPDATE` 保障 5 GB 配额）、JSONB、UUIDv7 顺序写、增长期无缝加 `pgvector` |
| **定时调度** | **APScheduler 4 / AsyncIO 调度器** | 单进程内置执行 15min 沙箱休眠、30min 缓存清理、1h 分片中止、每日桶水位核对与备份 |
| **对象存储** | **腾讯云 100 GB 轻量对象存储** + `cos-python-sdk-v5` | 同地域内网免流量（`HEAD` 校验、`CopyObject` 零流量转发/转存、沙箱快照与数据库备份） |
| **远程沙箱运行时** | **Docker Engine（非特权隔离）** + `ext4` 稀疏环回镜像 + `tmux` + 容器内非特权 `sshd` | 2C4G 可控并发、5 GB 内核级硬封顶、接口抽象 `SandboxRunner` 预留切换 gVisor / 独立 Worker |
| **客户端共享核心** | **Rust 1.83+（`crates/yusuo-core`）** + `rusqlite`（SQLite + FTS5）+ `tokio` + `quinn`（QUIC）+ `axum`（桌面本地 API）+ `openHiTLS` C FFI | 静态链接进 Windows 桌面与 Android 移动端（Android 合规无外部子进程、无本地监听）、极低内存占用、零损耗调用 Polar-LAC / ML-DSA C 库；iOS/macOS 计划已取消 |
| **客户端 UI 框架** | **Tauri v2（Rust + TypeScript UI）** 或 **Flutter + `flutter_rust_bridge`**（编码前最终拍板） | 两者均复用同一份 `crates/yusuo-core`，不绑死底层业务代码 |
| **静态发布站** | 原生 **HTML5 / CSS3 / ES Modules + Canvas 2D**（`apps/site/`） | 零构建依赖、秒开、移动端适配、内置离散量子粒子图标与 GitHub Tag 自动同步 |
| **运维与 CI/CD** | **GitHub Actions** + **腾讯云 TCR 个人版** + **Docker Compose** | 推送 `main` / Tag 自动构建镜像推至国内 TCR，轻量服务器一键拉取滚更 |

---

## 五、目标 Monorepo 目录规划

```text
Yusuo/
├── apps/
│   ├── server/                         # 云端 FastAPI 模块化单体 (Python 3.12 + uv)
│   │   ├── pyproject.toml
│   │   ├── alembic/                    # 数据库迁移脚本
│   │   ├── docker-compose.yml          # FastAPI + PostgreSQL 17 编排
│   │   ├── Dockerfile
│   │   ├── src/yusuo_server/
│   │   │   ├── main.py                 # 应用入口与生命周期 (初始化超管 / APScheduler)
│   │   │   ├── core/                   # 配置、DB会话、AES-256-GCM 密钥工具、日志、统一错误码
│   │   │   ├── modules/
│   │   │   │   ├── auth/               # ML-DSA-65 设备登录、15min 令牌、扫码背书、安全审计
│   │   │   │   ├── users/              # 用户资料、好友、黑名单、贴纸、收藏
│   │   │   │   ├── chat/               # 会话、群组、消息、60s撤回、回应、置顶、链接预览
│   │   │   │   ├── sync/               # 用户级 O(1) sync_events 游标同步
│   │   │   │   ├── realtime/           # WS 30s票据、有界发送队列、typing/presence 纯内存事件
│   │   │   │   ├── p2p/                # STUN 轻量打洞信令转发
│   │   │   │   ├── storage/            # 5 GB 云盘配额、聊天附件、内网 CopyObject、双层定时清理
│   │   │   │   ├── sandbox/            # 群组 5 GB 沙箱、preflight 评估、SandboxRunner、PTY/SSH 隧道
│   │   │   │   ├── ai/                 # 唯一云端 OpenAI 兼容代理、SSE、腾讯云内容安全
│   │   │   │   ├── admin/              # 超级管理员接口 (/v1/admin/*)
│   │   │   │   └── push/               # 腾讯云 TPNS（Android）离线唤醒推送
│   │   └── tests/                      # 单元 + testcontainers 集成测试
│   ├── pqc-gateway/                    # openHiTLS + PQCP :8443 TLS 1.3 Polar-LAC 终结代理
│   ├── site/                           # yusuo.online 静态发布页与开发日志 (已落地)
│   ├── client/                         # 桌面 + 移动端跨端 UI (Tauri v2 或 Flutter)
│   └── cli/                            # yusuo CLI (本地 API / sandbox shell & proxy / headless)
├── crates/
│   └── yusuo-core/                     # 四端共享 Rust 本地核心 (SQLite/FTS5/同步/P2P/PQC/桌面axum)
├── packages/
│   ├── yusuo-sdk-py/                   # OpenAPI 自动生成 Python SDK
│   └── yusuo-sdk-ts/                   # OpenAPI 自动生成 TypeScript SDK
├── docs/                               # 本细化设计规范集
├── scripts/                            # GitHub Release 同步与服务器部署脚本 (已落地)
└── source/                             # 品牌设计源文件 (SVG)
```

---

## 六、服务端并发与工程红线（全局约束）

1. **严禁在 `async def` 中调用同步阻塞 IO**：PostgreSQL 强制走 `asyncpg`，上游 AI/链接预览走 `httpx.AsyncClient`（共享连接池与显式超时），同步 COS SDK、Docker SDK 或重密码学验签必须通过 `asyncio.to_thread(...)` 或进程池执行。
2. **全局统一错误响应格式**：所有 REST 接口统一返回 `{"code": "ERROR_CODE", "message": "人类可读提示", "request_id": "...", "details": {...}}`，便于客户端与 SDK 精确分流处理。
3. **时间有序主键（UUIDv7）**：所有高频写入表（`messages`、`chat_attachments`、`security_audit_logs`、`sandbox_exec_logs` 等）统一使用 **UUIDv7**，减少 PostgreSQL B-Tree 索引页分裂并天然按时间排序。
4. **慢连接隔离**：每个 WebSocket / PTY 连接使用独立有界内存队列（如 128 帧）与 3–5 秒写超时，超限主动断开由客户端指数退避重连，防止单个弱网终端拖垮全服内存。
