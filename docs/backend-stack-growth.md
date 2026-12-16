# Yusuo 服务端技术栈方案（增长期目标形态）

> [!IMPORTANT]
> 起步阶段请采用轻量化方案：[backend-stack-lite.md](./backend-stack-lite.md)。本文档保留作为用户规模增长、需要多实例高可用与独立托管组件时的扩容目标形态。

> [!NOTE]
> 桌面端可编程本地 API 与跨端核心见 [client-api-architecture.md](./client-api-architecture.md)；聊天与群组模块见 [chat-module-design.md](./chat-module-design.md)。

**总体原则**：**模块化单体（Modular Monolith）**，不盲目拆微服务；尽量用云厂商托管服务减少运维；一个 PostgreSQL 承担关系数据 + 向量 + 同步日志，减少组件数量。

---

## 一、架构总览（增长期）

```mermaid
flowchart LR
    subgraph Clients["客户端"]
        Desktop["桌面端 (Windows / macOS)"]
        Mobile["移动端 (iOS / Android)"]
    end

    subgraph Edge["接入层"]
        CDN["CDN"]
        Proxy["Caddy / Nginx (HTTPS / X25519MLKEM768)"]
    end

    subgraph App["FastAPI 模块化单体 (多实例)"]
        REST["REST API (OpenAPI)"]
        WS["WebSocket 实时 / 协同"]
        SSE["SSE (AI 流式输出)"]
        Sync["离线同步 API"]
        AppCore["业务服务层 (Auth / Chat / Sync / Files / AI)"]
    end

    Worker["Taskiq Worker (异步任务)"]
    PG[("托管 PostgreSQL + pgvector")]
    Redis[("托管 Redis: 缓存 / PubSub / 队列")]
    COS[("标准 COS / OSS 对象存储")]
    LLM["国产大模型 API"]

    Desktop --> Proxy
    Mobile --> Proxy
    Desktop -. "下载静态资源 / 媒体" .-> CDN
    Mobile -. "下载静态资源 / 媒体" .-> CDN
    CDN -. "回源拉取" .-> COS
    Proxy --> REST
    Proxy --> WS
    Proxy --> SSE
    Proxy --> Sync
    REST --> AppCore
    WS --> AppCore
    SSE --> AppCore
    Sync --> AppCore
    AppCore --> PG
    AppCore --> Redis
    AppCore --> LLM
    Worker --> PG
    Worker --> Redis
    Worker --> LLM
    Worker --> COS
    Desktop -. "预签名 URL 直传" .-> COS
    Mobile -. "预签名 URL 直传" .-> COS
```

---

## 二、技术栈清单

### 1. 语言与工程基础

| 类别 | 选型 | 说明 |
| :--- | :--- | :--- |
| 运行时 | **Python 3.12+** | 原生 async、类型标注成熟 |
| 包与环境管理 | **uv** | 极快；`pyproject.toml` + `uv.lock` 锁定依赖 |
| Lint / 格式化 | **Ruff** | 一个工具替代 flake8 + isort + black |
| 类型检查 | **basedpyright** 或 mypy | 配合 Pydantic，严格模式 |
| 代码质量 | **SonarQube** + pre-commit | 提交前拦截 Bug、漏洞、密钥泄露 |
| 测试 | **pytest** + pytest-asyncio + httpx `AsyncClient` + testcontainers | 用真实 PostgreSQL 容器做集成测试 |

### 2. Web 框架与 API

| 类别 | 选型 | 说明 |
| :--- | :--- | :--- |
| Web 框架 | **FastAPI** + **Pydantic v2** | async 原生；WebSocket / SSE 内建；自动生成 OpenAPI |
| ASGI 服务器 | **Uvicorn**（可选 Granian） | 生产环境多 worker 运行 |
| API 风格 | **REST**（CRUD）+ **WebSocket**（实时/协同）+ **SSE**（AI 流式） | 三种通道各司其职 |
| 客户端 SDK | **OpenAPI → 多语言客户端自动生成** | 后端接口变更即触发契约校验 |

### 3. 数据层（托管扩容）

| 类别 | 选型 | 说明 |
| :--- | :--- | :--- |
| 主数据库 | **腾讯云 TencentDB PostgreSQL** | 关系数据、JSONB、全文检索、同步变更日志、自动主备容灾 |
| 向量检索 | **pgvector** 扩展 | AI 的 RAG / 语义搜索，不再单独引入向量数据库 |
| ORM / 迁移 | **SQLAlchemy 2.0（async）** + **Alembic** | 与轻量化阶段保持一致，零业务代码迁移 |
| 缓存 / 消息 | **腾讯云 Redis** | 缓存、限流、WebSocket 多实例广播（Pub/Sub）、任务队列 Broker |
| 异步任务 | **Taskiq** + Redis Broker | async 原生；用于 AI 长任务、文件处理、Embedding 生成 |

### 4. 实时通信与协同编辑

| 场景 | 方案 |
| :--- | :--- |
| 聊天 / 通知 / 在线状态 | FastAPI **WebSocket** + **Redis Pub/Sub** 跨实例广播 |
| 协同编辑（文档、白板等） | **Yjs（CRDT）**：服务端用 **pycrdt + pycrdt-websocket**，文档增量持久化到 PostgreSQL；多实例按文档 ID 粘性路由 |
| 移动端离线推送 | **腾讯云 TPNS**（聚合 APNs + 国内安卓厂商通道） |

### 5. AI、存储与运维扩容

| 类别 | 选型 | 说明 |
| :--- | :--- | :--- |
| 模型供应商 | 唯一云端 OpenAI 兼容接口（超级管理员在控制台热切换 OpenAI / DeepSeek / 腾讯混元 / 通义千问等 + 可选 **LiteLLM** 路由） | 统一路由、失败回退与用量控制 |
| 群组沙箱扩容 | `SandboxRunner` 从单机 Docker 平滑切至**独立沙箱 Worker 节点 + gVisor（`runsc`）**或腾讯云容器实例 | 聊天 `/terminal` 与本地 PTY/SSH 隧道协议零改动 |
| 对象存储与媒体 | 升级至 **标准腾讯云 COS** + CDN + **数据万象 CI** | 解锁原生生命周期规则、云端转码与截帧 |
| 容器编排 | 腾讯云 Serverless 容器或 TKE（K8s） | 按需水平扩缩容 |
| 日志与监控 | **structlog** → 腾讯云 **CLS**；错误追踪 **Sentry**；**OpenTelemetry** → 腾讯云 **APM** | 完整可观测性 |

---

## 三、推荐服务端目录结构（模块化单体）

```text
apps/server/
├── pyproject.toml
├── uv.lock
├── docker-compose.yml
├── Dockerfile
├── alembic/
├── src/yusuo_server/
│   ├── main.py               # FastAPI 入口
│   ├── core/                 # 配置、数据库、Redis、日志、安全、PQCP
│   ├── modules/              # 按业务域拆分，模块间仅通过 service 层调用
│   │   ├── auth/             #   认证、设备管理、扫码登录
│   │   ├── users/
│   │   ├── files/            #   5 GB 云盘配额、预签名直传、定时清理
│   │   ├── chat/             #   会话、群组、60 秒撤回、聊天附件
│   │   ├── realtime/         #   WebSocket 广播与在线状态
│   │   ├── push/             #   TPNS / APNs 离线推送
│   │   ├── sync/             #   离线增量同步
│   │   ├── sandbox/          #   群组 5 GB 远程沙箱调度、容量准入评估、PTY/SSH 隧道
│   │   ├── admin/            #   超级管理员控制台、唯一 AI 配置、全站用户与审计治理
│   │   └── ai/               #   唯一云端 OpenAI 兼容代理、内容安全审核、SSE
│   └── worker/               # 定时清理 / Taskiq 异步任务
└── tests/
```

---

## 四、未选方案及原因

| 方案 | 未选原因 |
| :--- | :--- |
| Django / DRF | 偏同步、较重；实时 WebSocket + AI 流式场景下 FastAPI 的 async 更顺手 |
| 微服务 | 1–3 人团队运维成本过高，模块化单体足够支撑 10 万级用户 |
| Firebase / Supabase 云服务 | 国内访问与合规限制；自托管组件偏重 |
| 独立向量数据库（Milvus 等） | 当前规模下 pgvector + 客户端 sqlite-vec 足够 |
| MongoDB | 事务、配额行锁、离线同步与向量检索均由 PostgreSQL 完整覆盖 |
