# 01-02 增长期高可用与扩容演进方案

## 一、定位与触发阈值

本文档定义 Yusuo 从**单台 2C4G 轻量服务器**（[01-system-overview.md](./01-system-overview.md)）向**多实例高可用与托管云组件**平滑迁移的目标架构。业务代码从第一天起遵循接口解耦，确保扩容阶段**零核心逻辑重写**。

### 触发扩容的量化指标
| 瓶颈项 | 轻量单机上限信号 | 对应扩容动作 |
| :--- | :--- | :--- |
| **群组沙箱并发** | 2C4G 宿主机活跃沙箱持续触达 `3/3` 上限或频繁排队 | 将 `SandboxRunner` 调度目标指向独立 **4C8G/8C16G 沙箱 Worker 宿主机** + gVisor（`runsc`），主服务零改动 |
| **100 GB 存储池** | 轻量对象存储水位长期 > **75%** | 迁移至**标准腾讯云 COS + CDN + 数据万象 CI**，按量无限扩容并解锁原生生命周期与云端转码 |
| **单实例 WebSocket / CPU** | 在线长连接 > 3,000 或 P95 API 延迟 > 200ms | 引入 **腾讯云 Redis** 做 Pub/Sub 跨实例广播与限流，FastAPI 横向扩为 2+ 实例 |
| **数据库 IO / 容灾** | PostgreSQL 连接池打满或需主备自动故障转移 | 迁至 **腾讯云 TencentDB PostgreSQL**（开启 `pgvector` 扩展支撑 AI RAG 检索） |
| **耗时异步任务** | 清理/Embedding/归档任务影响主进程响应 | 将 `APScheduler` 内置任务迁至独立 **Taskiq Worker**（Redis Broker） |

---

## 二、增长期目标架构图

```mermaid
flowchart LR
    subgraph Clients["通信客户端"]
        Desktop["桌面端 (Win / macOS + 本地 CLI / Remote-SSH)"]
        Mobile["移动端 (iOS / Android)"]
    end

    subgraph Edge["边缘与双抗量子接入层"]
        CDN["腾讯云 CDN (安装包与静态媒体加速)"]
        Proxy["Caddy / ALB :443 (X25519MLKEM768) + openHiTLS :8443 (Polar-LAC)"]
    end

    subgraph App["FastAPI 模块化单体 (多实例无状态)"]
        REST["REST API (OpenAPI)"]
        WS["WebSocket / PTY / SSH 隧道"]
        SSE["SSE (AI 流式 / 终端流式)"]
        AppCore["业务服务层 (Auth/Chat/Sync/Files/Admin/AI)"]
    end

    subgraph Compute["独立弹性计算层"]
        Worker["Taskiq Worker (异步清理 / Embedding / 归档)"]
        SandboxPool["独立沙箱 Worker 集群 (Docker + gVisor runsc)"]
    end

    PG[("托管 TencentDB PostgreSQL + pgvector")]
    Redis[("托管腾讯云 Redis: 缓存 / PubSub / 限流 / 队列")]
    COS[("标准腾讯云 COS + 数据万象 CI")]
    LLM["唯一云端 OpenAI 兼容网关 (可选 LiteLLM 路由)"]

    Desktop --> Proxy
    Mobile --> Proxy
    Desktop -. "下载静态资源 / 媒体" .-> CDN
    Mobile -. "下载静态资源 / 媒体" .-> CDN
    CDN -. "回源拉取" .-> COS
    Proxy --> REST
    Proxy --> WS
    Proxy --> SSE
    REST --> AppCore
    WS --> AppCore
    SSE --> AppCore
    AppCore --> PG
    AppCore --> Redis
    AppCore --> LLM
    AppCore --> SandboxPool
    Worker --> PG
    Worker --> Redis
    Worker --> LLM
    Worker --> COS
    SandboxPool -. "内网快照与工作区同步" .-> COS
    Desktop -. "预签名分片直传" .-> COS
    Mobile -. "预签名分片直传" .-> COS
```

---

## 三、分组件平滑迁移细节

### 1. 数据层与向量检索
- **ORM 零迁移**：起步阶段已使用 `SQLAlchemy 2.0 (asyncpg)` + `Alembic`，迁往 TencentDB PostgreSQL 仅需切换 `DATABASE_URL` 连接串并开启读写分离。
- **AI RAG 向量检索**：直接在托管 PostgreSQL 启用 **`pgvector`**（HNSW 索引），由 Taskiq 异步为**用户主动授权的非 E2EE 云盘文档与群工作区文档**生成 Embedding，不额外维护 Milvus/Qdrant。

### 2. 实时通信与跨实例广播
- 起步阶段 `RealtimeBroker` 接口实现为单机内存 `InMemoryBroker`；增长期注入 `RedisPubSubBroker`，WebSocket 房间推送、`typing`/`presence` 状态与 `/terminal` 流式输出自动跨多实例扇出。
- 若后续扩展多人协同文档/白板，引入 **Yjs（CRDT）+ `pycrdt-websocket`**，网关按文档 ID 粘性路由，增量快照落 PostgreSQL。

### 3. 沙箱计算与主服务解耦
- 起步阶段 `SandboxRunner` 调用宿主机本地 Docker Daemon；增长期换为 `RemoteWorkerSandboxRunner`（通过内网 mTLS gRPC/HTTP 调度独立沙箱 Worker 集群，容器运行时升级为 **gVisor `runsc`** 实现用户态内核强隔离），群主和终端用户完全无感知。

### 4. 可观测性与运维升级
| 能力 | 选型 | 落地方式 |
| :--- | :--- | :--- |
| 结构化日志 | `structlog` → 腾讯云 **CLS** | 统一 JSON 日志携带 `request_id`、`user_id`、`tls_group` |
| 错误追踪 | **Sentry** | 捕获服务端未处理异常与客户端 Rust Core Panic |
| 链路监控 | **OpenTelemetry** → 腾讯云 **APM** | 追踪 DB 慢查询、COS 耗时、沙箱冷启耗时与上游 AI TTFT |
| 容器编排 | 腾讯云 Serverless 容器或 **TKE（K8s）** | FastAPI 无状态水平自动扩缩容 |
