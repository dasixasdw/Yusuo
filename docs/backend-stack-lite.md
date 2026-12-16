# Yusuo 轻量化服务端方案（腾讯云 · 桌面 + 移动端版）

**已确定形态与环境**：
- **通信客户端**：仅 **桌面端（Windows / macOS）** + **移动端（iOS / Android）**
- **网页端（`yusuo.online`）**：不承载 Web 通信会话，仅作为**发行版下载页、产品介绍与开发日志静态站**
- **云端环境**：腾讯云轻量应用服务器（Lighthouse）+ **PostgreSQL**（同机 Docker）+ **100 GB 轻量对象存储** + 腾讯云 TCR 个人版 + 腾讯云移动推送（TPNS / APNs）
- **核心能力**：聊天 / 单方删除 / 60 秒严格撤回 / 群组 / 好友与拉黑 / 统一增量同步 / 图片与文件断点续传 / 5 GB 用户云盘 / 服务器与存储定期清理 / **双传输层抗量子 TLS 1.3（标准 `X25519MLKEM768` + 客户端可选 `X25519 + Polar-LAC` TLS 网关）** / 可选端到端加密（E2EE）

> [!NOTE]
> 关联设计文档：
> - 聊天、群组、同步、撤回与媒体传输：[chat-module-design.md](./chat-module-design.md)
> - 可编程桌面端与跨端本地核心：[client-api-architecture.md](./client-api-architecture.md)
> - 增长期扩容目标形态：[backend-stack-growth.md](./backend-stack-growth.md)

---

## 一、域名、端口与职责拆分

| 入口 | 协议 / 密码套件 | 用途 | 承载方式 |
| :--- | :--- | :--- | :--- |
| `yusuo.online` / `www.yusuo.online`（`:443`） | 标准 TLS 1.3 **`X25519MLKEM768`** | 发行版下载页与开发日志（自动同步 GitHub 最新 Tag） | 零依赖静态站（`apps/site/`），宿主机 **Caddy** 直接托管 |
| `api.yusuo.online` 或 `1.12.238.52`（`:443`） | 标准 TLS 1.3 **`X25519MLKEM768`**（自动回退 `X25519`） | 桌面端与移动端默认通信入口（REST / WebSocket / SSE） | **Caddy** 反代 → 本机 FastAPI `127.0.0.1:8000` |
| `pqc.yusuo.online` 或 `1.12.238.52`（`:8443`） | 实验 TLS 1.3 **`X25519 + Polar-LAC`** 混合 `NamedGroup` | 客户端开启 Polar-LAC 开关后的专属抗量子 TLS 1.3 通信入口 | **openHiTLS + PQCP TLS 终结网关** → 透明转发本机 FastAPI `127.0.0.1:8000` |
| `dl.yusuo.online`（可选） | 标准 HTTPS | Windows / macOS / Android 安装包分发（iOS 跳转 App Store / TestFlight） | 轻量对象存储 + CDN（或流量包） |

---

## 二、总体架构

```mermaid
flowchart LR
    Web["浏览器访问 yusuo.online (发布页 / 开发日志)"]

    subgraph Clients["通信客户端 (桌面 Win/macOS + 移动 iOS/Android)"]
        ClientStd["默认 TLS 1.3 栈: X25519MLKEM768"]
        ClientPQC["可选 openHiTLS 栈: TLS 1.3 X25519 + Polar-LAC"]
        LocalCore["共享 Rust 本地核心: SQLite / LRU 文件缓存 / 可选 E2EE"]
    end

    subgraph LH["腾讯云轻量应用服务器 (2C4G 起步)"]
        Caddy["Caddy :443 (Go 1.24+ TLS 1.3 X25519MLKEM768 + 证书自动续期)"]
        HiTLS["openHiTLS + PQCP 终结网关 :8443 (TLS 1.3 X25519 + Polar-LAC)"]
        Site["静态官网 /var/www/yusuo-site"]
        App["FastAPI 127.0.0.1:8000: 认证 / 统一同步 / 聊天 / 5GB 配额 / 定时清理 / AI"]
        PG[("PostgreSQL 17 (同机 Docker)")]
        LocalCache["本地临时缓存目录 (定时清理)"]
    end

    LHCOS[("腾讯云 100 GB 轻量对象存储 (同地域)")]
    Push["离线推送 (TPNS 聚合华米OV荣 + APNs)"]
    LLM["国产大模型 API + 腾讯云内容安全"]

    Web -- "TLS 1.3 X25519MLKEM768" --> Caddy
    ClientStd -- "TLS 1.3 X25519MLKEM768" --> Caddy
    ClientPQC -- "TLS 1.3 X25519 + Polar-LAC" --> HiTLS
    Caddy --> Site
    Caddy --> App
    HiTLS -- "透明转发 + X-Yusuo-TLS-Group" --> App
    Caddy -. "共享只读 Let's Encrypt 证书" .-> HiTLS
    App --> PG
    App --> LocalCache
    App --> Push
    Push -. "后台唤醒通知 (不含明文)" .-> Clients
    App --> LLM
    PG -. "同地域免费内网: pg_dump 定时备份" .-> LHCOS
    App -. "同地域免费内网: HEAD校验 / CopyObject / 清理" .-> LHCOS
    LocalCore -. "预签名 URL 分片直传 / 本地 LRU 缓存" .-> LHCOS
```

---

## 三、双网关抗量子 TLS 1.3 与可选端到端设计

将 **`Polar-LAC` 真正放进客户端 ↔ 服务端 TLS 1.3 传输层**，同时保证标准网关零魔改、业务代码零耦合：

### 1. 传输层双网关（默认标准 + 可选 Polar-LAC TLS 1.3）

| 通道 | 服务端组件 | 握手密钥交换 | 适用客户端 |
| :--- | :--- | :--- | :--- |
| **标准通道（`:443`）** | 宿主机 **Caddy（Go 1.24+）** | TLS 1.3 **`X25519MLKEM768`**（自动回退 `X25519`） | 浏览器访问官网 + 桌面/移动端默认模式 |
| **实验 Polar-LAC TLS 通道（`:8443`）** | **openHiTLS + PQCP TLS 1.3 终结代理**（`build_pqcp.sh --enable polarlac`） | TLS 1.3 混合 **`X25519 + Polar-LAC`**（在 IANA 私有保留区 `0xFE00–0xFEFF` 定义固定实验 `NamedGroup` 码点） | 桌面端/移动端开启“Polar-LAC TLS 实验模式”时，通过静态链接的 openHiTLS 客户端 TLS 栈连接 |

**关键工程约束**：
1. **强制混合握手（Hybrid Key Exchange）**：TLS 1.3 `key_share` 始终采用 `X25519 + Polar-LAC` 混合模式，不单独裸跑实验算法，确保安全性严格不弱于经典 `X25519`。
2. **复用 Caddy 证书，零重复运维**：`openHiTLS` 网关只读挂载 Caddy 自动签发和续期的同一份 Let's Encrypt 证书（域名 90 天证书或 IP `shortlived` 证书），通过文件变更监听自动热加载证书。
3. **业务层透明与可观测**：`openHiTLS` 终结 TLS 后将 HTTP/WebSocket 透明转发至 `127.0.0.1:8000`，并注入可信内网头 `X-Yusuo-TLS-Group: x25519-polarlac`（Caddy 侧剥离外部伪造该头），方便客户端状态栏显示当前实际协商的 TLS 密码组。
4. **中间盒拦截自动降级**：若用户所在企业网络屏蔽 `:8443` 或不识别实验 `ClientHello`，客户端自动提示并在用户允许下平滑回退至 `:443` 标准 `X25519MLKEM768` TLS 通道。

### 2. 端到端加密（E2EE — 独立可选项）

- **默认关闭**：常规聊天与群聊直接运行在抗量子 TLS 1.3 传输层上，完整支持云端合规内容安全审核与多端一致体验。
- **可选开启（私密会话）**：用户可针对特定单聊或受邀私密小群开启 E2EE；单聊通过 `X25519 + ML-KEM-768`（或 `Polar-LAC`）协商会话密钥，群聊采用 **Sender Keys**（成员退群/被踢时强制轮换）+ 媒体一次性 `file_key` 本地加密直传。

---

## 四、移动端引入后的核心配套能力

1. **离线推送（TPNS / APNs）**：接入 **腾讯云移动推送 TPNS**（聚合 iOS APNs + 华为/小米/OPPO/VIVO/荣耀厂商通道）。推送负载**不携带聊天明文正文**，仅下发唤醒提醒；消息撤回时发静默撤回推送撤销通知栏。
2. **多端设备管理与扫码登录**：`user_devices` 表记录每台设备的 `platform`、`push_token`、`tls_mode`、`pub_key_bundle`、`refresh_token_hash`、`last_seen_at`，支持桌面 + 移动端同时在线、移动端扫码授权桌面端登录、查看并踢出指定设备。
3. **WebSocket 安全建连与重连**：
   - 建连前通过 HTTPS `POST /v1/ws/ticket` 换取 **30 秒一次性短期票据**，禁止在 `wss://` URL 中携带长效 JWT（防止落入网关访问日志）；
   - 25–30 秒心跳保活 + 指数退避重连，恢复后调用用户级 `GET /v1/sync/delta?cursor=...` 一次性增量补齐所有会话变动。

---

## 五、腾讯云 100 GB 轻量对象存储、5 GB 配额与定期清理

### 1. 存储桶前缀隔离与 100 GB 预算

```text
<bucket-name>/
├── users/{user_id}/blobs/{sha256}    # 个人 5 GB 永久云盘（私有读，同用户去重秒传） ~70 GB
├── chat-media/{yyyy-mm-dd}/{uuid}/   # 聊天图片/文件缓存（定期清理，可内网一键转存云盘） ~15 GB
├── releases/{version}/               # 客户端安装包（Win/macOS/Android，配合 CDN/流量包） ~5 GB
├── cache/{yyyy-mm-dd}/{uuid}         # 服务端临时缓存（24h 清理） ≤ 3 GB
└── backups/postgres/                 # PostgreSQL 每日压缩备份（保留 7–14 天） ≤ 7 GB
```

- **水位保护**：70% 提醒、85% 强告警并触发紧急缓存清理、95% 暂停非关键大文件上传，保护数据库备份不断链。
- **内网免流量**：轻量服务器与同地域轻量对象存储走内网（`HEAD` 校验、`CopyObject` 零流量转发与转存、定时清理、`pg_dump` 备份全免流量费）。

### 2. 5 GB 用户云盘配额闭环

1. **预占（`POST /v1/files/presign`）**：PostgreSQL `SELECT ... FOR UPDATE` 锁用户行，校验 `used + reserved + size <= 5 GiB`，增加 `reserved_bytes`，签发带 `Content-Length` 约束的预签名 URL（大文件支持 4–8 MB 分片断点续传）。
2. **转正（`POST /v1/files/{id}/complete`）**：服务端内网 `HEAD Object` 校验真实字节数与 `ETag` 后转为 `active` 并扣减 `used_bytes`。
3. **删除与回收站**：删除进回收站（14 天后定时物理删除），或用户手动彻底删除立即释放额度。

### 3. 双层定时清理（FastAPI 内置 `APScheduler` + 宿主机维护）

- **每 30 分钟**：清理服务器本地 `/app/cache` 超过 TTL（2 小时）或超 2 GB 上限的临时文件（LRU）。
- **每小时**：清理超时 `pending` 上传记录、中止未完成分片（`AbortMultipartUpload`）、释放 `reserved_bytes`。
- **每日 03:00–03:30**：清理 `cache/` 过期对象、清理到期/已撤回的 `chat-media/`、清理超过 30 天的 `sync_events` 旧事件、物理删除到期回收站文件、核对用户已用配额、清理过期 `backups/postgres/`、巡检 100 GB 总水位并告警。
- **宿主机维护**：Docker 日志限制（`max-size: 20m`, `max-file: 5`）、部署后自动 `docker image prune -f`。

---

## 六、并发与性能开发约束

- **异步非阻塞纪律**：FastAPI `async def` 路由中禁止直接调用同步阻塞 IO；数据库使用 `asyncpg`，HTTP 调用使用 `httpx.AsyncClient`，同步 COS SDK 通过 `asyncio.to_thread(...)` 执行。
- **WebSocket 广播防慢消费拖垮**：每个在线连接使用独立有界发送队列与 3–5 秒超时断开机制，避免单台弱网设备阻塞全员广播。
- **时间有序主键**：高频写入表（`messages` 等）采用 **UUIDv7**，减少 PostgreSQL B-Tree 索引页分裂。

---

## 七、腾讯云配套栈与合规清单

| 模块 | 选型 |
| :--- | :--- |
| 服务器与镜像 | 腾讯云轻量应用服务器（2C4G 起步）+ 腾讯云 TCR 个人版（GitHub Actions 一键构建部署） |
| 双 TLS 网关 | 宿主机 **Caddy（Go 1.24+，`:443` `X25519MLKEM768`）** + **openHiTLS/PQCP 终结网关（`:8443` `X25519 + Polar-LAC`）** |
| 服务端与数据 | **FastAPI** + **PostgreSQL 17（同机 Docker）** + SQLAlchemy 2.0 + Alembic + `APScheduler` + `cos-python-sdk-v5` |
| 移动端推送 | **腾讯云 TPNS**（聚合 APNs + 国内安卓厂商通道） |
| 认证与安全 | 腾讯云短信 SMS、微信登录、腾讯云内容安全（文本/图片审核）、WebSocket 一次性短期票据 |
| 合规备案 | 1. 域名 **ICP 备案**；2. 公安联网备案；3. **移动端 APP 备案**（国内上架 iOS/安卓商店必需）；4. 生成式 AI 服务登记（如面向公众开放 AI） |
