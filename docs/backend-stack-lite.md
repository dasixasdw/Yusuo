# Yusuo 轻量化服务端方案（腾讯云 · 桌面 + 移动端版）

**已确定形态与环境**：
- **通信客户端**：仅 **桌面端（Windows / macOS）** + **移动端（iOS / Android）**
- **网页端（`yusuo.online`）**：不承载 Web 通信会话，仅作为**发行版下载页、产品介绍与开发日志静态站**
- **云端环境**：腾讯云轻量应用服务器（Lighthouse）+ **PostgreSQL**（同机 Docker）+ **100 GB 轻量对象存储** + 腾讯云 TCR 个人版 + 腾讯云移动推送（TPNS / APNs）
- **核心能力**：聊天 / 删除聊天 / 1 分钟撤回 / 群组 / 图片与文件发送 / 5 GB 用户云盘 / 服务器与存储定期清理 / 后量子密码（TLS 1.3 `X25519MLKEM768` + 客户端可选实验算法 `X25519 + Polar-LAC`）

> [!NOTE]
> 关联设计文档：
> - 聊天、群组、撤回与媒体传输：[chat-module-design.md](./chat-module-design.md)
> - 可编程桌面端与跨端本地核心：[client-api-architecture.md](./client-api-architecture.md)
> - 增长期扩容目标形态：[backend-stack-growth.md](./backend-stack-growth.md)

---

## 一、域名与职责拆分

取消 Web 通信端后，架构更纯粹——网页完全静态化、零后端计算压力，所有通信端都是可控原生客户端（全部具备本地 SQLite 缓存与原生密码库能力）：

| 域名 | 用途 | 承载方式 |
| :--- | :--- | :--- |
| `yusuo.online` / `www.yusuo.online` | 发行版下载页与开发日志（自动同步 GitHub 最新 Tag） | 零依赖静态站（`apps/site/`），Caddy 直接托管静态文件，启用 TLS 1.3 `X25519MLKEM768` |
| `api.yusuo.online` | 桌面端与移动端 API、WebSocket、离线同步、AI 代理 | Caddy 反代 → FastAPI（同样启用 TLS 1.3 `X25519MLKEM768`）；备案过渡期支持公网 IP（Let's Encrypt `shortlived` IP 证书）并存 |
| `dl.yusuo.online`（可选） | Windows / macOS / Android 安装包分发（iOS 跳转 App Store / TestFlight） | 轻量对象存储 + CDN（或流量包） |

---

## 二、总体架构

```mermaid
flowchart LR
    Web["浏览器访问 yusuo.online (发布页 / 开发日志)"]

    subgraph Desktop["桌面端 (Windows / macOS)"]
        DUI["桌面界面"]
        DCore["本地核心 (Rust): SQLite / 缓存 / 本地 API & MCP / Polar-LAC"]
    end

    subgraph Mobile["移动端 (iOS / Android)"]
        MUI["移动界面"]
        MCore["本地核心 (同套 Rust Core): SQLite / 缓存 / Polar-LAC"]
    end

    subgraph LH["腾讯云轻量应用服务器 (2C4G 起步)"]
        Caddy["Caddy (TLS 1.3 X25519MLKEM768): 托管静态页 + 反代 API"]
        App["FastAPI: 认证 / 聊天 / 同步 / 5GB 配额 / 定时清理 / AI / PQCP"]
        PG[("PostgreSQL (同机 Docker)")]
        LocalCache["本地临时缓存目录 (定时清理)"]
    end

    LHCOS[("腾讯云 100 GB 轻量对象存储 (同地域)")]
    Push["离线推送 (TPNS 聚合华米OV荣 + APNs)"]
    LLM["国产大模型 API + 腾讯云内容安全"]

    Web --> Caddy
    DUI --> DCore
    MUI --> MCore
    DCore <--> Caddy
    MCore <--> Caddy
    Caddy --> App
    App --> PG
    App --> LocalCache
    App --> Push
    Push -. "后台唤醒通知 (不含明文)" .-> Mobile
    App --> LLM
    PG -. "同地域免费内网: pg_dump 定时备份" .-> LHCOS
    App -. "同地域免费内网: HEAD校验 / CopyObject / 清理" .-> LHCOS
    DCore -. "预签名 URL 直传 / 本地缓存" .-> LHCOS
    MCore -. "预签名 URL 直传 / 本地缓存" .-> LHCOS
```

---

## 三、移动端引入后的关键新增能力

### 1. 离线推送（移动端必备）

移动端退入后台后 WebSocket 会被系统挂起，必须通过系统通道触达：
- **通道选型**：接入 **腾讯云移动推送 TPNS**（或个推 / 极光），一份服务端集成同时覆盖 **iOS APNs** 与国内安卓厂商通道（华为 / 小米 / OPPO / VIVO / 荣耀），避免小团队单独对接 5 家厂商 SDK。
- **隐私与撤回联动**：
  - 推送负载中**不携带明文聊天正文**（仅提示“收到一条新消息”或发件人昵称），用户点开 App 后再经加密通道拉取正文；
  - 1 分钟内撤回消息时，下发静默撤回指令清除移动端通知栏残留提醒。

### 2. 多端设备管理与扫码登录

新增 `user_devices` 表记录用户的每台设备（`device_id`, `user_id`, `platform` [`windows`/`macos`/`ios`/`android`], `device_name`, `push_token`, `push_vendor`, `crypto_capabilities`, `pub_key_bundle`, `refresh_token_hash`, `last_seen_at`）：
- 支持同一账号 **桌面端 + 移动端同时在线**（消息、已读、删除、撤回跨端实时同步）；
- 支持**移动端扫码登录桌面端**、查看在线设备与远程踢出某台设备；
- 移动端切网（Wi-Fi ↔ 4G/5G）优化：WebSocket 25–30 秒心跳保活 + 指数退避重连 + 按 `local_max_seq` / `sync_version` 增量补拉。

---

## 四、抗量子加密分层设计（`X25519MLKEM768` + 可选 `Polar-LAC`）

由于已取消 Web 通信端，通信双方全部是可控客户端，**抗量子密码无需迁就浏览器沙箱**：

| 层级 | 算法 | 适用范围 | 实现方式 |
| :--- | :--- | :--- | :--- |
| **传输层（TLS 1.3）** | **`X25519MLKEM768`**（自动回退 `X25519`） | 官网静态站 + 所有客户端连后端 API | Go 1.24+ 编译的 **Caddy 原生默认支持** |
| **应用层（实验可选）** | **`X25519 + Polar-LAC` 混合 KEM** + HKDF + AES-256-GCM / ChaCha20-Poly1305 | 桌面端与移动端在设置中手动开启 | 基于 **openHiTLS + PQCP**（`build_pqcp.sh --enable polarlac`）编译动态库；服务端 Docker 编入 Linux `.so`，客户端通过原生 FFI 调用 |

**安全原则**：
1. **强制混合模式（Hybrid）**：绝不单独裸跑 Polar-LAC，必须与经典 `X25519` 组合派生密钥，确保安全性不弱于两者中更强的一方。
2. **前向保密与算法敏捷**：每次会话使用临时密钥对；消息/信道信封携带 `suite`（如 `x25519-mlkem768` / `x25519-polarlac`）与 `key_id`，协商失败时安全回退。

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
- **内网免流量**：轻量服务器与同地域轻量对象存储走内网（`HEAD` 校验、`CopyObject` 转存、定时清理、`pg_dump` 备份全免流量费）；客户端本地 SQLite + 本地文件缓存减少外网下行下载费用。

### 2. 5 GB 用户云盘配额闭环

1. **预占（`POST /v1/files/presign`）**：PostgreSQL `SELECT ... FOR UPDATE` 锁用户行，校验 `used + reserved + size <= 5 GiB`，增加 `reserved_bytes`，签发带 `Content-Length` 约束的预签名 URL。
2. **转正（`POST /v1/files/{id}/complete`）**：服务端内网 `HEAD Object` 校验真实字节数与 `ETag` 后转为 `active` 并扣减 `used_bytes`。
3. **删除与回收站**：删除进回收站（14 天后定时物理删除），或用户手动彻底删除立即释放额度。

### 3. 双层定时清理（FastAPI 内置 `APScheduler` + 宿主机维护）

- **每 30 分钟**：清理服务器本地 `/app/cache` 超过 TTL（2 小时）或超 2 GB 上限的临时文件（LRU）。
- **每小时**：清理超时 `pending` 上传记录、中止未完成分片（`AbortMultipartUpload`）、释放 `reserved_bytes`。
- **每日 03:00–03:30**：清理 `cache/` 过期临时对象、清理到期/已撤回的 `chat-media/`、物理删除到期回收站文件、核对用户已用配额、清理过期 `backups/postgres/`、巡检 100 GB 总水位并告警。
- **宿主机维护**：Docker 日志限制（`max-size: 20m`, `max-file: 5`）、部署后自动 `docker image prune -f`。

---

## 六、并发与性能开发约束

- **异步非阻塞纪律**：FastAPI `async def` 路由中禁止直接调用同步阻塞 IO；数据库使用 `asyncpg`，HTTP 调用使用 `httpx.AsyncClient`，同步 COS SDK 或重计算任务通过 `asyncio.to_thread(...)` 执行。
- **WebSocket 广播防慢消费拖垮**：每个在线连接使用独立发送队列与超时断开机制，避免单台弱网设备阻塞全员广播。
- **小带宽防护**：所有图片与文件经预签名直传对象存储，不消耗轻量服务器公网带宽。

---

## 七、腾讯云配套栈与合规清单

| 模块 | 选型 |
| :--- | :--- |
| 服务器与镜像 | 腾讯云轻量应用服务器（2C4G 起步）+ 腾讯云 TCR 个人版（GitHub Actions 一键构建部署） |
| 网关与静态站 | 宿主机 **Caddy（Go 1.24+）**：静态托管 `yusuo.online`（兼支持公网 IP `shortlived` 证书）+ 反代后端 API |
| 服务端与数据 | **FastAPI** + **PostgreSQL 17（同机 Docker）** + SQLAlchemy 2.0 + Alembic + `APScheduler` + `cos-python-sdk-v5` |
| 移动端推送 | **腾讯云 TPNS**（聚合 APNs + 国内安卓厂商通道） |
| 认证与安全 | 腾讯云短信 SMS、微信登录、腾讯云内容安全（文本/图片审核）、openHiTLS/PQCP（可选 Polar-LAC） |
| 合规备案 | 1. 域名 **ICP 备案**；2. 公安联网备案；3. **移动端 APP 备案**（国内上架 iOS/安卓商店必需）；4. 生成式 AI 服务登记（如面向公众开放 AI） |
