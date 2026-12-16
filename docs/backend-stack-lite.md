# Yusuo 轻量化服务端方案（腾讯云 · 桌面 + 移动端版）

**已确定形态与环境**：
- **通信客户端**：仅 **桌面端（Windows / macOS）** + **移动端（iOS / Android）**
- **网页端（`yusuo.online`）**：不承载 Web 通信会话，仅作为**发行版下载页、产品介绍与开发日志静态站**
- **云端环境**：腾讯云轻量应用服务器（Lighthouse）+ **PostgreSQL**（同机 Docker）+ **100 GB 轻量对象存储** + 腾讯云 TCR 个人版 + 腾讯云移动推送（TPNS / APNs）
- **核心能力**：聊天 / 单方删除 / 60 秒严格撤回 / 群组 / **群组 5 GB 远程办公沙箱（`/terminal` 指令 + 工作区上传 + 本地终端 PTY / `tmux` / Remote-SSH）** / 好友与拉黑 / 统一增量同步 / 图片与文件断点续传 / 5 GB 用户云盘 / **唯一云端 OpenAI 格式 API 网关 + 默认超级管理员控制台** / 服务器与存储定期清理 / **双传输层抗量子 TLS 1.3（`X25519MLKEM768` + 客户端可选 `X25519 + Polar-LAC`）** / **`ML-DSA-65` 抗量子用户与设备管理** / **用户层本地缓存与端到端 P2P 直连（服务端兜底中转）** / 可选端到端加密（E2EE）

> [!NOTE]
> 关联设计文档：
> - 群组远程沙箱、唯一云端 AI 与超级管理员：[group-sandbox-and-admin.md](./group-sandbox-and-admin.md)
> - 聊天、群组、同步、P2P 直连与媒体传输：[chat-module-design.md](./chat-module-design.md)
> - 可编程桌面端与跨端本地核心：[client-api-architecture.md](./client-api-architecture.md)
> - 抗量子特色功能计划与 TLS 切换规范：[pqc-roadmap.md](./pqc-roadmap.md)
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
    Peer["对端好友设备 (同局域网 / 公网在线)"]

    subgraph Clients["通信客户端 (桌面 Win/macOS + 移动 iOS/Android)"]
        LocalCore["共享 Rust 本地核心: SQLite / Peer 缓存 / ML-DSA-65 / P2P QUIC"]
        ClientStd["默认 TLS 1.3 栈: X25519MLKEM768"]
        ClientPQC["可选 openHiTLS 栈: TLS 1.3 X25519 + Polar-LAC"]
    end

    subgraph LH["腾讯云轻量应用服务器 (2C4G 起步)"]
        Caddy["Caddy :443 (Go 1.24+ TLS 1.3 X25519MLKEM768)"]
        HiTLS["openHiTLS + PQCP 终结网关 :8443 (X25519 + Polar-LAC)"]
        Site["静态官网 /var/www/yusuo-site"]
        App["FastAPI 127.0.0.1:8000 (认证/同步/聊天/沙箱调度/超管/唯一OpenAI网关/清理)"]
        Sandbox["群组隔离沙箱容器 (0.5 vCPU / 512MB / 5GB ext4 镜像 / 空闲休眠)"]
        PG[("PostgreSQL 17 (同机 Docker)")]
        LocalCache["本地临时缓存目录 (定时清理)"]
    end

    LHCOS[("腾讯云 100 GB 轻量对象存储 (同地域)")]
    Push["离线推送 (TPNS 聚合华米OV荣 + APNs → 后台唤醒客户端，不含明文)"]
    LLM["唯一云端 OpenAI 格式大模型 API + 腾讯云内容安全"]

    Web -- "TLS 1.3 X25519MLKEM768" --> Caddy
    LocalCore --> ClientStd
    LocalCore --> ClientPQC
    ClientStd -- "TLS 1.3 X25519MLKEM768" --> Caddy
    ClientPQC -- "TLS 1.3 X25519 + Polar-LAC" --> HiTLS
    Caddy --> Site
    Caddy --> App
    HiTLS -- "透明转发 + X-Yusuo-TLS-Group" --> App
    Caddy -. "共享只读 Let's Encrypt 证书" .-> HiTLS
    App --> Sandbox
    App --> PG
    App --> LocalCache
    App --> Push
    App --> LLM
    PG -. "同地域免费内网: pg_dump 定时备份" .-> LHCOS
    App -. "同地域免费内网: HEAD校验 / CopyObject / 沙箱快照 / 清理" .-> LHCOS
    LocalCore -. "预签名 URL 分片直传 / 本地 LRU 缓存" .-> LHCOS
    LocalCore -. "LAN / 打洞直连 (ML-DSA 互认 + 加密 QUIC)" .-> Peer
```

---

## 三、双网关抗量子 TLS 1.3 与可选端到端设计

### 1. 传输层双网关（默认标准 + 可选 Polar-LAC TLS 1.3）

| 通道 | 服务端组件 | 握手密钥交换 | 适用客户端 |
| :--- | :--- | :--- | :--- |
| **标准通道（`:443`）** | 宿主机 **Caddy（Go 1.24+）** | TLS 1.3 **`X25519MLKEM768`**（自动回退 `X25519`） | 浏览器访问官网 + 桌面/移动端默认模式 |
| **实验 Polar-LAC TLS 通道（`:8443`）** | **openHiTLS + PQCP TLS 1.3 终结代理**（`build_pqcp.sh --enable polarlac`） | TLS 1.3 混合 **`X25519 + Polar-LAC`**（IANA 私有保留区 `0xFE00–0xFEFF` 实验 `NamedGroup`） | 桌面端/移动端开启“Polar-LAC TLS 实验模式”时，经静态链接 openHiTLS 客户端 TLS 栈连接 |

**关键工程约束**：
1. **强制混合握手（Hybrid Key Exchange）**：TLS 1.3 `key_share` 始终采用 `X25519 + Polar-LAC` 混合模式，不单独裸跑实验算法。
2. **复用 Caddy 证书，零重复运维**：`openHiTLS` 网关只读挂载 Caddy 自动签发和续期的同一份 Let's Encrypt 证书，文件变更时热加载。
3. **业务层透明与可观测**：`openHiTLS` 终结 TLS 后转发至 `127.0.0.1:8000` 并注入可信内网头 `X-Yusuo-TLS-Group: x25519-polarlac`（Caddy 侧剥离外部伪造头）。
4. **双入口切换与安全回退**：客户端在**登录界面**和**软件内设置**均支持切换标准（`:443`）与实验（`:8443`）TLS 算法；在软件内切换时自动吊销旧会话并安全退回登录页（保留本地 SQLite 缓存，凭本机 `ML-DSA-65` 密钥一键重登），遇网络拦截可在登录页一键回退标准通道，详见 [pqc-roadmap.md](./pqc-roadmap.md)。

### 2. 端到端加密（E2EE — 独立可选项）

- **默认关闭**：常规聊天与群聊直接运行在抗量子 TLS 1.3 传输层上，完整支持云端合规内容安全审核与多端一致体验。
- **可选开启（私密会话）**：用户可针对特定单聊或受邀私密小群开启 E2EE；群聊采用 **Sender Keys**（成员退群/被踢时强制轮换）+ 媒体一次性 `file_key` 本地加密直传。

---

## 四、`ML-DSA-65` 抗量子用户管理与供应链签名（四大落地场景）

基于 `openHiTLS` 原生支持的 NIST FIPS 204 **`ML-DSA-65`**（公钥 1,952 B，签名 3,309 B；叠加 64 B `Ed25519` 构成混合身份签名），落到用户管理与发版的 4 个低频高安全场景，同时**避免将大体积签名塞入高频请求头**：

| 场景 | 实现机制 | 核心价值 |
| :--- | :--- | :--- |
| **1. 无密码设备登录与会话刷新** | 每台设备在系统安全存储（DPAPI / Keychain / Secure Enclave / Android Keystore）生成 **`Ed25519 + ML-DSA-65`** 设备密钥对，仅注册公钥至 `user_devices.device_pub_key`。登录或刷新时，服务端下发 32 B 随机 `nonce`，客户端对 `(nonce \|\| timestamp \|\| device_id)` 签名验签通过后签发会话 | 私钥永不离机、抗重放、抗量子伪造设备身份 |
| **2. 扫码登录与跨设备信任背书** | 移动端扫桌面端二维码授权登录时，手机用自身身份私钥为新桌面端公钥签发 **ML-DSA 设备背书证书**（`device_endorsements`）。对端验证后确认新设备确属本人授权 | 防止服务端被入侵后向账号注入“幽灵设备”，也为 P2P 直连提供可离线验证的信任链 |
| **3. 高危用户/群管操作二次签名** | 群主转让、解散群组、吊销其他设备、修改账号安全绑定、签发桌面端第三方高危 API Scope 或云端 PAT 时，要求客户端附带对操作摘要的 **`Ed25519 + ML-DSA-65`** 签名并落库审计表 `security_audit_logs` | 高危操作防篡改、不可抵赖、事后可完整验签追溯 |
| **4. 客户端发布包防篡改签名** | GitHub Releases 发布 Windows / macOS / Android 安装包时，使用项目离线 **`ML-DSA-65/87`** 根密钥对 `SHA256SUMS` 签名；官网发布页展示签名文件，客户端自动更新器强制验签通过后才允许安装 | 防发布供应链篡改与劫持 |

### 会话令牌与账号恢复约束
- **高频请求不带 ML-DSA**：日常 API 使用服务端签发的 **15 分钟短效 256-bit 不透明随机令牌（或 `HMAC-SHA256` 令牌）**——仅几十字节、绝不触发代理 `431 Header Too Large`，且 256 位对称认证在量子 Grover 算法下仍保有 128-bit 抗量子安全性；过期时由设备在后台用一次 **ML-DSA-65 挑战签名** 静默换新。
- **账号可恢复（防丢手机丢号）**：用户主账号仍绑定手机号/邮箱用于找回账号与一键吊销丢失设备的公钥（触发吊销事件并广播各端更新本地信任缓存）。

---

## 五、用户层本地缓存与端到端 P2P 直连（无服务器直通 + 自动兜底）

当两名用户通过服务器建立好友关系并产生通信后，客户端本地 SQLite 缓存的**对端 `ML-DSA-65` 公钥、可达端点与对话历史**可支撑两者在不经服务端转发的情况下直接通信：

| 模式 | 触发条件 | 通信路径 | 适用场景 |
| :--- | :--- | :--- | :--- |
| **层级 1：局域网零服务器直连** | 双方处于同一 Wi-Fi / 局域网（mDNS 自动发现或缓存局域网 IP） | 客户端 ↔ 客户端直连加密 **QUIC**，**完全不依赖公网服务器在线** | 办公室/家庭内高速传大文件、断外网应急聊天、0 对象存储流量费 |
| **层级 2：跨公网 P2P 打洞直连** | 双方同时在线且互为好友、均开启 P2P 允许 | 服务端仅做一次性轻量信令交换（STUN 公网 `ip:port`），UDP NAT 打洞成功后走加密 **QUIC** 直传，**数据不经过服务端和对象存储** | 跨网大文件/原图直传、低延迟点对点对话 |
| **层级 3：服务端透明兜底中转** | 对方离线、对称型 NAT 打洞失败，或任一方开启“隐藏 IP”隐私模式 | 自动无缝回退至 FastAPI + 腾讯云对象存储 + TPNS 离线推送 | 100% 可达性兜底、跨设备云同步 |

> [!WARNING]
> **隐私与边界约束**：跨公网 P2P 打洞会向对端暴露公网出口 IP，因此**客户端必须提供“隐藏 IP（仅走服务器中转）”开关**，默认仅允许互为好友的设备尝试直连。详细的直连加密握手、HLC 混合逻辑时钟合并与公钥吊销 TTL 见 [chat-module-design.md](./chat-module-design.md)。

---

## 六、移动端配套能力

1. **离线推送（TPNS / APNs）**：接入 **腾讯云移动推送 TPNS**（聚合 iOS APNs + 华为/小米/OPPO/VIVO/荣耀厂商通道）。推送负载**不携带聊天明文正文**，仅下发唤醒提醒；消息撤回时发静默撤回推送撤销通知栏。
2. **WebSocket 安全建连与重连**：建连前通过 HTTPS `POST /v1/ws/ticket` 换取 **30 秒一次性短期票据**，禁止在 `wss://` URL 中携带长效令牌；25–30 秒心跳保活 + 指数退避重连，恢复后调用用户级 `GET /v1/sync/delta?cursor=...` 一次性增量补齐所有会话变动。

---

## 七、腾讯云 100 GB 轻量对象存储、5 GB 配额与定期清理

### 1. 存储桶前缀隔离与 100 GB 预算

```text
<bucket-name>/
├── users/{user_id}/blobs/{sha256}    # 个人 5 GB 永久云盘（私有读，同用户去重秒传）
├── users/{user_id}/stickers/{sha256} # 个人常用贴纸/表情包（<=2MB/张，计入个人 5 GB 配额）
├── sandboxes/{group_id}/             # 群组 5 GB 沙箱工作区文件与休眠快照（与个人云盘共享约 ~70 GB 薄配置池）
├── chat-media/{yyyy-mm-dd}/{uuid}/   # 聊天图片/文件/Opus 语音缓存（定期清理，可内网一键转存云盘或群工作区） ~15 GB
├── releases/{version}/               # 客户端安装包 + ML-DSA 签名文件 ~5 GB
├── cache/{yyyy-mm-dd}/{uuid}         # 服务端临时缓存（24h 清理） ≤ 3 GB
└── backups/postgres/                 # PostgreSQL 每日压缩备份（保留 7–14 天） ≤ 7 GB
```

- **水位保护与群组沙箱准入评估**：70% 提醒、75%–85% 群组新开沙箱弹出黄色存储预警、≥ 85% 触发紧急缓存清理并拒绝新开群组沙箱、95% 暂停非关键大文件上传，保护数据库备份不断链（完整三维存储/内存评估逻辑见 [group-sandbox-and-admin.md](./group-sandbox-and-admin.md)）。
- **内网免流量**：轻量服务器与同地域轻量对象存储走内网（`HEAD` 校验、`CopyObject` 零流量转发与转存、定时清理、`pg_dump` 备份全免流量费）。

### 2. 5 GB 用户云盘配额闭环

1. **预占（`POST /v1/files/presign`）**：PostgreSQL `SELECT ... FOR UPDATE` 锁用户行，校验 `used + reserved + size <= 5 GiB`，增加 `reserved_bytes`，签发带 `Content-Length` 约束的预签名 URL（大文件支持 4–8 MB 分片断点续传）。
2. **转正（`POST /v1/files/{id}/complete`）**：服务端内网 `HEAD Object` 校验真实字节数与 `ETag` 后转为 `active` 并扣减 `used_bytes`。
3. **删除与回收站**：删除进回收站（14 天后定时物理删除），或用户手动彻底删除立即释放额度。

### 3. 双层定时清理（FastAPI 内置 `APScheduler` + 宿主机维护）

- **每 15 分钟（高频巡检）**：扫描活跃群组沙箱，将超过 **15 分钟**无 `/terminal` 指令和终端连接的容器同步快照至对象存储并休眠销毁，回收 2C4G 内存与本地 5 GB 稀疏 ext4 镜像。
- **每 30 分钟**：清理服务器本地 `/app/cache` 超过 TTL（2 小时）或超 2 GB 上限的临时文件（LRU）。
- **每小时**：清理超时 `pending` 上传记录、中止未完成分片（`AbortMultipartUpload`）、释放 `reserved_bytes`。
- **每日 03:00–03:30**：清理 `cache/` 过期对象、清理到期/已撤回的 `chat-media/`、清理超过 30 天的 `sync_events` 旧事件、物理删除到期回收站文件、核对用户已用配额、清理过期 `backups/postgres/`、巡检 100 GB 总水位并告警。
- **宿主机维护**：Docker 日志限制（`max-size: 20m`, `max-file: 5`）、部署后自动 `docker image prune -f`。

---

## 八、并发与性能开发约束

- **异步非阻塞纪律**：FastAPI `async def` 路由中禁止直接调用同步阻塞 IO；数据库使用 `asyncpg`，HTTP 调用使用 `httpx.AsyncClient`，同步 COS SDK 或重计算签名校验通过 `asyncio.to_thread(...)` 执行。
- **WebSocket 广播防慢消费拖垮**：每个在线连接使用独立有界发送队列与 3–5 秒超时断开机制，避免单台弱网设备阻塞全员广播。
- **时间有序主键**：高频写入表（`messages`、`security_audit_logs` 等）采用 **UUIDv7**，减少 PostgreSQL B-Tree 索引页分裂。

---

## 九、腾讯云配套栈与合规清单

| 模块 | 选型 |
| :--- | :--- |
| 服务器与镜像 | 腾讯云轻量应用服务器（2C4G 起步）+ 腾讯云 TCR 个人版（GitHub Actions 一键构建部署） |
| 双 TLS 网关 | 宿主机 **Caddy（Go 1.24+，`:443` `X25519MLKEM768`）** + **openHiTLS/PQCP 终结网关（`:8443` `X25519 + Polar-LAC`）** |
| 服务端与数据 | **FastAPI** + **PostgreSQL 17（同机 Docker）** + SQLAlchemy 2.0 + Alembic + `APScheduler` + `cos-python-sdk-v5` + Docker 隔离群组沙箱运行时（预留 gVisor） |
| AI 与超管治理 | 全系统**唯一云端 OpenAI 格式 API Key**（`AES-256-GCM` 加密入库）+ 默认超级管理员账号（首次随机密码/环境注入 + 强制改密与 `ML-DSA-65` 管理设备绑定） |
| 身份与签名 | **openHiTLS `ML-DSA-65` + `Ed25519`**（设备认证 / 跨端背书 / 高危审计 / 发布包签名）+ 短效 256-bit 抗量子对称令牌 |
| 移动端推送 | **腾讯云 TPNS**（聚合 APNs + 国内安卓厂商通道） |
| 合规备案 | 1. 域名 **ICP 备案**；2. 公安联网备案；3. **移动端 APP 备案**（国内上架 iOS/安卓商店必需）；4. 生成式 AI 服务登记（如面向公众开放 AI） |
