# 语梭 Yusuo 工程设计文档总索引

> **平台范围决定（2026-12-18）**：已**取消 iOS 与 macOS 支持计划**。后续开发、CI 与验收仅面向 **Windows 桌面端 + Android 移动端**；文档中保留的 iOS/macOS 段落仅作历史架构、兼容代码与既往 CI 记录，不再作为交付承诺。

本目录按**业务域与系统层次**拆分整理了 **语梭 Yusuo** 的完整开发规范。每份文档均包含：**模块定位与边界、技术栈选型、功能需求清单、核心实现细节（DDL / 状态机 / 接口与事件契约）、安全红线以及测试验收标准**，可直接作为编码与联调的单一权威依据。

---

## 一、线性开发与强约束规范（编码前必读）

> [!IMPORTANT]
> 开始写任何业务代码前，请**自上而下按顺序阅读**以下 3 份线性执行文档，它们锁定了全仓库的技术栈、接口协议、命名规范、强制注释标准、Stage 0–10 施工顺序以及线上运维 Runbook：

| 文档 | 核心内容 |
| :--- | :--- |
| [00-01 强约束工程规范手册](./00-linear-dev-guide/01-engineering-standards.md) | 锁定技术栈与禁用红线、全局命名规范（代码/DB/API/错误码/环境变量/Docker/Git）、统一接口与实时帧契约、强制注释标准（文件头 / Docstring / `SAFETY` / `WHY` / `SECURITY` / `INVARIANT` / `OPS`）与结构化脱敏日志 |
| [00-02 线性开发执行手册（Stage 0 → Stage 10）](./00-linear-dev-guide/02-linear-development-playbook.md) | 按严格依赖顺序串行推进的 11 个施工阶段，明确每阶段技术栈、目录、表与接口、强制注释埋点及 100% 出口验收标准（Exit Gate） |
| [00-03 部署、监控与故障应急运维手册](./00-linear-dev-guide/03-operations-and-maintenance-runbook.md) | 全量 `.env` 环境变量清单、`/healthz` & `/readyz` 探针、2C4G 与 100 GB 桶告警阈值、发版与回滚 SOP 及 7 大高频线上故障排障指南 |

---

## 二、分域深度参考规范（7 大域 · 13 份细化规范）

### 01 · 总体架构与演进
| 文档 | 核心内容 |
| :--- | :--- |
| [01-01 全局系统架构与技术栈总览](./01-architecture/01-system-overview.md) | 2C4G 轻量化总体拓扑、域名与端口矩阵、全栈技术选型表、Monorepo 目录规划与异步并发全局红线 |
| [01-02 增长期高可用与扩容演进方案](./01-architecture/02-growth-evolution.md) | 扩容触发量化阈值、独立沙箱 Worker（gVisor）、标准 COS/CI、Redis Pub/Sub、托管 PostgreSQL（`pgvector`）与 Taskiq 迁移路径 |

### 02 · 抗量子传输、身份认证与密码安全
| 文档 | 核心内容 |
| :--- | :--- |
| [02-01 传输层双抗量子 TLS 1.3 网关与算法切换规范](./02-security-and-pqc/01-pqc-tls-and-switching.md) | Caddy `:443`（`X25519MLKEM768`）与 `openHiTLS + PQCP` `:8443`（`X25519 + Polar-LAC`）证书共享、可信头校验、登录页与软件内双入口切换（自动退回登录页并保留 SQLite 缓存）状态机 |
| [02-02 身份认证、ML-DSA-65 设备管理与审计体系](./02-security-and-pqc/02-identity-auth-and-mldsa.md) | `Ed25519 + ML-DSA-65` 四大场景（无密码挑战登录、移动端扫码跨设备背书、高危操作二次签名审计、发版包签名）、15 分钟 256-bit 抗量子对称令牌、丢失设备吊销与完整 PostgreSQL DDL |
| [02-03 抗量子特色功能计划（#1/#3/#4/#6）与可选 E2EE](./02-security-and-pqc/03-pqc-features-and-e2ee.md) | 可选端到端加密（Sender Keys 与互斥规则）、云盘量子保险箱与免口令分享（#1）、密码安全面板/安全纹/握手测速（#3）、抗量子联署存证 `.yusuo-proof` 离线验真（#4）、桌面端 `ML-DSA-65` 能力令牌与插件签名（#6） |

### 03 · 即时通信、增量同步与无服务器 P2P
| 文档 | 核心内容 |
| :--- | :--- |
| [03-01 聊天核心、统一增量同步与 14 项现代聊天体验](./03-messaging-and-sync/01-chat-core-and-sync.md) | 统一会话模型（`direct`/`group`/`self`）、ER 图与唯一索引、`O(1)` `sync_events` 增量同步、30s WS 票据、60s 撤回与单方删除、完整 14 项聊天体验（`@提及`/置顶免打扰/表情回应/SQLite FTS5/草稿与在线状态/个人备忘/Markdown 代码高亮/群置顶/合并转发与收藏/邀请审批禁言/SSRF 链接预览/Opus 语音/≤50 人小群已读明细/个人贴纸） |
| [03-02 用户层 Peer 缓存与三级无服务器 P2P 直连设计](./03-messaging-and-sync/02-p2p-peer-cache.md) | 本地 SQLite `peer_cache`、三级自适应路由（同局域网 mDNS 零服务器 QUIC → 跨公网 STUN 打洞 → 服务端自动兜底）、抗量子互认握手、HLC 合并、IP 隐私开关与 24h 吊销刷新 |

### 04 · 对象存储、5 GB 个人云盘与定时清理
| 文档 | 核心内容 |
| :--- | :--- |
| [04-01 对象存储分区、5 GB 个人云盘、媒体传输与双层定时清理](./04-storage-and-media/01-storage-drive-and-cleanup.md) | 腾讯云 100 GB 轻量对象存储分区与 70%/75%/85%/95% 四级水位防线、5 GB 云盘行锁预占 + 内网 `HEAD` 验真闭环、ThumbHash + 分片断点续传 + 零流量转发转存、`APScheduler` 六层定时清理调度 |

### 05 · 群组 5 GB 远程沙箱、唯一云端 AI 与超级管理员
| 文档 | 核心内容 |
| :--- | :--- |
| [05-01 群组 5 GB 远程办公沙箱与本地终端协同设计](./05-sandbox-ai-and-admin/01-group-remote-sandbox.md) | 任意群主自助开启 + 三维容量实时评估（`preflight`）、5 GB 稀疏 ext4 硬封顶与 15min 空闲休眠、`/terminal` 流式终端卡片、工作区文件上传与路径清洗、本地终端 WebSocket PTY + `tmux` 结对/围观 + OpenSSH `ProxyCommand` 接入 VS Code/Cursor Remote-SSH、公网出网与内网隔离 6 条红线 |
| [05-02 唯一云端 OpenAI 兼容网关与默认超级管理员设计](./05-sandbox-ai-and-admin/02-ai-gateway-and-super-admin.md) | 全系统唯一 OpenAI 格式配置（`AES-256-GCM` 密文落库、热生效、连通性测试、SSE 与内容安全）、零硬编码密码的默认 `super_admin` 初始化流程及全站用户/群组/沙箱/审计控制台 |

### 06 · 跨端客户端、桌面可编程能力与站点运维
| 文档 | 核心内容 |
| :--- | :--- |
| [06-01 共享 Rust 本地核心、客户端选型与可编程桌面端 API](./06-client-and-platform/01-rust-core-and-desktop-api.md) | `crates/yusuo-core` Crate 选型与 SQLite FTS5 Schema、Tauri v2 vs Flutter 选型对比、桌面 `127.0.0.1` HTTP API / SSE / `server.json` 发现 / `yusuo` CLI / 内置 MCP Server / 无界面模式与五层本地安全防线 |
| [06-02 移动端适配、离线推送与静态官网 / CI/CD 运维规范](./06-client-and-platform/02-mobile-push-and-site-ops.md) | Android 静态链接（iOS 计划已取消）、腾讯云 TPNS 无明文推送、`yusuo://` 深度链接与 Android 分享入口、静态官网 `yusuo.online` 量子粒子与 Tag 自动同步、GitHub Actions + 腾讯云 TCR 个人版部署及国内备案清单 |

### 07 · 分阶段路线图与测试验收
| 文档 | 核心内容 |
| :--- | :--- |
| [07-01 分阶段开发路线图、依赖拓扑与测试验收矩阵](./07-roadmap-and-testing/01-delivery-roadmap-and-qa.md) | P0–P4 模块依赖图与交付清单、单元/并发/沙箱红队/SSRF/抗量子抓包/弱网 P2P 全链路测试矩阵及上线前 Go-Live 核对清单 |
| [Stage 8 远程真实环境验收记录（2026-12-18）](./07-roadmap-and-testing/02-stage8-real-environment-acceptance-2026-12-18.md) | 远程 Linux + 真实 PostgreSQL 17 + 真实 Docker 沙箱 32 项验收、发现并修复的 6 个真实环境缺陷，以及真实腾讯云 COS 桶的 14 项匿名 SDK 补验证据与私有桶边界 |
| [Stage 9 进展记录：真实混合验签、保险箱全链路、签名公钥目录与平台安全区密钥（2026-12-18）](./07-roadmap-and-testing/03-stage9-progress-2026-12-18.md) | 服务端真实 FIPS 204 ML-DSA-65 验签、Rust Core 真实 Ed25519 + ML-DSA-65 原语、`yusuo proof verify` 离线联署验真与跨语言互操作；量子保险箱服务端零拷贝授权 broker + 客户端 X25519+ML-KEM-768/4 MiB AES-256-GCM + `yusuo vault` 离线 CLI；追加 **YusuoCore 云端加密上传/下载/分享、11 条本地 API 路由与 Vault Scope、11 个 Tauri 命令与云盘 UI、签名公钥目录/`peer_cache` 物理核验**，真实 FastAPI+SQLite+本地磁盘端到端通过；设备身份改为真实混合密钥、设备身份/能力签发/Vault 主私钥由 Windows DPAPI（非 Windows 0600 回退）保护，能力 `kid` 跨重启稳定；E2EE 仍未交付但已失败关闭；记录 openHiTLS/PQCP 上游缺少 PolarLAC TLS 组及剩余多设备/P2P 边界 |
| [Yusuo V1.0.0 发布说明（未签名预览）](./07-roadmap-and-testing/04-v1.0-release-notes.md) | V1.0.0 范围与版本清单、Stage 9 产品化及 V1.0 增量（在线 `yusuo vault` CLI、经认证 QUIC P2P 文件直传、Android Keystore）、Windows + Android 平台范围、已实测证据/CI 链接、未签名 Windows 安装包 / Android debug 预览包与 `SHA256SUMS` 说明、正式签名与真机验收缺口 |

---

## 三、推荐阅读顺序

- **首次接手 / 准备编码（必读起点）**：`00-01`（工程规范）→ `00-02`（Stage 0–10 线性路线）→ `00-03`（运维 Runbook）
- **开发服务端（Stage 1–5）**：`01-01` → `02-02` → `03-01` → `04-01` → `05-02`
- **开发客户端与桌面可编程层（Stage 6–7）**：`06-01` → `03-01` → `06-02`
- **开发群组远程办公沙箱（Stage 8）**：`05-01` → `04-01` → `06-01`
- **攻克抗量子 TLS / 特色套件与 P2P（Stage 9）**：`02-01` → `02-03` → `03-02`
