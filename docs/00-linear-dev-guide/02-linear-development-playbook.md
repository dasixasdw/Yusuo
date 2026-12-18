# 00-02 线性开发执行手册（Stage 0 → Stage 10）

> [!IMPORTANT]
> 本文档将 13 份分域规范串联为**严格按依赖顺序从 0 到上线的线性施工清单**。每进入一个 Stage 之前，必须确认上一阶段的 **出口验收标准（Exit Gate）** 已 100% 通过；所有代码编写全程遵守 [01-engineering-standards.md](./01-engineering-standards.md) 的技术栈、接口、命名与注释红线。

---

## 一、全局线性施工路线图

```mermaid
flowchart LR
    S0["Stage 0: 工程底座与质量门禁"] --> S1["Stage 1: FastAPI 骨架 + PG17 + 超管"]
    S1 --> S2["Stage 2: 设备认证 + ML-DSA 审计"]
    S2 --> S3["Stage 3: 唯一 OpenAI 网关 + 超管 API"]
    S3 --> S4["Stage 4: 100GB COS + 5GB 云盘 + 清理"]
    S4 --> S5["Stage 5: 聊天核心 + 同步 + 60s 撤回"]
    S5 --> S6["Stage 6: Rust Core + 桌面 API/CLI + MVP"]
    S6 --> S7["Stage 7: 移动端 + 14项体验 + MCP"]
    S7 --> S8["Stage 8: 群组 5GB 沙箱 + PTY/tmux"]
    S8 --> S9["Stage 9: Polar-LAC :8443 + PQC套件 + P2P"]
    S9 --> S10["Stage 10: 上线发布 + 合规 + 运维演练"]
```

---

## 二、逐阶段线性施工详情

### Stage 0 · 工程底座、工具链与质量门禁（预估：0.5 天）
- **前置依赖**：官网静态站 `apps/site/` 与架构文档已完成（✅ 已达成）。
- **锁定技术栈**：`uv`、`Python 3.12+`、`Rust 1.83+`、`Ruff`、`basedpyright`、`pre-commit`、`Docker Compose`、`SonarQube`。
- **关键产出**：
  1. 在仓库根目录配置统一 `pre-commit` 与 GitHub Actions CI（Python：`ruff check`、`ruff format --check`、`basedpyright`、`pytest`；Rust：`cargo fmt --check`、`cargo clippy -- -D warnings`；禁止提交 `.env` 与明文密钥）。
  2. 初始化 `apps/server/pyproject.toml`、`uv.lock`、`Dockerfile`、`docker-compose.yml`（FastAPI + PostgreSQL 17，日志限制 `20m × 5`）。
  3. 建立统一错误码目录 `src/yusuo_server/core/errors.py` 与 JSON 结构化日志 `src/yusuo_server/core/logging.py`。
- **注释与运维检查**：`logging.py` 必须内置字段脱敏过滤器（屏蔽 `authorization`、`token`、`api_key`、`password`），顶部写明脱敏 `# SECURITY:` 注释。
- **出口验收（Exit Gate）**：`docker compose up -d` 本地一键拉起空壳 FastAPI + PG17；`GET /healthz` 与 `GET /readyz` 返回 `200`；CI 全绿。

---

### Stage 1 · 服务端核心骨架、Alembic 迁移与默认超级管理员（预估：1–2 天）
- **前置依赖**：Stage 0 通过。
- **锁定技术栈**：`FastAPI`、`SQLAlchemy 2.0 (asyncpg)`、`Alembic`、`Pydantic Settings`、`argon2-cffi`、`cryptography`（AES-256-GCM）、UUIDv7 工具函数。
- **关键目录与文件**：
  - `apps/server/src/yusuo_server/core/{config.py, db.py, crypto.py, ids.py, middleware.py}`
  - `apps/server/src/yusuo_server/modules/users/{models.py, repo.py, service.py}`
  - `apps/server/src/yusuo_server/modules/admin/bootstrap.py`
- **需落地数据表与接口**：
  - 表：`users`、`system_settings`（见 [02-identity-auth-and-mldsa.md](../02-security-and-pqc/02-identity-auth-and-mldsa.md) 与 [02-ai-gateway-and-super-admin.md](../05-sandbox-ai-and-admin/02-ai-gateway-and-super-admin.md)）。
  - 逻辑：`main.py` lifespan 首次空库自动创建默认 `super_admin`（读取 `YUSUO_BOOTSTRAP_ADMIN_PASSWORD` 或生成 24 位强随机密码单次写入启动日志，置 `must_change_password = true`）。
  - 中间件：全局注入 `X-Yusuo-Request-Id`、解析可信 `X-Yusuo-TLS-Group`、捕获异常转为标准错误信封。
- **注释与运维检查**：`bootstrap.py` 与 `crypto.py` 必须标注 `# SECURITY:`（绝不硬编码默认密码、AES-256-GCM 强制绑定 AAD 与随机 12B nonce）与 `# OPS:`（说明 `YUSUO_MASTER_KEY` 备份重要性）。
- **出口验收（Exit Gate）**：空库启动自动生成超管；使用 `testcontainers` 验证迁移可重复 `upgrade head` / `downgrade`；未改密超管访问管理接口返回 `403 PASSWORD_CHANGE_REQUIRED`。

---

### Stage 2 · 设备身份认证、15 分钟对称令牌与 `ML-DSA-65` 审计（预估：2–3 天）
- **前置依赖**：Stage 1 通过。
- **锁定技术栈**：`openHiTLS` 验签绑定（Stage 2 先实现 `Ed25519` + 预留统一 `HybridVerifier` 接口无缝接入 `ML-DSA-65`）、256-bit `secrets.token_urlsafe(32)`。
- **关键目录**：`apps/server/src/yusuo_server/modules/auth/{models.py, schemas.py, repo.py, service.py, verifier.py, router.py}`。
- **需落地数据表与接口**：
  - 表：`user_devices`、`device_sessions`、`auth_challenges`、`security_audit_logs`。
  - 接口：`/v1/auth/register`、`/v1/auth/password/login`、`/v1/auth/password/change`、`/v1/auth/challenge`、`/v1/auth/device/login`、`/v1/auth/logout`、`/v1/auth/qr/create`、`/v1/auth/device/endorse`、`GET/DELETE /v1/auth/devices`。
- **注释与运维检查**：`verifier.py` 所有 `nonce` 消费必须原子 `UPDATE ... WHERE consumed_at IS NULL RETURNING`（标注 `# INVARIANT:` 防并发重放）；高危二次签名装饰器 `require_action_proof` 必须有完整 Docstring 与 `# SECURITY:` 说明。
- **出口验收（Exit Gate）**：重放同一 `nonce` 返回 `401 AUTH_CHALLENGE_CONSUMED`；吊销设备后旧令牌 100% 立即失效；所有高危写操作自动落入 `security_audit_logs`。

---

### Stage 3 · 唯一云端 OpenAI 兼容网关与超级管理员后台 API（预估：2 天）
- **前置依赖**：Stage 2 通过。
- **锁定技术栈**：`httpx.AsyncClient`（共享连接池）、SSE `StreamingResponse`、腾讯云内容安全 SDK（`asyncio.to_thread`）。
- **关键目录**：`modules/ai/`、`modules/admin/`。
- **需落地数据表与接口**：
  - 表：`ai_usage_daily`（复用 `system_settings` 的 `ai.openai_config`）。
  - 接口：`POST /v1/ai/chat`（SSE）、`GET /v1/ai/quota`；`/v1/admin/system/health`、`GET/PUT /v1/admin/ai-config`、`POST /v1/admin/ai-config/test`、`/v1/admin/users/*`、`/v1/admin/audit-logs`。
- **注释与运维检查**：`ai/service.py` 必须标注 `# SECURITY:`（任何异常不得把解密后的 `api_key` 带入日志或响应）与 `# OPS:`（说明热更新内存快照与上游超时策略）。
- **出口验收（Exit Gate）**：超管热切换提供商/Key 后下一次 `/v1/ai/chat` 无需重启立刻生效；数据库直查无明文 `sk-`；普通用户调 `/v1/admin/*` 全部返回 `403`。

---

### Stage 4 · 100 GB 对象存储接入、5 GB 个人云盘与 `APScheduler` 双层清理（预估：3 天）
- **前置依赖**：Stage 3 通过。
- **锁定技术栈**：`cos-python-sdk-v5`（封装为 `StorageGateway` 异步接口，默认 `YUSUO_STORAGE_ACCESS_MODE=server_proxy` 私有桶仅服务端内网流式访问，预留 `presigned_direct` 可选切换）、`APScheduler`。
- **关键目录**：`modules/storage/{models.py, schemas.py, cos_client.py, drive_service.py, attachment_service.py, cleanup_jobs.py, router.py}`。
- **需落地数据表与接口**：
  - 表：`drive_files`、`chat_attachments`。
  - 接口：`/v1/files/uploads/init`、`/v1/files/{id}/parts/{part_number}`（流式代理分片写私有桶）、`/v1/files/{id}/complete`、`GET /v1/files`、`GET /v1/files/{id}/content`（服务端内网流式代理下载，支持 `Range`）、`DELETE /v1/files/{id}`（回收站/彻底删除）、`POST /v1/files/{id}/restore`；`/v1/chat/attachments/*`（含流式上传/下载、零流量 `ref_count` 转发与同地域内网 `CopyObject` 转存云盘）。
  - 定时任务：`host_cache_lru_clean`（30m）、`orphan_upload_abort`（1h）、`postgres_backup`（每日 03:00）、`chat_media_and_events_purge`（每日 03:05）、`trash_and_quota_reconcile`（每日 03:15）。
- **注释与运维检查**：`drive_service.py` 必须标注 `# INVARIANT:`（`SELECT ... FOR UPDATE` 锁顺序与流式真实字节/SHA-256 校验回填）与 `# OPS:`（70%/75%/85%/95% 四级水位处置说明）；`cos_client.py` 标注 `# SECURITY:`（私有桶仅服务端凭据经广州内网访问，绝不向客户端泄露桶域名/密钥）。
- **出口验收（Exit Gate）**：5 并发超配压测严守 5 GB 上限；谎报上传大小在流式接收超过预占字节瞬间被截断并回滚；私有桶零暴露与防越权下载验证通过；分片断点续传与 1h 碎片中止测试全过。

---

### Stage 5 · 聊天核心、好友/黑名单、`O(1)` 统一增量同步与 60 秒撤回（预估：4–5 天）
- **前置依赖**：Stage 4 通过。
- **锁定技术栈**：`FastAPI WebSocket`、`asyncio.Queue` 有界发送队列、PostgreSQL 事务序号锁。
- **关键目录**：`modules/chat/`、`modules/sync/`、`modules/realtime/`。
- **需落地数据表与接口**：
  - 表：`friendships`、`user_blocks`、`conversations`（含 `self` 个人备忘）、`conversation_members`、`messages`、`message_deletions`、`sync_events`、`message_reactions`、`pinned_messages`、`group_invites`、`group_join_requests`、`user_favorites`。
  - 接口与实时协议：详见 [01-chat-core-and-sync.md](../03-messaging-and-sync/01-chat-core-and-sync.md) 第五节（好友/拉黑、`GET /v1/sync/delta`、`POST /v1/ws/ticket`、`WSS /v1/ws`、单聊/群组/自聊、防抖已读、单方删除、60s 严格撤回 + 引用联动、表情回应、置顶、邀请审批与禁言、SSRF 安全链接预览）。
- **注释与运维检查**：
  - 链接预览抓手必须标注 `# SECURITY:`（DNS 解析后逐条校验私有 IP 与 `169.254.169.254`）；
  - WebSocket 连接管理器必须标注 `# OPS:`（有界队列 128 帧 + 5 秒慢消费断连阈值）；
  - 撤回逻辑必须标注 `# INVARIANT:`（严格使用数据库 `NOW()` 判断 ≤ 60s，清空原文/附件并级联取消置顶）。
- **出口验收（Exit Gate）**：20 并发发群消息 `seq` 严格连续；`client_msg_id` 重试幂等；第 59s 撤回成功并抹除引用、第 61s 返回 `403 RECALL_WINDOW_EXPIRED`；SSRF 测试 100% 拦截；导出首版稳定 `openapi.json`。

---

### Stage 6 · 共享 Rust Core、桌面本地 API / CLI 与 Tauri v2 桌面+移动一体化骨架（预估：7–10 天）
- **前置依赖**：Stage 5 通过，UI 框架**已正式锁定为 Tauri v2（交付目标：Windows 桌面端 + Android 移动端；iOS/macOS 支持计划已于 2026-12-18 取消，Linux 仅保留本地/CI 构建兼容）**。
- **锁定技术栈**：`crates/yusuo-core`（`tokio`、`rusqlite` WAL+FTS5、`reqwest`/`rustls`、`axum`）、`apps/cli`、`apps/client`（Tauri v2 + TypeScript + Vite，移动端静态链接零监听端口）。
- **核心落地内容**：
  1. `crates/yusuo-core`：SQLite 镜像表 + `local_messages_fts`（`trigram` 中文全文检索）+ 本地草稿 + 5 GB 桌面媒体 LRU 缓存 + 客户端 `sending/sent/failed` 状态机 + `local_sync_cursor` 增量追平。
  2. 桌面 `127.0.0.1:<随机端口>` HTTP API & SSE + `server.json`（仅当前用户可读）+ CSRF/Host/Origin 防护 + 首次弹窗 Scope 授权 + `yusuo serve --headless`。
  3. 桌面端完整 UI：登录/会话列表/聊天（含 14 项基础体验 #1–#7：@提及、置顶免打扰、表情回应、FTS5 搜索、草稿与内存级输入/在线状态、个人备忘助手、Markdown 代码高亮）、5 GB 云盘视图、AI 对话与**超级管理员控制台**。
  4. `apps/cli`：`yusuo status/chat/search/files/serve`。
- **注释与运维检查**：Rust 本地 API 中间件必须标注 `// SECURITY:`（仅绑 `127.0.0.1`、拒绝非白名单 `Origin`、校验 `Host`）；`rusqlite` 事务批量入库写明 `// WHY:`（WAL 模式与 FTS5 触发器同步说明）。
- **出口验收（Exit Gate）**：断网状态 FTS5 检索 10 万条本地消息 < 50ms；PowerShell 7 读取 `server.json` 调 `/v1/system/status` 成功；伪造浏览器 `Origin` 请求本地 API 返回 `403`。

---

### Stage 7 · 移动端上线、离线推送、富媒体补全与内置 MCP Server（预估：6–8 天）
- **前置依赖**：Stage 6 通过。
- **锁定技术栈**：Android `.so` 静态链接 `yusuo-core`、腾讯云 TPNS（Android 厂商通道）、`Opus` 短语音编解码、MCP Streamable HTTP / stdio；iOS `XCFramework`/APNs 计划已取消。
- **核心落地内容**：
  1. Android 移动端接入 `crates/yusuo-core`（无子进程、不启本地端口），实现 1 GB 移动 LRU 缓存、`yusuo://` 深度链接、Android `ACTION_SEND` 系统分享、TPNS 无明文唤醒与静默撤回推送。
  2. 补齐聊天体验 #8–#13：群置顶、合并转发与跨端收藏、邀请码/审批/禁言、链接预览卡片、Opus 短语音 + 波形、≤ 50 人小群零写放大已读明细。
  3. 桌面 Rust Core 内置 **MCP Server**（暴露 `yusuo_list_conversations`、`yusuo_search_messages`、`yusuo_send_message` 等工具，支持 Antigravity / Cursor 弹窗授权接入）。
- **出口验收（Exit Gate）**：Windows 桌面端与 Android 移动端收发文字、图片、文件、Opus 语音、撤回与已读明细完全一致；App 切后台被杀后 TPNS 唤醒不含明文；Antigravity 成功经 MCP 授权检索本地消息（iOS/macOS 不再列入验收）。

---

### Stage 8 · 群组 5 GB 远程办公沙箱与本地终端协同（预估：6–8 天）
- **前置依赖**：Stage 7 通过。
- **锁定技术栈**：Docker Engine（非特权隔离）、`ext4` 稀疏环回镜像、`tmux`、非特权容器内置 `sshd`、`DOCKER-USER` 防火墙规则、`WSS` 二进制 PTY 隧道。
- **核心落地内容**：
  1. 服务端 `modules/sandbox/`：三维容量准入评估（`GET /v1/groups/{id}/sandbox/preflight`）、`SandboxRunner` 抽象层与 15 分钟空闲休眠巡检、`/terminal` 实时流式输出卡片、工作区文件上传与路径穿越清洗、聊天附件免费内网 `CopyObject` 转存。
  2. 本地终端直连与进阶协同：`POST /v1/groups/{id}/sandbox/pty-ticket`、`WSS /pty`、`yusuo sandbox shell <group_id>`（含 `--pair` 结对与 `--watch` 只读围观）及桌面一键唤起 Windows Terminal / macOS Terminal。
  3. 宿主机网络隔离脚本（允许公网出网，彻底阻断回环、数据库、Caddy 管理口、云元数据与私有网段）与超管单群出网开关/强停面板。
- **注释与运维检查**：`runner.py` 与路径清洗函数必须标注 `# SECURITY:`（6 条沙箱红线）与 `# OPS:`（宿主机重启后 `DOCKER-USER` 规则持久化检查、异常孤儿容器清理方法）。
- **出口验收（Exit Gate）**：红队验收 100% 通过——容器内 `curl 169.254.169.254` / `127.0.0.1:5432` 必超时、`dd` 超 5 GB 必报 `ENOSPC`、Fork Bomb 被 `pids-limit=128` 截停、桶水位模拟 86% 时 `preflight` 明确拒绝并给出诊断反馈、公网 `git clone` 与 `tmux --pair` 结对正常。

---

### Stage 9 · 双抗量子 TLS 网关、抗量子套件、Remote-SSH 与 P2P 直连（预估：8–12 天）
- **前置依赖**：Stage 8 通过。
- **当前进展（2026-12-18）**：已完成服务端真实 FIPS 204 混合验签和 Rust Core 混合签名原语 / `.yusuo-proof` v1 离线验真 CLI 增量；**Stage 9 整体仍未通过出口验收**，逐项边界见 [Stage 9 进展记录](../07-roadmap-and-testing/03-stage9-progress-2026-12-18.md)。
- **锁定技术栈**：`openHiTLS + PQCP`（`build_pqcp.sh --enable polarlac`）、`openhitls-sys` Rust FFI、`quinn`（QUIC）、`mdns-sd`、STUN。
- **核心落地内容**：
  1. **双抗量子 TLS 网关**：部署 `apps/pqc-gateway`（`:8443` 共享 Caddy 证书 + `inotify` 热重载 + 覆写 `X-Yusuo-TLS-Group: x25519-polarlac`）；客户端实现登录页与软件内双入口 TLS 切换状态机（优雅断开 + 保留 SQLite + 退回登录页一键重登 + 防降级核验）。
  2. **`ML-DSA-65` 全量激活与特色套件**：正式接入 `openHiTLS` `ML-DSA-65` 验签、扫码背书与 Release 验签；落地 **#1 量子保险箱与免口令分享**、**#3 密码安全面板/安全纹/握手测速**、**#4 联署存证 `.yusuo-proof` 离线验真（含可选 `SLH-DSA`）**、**#6 桌面端 `ML-DSA-65` 能力令牌**。
  3. **进阶协同与通信补全**：`yusuo sandbox proxy`（VS Code / Cursor Remote-SSH）、**#14 个人贴纸跨端收藏**、**可选 E2EE（Sender Keys，与群沙箱互斥校验）**、**用户层 `peer_cache` 三级 P2P QUIC 直连**（同局域网零服务器直连 → 跨公网 STUN 打洞 → 2 秒超时服务端兜底 + IP 隐私开关 + 24h 吊销刷新）。
- **注释与运维检查**：Rust `openhitls-sys` 每个 `unsafe` FFI 调用必须具备 `// SAFETY:` 注释；`pqc-gateway` 证书热加载必须具备 `// OPS:` 日志输出。
- **出口验收（Exit Gate）**：Wireshark 验证 `:443` `X25519MLKEM768` 与 `:8443` `X25519 + Polar-LAC`；断外网局域网 QUIC 秒传 500 MB 文件；`.yusuo-proof` 断网离线验真通过；VS Code Remote-SSH 成功接入群组 5 GB 沙箱。

---

### Stage 10 · 正式发版、CI/CD 滚更、合规上架与运维演练（持续）
- **前置依赖**：Stage 9 通过。
- **核心落地内容**：
  1. 跑通 GitHub Actions → 腾讯云 TCR 个人版 → 轻量服务器 `pg_dump` 保护备份 + `alembic upgrade head` + `docker compose up -d` 滚更流水线；
  2. 推送 `v0.1.0` Tag 生成 `SHA256SUMS` + `ML-DSA` 签名并验证 `yusuo.online` 自动启用下载按钮；
  3. 完成 [03-operations-and-maintenance-runbook.md](./03-operations-and-maintenance-runbook.md) 全部故障演练（含 PG 还原演练、沙箱防火墙验证、回滚演练）以及国内 ICP / 公安 / APP / 生成式 AI 备案合规。
  4. P4 扩展：云端开放 API（PAT / OAuth）与社区插件 `ML-DSA-65` 签名生态。
