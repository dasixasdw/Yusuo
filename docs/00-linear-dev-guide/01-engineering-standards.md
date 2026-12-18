# 00-01 强约束工程规范手册（技术栈 · 接口 · 命名 · 注释）

> [!IMPORTANT]
> 本手册是 **语梭 Yusuo** 全仓库的**强制执行基线**。所有进入 `main` 分支的代码（含人工编写与 AI 辅助生成）必须满足本手册的技术栈锁定、接口契约、命名规范与注释要求；违反强约束项的代码**不得合并**。

---

## 一、技术栈强锁定清单与禁用红线

### 1. 锁定版本与唯一选型表

| 领域 | 唯一锁定选型 | 最低版本基线 | 关键工程约束 |
| :--- | :--- | :--- | :--- |
| **云端运行时** | Python + `uv` | Python `>= 3.12` / `uv >= 0.5` | 必须使用 `pyproject.toml` + `uv.lock` 锁依赖；禁止混用 `pip` / `poetry` / `conda` |
| **云端 Web 框架** | FastAPI + Pydantic v2 + Uvicorn | FastAPI `>= 0.115` / Pydantic `>= 2.9` | 所有入参/出参必须显式声明 Pydantic Schema；禁止直接返回 ORM 实例或裸 `dict` |
| **云端数据库与 ORM** | PostgreSQL + SQLAlchemy 2.0 (`asyncpg`) + Alembic | PostgreSQL `17.x` / SQLAlchemy `>= 2.0.35` | 禁止使用 `psycopg2` 同步驱动；禁止绕过 Alembic 手改生产表结构 |
| **云端 HTTP / 日志 / 调度** | `httpx.AsyncClient` + `structlog` + `APScheduler` | httpx `>= 0.27` | 禁止使用同步 `requests`；禁止使用 `print()` 输出运行日志 |
| **云端加密与存储** | `cryptography`（AES-256-GCM）+ `argon2-cffi` + `cos-python-sdk-v5` + `openHiTLS` 绑定 | — | 同步 COS SDK、Docker SDK 与重签名校验必须包在 `asyncio.to_thread(...)` 中 |
| **云端边缘网关** | Caddy（Go 1.24+）+ `openHiTLS + PQCP` | Caddy `>= 2.9` | `:443` 由 Caddy 终结 `X25519MLKEM768`；`:8443` 只读共享 Caddy 证书提供 `X25519 + Polar-LAC` |
| **客户端共享核心** | Rust (`crates/yusuo-core`) + `tokio` + `rusqlite`（捆绑 SQLite + FTS5）+ `reqwest` (`rustls`/`aws-lc-rs`) + `quinn` + `axum` | Rust `>= 1.83` (Edition 2021/2024) | **Windows 桌面端 + Android 移动端**静态链接同一份 Core（iOS/macOS 支持计划已取消）；桌面本地服务通过 Cargo feature `desktop-api` 条件编译 |
| **客户端 UI 框架** | **Tauri v2（Rust + TypeScript / Vite）统一 Windows 桌面端与 Android 移动端** | Tauri `>= 2.2` / Node `>= 22` | 已正式锁定；桌面启用 `yusuo-core/desktop-api`，Android 通过 `mobile_entry_point` 静态链接无监听端口核心；iOS/macOS 计划已取消；UI 层严禁直连 SQLite 或自写加密/同步逻辑 |
| **静态官网** | 原生 HTML5 + CSS3 + ES Modules（`apps/site/`） | 零打包 / 零外部 CDN | 禁止引入重型前端框架或外部第三方 CDN 资源 |
| **质量门禁** | Python: `Ruff` + `basedpyright` + `pytest`；Rust: `cargo fmt` + `cargo clippy -D warnings`；全局: `SonarQube` | CI 强拦截 | 任何 Warning 升级为错误（Rust `-D warnings` / Python strict） |

### 2. 绝对禁止清单（Redlines）
1. **禁止同步阻塞事件循环**：`async def` 路由与服务中绝不直接调用 `time.sleep`、`requests.*`、同步文件读写大文件、同步 `cos_client.*` 或同步 `docker_client.*`。
2. **禁止硬编码凭据与弱默认密码**：严禁把 `sk-*`、COS 密钥、数据库密码、`YUSUO_MASTER_KEY` 或固定超管默认密码写进仓库或测试夹具（测试必须用显式 `TEST_ONLY_` 随机值）。
3. **禁止绕过事务锁扣减配额**：所有涉及个人 5 GB 云盘或群组 5 GB 沙箱的预占、转正、释放，必须使用 `SELECT ... FOR UPDATE`。
4. **禁止对外暴露内部端口与宽泛绑定**：桌面本地 API 只绑 `127.0.0.1`；宿主机 FastAPI `:8000`、PostgreSQL `:5432`、Caddy Admin `:2019` 只绑 `127.0.0.1`。
5. **禁止不经路径清洗直接拼接沙箱路径**：任何用户传入的工作区路径必须规范化并校验位于 `/workspace` 根内且无符号链接逃逸。

---

## 二、全局命名规范总表

做到**“看名字就知道所属层级、语义、类型与风险边界”**。

### 1. 代码与文件命名
| 对象 | 规范 | 正例 | 反例 |
| :--- | :--- | :--- | :--- |
| **目录名** | 小写短横线 `kebab-case`（Python 包内用 `snake_case`） | `apps/pqc-gateway/`、`src/yusuo_server/modules/sandbox/` | `Apps/PqcGateway/`、`sandboxModule/` |
| **Python 模块/函数/变量** | `snake_case`；常量 `UPPER_SNAKE_CASE`；类 `PascalCase` | `reserve_drive_quota()`、`MAX_ACTIVE_SANDBOXES`、`SandboxRunner` | `reserveQuota()`、`maxActive` |
| **Python 路由/服务/仓储分层后缀** | `router.py`、`schemas.py`、`service.py`、`models.py`、`repo.py`、`errors.py` | `modules/chat/service.py`、`modules/chat/schemas.py` | `chat_all.py`、`utils2.py` |
| **Rust Crate / 模块 / 函数** | Crate 用 `kebab-case`，模块与函数用 `snake_case`，类型/Trait 用 `PascalCase` | `yusuo-core`、`peer_cache::verify_endorsement()`、`TlsProfile` | `YusuoCore`、`verifyEndorsement()` |
| **TypeScript / JS / CSS** | JS/TS 文件 `kebab-case.ts`、函数/变量 `camelCase`、类型 `PascalCase`；CSS 类 `kebab-case`、CSS 变量 `--<语义>-<角色>` | `quantum-emblem.js`、`selectRoute()`、`--bg-surface` | `QuantumEmblem.js`、`--color1` |
| **PowerShell 7 脚本** | `PascalCase` 函数（`Verb-Noun`），脚本文件 `snake_case.ps1` 或 `kebab-case.ps1`，首行 `#Requires -Version 7.0` | `verify.ps1`、`Test-YusuoHealth` | 无版本声明的 `.bat` 混写 |
| **Shell 脚本（Linux）** | `snake_case.sh`，纯 LF 换行，首行 `#!/usr/bin/env bash` + `set -euo pipefail` | `scripts/server_sync_site.sh` | CRLF 换行或无 `set -e` |

### 2. 数据库命名（PostgreSQL 17 & 客户端 SQLite）
| 对象 | 规范 | 示例 |
| :--- | :--- | :--- |
| **表名** | 小写复数 `snake_case`（客户端本地镜像表前缀 `local_`） | PG: `user_devices`, `group_sandboxes`；SQLite: `local_messages`, `local_messages_fts` |
| **列名** | 小写 `snake_case`；布尔值以 `is_` / `has_` / `allow_` / `must_` 开头；时间以 `_at` 结尾（PG 一律 `TIMESTAMPTZ`）；字节大小一律 `_bytes`；毫秒时长一律 `_ms` | `is_pinned`, `recalled_at`, `drive_used_bytes`, `duration_ms` |
| **主键** | 统一 `id`（高频表一律 UUIDv7）或语义复合主键 `(conversation_id, user_id)` | `id UUID PRIMARY KEY` |
| **外键列** | `<单数表名>_id` 或 `<角色>_user_id` | `conversation_id`, `actor_user_id`, `endorsed_by_device_id` |
| **索引名** | `idx_<表简写>_<字段组合>`；唯一索引 `uq_<表简写>_<字段组合>` | `uq_msg_conv_seq`, `idx_sync_events_user_cursor` |
| **Alembic 迁移文件** | `YYYYMMDD_HHMM_<rev>_<简短动词描述>.py` | `20261217_1500_0001_init_users_and_devices.py` |

### 3. API、事件、错误码与运维资源命名
| 对象 | 规范 | 示例 |
| :--- | :--- | :--- |
| **REST URL** | 全小写 `kebab-case` 复数名词 + 版本前缀 `/v1/`；非 CRUD 动作放资源末端动词 | `POST /v1/messages/{id}/recall`、`GET /v1/groups/{id}/sandbox/preflight` |
| **JSON 请求/响应字段** | 统一 `snake_case`（前后端、OpenAPI、Rust、SQLite 字段名保持高度一致减少映射心智负担） | `negotiated_tls_group`, `client_msg_id`, `bucket_usage_pct` |
| **HTTP 自定义头** | `X-Yusuo-<Pascal-Kebab>` | `X-Yusuo-Token`, `X-Yusuo-TLS-Group`, `X-Yusuo-Request-Id` |
| **WebSocket 事件名** | `<领域>.<过去式或动作>`（全小写点分 `snake_case`） | `message.new`, `message.recalled`, `sandbox.exec_chunk`, `presence.updated` |
| **业务错误码** | 全大写 `<模块前缀>_<具体原因>` | `AUTH_CHALLENGE_CONSUMED`, `QUOTA_EXCEEDED`, `RECALL_WINDOW_EXPIRED`, `SANDBOX_E2EE_CONFLICT` |
| **环境变量** | 统一 `YUSUO_<模块>_<名称>` 全大写 | `YUSUO_MASTER_KEY`, `YUSUO_DATABASE_URL`, `YUSUO_SANDBOX_MAX_ACTIVE` |
| **COS 对象前缀** | 小写路径 + 固定隔离根 | `users/{uid}/blobs/{sha256}`, `sandboxes/{gid}/`, `chat-media/{yyyy-mm-dd}/{uuid}/` |
| **Docker 容器/网络** | `yusuo-<角色>`；沙箱容器 `yusuo-sbx-<group_id_short>` | `yusuo-api`, `yusuo-pg`, `yusuo-sandbox-net`, `yusuo-sbx-0196a3` |
| **Git 分支与提交** | 分支 `feat/<scope>`、`fix/<scope>`、`docs/<scope>`；提交遵循 Conventional Commits；版本 Tag `v<major>.<minor>.<patch>` | `feat(sandbox): add preflight capacity check`、`v0.1.0` |

---

## 三、严格接口与通信协议契约

### 1. REST 统一成功与错误响应信封
- **成功响应**：直接返回清晰的资源或分页对象，不嵌套无意义的 `code: 0` 壳；列表接口统一使用游标分页结构：
  ```json
  {
    "items": [],
    "next_cursor": "0196a3f0-...",
    "has_more": true
  }
  ```
- **错误响应（全局唯一标准结构，HTTP 状态码严格语义化）**：
  ```json
  {
    "code": "QUOTA_EXCEEDED",
    "message": "个人 5 GB 云盘剩余空间不足，请清理回收站或删除闲置文件。",
    "request_id": "req_0196a3f09b2c",
    "details": {
      "quota_bytes": 5368709120,
      "used_bytes": 5100000000,
      "required_bytes": 400000000
    }
  }
  ```
- **HTTP 状态码硬约定**：
  - `200 OK`（读/更新/动作成功）、`201 Created`（新建资源）、`202 Accepted`（异步触发任务）、`204 No Content`（删除成功无返回体）
  - `400 Bad Request`（参数格式/校验失败）、`401 Unauthorized`（令牌缺失/过期/已吊销）、`403 Forbidden`（无权限/缺少高危签名/超出 60s 撤回/超出配额）、`404 Not Found`、`409 Conflict`（状态冲突，如 E2EE 群开启沙箱）、`429 Too Many Requests`（限流，必带 `Retry-After`）、`503 Service Unavailable`（依赖暂不可用或 2C4G 沙箱槽位全忙）

### 2. 鉴权、幂等与高危二次签名契约
- **常规鉴权头**：`Authorization: Bearer <256-bit_15min_token>`；响应头必须回传 `X-Yusuo-Request-Id` 与 `X-Yusuo-TLS-Group`。
- **桌面本地 API 鉴权头**：`X-Yusuo-Token: <local_token_or_mldsa_capability_token>`；必须校验 `Host` 仅允许 `127.0.0.1:<port>` / `localhost:<port>`，拒绝非白名单 `Origin`。
- **写操作幂等约定**：发消息必带 `client_msg_id`（UUIDv7）；创建类接口支持可选 `Idempotency-Key` 头（24h 去重）。
- **高危操作二次签名体**（转让群主、解散群、吊销设备、重置沙箱、所有 `/v1/admin/*` 写操作）：
  ```json
  {
    "payload": { "...业务参数..." },
    "action_proof": {
      "nonce": "<来自 /v1/auth/challenge 的 32B base64>",
      "timestamp_ms": 1797489600000,
      "device_id": "0196a3...",
      "ed25519_sig": "<base64>",
      "mldsa65_sig": "<base64>"
    }
  }
  ```

### 3. 实时通道协议契约（WebSocket / SSE / PTY）
- **WebSocket 建连**：先调 `POST /v1/ws/ticket` 拿 30 秒一次性票据 → 连 `WSS /v1/ws?ticket=<ticket>`；统一 JSON 帧：
  ```json
  { "type": "message.new", "event_id": 10482, "ts_ms": 1797489600123, "data": {} }
  ```
- **SSE 流式通道**（`/v1/ai/chat`、桌面 `/v1/events`）：严格遵循 `event: <name>\nid: <seq>\ndata: <json>\n\n`，服务端与双网关均显式设置 `X-Accel-Buffering: no` 与 `Cache-Control: no-cache`。
- **群组沙箱 PTY 隧道**（`WSS /v1/groups/{id}/sandbox/pty?ticket=...`）：**二进制帧**承载原始 stdin/stdout 字节流，**文本 JSON 帧**仅承载控制信令（`{"type":"resize","cols":120,"rows":36}` / `{"type":"ping"}`）。
- **OpenAPI 单一真相源**：每次修改云端或桌面本地 FastAPI Schema 后，CI 自动导出 `openapi.json` 并校验 `packages/yusuo-sdk-py`、`packages/yusuo-sdk-ts` 与 `crates/yusuo-core` 模型同步。

---

## 四、严格注释、结构化日志与可运维规范

写注释的唯一目标是：**半年后深夜排查线上故障，或新维护者第一次打开文件，30 秒内能看懂“这段代码为什么必须这样写、改哪里会出安全事故、出问题去查哪条日志”**。

### 1. 文件头与公开 API 注释强制标准

- **每个核心业务模块文件顶部**必须包含简洁的**模块说明头**（说明职责边界、关键外部依赖、运维关联配置）：
  ```python
  """
  模块职责: 个人 5 GB 云盘配额预占、COS 预签名直传与内网 HEAD 验真。
  关键依赖: PostgreSQL(users/drive_files 行锁), 腾讯云轻量对象存储(同地域内网)。
  安全不变量: 禁止在未持有 users 行锁的情况下修改 drive_used_bytes 或 drive_reserved_bytes。
  运维关联: 异常积压 pending 记录由 APScheduler 任务 orphan_upload_abort 每小时自动回收。
  """
  ```
- **Python 公开函数/类/路由**：强制采用 **Google Style Docstring**，写清 `Args`、`Returns`、`Raises`（注明会抛出的业务错误码）与副作用（如是否开启事务/加行锁）。
- **Rust 公开项（`pub fn` / `pub struct` / `pub trait` / `unsafe` FFI）**：强制使用 `///` 文档注释；**每一个 `unsafe` 块（尤其是 `openHiTLS` C FFI）必须紧贴上方编写 `// SAFETY:` 注释**，明确说明指针生命周期、内存对齐与线程安全保证。
- **TypeScript / JS 导出函数**：使用简洁 JSDoc 说明入参类型、返回值与 DOM/异步副作用。

### 2. 五类强制高危行内注释标签（Code Review 必检）
遇到以下 5 类逻辑，**必须**在代码紧上方使用统一前缀标签注释，禁止裸写“魔法逻辑”：

| 标签前缀 | 必须标注的场景 | 示例 |
| :--- | :--- | :--- |
| `# WHY:` / `// WHY:` | 非常规设计取舍、绕过框架坑或性能妥协 | `# WHY: 复用 last_read_seq 计算 <=50 人已读明细，避免每条消息写 N 行造成大群写放大` |
| `# SECURITY:` / `// SECURITY:` | 鉴权、验签、路径清洗、SSRF 拦截、防火墙与防降级校验 | `# SECURITY: 必须先 DNS 解析出真实 IP 并拦截 RFC1918/169.254.169.254，防止 DNS 重绑定 SSRF` |
| `# INVARIANT:` / `// INVARIANT:` | 事务锁顺序、并发幂等键、状态机合法转换 | `# INVARIANT: 始终按 user_id 升序加锁，杜绝并发互加好友或互转配额产生 PostgreSQL 死锁` |
| `# OPS:` / `// OPS:` | 告警阈值、重试超时、清理兜底与故障恢复指引 | `# OPS: 桶水位 >=85% 时拒绝新开群组沙箱以守住每日 pg_dump 备份空间；应急可调 /v1/admin/system/cleanup-now` |
| `# TODO(P2):` | 明确归属阶段的预留扩展点（禁止无阶段、无上下文的裸 `TODO`） | `# TODO(P3): 此处接入 openHiTLS SLH-DSA 长期归档级附加签名` |

### 3. 禁止的“无效废话注释”
- 严禁逐行翻译语法（如 `# 给 x 加 1`、`# 返回用户列表`）；
- 严禁提交大段被注释掉的废弃旧代码（历史版本由 Git 保留）；
- 代码逻辑变更时**必须在同一 Commit 同步更新对应注释**，过期误导注释视同 Bug。

### 4. 结构化运维日志强制规范（`structlog` / `tracing`）
- **全量 JSON 结构化输出**（每条日志强制携带）：`ts`（ISO-8601 UTC）、`level`、`event`（固定 `snake_case` 事件名，如 `sandbox_cold_start_ok`）、`request_id`、`user_id`（脱敏或 UUID）、`device_id`、`tls_group`、`duration_ms`。
- **日志级别纪律**：
  - `ERROR`：需要运维介入的故障（DB 断连、COS 写入失败、沙箱启动异常、定时备份失败）— 必须附带 `error_code` 与排查上下文；
  - `WARNING`：可自愈异常或安全拦截（水位 75%/85%、SSRF 拦截、签名验签失败、限流触发）；
  - `INFO`：关键业务生命周期里程碑（服务启动、超管初始化、沙箱启停、清理任务汇总统计）；
  - `DEBUG`：开发排障细节（生产默认关闭）。
- **绝对脱敏红线**：任何日志、Sentry 上报或 HTTP 异常返回中，**严禁输出**明文密码、15 分钟 `access_token`、`X-Yusuo-Token`、OpenAI API Key、`YUSUO_MASTER_KEY`、聊天正文明文与用户私密文件内容。
