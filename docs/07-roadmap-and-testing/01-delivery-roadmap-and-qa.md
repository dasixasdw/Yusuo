# 07-01 分阶段开发路线图、依赖拓扑与测试验收矩阵

> **平台范围决定（2026-12-18）**：iOS 与 macOS 支持计划已取消；后续路线、CI 与验收仅覆盖 **Windows 桌面端 + Android 移动端**。下文出现的历史平台名称仅保留作沿革说明。

## 一、模块依赖拓扑

```mermaid
flowchart LR
    P0["P0: 服务端底座 (FastAPI + PG17 + 超管 + 唯一AI + 5GB云盘 + 基础聊天/撤回 + 定时清理)"]
    P1["P1: 共享 Rust Core (SQLite+FTS5+同步) + 桌面 API + 14项高频聊天 + 超管控制台"]
    P2["P2: 移动端互通 + TPNS推送 + 群组5GB沙箱(/terminal/PTY/tmux) + 语音/已读明细/群管理 + MCP"]
    P3["P3: openHiTLS :8443 Polar-LAC 双TLS切换 + Remote-SSH + ML-DSA能力令牌 + 量子保险箱/面板/存证 + P2P"]
    P4["P4: 云端开放 API (PAT/OAuth) + 社区插件 ML-DSA 签名生态 + APP 备案上架与增长期扩容"]

    P0 --> P1
    P1 --> P2
    P2 --> P3
    P3 --> P4
```

---

## 二、P0 – P4 精确里程碑与交付物清单

### 阶段 P0：云端服务端底座（当前下一站）
- **目标**：在 2C4G 轻量服务器跑起稳定、高并发、可一键部署的 FastAPI + PostgreSQL 17 服务端。
- **核心交付**：
  - `apps/server/` 工程脚手架（`uv` + FastAPI + SQLAlchemy 2.0 `asyncpg` + Alembic + `pytest`/`testcontainers` + Docker Compose + TCR Actions）。
  - 用户体系与**默认超级管理员安全初始化**（随机密码/环境注入 + 强制首次改密）+ 基础设备登录与 15 分钟对称会话令牌。
  - **唯一云端 OpenAI 兼容 AI 网关**（`AES-256-GCM` 密文落库、超管热更新、一键测试连通性、SSE 流式输出、日限额与腾讯云内容安全）。
  - 好友/黑名单、单聊/群组/个人备忘（`self`）、`sync_events` `O(1)` 统一增量同步、30 秒 WS 票据与有界发送队列、单方删除与严格 60 秒撤回（引用联动）。
  - 腾讯云 100 GB 轻量对象存储接入：**5 GB 个人云盘事务配额闭环**（`SELECT ... FOR UPDATE` + 内网 `HEAD` 验真 + 14 天回收站）、聊天图片/文件分片预签名与 `APScheduler` 定时清理。

### 阶段 P1：共享 Rust Core、桌面端 MVP 与高频聊天体验
- **目标**：完成 Windows 桌面端完整可用闭环与类 Antigravity 本地可编程骨架（iOS/macOS 支持计划已取消）。
- **核心交付**：
  - 拍板客户端 UI 框架（Tauri v2 或 Flutter + `flutter_rust_bridge`）并搭建 `crates/yusuo-core`。
  - 本地 SQLite WAL + **FTS5 中文全文搜索** + 草稿持久化 + 5 GB 桌面媒体 LRU 缓存 + 客户端 `sending/sent/failed` 幂等状态机。
  - 桌面 `127.0.0.1:<随机端口>` 本地 HTTP API + SSE + `server.json` 服务发现 + CSRF/Host 安全拦截 + 分级 Scope 弹窗授权。
  - 落地聊天基础体验 #1–#7：`@提及`、置顶/免打扰/未读、表情回应、FTS5 检索、草稿与内存级输入/在线状态、个人备忘助手、Markdown 与代码块高亮。
  - 桌面端内嵌**超级管理员控制台**（管理唯一 AI 提供商/API Key、全部用户与配额、审计日志）。

### 阶段 P2：移动端上线、群组 5 GB 远程沙箱与外部 AI MCP 接入
- **目标**：Windows 桌面端 + Android 移动端打通，实现远程办公沙箱与外部 AI Agent 控制（iOS/macOS 支持计划已取消）。
- **核心交付**：
  - Android 移动端静态链接 `crates/yusuo-core`、接入腾讯云 TPNS 无明文推送、1 GB 移动 LRU 缓存、`yusuo://` 深度链接与 Android 系统分享。
  - 补全聊天功能 #8–#13：群消息置顶、多选合并转发与跨端收藏、群邀请码/入群审批/全员及单人禁言、SSRF 安全网页链接预览、Opus 短语音与波形、≤ 50 人小群零写放大已读明细。
  - 落地 **`yusuo` CLI** 与桌面**内置 MCP Server**（支持 Antigravity / Cursor 接入）。
  - 落地**群组 5 GB 远程办公沙箱**：三维存储/磁盘/槽位 `preflight` 评估反馈、5 GB 稀疏 ext4 镜像硬封顶、15 分钟空闲休眠回传对象存储、`/terminal` 实时流式卡片、工作区文件上传与聊天附件零流量转存、`yusuo sandbox shell` 本地 PTY 与 `tmux` `--pair` / `--watch` 结对协同、出网内网隔离防火墙与超管沙箱治理。

### 阶段 P3：双抗量子 TLS 网关、抗量子特色套件与 P2P 无服务器直连
- **目标**：落定全链路抗量子能力与局域网/公网 P2P 直连。
- **核心交付**：
  - 服务端部署 **`openHiTLS + PQCP` `:8443` 终结网关**（共享 Caddy 证书、注入 `X-Yusuo-TLS-Group`）；客户端 FFI 集成双 TLS 栈及**登录页/软件内切换自动退回登录页重连状态机**。
  - 落地 **`ML-DSA-65` 四大场景**：无密码挑战签名登录、移动端扫码跨设备背书、高危操作二次签名入审计表、GitHub Releases `SHA256SUMS` 签名验签。
  - 落地抗量子特色功能 **#1 量子保险箱与免口令加密分享**、**#3 密码安全面板 / 抗量子安全纹 / 握手测速**、**#4 联署存证 `.yusuo-proof` 与离线验真**、**#6 桌面端 `ML-DSA-65` 能力令牌**。
  - 落地 **#14 个人贴纸跨端收藏**、**`yusuo sandbox proxy`**（VS Code / Cursor Remote-SSH 进阶协同）、**可选 E2EE（Sender Keys）** 以及 **用户层 `peer_cache` 三级 P2P 直连**（优先局域网零服务器 QUIC → 跨公网 STUN 打洞 → 服务端兜底）。

### 阶段 P4：开放生态、合规上架与增长期演进
- **目标**：云端开放平台、社区扩展生态与应用商店上架。
- **核心交付**：
  - 云端开放 API（PAT / OAuth，签发需 `ML-DSA-65` 二次签名审计）与 Webhook。
  - 社区插件/自动化脚本 `ML-DSA-65` 签名生态校验。
  - 国内 APP 备案与安卓应用商店上架；视并发指标按 [02-growth-evolution.md](../01-architecture/02-growth-evolution.md) 启用独立沙箱 Worker（gVisor）、Redis 与托管 PostgreSQL（`pgvector`）。

---

## 三、全链路自动化测试与安全验收矩阵

| 测试层级 | 工具链 | 必测场景与通过门槛 |
| :--- | :--- | :--- |
| **静态代码与安全扫描** | `Ruff` + `basedpyright` + `cargo clippy` + **SonarQube** | 0 高危漏洞、0 硬编码密钥、0 同步阻塞调用出现在 `async def` 路由中 |
| **后端单元与集成测试** | `pytest` + `pytest-asyncio` + `httpx.AsyncClient` + **`testcontainers` (PostgreSQL 17)** | 覆盖行锁并发防超配（5 GB 云盘与群沙箱）、20 并发消息 `seq` 唯一性、60s 撤回临界点、超管权限与 `ML-DSA-65` 验签 |
| **沙箱红队安全验收** | 隔离容器自动化脚本 | 100% 拦截 `169.254.169.254` / 宿主机端口 / 私有网段；`dd` 超 5 GB 必报 `ENOSPC`；Fork Bomb 必被 `pids-limit=128` 截停；`..` 路径穿越上传必拒绝；公网 `git clone` 正常 |
| **SSRF 与本地 API 安全测试** | 自动化安全测试套件 | 链接预览拦截全部内网 IP；本地 `127.0.0.1` API 拒绝非法 `Origin`、伪造 `Host` 与越权 Scope |
| **抗量子握手与切换验证** | Wireshark + 集成压测 | 校验 `:443` `X25519MLKEM768` 与 `:8443` `X25519 + Polar-LAC`；软件内切换旧连接与旧令牌即时失效、SQLite 数据零丢失 |
| **弱网、离线与 P2P 测试** | `tc netem` 丢包限速 + 断外网实测 | 8 MB+ 分片断点续传恢复；断外网局域网 QUIC 互认传大文件；对称 NAT 2 秒内回退服务端中转；FTS5 本地 10 万条消息搜索 < 50ms |

---

## 四、上线前核对清单（Go-Live Checklist）

1. 宿主机 `.env` 权限为 `0600`，`YUSUO_MASTER_KEY` 已离线备份（丢失将无法解密已存 OpenAI API Key）。
2. 默认超级管理员已完成首次改密并绑定个人 `Ed25519 + ML-DSA-65` 管理设备。
3. 云服务器安全组仅放行 `:80`、`:443`、`:8443`（以及运维白名单 SSH），`:5432`、`:8000`、`:2019` 全部仅监听 `127.0.0.1`。
4. 宿主机 `DOCKER-USER` 防火墙规则已生效并在重启后持久化，沙箱容器内无法触达内网任何服务。
5. `APScheduler` 全部 6 项清理与每日 `pg_dump` 备份任务均已完成首次演练并验证备份可还原。
6. 100 GB 对象存储水位告警已连通超级管理员通知渠道。
