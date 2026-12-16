# 语梭 Yusuo 开发文档索引

本目录集中存放 **语梭 Yusuo** 的架构选型、模块设计与演进路线文档。

## 文档列表

| 文档 | 状态 | 说明 |
| :--- | :--- | :--- |
| [轻量化服务端方案（腾讯云版）](./backend-stack-lite.md) | **当前基线** | 腾讯云轻量服务器 + 同机 PostgreSQL + 客户端 SQLite + 100 GB 轻量对象存储 + 5 GB 云盘配额 + 定期清理 + 移动端推送 + 分层抗量子加密（`X25519MLKEM768` / 可选 `Polar-LAC`） |
| [聊天与群组模块设计](./chat-module-design.md) | **当前基线** | 单聊与群组统一会话模型、单方删除与清空、60 秒服务端时钟撤回、图片 WebP 预览与文件预签名传输、聊天媒体与 5 GB 云盘分区及一键转存 |
| [跨端本地核心与可编程桌面端架构](./client-api-architecture.md) | **当前基线** | 桌面端（Windows / macOS）与移动端（iOS / Android）共享 Rust 本地核心；桌面端对外提供 `127.0.0.1` 本地 HTTP API、CLI 与内置 MCP Server |
| [增长期服务端演进方案](./backend-stack-growth.md) | 演进参考 | 用户规模增长后向托管 PostgreSQL（pgvector）、Redis、Taskiq 异步任务与多实例平滑升级的目标形态 |

## 官网与同步脚本

- 静态发布页与开发日志位于 [`apps/site/`](../apps/site/)，自动同步本仓库最新 GitHub Tag / Release。
- 服务器原子同步脚本见 [`scripts/server_sync_site.sh`](../scripts/server_sync_site.sh)，版本清单抓取脚本见 [`scripts/sync_github_release.py`](../scripts/sync_github_release.py)。
