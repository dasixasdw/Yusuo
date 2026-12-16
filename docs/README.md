# 语梭 Yusuo 开发文档索引

本目录集中存放 **语梭 Yusuo** 的架构选型、模块设计与演进路线文档。

## 文档列表

| 文档 | 状态 | 说明 |
| :--- | :--- | :--- |
| [轻量化服务端方案（腾讯云版）](./backend-stack-lite.md) | **当前基线** | 腾讯云轻量服务器 + PostgreSQL + 客户端 SQLite + 100 GB 轻量对象存储 + 5 GB 云盘 + 群组 5 GB 远程沙箱 + 唯一云端 OpenAI API 网关 + 默认超级管理员 + 双 TLS 1.3 网关（`X25519MLKEM768` + 可选 `Polar-LAC` TLS）+ `ML-DSA-65` 用户管理 + 用户层 Peer 缓存 P2P 直连 |
| [群组远程沙箱、唯一云端 AI 与超级管理员设计](./group-sandbox-and-admin.md) | **当前基线** | 任意群主自助开启 5 GB 远程沙箱（含服务器三维容量实时评估反馈）、`/terminal` 流式终端卡片、工作区文件上传、本地终端 PTY / `tmux` 结对 / VS Code & Cursor Remote-SSH `ProxyCommand` 进阶协同、唯一云端 OpenAI 格式 API Key 与超级管理员控制台 |
| [聊天与群组模块设计](./chat-module-design.md) | **当前基线** | 统一会话模型、用户级 `O(1)` 增量同步、UUIDv7、好友/黑名单、WS 一次性票据、ML-DSA 认证与审计、60 秒撤回、`@提及`/表情回应/FTS5 本地全文搜/个人备忘/Markdown 代码高亮/群置顶与禁言审批/合并转发与收藏/链接预览/Opus 语音/小群已读明细/贴纸、`/terminal` 终端消息、ThumbHash/分片断点续传/零流量转发、局域网/P2P 零服务器直连 |
| [跨端本地核心与可编程桌面端架构](./client-api-architecture.md) | **当前基线** | 桌面端（Windows / macOS）与移动端（iOS / Android）共享 Rust 本地核心；桌面端对外提供 `127.0.0.1` 本地 HTTP API、`yusuo` CLI（含远程沙箱终端与 SSH 代理）、内置 MCP Server 与超级管理员控制台 |
| [抗量子特色功能计划与 TLS 切换规范](./pqc-roadmap.md) | **产品计划** | 云盘量子保险箱与免口令分享、密码安全面板与量子安全纹、对话/文件抗量子联署存证、桌面端能力令牌/插件签名，以及登录页与软件内切换 TLS 自动退回登录页状态机 |
| [增长期服务端演进方案](./backend-stack-growth.md) | 演进参考 | 用户规模增长后向托管 PostgreSQL（pgvector）、Redis、Taskiq 异步任务与多实例平滑升级的目标形态 |

## 官网与同步脚本

- 静态发布页与开发日志位于 [`apps/site/`](../apps/site/)，自动同步本仓库最新 GitHub Tag / Release。
- 服务器原子同步脚本见 [`scripts/server_sync_site.sh`](../scripts/server_sync_site.sh)，版本清单抓取脚本见 [`scripts/sync_github_release.py`](../scripts/sync_github_release.py)。
