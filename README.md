# 语梭 Yusuo

面向 **桌面端（Windows / macOS）** 与 **移动端（iOS / Android）** 的本地优先通信软件。

官网 **[yusuo.online](https://yusuo.online)** 作为官方发布页与开发日志静态站，内置离散量子粒子语梭图标，并自动同步本仓库最新 GitHub Tag 与 Release 安装包。

## 开发文档

项目架构与模块设计文档已整理在 [`docs/`](./docs/README.md)：

- [轻量化服务端方案（腾讯云 · 桌面 + 移动端版）](./docs/backend-stack-lite.md) — **当前基线**（PostgreSQL + 100 GB 轻量对象存储 + 5 GB 云盘 + 定期清理 + 移动端推送 + `X25519MLKEM768` / 可选 `Polar-LAC`）
- [聊天与群组模块设计](./docs/chat-module-design.md) — 单聊、群组、单方删除、60 秒严格撤回、图片与文件传输
- [跨端本地核心与可编程桌面端架构](./docs/client-api-architecture.md) — 共享 Rust 核心（本地 SQLite）+ 桌面端本地 HTTP API / CLI / 内置 MCP
- [抗量子特色功能计划与 TLS 切换规范](./docs/pqc-roadmap.md) — 量子保险箱、安全面板/安全纹、联署存证、能力令牌与双入口 TLS 切换状态机
- [增长期服务端演进方案](./docs/backend-stack-growth.md) — 未来多实例与云托管扩容参考

## 目录结构

```text
Yusuo/
├── apps/
│   └── site/                         # yusuo.online 静态发布页与开发日志
│       ├── index.html
│       ├── styles/main.css
│       ├── js/app.js                 # 同域快照优先 + GitHub 最新 Tag 校验 + 日志阅读器
│       ├── js/quantum-emblem.js      # 离散量子粒子图标（凝聚态 / 银河旋臂态 / 冲击波物理）
│       ├── data/latest-release.json  # GitHub Release / Tag 版本清单
│       ├── data/posts.json           # 开发日志文章数据
│       ├── assets/                   # 图标资源
│       └── Caddyfile                 # TLS 1.3 (X25519MLKEM768) 静态托管配置
├── docs/                             # 项目架构与模块开发文档
├── scripts/
│   ├── sync_github_release.py        # 零依赖同步 GitHub 最新 Release / Tag 脚本
│   └── server_sync_site.sh           # 服务器端原子拉取 GitHub 并自动带 commit 版本戳部署
├── .github/workflows/
│   └── sync-site-release.yml         # 推送 v* 标签或定时自动更新官网版本清单
├── source/svg/                       # 语梭品牌图标源文件
└── LICENSE                           # Apache License 2.0
```

## 官网自动同步部署

服务器可直接从本仓库主动拉取并更新 `/var/www/yusuo-site`（自动识别脚本所在的仓库目录，支持 `~/Yusuo` 与 `/opt/yusuo-repo`，并自动为静态资源写入 `?v=<git_sha>` 防止浏览器缓存错位）：

```bash
git clone --depth 1 https://github.com/dasixasdw/Yusuo.git ~/Yusuo
sudo bash ~/Yusuo/scripts/server_sync_site.sh
```

配合 `cron` 每 5 分钟自动拉取：

```bash
echo '*/5 * * * * root /home/ubuntu/Yusuo/scripts/server_sync_site.sh >> /var/log/yusuo-site-sync.log 2>&1' | sudo tee /etc/cron.d/yusuo-site-sync
sudo chmod 644 /etc/cron.d/yusuo-site-sync
```

## 许可证

本项目基于 [Apache License 2.0](./LICENSE) 开源。
