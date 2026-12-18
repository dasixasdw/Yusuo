# 语梭 Yusuo

面向 **Windows 桌面端** 与 **Android 移动端** 的本地优先通信软件。iOS 与 macOS 支持计划已于 2026-12-18 取消，后续开发、CI 与验收仅面向 Windows 桌面端 + Android 移动端。

> **V1.0.0 未签名预览已发布**：版本号已统一为 `1.0.0`，在线 `yusuo vault` CLI、经认证的 QUIC P2P 文件直传与 Android Keystore 已落地，最终功能提交 `e4890f7` 的 Server / Client & Rust Core / Mobile Android CI 全部通过。Release 附件为 **未签名** Windows x64 NSIS 安装包、**debug 预览** Android universal APK 与 `SHA256SUMS`（[v1.0.0 发布页](https://github.com/dasixasdw/Yusuo/releases/tag/v1.0.0)）；**无正式代码签名/发布签名，Android Keystore 尚未真机验收**。范围、实测证据、已知边界与正式签名发行清单以 [V1.0.0 发布说明（未签名预览）](./docs/07-roadmap-and-testing/04-v1.0-release-notes.md) 为准。

官网 **[yusuo.online](https://yusuo.online)** 作为官方发布页与开发日志静态站，内置离散量子粒子语梭图标，并自动同步本仓库最新 GitHub Tag 与 Release 安装包。

## 开发文档

项目文档分为 **线性执行与强约束规范（编码必读）** 与 **7 大工程域深度参考（13 份）**，总索引见 [`docs/README.md`](./docs/README.md)：

- **00 · 线性开发与强约束规范（必读）**：[工程规范手册（技术栈/接口/命名/注释）](./docs/00-linear-dev-guide/01-engineering-standards.md) · [Stage 0–10 线性施工手册](./docs/00-linear-dev-guide/02-linear-development-playbook.md) · [部署与故障应急运维手册](./docs/00-linear-dev-guide/03-operations-and-maintenance-runbook.md)
- **01 · 总体架构与演进**：[全局系统架构与技术栈总览](./docs/01-architecture/01-system-overview.md) · [增长期扩容演进方案](./docs/01-architecture/02-growth-evolution.md)
- **02 · 抗量子安全体系**：[双抗量子 TLS 1.3 网关与切换规范](./docs/02-security-and-pqc/01-pqc-tls-and-switching.md) · [`ML-DSA-65` 身份认证与审计](./docs/02-security-and-pqc/02-identity-auth-and-mldsa.md) · [抗量子特色套件（#1/#3/#4/#6）与可选 E2EE](./docs/02-security-and-pqc/03-pqc-features-and-e2ee.md)
- **03 · 即时通信与 P2P**：[聊天核心、统一增量同步与 14 项现代体验](./docs/03-messaging-and-sync/01-chat-core-and-sync.md) · [用户层 Peer 缓存与三级 P2P 直连](./docs/03-messaging-and-sync/02-p2p-peer-cache.md)
- **04 · 存储与清理**：[100 GB 对象存储、5 GB 个人云盘与双层定时清理](./docs/04-storage-and-media/01-storage-drive-and-cleanup.md)
- **05 · 沙箱、AI 与超管**：[群组 5 GB 远程办公沙箱与本地终端协同](./docs/05-sandbox-ai-and-admin/01-group-remote-sandbox.md) · [唯一云端 OpenAI 网关与默认超级管理员](./docs/05-sandbox-ai-and-admin/02-ai-gateway-and-super-admin.md)
- **06 · 跨端与运维**：[共享 Rust 核心与可编程桌面端 API / MCP](./docs/06-client-and-platform/01-rust-core-and-desktop-api.md) · [移动端推送、静态官网与 CI/CD 合规](./docs/06-client-and-platform/02-mobile-push-and-site-ops.md)
- **07 · 路线与测试**：[P0–P4 交付路线图与测试验收矩阵](./docs/07-roadmap-and-testing/01-delivery-roadmap-and-qa.md)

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
│   ├── client-ci.yml / mobile-ci.yml / server-ci.yml  # 质量门禁（mobile-ci 仅 Android debug APK）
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
