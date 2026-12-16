# 语梭 Yusuo

面向 **桌面端（Windows / macOS）** 与 **移动端（iOS / Android）** 的本地优先通信软件。

官网 **[yusuo.online](https://yusuo.online)** 仅承担产品介绍、工程日志（Blog）与各平台客户端安装包分发，自动同步本仓库最新 GitHub Tag 与 Release。

## 目录结构

```text
Yusuo/
├── apps/
│   └── site/                         # yusuo.online 静态官网（Blog + 自动同步最新 Tag 下载页）
│       ├── index.html
│       ├── styles/main.css
│       ├── js/app.js                 # 同域快照优先 + GitHub 最新 Tag 实时校验
│       ├── data/latest-release.json  # GitHub Release / Tag 版本清单
│       ├── data/posts.json           # 工程日志文章数据
│       ├── assets/                   # 图标资源
│       └── Caddyfile                 # TLS 1.3 (X25519MLKEM768) 静态托管配置
├── scripts/
│   └── sync_github_release.py        # 零依赖同步 GitHub 最新 Release / Tag 脚本
├── .github/workflows/
│   └── sync-site-release.yml         # 推送 v* 标签或定时自动更新官网版本清单并可选部署
├── source/svg/                       # 语梭品牌图标源文件
└── LICENSE                           # Apache License 2.0
```

## 官网如何自动同步 GitHub 最新 Tag

官网采用**双层同步机制**，兼顾国内访问速度与 GitHub 实时性：

1. **自动构建同步（主链路）**：每次向仓库推送 `v*` 标签、发布 Release 或每 6 小时定时触发 `.github/workflows/sync-site-release.yml`，运行 `scripts/sync_github_release.py` 更新 `apps/site/data/latest-release.json`。如果配置了服务器部署变量（`ENABLE_SITE_DEPLOY=true` 及 `SERVER_HOST`、`SERVER_USER`、`SERVER_SSH_KEY`），会自动将 `apps/site/` 同步至服务器 `/var/www/yusuo-site`。
2. **浏览器侧实时校对（次链路）**：访客打开页面时先零延迟读取同域 `data/latest-release.json`，随后按需请求 GitHub API（带 10 分钟会话缓存，也可手动点击“同步最新 Tag”）检查是否有更新的 Tag 或 Release，并自动识别访客系统高亮对应安装包。

### 服务器手动同步最新 Tag

```bash
python3 scripts/sync_github_release.py --repo dasixasdw/Yusuo --output /var/www/yusuo-site/data/latest-release.json
```

如需将安装包下载链接指向腾讯云轻量对象存储 / CDN 镜像，可附带 `--mirror-base-url https://dl.yusuo.online/releases`。

## 许可证

本项目基于 [Apache License 2.0](./LICENSE) 开源。
