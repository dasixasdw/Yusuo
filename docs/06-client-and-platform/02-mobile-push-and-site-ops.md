# 06-02 移动端适配、离线推送与静态官网 / CI/CD 运维规范

> **平台范围决定（2026-12-18）**：iOS 与 macOS 支持计划已取消；移动端仅保留 **Android** 交付与 CI。本文中 iOS/APNs/XCFramework/App Store 等仅作为历史设计记录，不再实施或验收。

## 一、定位与范围

本文档涵盖两块面向终端分发与稳定运行的基础设施：
1. **移动端（Android）专属能力**：静态链接合规、腾讯云 TPNS 离线唤醒推送、`yusuo://` 深度链接、Android 系统分享、扫码背书桌面端与 1 GB 移动端本地 LRU 缓存护栏。
2. **静态官网发布页（`yusuo.online`）与 CI/CD 运维体系**：零构建依赖静态站、GitHub Tag/Release 自动同步、服务器原子防缓存更新脚本、腾讯云 TCR 个人版镜像构建一键部署以及国内全量合规备案清单。

---

## 二、移动端（Android）技术栈与实现细节

| 能力 | 选型与实现细节 |
| :--- | :--- |
| **共享核心静态链接** | 将 `crates/yusuo-core` 编译为 Android `.so`（`arm64-v8a` / `armeabi-v7a`），**无外部子进程、不开放本地监听端口**，满足国内安卓商店审核规范；iOS `XCFramework` 计划已取消 |
| **离线推送（TPNS）** | 接入 **腾讯云移动推送 TPNS**（聚合华为/小米/OPPO/VIVO/荣耀等 Android 厂商通道）；**推送负载绝不携带聊天明文正文**，仅下发「您有新消息 / 有人@了您」唤醒指令，点击后前台增量拉取；消息在 60 秒内撤回时下发静默撤回推送撤销通知栏。APNs/iOS 推送不再实现 |
| **后台长连接与重连** | 前台维持 25 秒心跳 WebSocket；App 切后台操作系统挂起网络后不强行保活省电；恢复前台第一时间调 1 次 `GET /v1/sync/delta?cursor=...` 瞬间补齐所有会话、撤回与群变动 |
| **扫码登录与跨端背书** | Android 移动端扫描桌面端登录二维码 → 校验指纹并弹窗确认 → 使用本机 Android Keystore（规划；当前为经校验的 0600 回退）内的 **`Ed25519 + ML-DSA-65`** 私钥为桌面端签发背书证书（见 [02-identity-auth-and-mldsa.md](../02-security-and-pqc/02-identity-auth-and-mldsa.md)）；iOS Secure Enclave 不再实施 |
| **系统级入口** | 注册 `yusuo://` 深度链接（直达指定会话、群沙箱工作区或邀请码入群）；接入 Android `ACTION_SEND` 系统分享菜单，可直接将外部文件发往群聊、个人备忘或 5 GB 群工作区；iOS Share Extension 不再实施 |
| **移动存储与流量护栏** | 本地媒体 LRU 缓存默认上限 **1 GB**（可在设置调整与一键清空）；默认只加载 ThumbHash + `thumb.webp` 缩略图，非 Wi-Fi 下大文件需手动点击下载；短语音采用 Opus 编码节省移动流量 |

---

## 三、静态官网发布页（`yusuo.online`，已落地）

网页端不承担通信会话，专注安装包分发、抗量子架构介绍与开发日志发布：

### 1. 现有实现架构（`apps/site/`）
- **零外部 CDN 与零打包依赖**：原生 HTML5 + CSS3 + ES Modules，保障中国大陆网络秒开与离线友好。
- **离散量子粒子品牌图标**（`apps/site/js/quantum-emblem.js`）：将 `source/svg/yusuo-icon-indigo.svg` 重建为双态物理粒子系统——**相干凝聚态**（核外成核、科里奥利螺旋内吸、欠阻尼晶格吸附、径向冲击波与指针动量传递）与 **银河离散态**（3D 倾角四旋臂对数螺旋星系与星云辉光），内置移动端 `touch-action: pan-y`、紧凑密度与 `IntersectionObserver` 离屏暂停。
- **双协议域名与 IP 兼容**：宿主机 Caddy 同时挂载 `https://yusuo.online`（Let's Encrypt 域名证书）与 `https://1.12.238.52`（Let's Encrypt `shortlived` IP 证书 + `default_sni 1.12.238.52`），统一开启 TLS 1.3 `X25519MLKEM768`。

### 2. GitHub Tag / Release 自动同步与服务器原子部署
- **清单同步**：`.github/workflows/sync-site-release.yml` 在推送 `v*` 标签、发布 Release 或每 6 小时定时运行 `scripts/sync_github_release.py`（支持 Releases + 自动回退最新 Git Tag + 可选腾讯云 COS/CDN `--mirror-base-url`），更新 `apps/site/data/latest-release.json`（含 `SHA256SUMS` 与 `ML-DSA` 签名链接）。
- **服务器一键原子同步**：轻量服务器上运行 `sudo bash ~/Yusuo/scripts/server_sync_site.sh`（可配 5 分钟 `cron`），自动以仓库属主身份 `git pull`、为 CSS/JS 注入 `?v=<git_sha>` 防止 Caddy 24h 强缓存错位，并以 `rsync --delete` 原子同步至 `/var/www/yusuo-site`。

---

## 四、服务端镜像 CI/CD 一键部署（GitHub Actions + 腾讯云 TCR 个人版）

```mermaid
flowchart LR
    Push["推送 main 或 v* Tag 到 GitHub"] --> CI["GitHub Actions: Ruff + basedpyright + pytest + Docker Build"]
    CI --> Sign["发版 Tag 时生成 SHA256SUMS + ML-DSA 签名"]
    CI --> TCR["推送服务端镜像至腾讯云 TCR 个人版 (国内极速拉取)"]
    TCR --> Deploy["轻量服务器拉取镜像 + alembic upgrade head + docker compose up -d"]
    Deploy --> Prune["健康检查 /health 通过后 docker image prune -f 清理旧镜像"]
```

- **单机滚动发布细节**：
  1. 宿主机 `.env` 严格设为 `0600` 权限保存 `DATABASE_URL`、`YUSUO_MASTER_KEY`、COS 凭据、TPNS 密钥；
  2. 每次发版先执行一次 `pg_dump` 增量保护备份，再运行 `alembic upgrade head` 迁移，最后重启 FastAPI 容器；
  3. Docker Compose 为所有容器配置日志上限（`max-size: 20m`, `max-file: 5`），避免日志打满轻量服务器系统盘。

---

## 五、国内上线合规检查清单

| 合规项 | 适用范围 | 阶段要求 |
| :--- | :--- | :--- |
| **域名 ICP 备案** | `yusuo.online` / `api.yusuo.online` | 已处于备案期，通过后对外公开域名入口 |
| **公安联网备案** | 官网与业务域名 | ICP 备案下来后 30 日内完成 |
| **移动端 APP 备案** | 安卓应用商店 | Android 移动端正式上架前必须完成（工信部 APP 备案）；iOS App Store 计划已取消 |
| **内容安全与敏感词审核** | 公开群聊图片/贴纸/AI 问答 | 接入腾讯云内容安全（TMS/IMS），群主与超管具备举报/处置闭环 |
| **生成式 AI 服务登记** | 面向国内公众开放云端 AI 对话 | 接入已备案国产大模型（如混元/通义/DeepSeek 等）并按属地网信要求履行登记 |
