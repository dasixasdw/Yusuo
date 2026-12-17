# 语梭 Yusuo · Tauri v2 桌面端与移动端统一客户端

本目录承载 **Windows / macOS / Linux 桌面端** 与 **Android / iOS 移动端** 统一客户端，底层直接同进程静态链接共享 Rust 核心 [`crates/yusuo-core`](../../crates/yusuo-core)。

## 平台差异与安全红线

| 平台 | Rust Core 编译模式 | 本地 HTTP API / MCP | 默认媒体 LRU 缓存上限 |
| :--- | :--- | :--- | :--- |
| **桌面端**（Win/macOS/Linux） | `yusuo-core` + `desktop-api` | 监听 `127.0.0.1:<随机端口>` + `server.json` | **5 GiB** |
| **移动端**（Android / iOS） | `yusuo-core`（无 `desktop-api`） | **彻底禁用（零子进程、零监听端口）** | **1 GiB** |

## 常用构建命令（PowerShell 7）

```powershell
# 安装前端依赖
pnpm install

# 前端类型检查与构建
pnpm run build

# 桌面端开发与打包
pnpm run tauri:dev
pnpm run tauri:build

# 移动端初始化与构建（需本机配置 Android SDK/NDK 或 macOS Xcode）
pnpm run tauri:android:init
pnpm run tauri:android:dev
pnpm run tauri:ios:init
pnpm run tauri:ios:dev
```

## 移动端（Stage 7）已落地能力与构建说明

- **零监听端口共享核心**：Android / iOS 构建 `yusuo-core` 时关闭 `desktop-api` feature（`cargo check -p yusuo-core --no-default-features`），移动端不启动本地 HTTP API / MCP、不创建子进程，媒体 LRU 上限默认 1 GiB。
- **`yusuo://` 深度链接**：`src-tauri/src/mobile.rs` 提供严格白名单解析（`yusuo://chat/<conversation_id>`、`yusuo://group/join/<code>`、`yusuo://sandbox/<group_id>`）；宿主的 `receive_deep_link` 命令写入冷启动待处理队列并广播 `yusuo://deep-link` 事件，前端消费后直达会话。
- **离线推送唤醒契约**：`PushWakePayload` 禁止携带任何聊天正文字段（`content` / `text` / `message_text` 等），仅下发育会话路由 ID 与固定通知文案；推送令牌经 `save_push_registration` 本机持久化（TPNS / APNs / FCM）。
- **前台恢复增量同步**：前端监听 `visibilitychange`，回到前台后通过 Tauri 命令 `sync_now` 调用一次 `GET /v1/sync/delta?cursor=...` 追平。
- **CI**：`.github/workflows/mobile-ci.yml` 在 Ubuntu 上构建 arm64 debug APK，在 macOS 上验证 `aarch64-apple-ios` 核心静态编译。

### 本机前置条件

| 平台 | 要求 |
| :--- | :--- |
| Android | JDK 17、Android SDK Platform `37.0`、Build-Tools `36.0.0` + `37.0.0`、NDK `27.0.12077973`，并设置 `ANDROID_HOME` / `NDK_HOME`；执行 `rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android` |
| iOS | macOS + Xcode；执行 `rustup target add aarch64-apple-ios aarch64-apple-ios-sim` |

```powershell
# Android（在 apps/client 目录，gen/android 已提交，无需重复 init）
pnpm tauri android build --debug --target aarch64
# 产物：src-tauri/gen/android/app/build/outputs/apk/universal/debug/app-universal-debug.apk
# iOS（在 macOS 上）
pnpm tauri ios init --ci
pnpm tauri ios build --debug
```

> 已在本机完成 Android arm64 debug APK 构建验证（`aapt2 dump badging`：包名 `online.yusuo.client`、minSdk 24、targetSdk 37、launchable-activity `MainActivity`、`lib/arm64-v8a/libyusuo_client_lib.so`）。
>
> 需外部凭据/原生工程支持、尚未在本仓库闭环的部分：腾讯云 TPNS / APNs 真实下发（需服务端推送模块与厂商凭据）、Android `ACTION_SEND` / iOS Share Extension 原生分享扩展、Android Intent / iOS URL Scheme 到 `receive_deep_link` 的原生转发胶水（JNI/插件）、应用签名与商店上架。
