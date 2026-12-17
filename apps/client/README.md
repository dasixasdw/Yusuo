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
