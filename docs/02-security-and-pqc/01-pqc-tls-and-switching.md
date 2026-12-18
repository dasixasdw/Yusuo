# 02-01 传输层双抗量子 TLS 1.3 网关与算法切换规范

> **上游核查（2026-12-18）**：公开 openHiTLS HEAD（`2f630257…`）的 TLS NamedGroup 尚无 PolarLAC，PQCP 当前仅提供实验性 KEM provider，`build_pqcp.sh --enable polarlac` 不等同于 TLS 1.3 混合组已可用。本文 `:8443 X25519 + Polar-LAC` 仍是目标规格，尚未实现或验收；不得用普通 TLS 代理冒充。详见 [Stage 9 进展记录](../07-roadmap-and-testing/03-stage9-progress-2026-12-18.md) 第十一节。

## 一、定位与设计目标

Yusuo 在传输层同时提供**工业标准化抗量子通道**与**国产实验抗量子通道**，既保障开箱即用的跨网络兼容性，又支持在客户端与服务端之间实测并运行 **`X25519 + Polar-LAC`** 混合抗量子 TLS 1.3：

1. **标准默认通道（`:443`）**：宿主机 **Caddy（Go 1.24+）** 终结 TLS 1.3 **`X25519MLKEM768`**（NIST FIPS 203 混合密钥封装，不兼容老节点时平滑回退 `X25519`）。
2. **实验 Polar-LAC 通道（`:8443`）**：**`openHiTLS + PQCP`** 独立 TLS 1.3 终结代理提供 **`X25519 + Polar-LAC`** 混合 `NamedGroup`，终结后透明转发至本机 FastAPI `127.0.0.1:8000`。
3. **双入口安全切换**：客户端在**登录界面**和**软件内设置**均支持切换算法；在软件内切换时**自动安全下线并退回登录页**（保留本地 SQLite 缓存，不丢聊天记录），确保从首包 `ClientHello` 起彻底切换连接池。

---

## 二、技术栈与依赖组件

| 侧别 | 组件 / 库 | 版本与构建参数 | 用途 |
| :--- | :--- | :--- | :--- |
| **服务端 `:443`** | **Caddy**（基于 Go 1.24+ 标准库 `crypto/tls`） | `>= 2.9` | 自动签发/续期 Let's Encrypt 域名与 IP 证书、默认开启 `X25519MLKEM768`、HTTP/2 & HTTP/3 |
| **服务端 `:8443`** | **openHiTLS + PQCP** | `build_pqcp.sh --enable polarlac` | TLS 1.3 终结网关（C/Rust 封装），注册 `X25519 + Polar-LAC` 混合组（IANA 私有实验区 `0xFE00–0xFEFF`） |
| **客户端默认栈** | **`rustls`（启用 `aws-lc-rs` 后端）** | `rustls >= 0.23` | 默认连接 `:443` 使用 `X25519MLKEM768` |
| **客户端实验栈** | **静态链接 `libhitls_tls` + `libpqcp`（Rust FFI）** | 同服务端对齐编译版本 | 开启实验模式时替代 `rustls` 连接 `:8443` 进行 `X25519 + Polar-LAC` 握手 |

---

## 三、服务端双网关实现细节

### 1. 证书零重复运维（共享 Caddy 证书）
- 仅由 Caddy 统一负责 ACME 申请与自动续期（存放在 `/var/lib/caddy/.local/share/caddy/certificates/...`）；
- `openHiTLS` 网关进程以**只读权限**挂载同一份 `fullchain.crt` 与 `privkey.key`，通过 `inotify` 监听文件变更实现证书热重载（`HITLS_CFG_LoadCertFile` / `HITLS_CFG_LoadKeyFile`），不额外维护第二套 ACME 客户端。

### 2. 可信内网头透传与防伪造
- **Caddy（`:443`）** 在反代至 `127.0.0.1:8000` 前：
  - 强制剥离外部客户端可能伪造的 `X-Yusuo-TLS-Group`；
  - 注入可信头：`X-Yusuo-TLS-Group: {tls_client_hello_server_name_or_group}`（映射为 `x25519mlkem768` 或 `x25519`）。
- **openHiTLS 网关（`:8443`）** 在 TLS 1.3 握手完成后：
  - 强制覆写 `X-Yusuo-TLS-Group: x25519-polarlac` 与 `X-Yusuo-TLS-Cipher`；
  - 支持 HTTP/1.1 Keep-Alive、SSE 长连接流式透传（禁用响应缓冲）与 WebSocket `Upgrade` 透明代理（服务聊天 WS 与群组沙箱 PTY/SSH 隧道）。
- **FastAPI（`127.0.0.1:8000`）**：仅绑定 `127.0.0.1`，读取 `X-Yusuo-TLS-Group` 记入请求上下文，并在登录响应与 `GET /v1/system/status` 中回传 `negotiated_tls_group` 供客户端安全面板实时核验。

### 3. 强制混合握手红线
- `:8443` 网关**禁止裸跑纯实验 Polar-LAC**，必须配置为 **`X25519 + Polar-LAC` 混合密钥交换**（共享密钥通过 HKDF 组合两者的共享秘密）：即使实验格密码未来发现理论弱点，通道仍保有经典 X25519 的完整密码学强度。

---

## 四、客户端双入口切换与自动退回登录页状态机

### 1. 两个切换入口规范
- **登录界面（登录前选择）**：登录按钮上方/侧边提供紧凑的「传输安全模式」选择器：
  - `standard`（默认）：标准抗量子 TLS 1.3 `X25519MLKEM768`（`api.yusuo.online:443`）
  - `polarlac_experimental`：实验抗量子 TLS 1.3 `X25519 + Polar-LAC`（`pqc.yusuo.online:8443`）
  - 附带**「连通性探测」**按钮（向对应端口 `/health` 发起 3 秒超时握手探针），防止在屏蔽 `:8443` 的企业/校园网下被锁死，支持一键切回标准模式。
- **软件内「设置 → 安全与抗量子实验室」**：选择另一模式后弹出确认弹窗，执行安全排空并**自动退出到登录界面**。

### 2. 软件内切换状态机

```mermaid
stateDiagram-v2
    state "已登录 (当前 TLS 栈运行中)" as LoggedIn
    state "切换确认弹窗" as ConfirmSwitch
    state "1. 优雅关闭 WS/SSE/HTTP/PTY 连接池并吊销旧 15min 令牌" as Draining
    state "2. 释放旧 TLS 上下文并持久化新 tls_profile (保留 SQLite 缓存)" as PersistingMode
    state "登录界面 (高亮新选中的 TLS 模式)" as LoginScreen
    state "新 TLS 1.3 握手 + ML-DSA-65 设备密钥快速重登" as Reconnecting

    [*] --> LoggedIn
    LoggedIn --> ConfirmSwitch: 设置中切换 TLS 算法
    ConfirmSwitch --> LoggedIn: 取消
    ConfirmSwitch --> Draining: 确认切换
    Draining --> PersistingMode: 旧通道清理完成
    PersistingMode --> LoginScreen: 自动退出到登录页
    LoginScreen --> Reconnecting: 一键本机密钥重登 / 常规登录
    Reconnecting --> LoggedIn: 握手与 negotiated_tls_group 校验通过
    Reconnecting --> LoginScreen: 握手超时或被防火墙拦截 (可一键切回标准模式)
```

### 3. 本地持久化与零数据丢失实现细节
1. **配置字段**：客户端本地 SQLite `app_config` 表持久化 `tls_profile`（`standard` | `polarlac_experimental`）与对应端点地址。
2. **安全退登清理范围**：
   - **必须清理**：内存中的 15 分钟对称 `access_token`、活跃 WebSocket / SSE / PTY 连接、旧 `reqwest`/`openHiTLS` TLS 连接池与会话票据（Session Tickets）。
   - **严禁清理**：本地 SQLite 聊天记录、草稿、`peer_cache`、媒体 LRU 缓存、以及系统安全区里的 `Ed25519 + ML-DSA-65` 设备私钥。
3. **秒级无感重登**：退回登录界面后，用户点击「使用本机设备密钥快速登录」，客户端在**全新的目标 TLS 1.3 信道**上直接完成一次 `POST /v1/auth/challenge` → `ML-DSA-65` 签名 → `POST /v1/auth/device/login`，无需重输密码或重新扫码，1 秒内恢复在线。
4. **通道强核验**：登录成功后客户端检查服务端返回的 `negotiated_tls_group`；若用户选了 `polarlac_experimental` 但服务端未回传 `x25519-polarlac`，客户端强制报错阻止静默降级。

---

## 五、关键错误码与验收标准

| 错误码 | 触发场景 | 客户端行为 |
| :--- | :--- | :--- |
| `TLS_PORT_BLOCKED` | `:8443` 握手 3 秒超时或 TCP RST | 登录页提示“当前网络可能拦截实验端口 8443”，提供「一键切回标准模式」按钮 |
| `TLS_GROUP_MISMATCH` | 服务端回传的 `negotiated_tls_group` 与所选模式不符 | 阻断建连并弹出降级安全告警 |

**验收测试要点**：
1. 使用抓包工具（Wireshark）验证 `:443` `ClientHello` 携带 `X25519MLKEM768`（`0x11EC`），`:8443` `ClientHello` 携带约定的 `X25519 + Polar-LAC` 混合 `NamedGroup`。
2. 模拟软件内切换：验证旧 WebSocket 立即断开、旧 15 分钟令牌失效返回 `401`、本地 SQLite 聊天与草稿 100% 保留、切回登录页后 1 次点击完成新通道重登。
3. 模拟外部伪造 `X-Yusuo-TLS-Group: x25519-polarlac` 请求 `:443`：验证 Caddy 成功剥离并覆写为真实协商组。
