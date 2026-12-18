# 02-03 抗量子特色功能计划（#1/#3/#4/#6）与可选 E2EE

> **平台范围决定（2026-12-18）**：iOS 与 macOS 支持计划已取消；交付与验收范围仅限 **Windows 桌面端 + Android 移动端**。

> **实现进展（2026-12-18）**：`.yusuo-proof` v1 核心双签构造/离线验真与 `yusuo proof verify` CLI 已落地（不含 openHiTLS FFI、SLH-DSA、跨设备背书链、服务端签发与 UI 导出）。量子保险箱已完成**单设备全链路**：服务端授权 broker（接收方信封、撤销/过期/删除/拉黑失效、零拷贝 Range 下载）+ 客户端真实密码核心（X25519+ML-KEM-768 1292B 信封、4 MiB 分块 AES-256-GCM、Windows DPAPI 私钥保护、离线 CLI、Python↔Rust 向量）+ **YusuoCore 云端加密上传/下载/重封装分享、本地 API、Tauri 命令与云盘 UI、签名公钥目录/`peer_cache` 物理核验**；真实 FastAPI+SQLite+本地磁盘端到端已通过。**V1.0 增量**：在线 `yusuo vault` CLI（login/logout、key、peers、upload/download/share/revoke）已对真实 FastAPI + 真实 headless Core 端到端通过；手动邀请的经认证 QUIC P2P 单文件直传（通道绑定、Ed25519+ML-DSA-65、流式校验）已落地并通过真实双进程 CLI 烟雾；Android Keystore（AES-256-GCM，StrongBox 优先/TEE 回退）已接入设备身份、能力种子与 Vault 主私钥并通过 arm64 APK 构建，但尚未真机运行验证。仍缺多设备信封扇出/恢复、二维码图形/自动核验、真实 Tauri 桌面人工验收、远端 COS/HTTPS 实网验收；Windows 仍为 DPAPI（非 TPM）、Linux 为 0600 开发回退、Android 为 Keystore，故 #1 仍为部分完成。设备身份为真实 Ed25519 + ML-DSA-65 并由安全区持久化；能力令牌签发种子已持久化，同一 `kid` 跨重启生效。尚未接入 Tauri 授权弹窗、无密码挑战登录/扫码背书与 TPM（iOS/macOS 支持计划已取消）；P2P 不含 mDNS/STUN/WAN/聊天；安全面板与 E2EE 仍未实现；E2EE 已改为**失败关闭**：拒绝新建 E2EE 群、拒绝向历史 E2EE 行发送明文/终端命令并加固沙箱互斥，不能把该加固表述为 E2EE 已交付。详见 [Stage 9 进展记录](../07-roadmap-and-testing/03-stage9-progress-2026-12-18.md)（最新第十四节）。

## 一、定位与范围

本文档定义 Yusuo 差异化的密码安全能力：
- **可选端到端加密（E2EE）**：默认关闭以兼顾群组远程沙箱与合规审核，允许用户针对私密单聊或私密小群按需开启；
- **已纳入计划的 4 项抗量子特色功能**：
  1. **#1 云盘「量子保险箱」与免口令加密分享**（P2）；
  2. **#3 可视化「密码安全面板 & 抗量子安全纹 & 握手测速」**（P2–P3）；
  3. **#4 对话/文件「抗量子联署存证」与离线验真（`.yusuo-proof`）**（P3）；
  4. **#6 桌面端本地 API / MCP「抗量子能力令牌」与插件签名生态**（P3–P4）。

底层密码原语统一复用 **`openHiTLS`**（内置标准 `ML-KEM-768`、`ML-DSA-65`、`SLH-DSA` 及 PQCP 实验 `Polar-LAC`）+ `AES-256-GCM` / `HKDF-SHA256`。

---

## 二、可选端到端加密（E2EE — 聊天与媒体）

### 1. 开启边界与互斥规则
- **单聊 / 小群可选开启**（`conversations.e2ee_enabled = true`）：创建会话时选择，或由双方/群主发起开启（开启后仅对后续新消息生效）。
- **明确互斥项**（客户端在开启弹窗中清晰告知）：
  - 开启 E2EE 的群组**不可同时开启云端 5 GB 远程沙箱**（沙箱容器需服务端可见工作区明文）；
  - E2EE 消息**不触发服务端网页链接预览抓取**，且**不送入云端 AI**（除非用户主动选中单条消息本地解密后发送给 AI）；
  - 客户端本地 SQLite **FTS5 全文搜索完全正常支持 E2EE 消息**（索引仅存在本机）。

### 2. 加密实现细节
- **单聊**：基于双方 `peer_cache` 中经 `ML-DSA-65` 认证的公钥执行混合密钥协商（`X25519 + ML-KEM-768`，实验模式可选 `Polar-LAC`）派生对称链密钥，逐条消息用 `AES-256-GCM` 加密（AAD 绑定 `conversation_id || msg_id || sender_device_id` 防跨会话替换）。
- **私密小群（Sender Keys）**：每位成员本地生成随机 256-bit `SenderKey`，通过两两混合 KEM 信封分发给当前群成员设备；**有成员被踢、退群或设备吊销时，服务端触发 `group.member_changed` 强制所有剩余成员轮换新 `SenderKey`**，保证前向/后向安全。
- **E2EE 媒体附件**：客户端先生成随机 256-bit `file_key` + `nonce`，本地分块 `AES-256-GCM` 加密后直传 `chat-media/`；`file_key` 与密文 `sha256` 放在加密后的消息体中随聊天下发。

---

## 三、功能 #1：5 GB 云盘「量子保险箱」与免口令加密分享

### 1. 解决痛点
5 GB 个人云盘中的证件、合同、私钥、核心源码需长期保密（10–30 年），面向“先截获、后解密”的量子计算威胁提供零知识静态防护。

### 2. 核心数据结构与加密流
- **分块流式零知识加密（防大文件 OOM）**：
  1. 客户端为每个保险箱文件生成随机 256-bit `DEK` 与 12 字节 `base_nonce`；
  2. 文件按 **4 MiB 分块**执行 `AES-256-GCM` 加密。**v1 已实现口径**：每块 nonce 为 `base_nonce XOR (chunk_index as u64 BE 右对齐到后 8B)`；AAD 绑定 `vault_id || chunk_index || is_final || chunk_plaintext_len || plaintext_size || plaintext_sha256`，防块重排/复制/截断/跨文件替换。服务端 `file_id` 在加密之后才生成，故 v1 用客户端随机 `vault_id` 取代原 `file_id` AAD，并由信封 AEAD 认证同一 `vault_id`；
  3. 密文走既有 5 GB 配额预占与 COS 分片预签名直传（按加密后真实字节计入配额）。
- **混合 KEM 密钥封装信封**：
  - 使用用户主 KEM 公钥对（`X25519 + ML-KEM-768`）封装 `DEK` 与认证元数据，生成固定 **1292B** 信封；服务端仅见密文与信封，永远无法还原明文。当前 owner 信封落库 `drive_files.vault_envelope`，接收方专属信封落库 `vault_share_grants.envelope`（不另建 `vault_envelopes` 表）。Rust Core 已在 `crates/yusuo-core/src/vault.rs` 实现真实封装/解封；`aws-lc-rs` 是当前密码实现，openHiTLS FFI 与实验 `Polar-LAC` 信封尚未接入。
- **免口令跨人加密分享**：
  1. 用户 A 选择分享保险箱文件给好友 B；
  2. A 客户端在本地解封 `DEK`，将同一 `DEK`/`base_nonce`/认证元数据用 **B 的混合 KEM 公钥**重新封装为专属授权信封 `envelope_for_B` 提交至 `POST /v1/vault/files/{id}/share`。生产流程（Core/Tauri/本地 API）从 `peer_cache` 选择对端公钥，要求该包由 B 的设备身份 Ed25519+ML-DSA-65 签名且默认已由用户核对 KEM/签名指纹（`physically_verified=true`）；公钥变化默认 409 并要求显式重新核验。离线 `yusuo vault rewrap` 仍保留“离线公钥包 + `--expected-recipient-fingerprint`”方式。二维码图形生成/扫码自动核验尚未实现；
  3. 服务端**零拷贝复用同一份对象存储密文**并授予 B 临时下载权；B 客户端直接用自己私钥解封 `DEK` 本地解密，**全程无需口头传递压缩包密码**。`YusuoCore` 已接通真实加密上传（单次/分片）、本人下载解密、重封装分享、收到分享下载解密与撤销；本地 API（精确 Scope）与 Tauri 命令/云盘 UI 已接入。仍待多设备信封扇出/跨设备恢复和真实桌面/远端 COS 验收。

---

## 四、功能 #3：可视化「密码安全面板 & 抗量子安全纹 & 测速」

### 1. 实时密码安全面板
点击客户端状态栏安全徽章展开，实时展示 4 项可验证指标：
1. **当前通信通路**：服务端中转 / 同局域网零服务器 QUIC / 跨公网 P2P 打洞；
2. **实测 TLS 1.3 协商组**：直接展示服务端回传校验的 `negotiated_tls_group`（`X25519MLKEM768` 或 `X25519 + Polar-LAC`）；
3. **本机设备身份与背书链**：`Ed25519 + ML-DSA-65` 公钥指纹及扫码背书来源设备；
4. **TLS 算法切换入口**：一键触发 [01-pqc-tls-and-switching.md](./01-pqc-tls-and-switching.md) 定义的安全下线与退回登录页重连流程。

### 2. 抗量子安全纹（Quantum Fingerprint）
- 复用官网 `apps/site/js/quantum-emblem.js` 的**离散量子粒子晶格视觉语言**；
- 将双方 `(sorted(userA_mldsa_pub || userA_kem_pub, userB_mldsa_pub || userB_kem_pub))` 计算 `SHA-256`，确定性映射为**对称量子粒子晶格图案 + 6 组 5 位数字校验码**；
- 双方线下见面扫码或语音核对一致后，在本地 SQLite 标记 `peer_cache.physically_verified = 1`，会话顶栏点亮「已物理核验」徽章；若未来对端公钥变动则立刻触发醒目告警。

### 3. 抗量子握手对比测速小工具
在「安全与抗量子实验室」提供一键实测：并行向 `:443`（`X25519MLKEM768`）与 `:8443`（`X25519 + Polar-LAC`）发起 5 次冷握手，图表展示当前网络下的真实 RTT、握手耗时（ms）与密钥交换字节开销对比。

---

## 五、功能 #4：对话/文件「抗量子联署存证」与离线验真

### 1. 业务流程与规范化摘要
适用于合同确认、报价验收、源码/成果交付等不可抵赖场景：
1. 任意一方对单条消息或附件发起「抗量子联署存证」；
2. 构造确定性规范化摘要（RFC 8785 Canonical JSON）：
   ```text
   digest = SHA-256("YUSUO-PROOF-V1|" || conversation_id || message_id || content_sha256 || attachment_sha256 || server_timestamp_iso8601)
   ```
3. 发起方与签署方设备分别使用 **`Ed25519 + ML-DSA-65`** 对 `digest` 签名；若勾选**「长期归档级存证（10–30 年）」**，额外调用 `openHiTLS` 附加无状态纯哈希签名 **`SLH-DSA`（FIPS 205）**。

### 2. 自包含存证包（`.yusuo-proof`）与一键离线验真
- 导出 `.yusuo-proof`（规范 JSON + 可选附带可读 PDF 摘要），内含原文或文件哈希、双方完整公钥与跨设备背书链、服务端时间戳签名以及双方多重签名；
- **完全离线验真**：任何人在任意一台语梭客户端拖入 `.yusuo-proof`（及原文件），**断网状态**下即可由 Rust Core 校验文件哈希、背书链与 `Ed25519 + ML-DSA-65`（及可选 `SLH-DSA`）签名，给出明确验真结论。

---

## 六、功能 #6：桌面本地 API「抗量子能力令牌」与插件签名生态

### 1. 抗量子能力令牌（Capability Token，P3）
- 升级 [01-rust-core-and-desktop-api.md](../06-client-and-platform/01-rust-core-and-desktop-api.md) 中的本地随机令牌：第三方脚本或 AI Agent（如 Antigravity / Cursor）首次连接桌面端 `127.0.0.1` API / MCP 时，弹窗由用户勾选精确权限（如 `chat:read`、`chat:send:conv_xxx`、`files:read`、`sandbox:exec:group_xxx`）与有效期；
- 桌面 Rust Core 用本机 `ML-DSA-65` 私钥签发结构化令牌（Header + Claims JSON + `ML-DSA-65` 签名），支持**离线自验签**、本地吊销列表一键撤销，全部写调用记入本地审计日志。

### 2. 社区插件与自动化脚本签名校验（P4）
- 桌面端加载外部自动化脚本包或插件前，强制要求附带 `manifest.json` + `manifest.mldsa.sig`（含所有脚本文件 SHA-256 清单与作者 `ML-DSA-65` 签名）；
- 验签不通过或清单外新增未签名文件一律拒绝加载，防范自动化生态投毒。
