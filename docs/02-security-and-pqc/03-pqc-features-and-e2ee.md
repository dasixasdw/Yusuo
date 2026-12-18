# 02-03 抗量子特色功能计划（#1/#3/#4/#6）与可选 E2EE

> **实现进展（2026-12-18）**：`.yusuo-proof` v1 核心双签构造/离线验真与 `yusuo proof verify` CLI 已落地（不含 openHiTLS FFI、SLH-DSA、跨设备背书链、服务端签发与 UI 导出）。量子保险箱已追加服务端授权 broker（接收方信封、撤销/过期/删除/拉黑失效、零拷贝 Range 下载），但客户端分块加密与真实 KEM 信封尚未实现，故仅为 #1 部分完成。本地 API 能力令牌已追加真实 Ed25519 + ML-DSA-65 签发/离线验签、精确 scope 强制、实时撤销与 CLI，#6 后端部分完成；Tauri 授权弹窗与持久 OS Keystore 未做。安全面板与 E2EE 仍未实现或未验收。详见 [Stage 9 进展记录](../07-roadmap-and-testing/03-stage9-progress-2026-12-18.md)。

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
  2. 文件按 **4 MB 分块**执行 `AES-256-GCM` 加密（每块 nonce 递增，AAD 绑定 `file_id || chunk_index || is_final` 防块重排/截断）；
  3. 密文走既有 5 GB 配额预占与 COS 分片预签名直传（按加密后真实字节计入配额）。
- **混合 KEM 密钥封装信封（`vault_envelopes`）**：
  - 使用用户主 KEM 公钥对（`X25519 + ML-KEM-768`，可选实验 `Polar-LAC`）封装 `DEK`，生成约 **1.2 KB** 信封存数据库；服务端仅见密文与信封，永远无法还原明文。
- **免口令跨人加密分享**：
  1. 用户 A 选择分享保险箱文件给好友 B；
  2. A 客户端在本地解封 `DEK`，从 `peer_cache` 取出已验证的 **B 的混合 KEM 公钥**，将 `DEK` 重新封装为专属授权信封 `envelope_for_B` 提交至 `POST /v1/vault/files/{id}/share`；
  3. 服务端**零拷贝复用同一份对象存储密文**并授予 B 临时下载权；B 客户端直接用自己私钥解封 `DEK` 本地解密，**全程无需口头传递压缩包密码**。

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
