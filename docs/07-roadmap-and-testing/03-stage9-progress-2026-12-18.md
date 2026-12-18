# Stage 9 进展记录：真实混合验签、量子保险箱全链路、签名公钥目录与平台安全区密钥（2026-12-18）

> **平台范围决定（2026-12-18）**：已按用户要求**取消 iOS 与 macOS 支持计划**。后续开发、CI 与验收只面向 **Windows 桌面端 + Android 移动端**；本文中保留的 iOS/macOS CI 记录、兼容 cfg 与安全区规划仅作历史证据，不再作为交付承诺。详细变更见第十三节第 5 小节。

> **结论先行**：本轮完成了 Stage 9 的密码学信任根增量，但 **Stage 9 整体尚未通过出口验收**。  
> 已落地的是真实 FIPS 204 ML-DSA-65 + Ed25519 验签/签名原语，以及可独立运行的 v1 联署存证离线验真链路；
> `openHiTLS + PQCP` 网关、Polar-LAC 双 TLS 切换、设备挑战登录/扫码背书全链路、P2P 与其余 Stage 9 交付物仍未完成，详见第五节与第十三节。
> 后续已追加 **量子保险箱服务端授权 broker**、**本地 API 混合签名能力令牌**、**E2EE/沙箱失败关闭加固**、**量子保险箱客户端真实分块加密/混合 KEM 信封**，以及第十三节的 **Vault 云端/本地 API/Tauri 产品化、签名公钥目录/peer_cache、真实设备身份与持久化能力签发密钥**（第五节表格保留最初审计状态，最新状态以第八至十四节为准）。
> **V1.0 增量**（第十四节）：在线 `yusuo vault` CLI、经认证的 QUIC P2P 文件直传、Android Keystore 保护；按用户决定，其余未完成 Stage 9 项暂缓，版本冻结为 `1.0.0`（发布说明见 [04-v1.0-release-notes.md](./04-v1.0-release-notes.md)）。

## 一、推进背景与审计发现

Stage 8 真实验收完成后，对 Stage 9 规范（`02-01`、`02-03`、`03-02`）和现有代码逐项对照，发现两个必须先修的安全缺口：

1. **服务端 ML-DSA-65 仍是结构占位**：`StructuralMlDsaVerifier` 只检查 1952B 公钥与 3309B 签名的长度/非零性，任意非零 3309B 字节串都能通过服务端后量子半签。  
   → 已由真实 FIPS 204 验签替换，生产默认路径不存在“只检查长度”的降级开关。
2. **Rust Core 没有可用的真实混合签名原语**：已有设备身份仍是随机字节占位，不能生成或验证真实后量子签名。  
   → 已新增独立 `crypto` 模块（Ed25519 + ML-DSA-65 真实签名/验签）并通过 `.yusuo-proof` 离线验真 CLI 首次接入用户可调用路径。

本轮的密码库实现是 **cryptography 51.0.1（服务端）** 与 **aws-lc-rs 1.19.0 / AWS-LC（Rust Core）**，二者均实现了标准 FIPS 204 ML-DSA-65。  
**它们不是 `openHiTLS + PQCP`**：规范锁定的 openHiTLS FFI/`X25519 + Polar-LAC` 网关仍未接入，本文不将本轮结果计作该部分的替代验收。

## 二、本轮已落地

### 1. 服务端真实 Ed25519 + ML-DSA-65 混合验签

- 文件：`apps/server/src/yusuo_server/modules/auth/verifier.py`
- 删除 `StructuralMlDsaVerifier`；新增 `MlDsa65Verifier`，通过 `cryptography.hazmat.primitives.asymmetric.mldsa.MLDSA65PublicKey` 对原始签名和消息执行真实验签。
- `HybridSignatureVerifier` 默认即使用真实 ML-DSA-65，同时保留 Ed25519 真实验签；两个算法都必须通过。
- 长度不合法、非规范公钥、错误消息或签名任一比特被篡改均拒绝。
- 登录挑战、扫码背书、高危操作二次签名与沙箱重置审计等所有调用路径自动切换到真实验签，无需新增业务接口。
- 依赖下限升至 `cryptography>=51.0.0`；`uv.lock` 仍锁定 51.0.1，CI 使用 `uv sync --frozen`。
- 测试端 `VirtualDevice` 改为生成真实 Ed25519 + ML-DSA-65 密钥并签名；所有旧测试中的确定性测试替身已删除，不再存在绕过真实 ML-DSA-65 的测试后门。

新增回归 `test_ml_dsa_65_verifier_requires_real_fips204_signature` 明确验证：

- 真实签名通过；
- 旧实现会误接受的 `b"\x01" * 3309` 被拒绝；
- ML-DSA-65 签名首字节翻 1 bit、消息追加字节、换另一把 ML-DSA-65 公钥均被拒绝。

既有无密码登录测试继续验证 Ed25519 段和 ML-DSA-65 段分别被翻 1 bit 时返回 `403 AUTH_SIGNATURE_INVALID`。

### 2. Rust Core 真实混合密码学原语

- 文件：`crates/yusuo-core/src/crypto.rs`
- `HybridSigningKey::generate()`：使用操作系统 CSPRNG 通过 AWS-LC 生成 Ed25519 + ML-DSA-65 密钥对。
- `HybridSigningKey::sign()`：对同一消息生成 64B Ed25519 签名与 3309B ML-DSA-65 签名。
- `HybridPublicKey::verify()`：先验 Ed25519，再验 ML-DSA-65；长度或任一签名无效即 `false`，不提供“只检查长度”的 fallback。
- `HybridPublicKey::fingerprint_sha256_hex()`：带 `YUSUO-HYBRID-PUB-V1|` 域分离的混合公钥指纹。
- 私钥类型不实现 `Debug`/`Serialize`，错误信息不回显种子；本模块无 `unsafe`。
- 新增依赖固定为 `aws-lc-rs = 1.19`（`aws-lc-sys`、`alloc`、`prebuilt-nasm`，关闭不需要的默认特性）。  
  说明：这是 FIPS 204 算法实现；当前启用的是非 FIPS 模块构建，不能表述为“已完成 FIPS 140 认证模块验收”。Windows 构建使用该 crate 自带校验和固定的预编译 NASM 对象；其他平台由 AWS-LC 的正常 C 构建路径处理。

### 3. `.yusuo-proof` v1 自包含存证与完全离线验真

- 文件：`crates/yusuo-core/src/proof.rs`、`apps/cli/src/main.rs`
- 命令：

```powershell
yusuo --json proof verify signed.yusuo-proof `
  --content contract.txt --attachment brief.pdf
```

`proof verify` 不读取 `server.json`、不启动 Core、不访问网络、不要求登录；它只读给定文件并调用 Rust Core 的离线验真函数。`--content` 与 `--attachment` 均可省略；省略时报告对应字段为 `null`，不会虚报原件已核验。

**v1 文档结构**（严格字段，`deny_unknown_fields`，最大 1 MiB）：

- `format = "yusuo-proof"`、`version = 1`、`digest_algorithm = "SHA-256"`；
- `claim`：`conversation_id`（UUIDv7）、`message_id`（UUIDv7）、`content_sha256`、`attachment_sha256`、`server_timestamp`；
- `digest`：按下述公式重算的摘要；
- `signers`：`initiator`、`counterparty`、`server_timestamp` 三个角色各一个，每个含 `user_id`、`device_id` 与 Ed25519/ML-DSA-65 公钥、签名。

**已签署声明摘要**（沿用规范公式）：

```text
SHA-256("YUSUO-PROOF-V1|" || conversation_id || message_id ||
        content_sha256 || attachment_sha256 || server_timestamp)
```

v1 强制两个 UUID 为规范 36B 形式、两个摘要为 64B 小写十六进制、时间戳为 24B 毫秒精度 UTC `YYYY-MM-DDTHH:MM:SS.sssZ`，因此无分隔符直接拼接也能唯一解析字段边界。无附件时 `attachment_sha256` 必须是 64 个 ASCII `0` 的保留值，不能与真实文件混淆。

**签名绑定**（在规范摘要基础上补强）：

```text
YUSUO-PROOF-SIGNER-V1|role|user_id|device_id|digest_hex
```

每个角色分别用自己的 Ed25519 与 ML-DSA-65 私钥签名上串。这样同一有效签名不能仅靠重排/改标 JSON 角色被冒充为另一方或服务端；同时也强制三个角色使用不同用户（双方）、不同设备与不同公钥指纹。验真时不信任文件中的任何 `valid` 字段，而是重算摘要、检查角色完备性并逐角色双验签。

**原件复核**：`--content` / `--attachment` 以 64 KiB 分块流式计算 SHA-256，不把大文件整体读入内存；与签署摘要不一致时命令以非零状态退出。

**跨语言互操作证据**：

- [固定测试向量](../../crates/yusuo-core/tests/data/proof-v1-cross-language.json) 由 `scripts/generate_stage9_proof_fixture.py` 用 `cryptography 51` 的 Ed25519 + ML-DSA-65 真实实现签名生成；Rust 离线验真测试读取该文件并通过。摘要：`9c6c57e68cc26000c7a9a2a53e6570ccb12464373cc32833c1bbff4c9191757d`。
- 反向由 Rust `stage9_proof_interop` 示例用 AWS-LC 真实签名生成 JSON，再由同一 Python/cryptography 实现独立验签三个角色的双签名；结果为 3/3 通过。
- 上述固定种子全部是公开测试常量，不对应任何真实设备或生产密钥。

## 三、本轮验证结果（2026-12-18，本机 Windows）

| 门禁 | 命令 | 结果 |
| :--- | :--- | :--- |
| 服务端 pytest | `apps/server/.venv/Scripts/python.exe -m pytest -q` | **44 passed**（原 43 + 新回归 1） |
| 服务端 Ruff | `ruff check src tests` / `ruff format --check src tests` | 通过 |
| 服务端 strict types | `basedpyright --pythonpath .venv/Scripts/python.exe` | **0 errors, 0 warnings, 0 notes** |
| Rust 格式 | `cargo fmt --all -- --check` | 通过 |
| Rust 严格 lint | `cargo clippy --workspace --all-targets --offline -- -D warnings` | 通过 |
| Rust 全量测试 | `cargo test --workspace --offline` | **24 passed**（core 18、client 3、CLI 3） |
| Mobile 特征 | `cargo check -p yusuo-core --no-default-features --offline` | 通过 |
| CLI 正向验真 | 对 Python 生成向量执行 `--json proof verify` | `valid=true`、三方角色齐全、摘要一致；提供原文/附件后 `content_verified=true`、`attachment_verified=true` |
| CLI 反向测试 | 翻转 `counterparty.mldsa65_sig` 的 1 bit 后再次执行 | 退出码 1；报错“counterparty 的 Ed25519 + ML-DSA-65 混合验签未通过” |

环境说明：Windows 沙箱令牌无法让 pytest 访问自己按 0700 创建的临时目录，因此服务端全量测试与 basedpyright 在用户批准的更高权限单次调用中执行；未改系统 ACL。测试夹具用临时目录均在运行后清理。

### GitHub Actions 远端复核（提交 `54cf665`）

本机 Windows 门禁通过后已推送 `main`，同一提交的三条工作流全部成功：

| 工作流 | 结果 | 运行链接 |
| :--- | :--- | :--- |
| Server CI（Ruff / basedpyright / pytest；Dockerfile 构建） | **success** | <https://github.com/dasixasdw/Yusuo/actions/runs/50264922034> |
| Client & Rust Core CI（Linux rustfmt / strict Clippy / no-default-features / 全量 Rust 测试 / 前端） | **success** | <https://github.com/dasixasdw/Yusuo/actions/runs/50264921936> |
| Mobile CI（Android arm64 debug APK、iOS aarch64 静态编译检查） | **success** | <https://github.com/dasixasdw/Yusuo/actions/runs/50264922076> |

这补充证明本轮引入的 `aws-lc-rs` 真实 ML-DSA-65 依赖可在 Linux、Android NDK 与 iOS 交叉编译路径通过；不改变“Stage 9 整体未完成”的结论。

## 四、检查到的既有能力（不重复计作本轮新增）

- `TlsProfile`、`switch_tls_profile` 与本地 SQLite 保留的状态机骨架已存在，但只证明“切换配置档清理内存会话并保留本地数据”，**不证明真实 Polar-LAC 握手**。
- `yusuo sandbox proxy` CLI 隧道入口已存在；本轮未在真实 VS Code/Cursor Remote-SSH 上重跑验收，不计入本轮通过项。
- `drive_files.vault_envelope` 字段最初仅落库、不上传回读；后续增量已补齐服务端授权 broker，见第八节。客户端真实 KEM 信封/分块加密仍未实现。

## 五、尚未完成 / 不得宣称通过的 Stage 9 边界

| Stage 9 交付项 | 状态 | 缺失或未验证内容 |
| :--- | :--- | :--- |
| `openHiTLS + PQCP` `:8443` 混合 TLS 网关 | **未完成** | 尚无网关部署代码、证书 `inotify` 热重载、共享 Caddy 证书、真实 `X25519 + Polar-LAC` ClientHello 或 Wireshark 验收 |
| 标准 `:443` X25519MLKEM768 网关实测 | 未完成 | 本轮未部署 Caddy / 未抓包；不能把 TLS1.3 配置档名称当作握手实测 |
| 客户端双 TLS 栈与安全切换 | 部分骨架 | 未接入真实 Polar-LAC TLS 栈；未验证 3 秒端口探测、降级阻断、旧连接/旧令牌即时失效及一键新信道重登 |
| ML-DSA-65 设备身份全量激活 | **部分完成（真实密钥与安全区持久化已落地）** | 服务端真实验签、Rust 签名原语完成；第十三节已将 `YusuoCore::ensure_device_identity` 替换为真实 Ed25519 + ML-DSA-65 身份密钥，私钥种子存入 Windows DPAPI / 非 Windows 0600 安全存储，并用于签发 Vault 公钥包。仍未接入无密码设备挑战登录/续期、扫码背书、高危操作二次签名与设备吊销广播；Windows 以外仍为软件回退（Android Keystore/TPM 待接入；iOS/macOS 支持计划已取消）；未使用 openHiTLS |
| Release `SHA256SUMS` ML-DSA 签名与更新器验签 | 未完成 | 无发布签名、更新器强制验签或移除伪造签名测试 |
| #1 量子保险箱与免口令分享 | **部分完成（真实单设备云端/本地 API/Tauri 流程已接通）** | 已实现服务端信封 broker/零拷贝授权、客户端真实密码核心，以及第十三节的签名公钥目录、`peer_cache` 物理核验、真实上传（含分片）/下载解密/重封装分享/撤销全链路、本地 API 与 Tauri 命令/云盘 UI。仍缺：跨设备恢复/多设备信封扇出、二维码图形与自动物理核验、真实 Tauri 桌面运行时人工验收与远端 COS/HTTPS 实网验收；非 Windows 仍为 0600 回退，不计作 #1 完整出口验收 |
| #3 安全面板 / 量子安全纹 / 握手测速 | 仅旧状态骨架 | 无实际 P2P 路径指标、无真实协商组 UI、无双方公钥指纹与物理核验状态、无并行冷握手测速 |
| #4 联署存证 | **部分完成** | 新核心 v1 可离线双签验真且已接入 CLI；尚未接入真实消息/附件一键导出、UI 拖入验真、服务端可信时间戳签发与签名、完整跨设备背书链、可选 SLH-DSA，未完成真实客户端全流程验收 |
| #6 本地 API 抗量子能力令牌 | **部分完成（签发密钥已安全区持久化）** | 已实现真实 Ed25519 + ML-DSA-65 能力令牌、REST/MCP 精确 scope（含可委派 Vault scope）、实时撤销、CLI 自验签；第十三节将签发种子迁入 Windows DPAPI / 非 Windows 0600 安全存储，同一 `kid` 跨重启保留有效令牌且撤销持续生效。尚未接入 Tauri 授权弹窗、Android Keystore/TPM 与插件签名生态；旧 `server.json` 随机令牌仍为全权限所有者 |
| Remote-SSH（VS Code / Cursor） | 未本轮验收 | 仅有既有 `sandbox proxy` 入口；不等同于真实远端产品成功接入 |
| 可选 E2EE（Sender Keys） | **未交付，但已改为失败关闭** | 客户端加密协议、Sender Keys/KEM 信封/成员轮换仍未实现；已拒绝新建 `e2ee_enabled=true` 群并禁止向历史 E2EE 行发送任何明文或终端命令，沙箱访问也拒绝；详见第十节 |
| 用户层 `peer_cache` 三级 P2P QUIC | **缓存层完成；P2P 传输未完成** | 第十三节已新增 SQLite `peer_cache`、ML-DSA-65 + Ed25519 签名公钥包、TOFU/物理核验/密钥变更告警/选择逻辑，并用于保险箱分享接收方公钥。仍未实现 mDNS 隐私指纹、STUN 信令、`quinn` 直连握手/文件流、24h 自动吊销刷新或 2 秒服务端降级；无 500 MB 断网秒传验收 |

## 六、建议的下一增量（按安全依赖优先）

1. **在 Linux 构建环境验证 openHiTLS + PQCP**：锁定源码版本/提交与构建参数（`--enable polarlac`），先对真实 ClientHello 抓包，再开发 `apps/pqc-gateway` 的 TLS 终结、证书热重载和可信头覆写；不能用普通 TLS 反向代理冒充该验收。
2. **迁移设备私钥到平台安全区**：在 Rust Core 增加最小 KeyStore 抽象与 Windows DPAPI/TPM 实现，随后把真实密钥生成/挑战签名接入注册、无密码登录与二维码背书；用 Rust 客户端对真实服务端跑通跨语言混合验签。
3. **补全 `.yusuo-proof` 产品闭环**：服务端时间戳签名端点、真实会话/附件的导出接口与桌面拖入/CLI 验真、设备背书链递归校验、SLH-DSA 可选签名；随后才可尝试宣称 Stage 9 的离线验真出口验收通过。
4. **继续 #6、#3、保险箱、E2EE、P2P**：每项均先补服务端/本地 Schema 与负向测试，再开展真实双端网络验收；P2P 的 500 MB 断外网/2 秒回退必须单独留存证据。

## 七、结论口径

本轮可以准确表述为：

> 已将服务端 Ed25519 + ML-DSA-65 验签从结构占位升级为真实 FIPS 204 验证，并在 Rust Core 建立真实混合签名原语与可离线运行的 `.yusuo-proof` v1 验真 CLI；本地质量门禁与服务端全量回归通过。

本轮不能表述为：

- “Stage 9 已完成 / 通过出口验收”；
- “openHiTLS + PQCP / Polar-LAC 网关已接通”；
- “Wireshark 已验证双抗量子握手、500 MB 局域网 QUIC 秒传、VS Code Remote-SSH 已验真”；
- “私有 ML-DSA 能力令牌 / 量子保险箱 / E2EE / P2P 已交付”。

## 八、后续增量：量子保险箱服务端授权 broker（2026-12-18）

### 1. 已交付

- **数据库**：新增 `vault_share_grants` 表（Alembic `0008`，可逆）：`file_id` / `grantor_id` / `recipient_id`、64–6144B 不透明 `envelope`、`envelope_version = x25519-mlkem768-v1`、`created_at` / `expires_at` / `revoked_at`。约束分享双方不同、信封长度有界、到期晚于创建；索引支持接收方有效授权与来源文件查询。
- **服务**：新增 `storage/vault_service.py`。服务端只做授权与密文代理，**不保存 DEK、不解封信封、不宣称验证了信封的密码学内容**。
- **API**：
  - `GET /v1/vault/files/{file_id}/envelope`：仅文件所有者读回自己上传的本地解封信封；通用 `/v1/files` 列表不暴露该字段。
  - `POST /v1/vault/files/{file_id}/share`：仅 active 保险箱文件所有者、仅向已接受且双向未拉黑好友、禁止自分享；校验一致 Base64、信封 64–6144B 非零、版本和 1h–7d TTL；返回接收方授权记录（不把接收方信封回显给发起方）。
  - `GET /v1/vault/shares?direction=received|sent`：只列当前用户仍有效的授权；接收方得到专属信封与下载端点；撤销/过期/删除/拉黑自动隐藏。
  - `DELETE /v1/vault/shares/{grant_id}`：仅发起方可撤销，幂等保留首次 `revoked_at`。
  - `GET /v1/vault/shares/{grant_id}/content`：仅接收方；每次实时重验授权、来源文件 active、双方未拉黑、发起方可用，再经既有流式代理读取**同一 object_key 原密文**，支持 Range，不执行 `CopyObject`、不新增配额占用。
- **上传/生命周期加固**：
  - `is_vault=true` 必须提供合法信封；非保险箱文件拒绝携带信封；信封不合法、全零或超限拒绝。
- 保险箱上传禁用 SHA-256 秒传及同 Key 覆盖，每次生成独立 `/vault/<uuid>/blobs/...` 对象 Key。客户端 v1 实际以客户端生成的 `vault_id` 作为 AAD（见第十二节），不绑定服务端 `file_id`；因此服务端无需为了 AAD 二次改 ID，但保留独立对象 Key 避免同 SHA 对象复用歧义。
  - 软删除、永久删除、到期回收站清理均在**同一事务**撤销相关授权；恢复 active 不会复活已撤销授权。
  - 拉黑双方任一方向时永久撤销双方现存保险箱授权，解除拉黑不能复活旧授权；授权后新拉黑同样阻断读取。
  - JSON 信封/授权响应携带 `Cache-Control: private, no-store`；原密文下载保留 `attachment`、`nosniff` 与 `private, no-store`。
- **契约**：重新生成 `apps/server/openapi.json`（新增 5 个 `/v1/vault/*` 路由与模型），未手改生成文件。

### 2. 自动化验收

- 新增 `tests/test_vault_stage9.py` 三个集成测试，真实注册/登录/好友申请/拉黑/上传/下载全走生产 ASGI 路由：
  - 所有者信封回读、非所有者 404、通用列表不泄密；陌生人/自分享拒绝；
  - 接收方拿到的是另一份专属信封；原密文全量读取与 `Range` 206 正确，第三方不能列表/下载/撤销；
  - 接收方配额保持 0，不产生额外密文副本；同 SHA 两次保险箱上传 ID/object_key 均不同；
  - 明确撤销幂等立即失效；到期失效；拉黑后撤销且解除拉黑不恢复；软删除撤销、恢复不复活；
  - 缺失/多余/全零/超限信封、非法 TTL/版本、非保险箱来源均失败关闭。
- 服务端全量回归：**47 passed**（原 44 + 新增 3）；Ruff lint/format 通过；basedpyright strict **0 errors / 0 warnings**；Alembic upgrade→downgrade→upgrade 往返通过（表清单新增 `vault_share_grants`）。
- GitHub Actions：[Server CI run 50267787630](https://github.com/dasixasdw/Yusuo/actions/runs/50267787630) **success**（提交 `f885370`，含 Ruff/basedpyright/pytest 与 Dockerfile 构建）。

### 3. 仍然缺失的 #1 边界

- 服务端对信封是零知识的：它不能证明信封真的封装了对应 DEK，也不能证明上传字节确为密文；这些只能由可信客户端验证。
- 服务端 broker 本身仍只处理不透明信封/密文；客户端 4 MiB 分块 AES-256-GCM、真实 X25519 + ML-KEM-768 信封生成/解封与离线 CLI 已于第十二节补齐，但云端上传/下载/分享命令、Tauri UI、好友混合 KEM 公钥目录与二维码指纹核验仍未实现。
- 因此状态为“#1 服务端授权/密文代理 + 客户端密码核心部分完成”，不能宣称量子保险箱或免口令加密分享全链路交付。

## 九、后续增量：桌面本地 API 抗量子能力令牌（2026-12-18）

### 1. 已交付

- **真实混合签发/验签**：新增 `desktop_api/capability.rs`，使用 AWS-LC `HybridSigningKey`（Ed25519 + ML-DSA-65）。本节初次交付时为每进程启动随机生成临时签发密钥、不持久化种子；**第十三节已改为安全区持久化种子：同一 `kid` 跨重启复用，撤销状态持续生效**。
- **紧凑格式**：`yscap1.<base64url(header)>.<base64url(claims)>.<base64url(3514B Ed25519||ML-DSA-65 signature)>`，最大 16 KiB；签名覆盖 `YUSUO-CAPABILITY-V1|<header>.<claims>`。Header 固定 `v=1`、`typ=yusuo-capability`、`alg=Ed25519+ML-DSA-65`、`kid`；claims 绑定 `jti/sub/iss/aud/scopes/iat/nbf/exp`。
- **严格验签顺序**：规范 Base64URL → 固定分段/长度 → 外部受信公钥与固定 kid → 双算法真实验签 → 才解析 header/claims → 固定算法/受众/签发者/版本、1–24h TTL、生效/过期边界与精确 scope 白名单。未知字段拒绝；任何一条 Ed25519 或 ML-DSA-65 签名位翻转、改 claims 或换签发者均 401。
- **精确能力模型**：`LocalApiPrincipal::Owner`（旧随机令牌）与 `Capability`（验签后受限 claims）。能力 Scope 白名单为 `system:status`、`chat:read`、`files:read`、`chat:send:<conv_id>`、`chat:recall:<msg_id>`、`sandbox:status:<group_id>`、`sandbox:files:<group_id>`、`sandbox:exec:<group_id>`、`sandbox:pty:<group_id>`；拒绝 `*`、动作通配、空资源、重复或未知 scope，单令牌至多 32 个。
- **REST 强制授权**：全部现有本地路由在调用 Core 前校验精确 scope；资源级 Scope 只允许对应单个会话/消息/群组。缺权限返回 `403 AUTH_FORBIDDEN_SCOPE` 并写 `auth.scope_denied` 审计，写操作不产生副作用。能力令牌不可签发/列出/撤销其他令牌、不可读全量审计日志或订阅 SSE；这些仍仅限 Owner。
- **MCP HTTP 同权限**：`/mcp` `initialize` / `tools/list` 可用，但每次 `tools/call` 前按工具与目标参数校验精确 scope；未授权 send/recall/status 等在工具执行前返回 JSON-RPC 错误 `AUTH_FORBIDDEN_SCOPE` 并落审计。CLI stdio 可信入口 `handle_mcp_request(core, req)` 保持原行为，内部委托 Owner 主体。
- **可撤销元数据**：本地 SQLite 新增 `local_api_capabilities(jti, client_id, scopes_json, issued_at_ms, expires_at_ms, revoked_at_ms)`；只存元数据，绝不存 token 原文/签名/私钥。HTTP 中间件每次认证实时检查签发记录、`issued_at <= now`、`revoked_at IS NULL`、`expires_at > now`，数据库失败默认拒绝；撤销保留首次时间且幂等。
- **所有者的管理 API**（仅 Owner）：`POST /v1/capabilities`（签发一次返回 token+可信 issuer 公钥）、`GET /v1/capabilities`（不含 token 的元数据）、`POST /v1/capabilities/{jti}/revoke`。`server.json` 新增可选 `capability_issuer`（kid/alg/两把公钥，不含私钥），旧格式缺省仍可读取。所有者旧随机令牌完全兼容。
- **CLI**：
  - `yusuo --json capability issue --client-id cursor-agent --scope chat:read --scope files:read --ttl-seconds 600`
  - `yusuo --json capability list`
  - `yusuo --json capability revoke <jti>`
  - `yusuo --json capability verify --token-file token.txt --issuer-file issuer.json [--now-ms <utc-ms>]`
  最后一条只读本地文件做纯离线验签，明确输出 `offline_only=true`、`revocation_checked=false`。

### 2. 自动化验证

- Rust workspace 全量测试：**31 passed**（core **24**、CLI **4**、client **3**）；`cargo fmt --check`、严格 `cargo clippy --workspace --all-targets -- -D warnings`、`cargo check -p yusuo-core --no-default-features` 全通过。
- GitHub Actions：[Client & Rust Core CI run 50268687387](https://github.com/dasixasdw/Yusuo/actions/runs/50268687387) **success**（提交 `4de9650`：Linux fmt/strict Clippy/mobile check/Rust 全量测试与前端构建）。Mobile CI run 50268687122 在本记录更新时仍在等待 runner，未据此虚报已通过；本地 Android/iOS 交叉编译仍以后续实际 CI 结果为准。
- 新增能力令牌相关 6 个 Rust 测试：离线往返、Ed25519/ML-DSA 两半签名位篡改、claims 篡改、错签发者/kid、过期边界 59,999/60,000ms、scope/TTL/client_id 白名单、所有权主体语义、SQLite 未到生效/到期/幂等撤销；Axum 真实路由覆盖 REST 精确 scope、MCP 工具拒绝且无发送副作用、不能越权签发/撤销/读审计/SSE、撤销后下一次请求 401、旧 Owner 令牌继续可用。本节初次交付时测试“重启后旧令牌 401”；第十三节迁移为持久化签发权威后，改为重启后仍有效、撤销后跨重启仍 401。
- 额外以真实独立 `yusuo serve --headless` 进程和自定义隔离 `server.json` 端到端冒烟（不触碰既有用户运行文件）：CLI 签发 `chat:read,files:read` 成功；离线 `capability verify` 返回 `valid=true`；带能力令牌 `GET /v1/conversations` 200 / `GET /v1/system/status` 403 `AUTH_FORBIDDEN_SCOPE` / 自签发 403 / `/mcp tools/list` 200；Owner CLI 撤销后再请求 401；事后离线验签仍只能报告签名/时间窗有效并明确未检查撤销（符合边界）。测试进程与自定义临时发现文件已清理。

### 3. 边界与仍未完成

- 本节初次交付时签发权威仅存在本机进程内存；**第十三节已将其迁移至 `SecureSecretStore`（Windows 当前用户 DPAPI；非 Windows 经权限校验的 0600 回退），不再是每进程临时密钥**。仍未使用 TPM、macOS Keychain、iOS/Android Keystore；当前仍不是设备身份私钥，也未使用 openHiTLS FFI。
- Owner 启动令牌仍保存在同用户可读的 `server.json`；能力令牌提供最小权限委派、可追溯调用方与即时撤销，但不能隔离已取得同 OS 用户权限、可直接读取 owner token 的恶意进程。
- 尚未实现 Tauri 首次授权弹窗/设置页管理（当前由 Owner 通过本地管理 API 或 CLI 签发），插件签名生态未做。
- 离线自验签不能证明令牌尚未被本机撤销；只有持有最新 SQLite 状态的本地 HTTP 中间件实时撤销校验才能。SSE/审计/能力管理接口保持 Owner-only，未为能力令牌开放。
- 状态为“#6 后端核心与 CLI 部分完成”，不宣称完整 Stage 9 或 UI 验收已完成。

## 十、后续增量：E2EE 与群沙箱失败关闭加固（2026-12-18）

### 1. 修复的虚假安全行为

审计确认此前只在发送消息时把 `e2ee_enabled` 当“跳过审核/预览”的隐私提示，普通 `content` 仍原样写入 PostgreSQL 与 `sync_events`，且 `create_group_conversation(e2ee_enabled=true)` 可以创建这样的群。这不是端到端加密，不能向用户展示为已加密。

- 新增错误码 `CHAT_E2EE_PROTOCOL_UNAVAILABLE`（HTTP 503）。在 Sender Keys/AES-GCM 客户端密文协议尚未交付前：
  - `POST /v1/conversations/groups` 携带 `e2ee_enabled=true` 直接拒绝，不创建伪装为加密的群；
  - 对升级前可能存在的 `e2ee_enabled=true` 历史行，`send_message` 在审核、链接抓取、终端命令分派与任何消息写入之前直接拒绝；普通文本与 `/terminal` 都不会降级为明文；
  - 历史标 flag 行仍可读取既有记录，但新消息计数严格为 0。
- 沙箱互斥由“仅 `enable` 入口/终端指令检查”加固为：
  - `enable` 在行锁 `SELECT ... FOR UPDATE` 后以最新会话状态检查 E2EE，再执行容量 preflight/写入；
  - `_load_enabled_sandbox` 每次读取/操作沙箱都检查所属会话 E2EE；
  - `ensure_running` 把 E2EE 检查移到 RUNNING 容器快捷返回之前，历史 running 容器也不能绕过；
  - 历史同时存在 E2EE 标记与 RUNNING 沙箱记录时，enable/files/exec 全是 `409 SANDBOX_E2EE_CONFLICT`，不启动容器、不执行命令、不改写原状态。

### 2. 验证

- 新增 `tests/test_stage9_e2ee_guards.py`：新建 E2EE 群 503；直接构造历史 E2EE 行后文本与 `/terminal` 均 503、无消息/无命令副作用；遗留 RUNNING 沙箱 records 的 enable/files/exec 全部 409；最终消息数 0、容器 ID 未改变。
- 更新原 SSRF 测试：E2EE 群创建被 503 拒绝且外发 URL 计数不增加。
- 服务端全量：**48 passed**；Ruff lint/format 通过；basedpyright strict **0 errors / 0 warnings**。
- GitHub Actions：[Server CI run 50269041372](https://github.com/dasixasdw/Yusuo/actions/runs/50269041372) **success**（提交 `ca0ccf9`：Ruff/basedpyright/pytest 与 Dockerfile 构建）。

### 3. 边界

- 这是一次**安全失败关闭加固，不是 E2EE 功能交付**：没有实现 X25519 + ML-KEM-768 两两信封、Sender Keys 生成/分发、AES-256-GCM 消息/附件加密、nonce/AAD 绑定、成员变更加密轮换、设备吊销广播或客户端本地明文视图。
- 因此 Stage 9 可选 E2EE 仍未交付；当前只是保证未交付时**不得把明文冒充 E2EE**，不宣称已具备端到端加密。

## 十一、openHiTLS / PQCP 上游可行性核查（只读，不伪造成果）

为继续推进锁定栈，本轮将公开源码浅克隆到已忽略的 `target/stage9-research` 研究目录（不进入提交）并核查：

- openHiTLS `HEAD = 2f630257deb6b94dcd3f213742b17f609b8ec2ed`（2026-12-18）。
- PQCP `HEAD = 168d5a940350b77bdd906591c1f276a842c1a406`（2026-09-24）。
- openHiTLS `include/tls/hitls_crypt_type.h` 当前 NamedGroup 仅列出 `HITLS_HYBRID_X25519_MLKEM768 = 4588` 等标准混合组；对源码检索 **未发现 PolarLAC 接入 TLS 1.3 NamedGroup/KeyShare 的实现**。
- PQCP 的 PolarLAC 当前是 openHiTLS **KEM provider**（`PQCP_LAC2_Gen/Encaps/Decaps` 等与 `CRYPT_EAL_ProviderLoad` 加载面）；`build_pqcp.sh --enable polarlac` 编译 provider，并不会自动产生 TLS ClientHello 的 `X25519 + Polar-LAC` 混合组。其 README 还明确标注为实验性软件、不建议生产使用。
- 上游存在 Windows MinGW 构建路径，但受限于上述 TLS 组缺口，**本轮没有把普通 TLS/仅 MLKEM768 代理冒充成 `:8443 X25519 + Polar-LAC` 网关**，也没有伪称 Wireshark 抓到 Polar-LAC。规范目标若继续坚持该私有实验组，需要额外开发并安全审计 openHiTLS/PQCP 的 TLS KeyShare、HKDF 组合、证书/密钥调度与互操作测试，属于尚未启动的实质性研发，不能由部署配置替代。

因此 Stage 9 出口验收的 `:8443 X25519 + Polar-LAC`、Wireshark 抓包、500 MB 断外网局域网 QUIC、VS Code Remote-SSH 真实接入仍全部保留为未完成边界。

## 十二、后续增量：量子保险箱客户端真实分块加密与混合 KEM 信封（2026-12-18）

> **后续状态**：本节保留客户端密码核心与离线 CLI 首次交付时的记录。第十三节已接入真实云端上传/下载/分享、本地 API/Tauri/UI、签名公钥目录与 `peer_cache`，并完成设备身份与能力签发密钥的安全区迁移；因此下文“仍缺失”中的相应项目已被推进，最新边界以第十三节为准。崩溃原子性、整文件替换、多设备恢复、非 Windows OS Keystore、openHiTLS 等边界仍然适用。

### 1. 已交付

- **核心模块**：新增 `crates/yusuo-core/src/vault.rs`（含 `src/vault/tests.rs`）与独立平台适配 crate `crates/yusuo-platform`；CLI 新增 `yusuo vault` 离线子命令。密码原语使用 `aws-lc-rs 1.19` 的 X25519、FIPS 203 ML-KEM-768、HKDF-SHA256 与 AES-256-GCM，`zeroize 1.9` 擦除本模块持有的 DEK、KEM 私钥副本与共享秘密；没有回退到结构占位或自研密码算法。
- **服务端无关的客户端保护**：服务端继续只保存不透明信封与密文；`DEK`、`base_nonce`、X25519/ML-KEM 私钥均不出现在上传 JSON、服务端日志、CLI 报告或能力/审计载荷中。

#### 1.1 KEM 信封（`x25519-mlkem768-v1`，固定 1292B）

二进制布局（整数均为大端）：

```text
magic "YUSUVEN1"(8) | version u16=1 | suite u16=1 | recipient_fp(32) |
vault_id(16) | ephemeral_x25519_pub(32) | mlkem768_ct(1088) |
wrap_nonce(12) | AES-256-GCM wrapped payload(100)
```

- **混合 KEM**：每次封装生成新的临时 X25519 密钥并封装到接收方 X25519 公钥，同时对接收方 ML-KEM-768 公钥执行真实 `encapsulate`；两个 32B 共享秘密拼接为 64B IKM，经 HKDF-SHA256 派生 32B 包装密钥。
- **域分离与绑定**：HKDF salt 为 `YUSUO-VAULT-KEM-SALT-V1| || recipient_fp || vault_id`，info 为 `YUSUO-VAULT-WRAP-KEY-V1| || 信封前缀(1192B)`；AES-256-GCM 的 AAD 是整个 1192B 前缀。因此更换接收方指纹、`vault_id`、临时公钥、ML-KEM 密文或 nonce 都会导致解封失败。
- **被封装机密载荷**：`DEK(32) || base_nonce(12) || plaintext_size u64(8) || plaintext_sha256(32)` 共 84B，再加 16B GCM 标签为 100B；这些元数据随信封一起被 AEAD 认证，不能由服务端篡改。
- **公钥指纹**：`SHA-256("YUSUO-VAULT-KEM-PUB-V1|" || x25519_public_key || mlkem768_public_key)`，输出 64 位小写十六进制。公开公钥 JSON 包 `yusuo-vault-kem-public` 严格限制字段、版本、算法、长度、规范 Base64 与内部指纹一致性。
- **解封校验顺序**：先按信封内 32B 指纹从本机密钥库选择私钥（绝不回退 active 密钥）→ 解析固定长度/魔数/版本/套件/非零关键字段 → X25519 协商与 ML-KEM 解封装 → HKDF → AES-GCM 验证整段前缀并解出 84B 机密载荷。
- 这一实现以真实 X25519 + ML-KEM-768 与 HKDF-SHA256/AES-256-GCM 替代了文档最初“将 DEK 直接存 `vault_envelopes` 表”的简化描述；当前 owner 信封落在 `drive_files.vault_envelope`，接收方专属信封落在 `vault_share_grants.envelope`，无需额外表。

#### 1.2 4 MiB 分块密文与 AAD 设计（明确偏离原 `file_id` 口径）

密文文件头固定 70B：

```text
magic "YUSUVLT1"(8) | version u16=1 | chunk_size u32=4194304 |
vault_id(16) | plaintext_size u64 | plaintext_sha256(32)
```

每个明文块最多 4 MiB，输出为该块明文后追加 16B GCM 标签；总密文长度为 `70 + plaintext_size + 16 * ceil(plaintext_size / 4MiB)`。空文件合法，为 70B 头且 0 个分块。

- **块 nonce**：`nonce = base_nonce XOR (chunk_index as u64 BE 右对齐到 nonce 的后 8 字节)`；96-bit nonce 在同一随机 256-bit DEK 生命周期内对块序号唯一。
- **块 AAD**：`"YUSUO-VAULT-CHUNK-AAD-V1|" || vault_id(16) || chunk_index u64 || is_final u8 || chunk_plaintext_len u32 || plaintext_size u64 || plaintext_sha256(32)`。同一明文块在不同序号、不同 `is_final`、不同总长/摘要或不同 `vault_id` 下均不能通过认证，防块重排、复制、截断、末尾拼接与跨文件替换。
- **为何不绑定服务端 `file_id`**：服务端 `file_id` 在上传初始化时才生成，而客户端必须在该请求中提交已封装 DEK 的 owner 信封与密文；若 AAD 等到拿到 `file_id` 后再绑定会形成鸡生蛋问题。v1 改为绑定客户端在加密前随机生成的 `vault_id`，并让信封 AEAD 认证同一 `vault_id`；服务端仍禁止保险箱秒传与对象复用。该选择已同步修正 `drive_service.py`/`vault_service.py` 注释；物理文件名不参与 AAD，服务端仍可见改名。
- **两遍流式加密**：先流式计算明文长度/SHA-256，再逐块加密并复核长度、末块与摘要；内存仅保留一个小块，不随文件大小增长。加密中途输入变化即中止，同目录临时文件清理后不产生输出。
- **解密失败关闭**：先解封信封并核对文件实际长度与 `70 + plaintext + 16*chunks`；再核对密文头与已认证信封元数据；逐块 AEAD 后校验精确块长、明文总长与 SHA-256。任何一比特密文/标签/头/信封篡改、块重排、截断、追加、错误密钥或不匹配元数据均返回错误，临时文件删除，不创建明文输出。输出发布使用同目录硬链接的原子 no-clobber 语义（不使用会覆盖目标的 `rename`）；即使目标在检查后被另一进程创建，也拒绝覆盖、保留对方文件并清理临时文件。解密明文块采用 `Zeroizing` 缓冲并在写盘后立即擦除。

#### 1.3 本机 KEM 密钥库与 Windows DPAPI

- 路径：`<data_dir>/vault/keys/`；`current.json` 只存格式、版本、算法与当前指纹；`<fingerprint>.public.json` 存公开公钥包；`<fingerprint>.key` 存私钥保护结果；首次生成的瞬态锁为 `.keygen.lock`。
- **Windows 真实验证**：`yusuo-platform` 以最小 FFI 封装 `CryptProtectData` / `CryptUnprotectData`，使用当前 Windows 用户作用域与固定应用域熵，禁止 UI 提示；DPAPI 分配的缓冲区经 RAII 释放并在释放前擦除明文。`yusuo-platform` 是 workspace `unsafe_code = "forbid"` 的显式受审计例外（crate 内为 `deny`，`unsafe` 仅在 DPAPI 模块），业务与密码代码仍禁用 `unsafe`。
- **失败关闭**：Windows 上若 DPAPI 保护/解封失败或发现未受 DPAPI 保护的私钥文件，直接拒绝，不静默降级为明文；当前指针或公钥文件损坏时报告错误而非静默生成新密钥覆盖。
- **当前公钥必须可用**：`current_public_key()` / `keygen` / CLI `encrypt` 在返回或使用当前公钥前，必须实际解封匹配私钥并比对派生公钥；指针/公钥完好但 `.key` 缺失、损坏或不匹配时拒绝报告 `ready`，避免把新文件封装给永久无法解密的公钥。不采用“缺失就静默轮换新密钥”的行为，以免旧密文失去恢复可能。
- **并发生成串行化**：`keygen` 先取得 `.keygen.lock` 再读当前指针，并在锁内重查；等待者共享赢家密钥。锁等待把 `AlreadyExists` 与 Windows 释放中锁文件导致的瞬时 `PermissionDenied` 都视为竞争并重试，标记 120 秒以上陈旧锁可回收。密钥文件采用“同目录暂存完整写盘 → 硬链接原子发布”，避免其他进程读到半截 `current.json`/公钥/私钥；失败清理只删除本次调用成功创建的文件，绝不再删除其他进程已发布的 `current.json`。
- **非 Windows 过渡回退**：Linux/macOS/移动端当前将内部私钥载荷以 `0600` 文件模式保存（目录 `0700`），且明确标注为 `unix-file-mode-0600`；读取/解封前用 `lstat` 校验密钥库目录为当前有效用户（`geteuid`）所有的真实目录且 group/other 无权限（期望 `0700`），私钥为当前用户所有的常规文件、group/other 无权限（期望 `0600`）且不是符号链接；任一不满足即拒绝。**这不是 macOS Keychain、iOS/Android Keystore 或 TPM**，不能据此宣称移动端安全区验收通过；后续可复用 `yusuo-platform` 接入对应平台安全区。
- **同用户写权限边界**：`current.json` 与公开公钥包没有独立的 DPAPI/MAC 认证；同一 OS 用户下能写密钥目录的恶意进程可替换整套密钥（包括自行生成并 DPAPI 保护的私钥）。DPAPI 保护的是离线磁盘窃取、跨用户读取与密文外泄场景，不是同用户恶意代码隔离或硬件不可导出密钥；密钥目录 ACL 加固与指针认证尚未实现。
- **不导出私钥**：`keygen` 只写本机保护文件与可选公开公钥包；CLI 报告不含私钥。信封、密钥、公钥包的错误消息不包含秘密值。

#### 1.4 重封装与离线 CLI

```powershell
# 1) 每个用户在本机生成/读取 KEM 主密钥；公钥包可安全发给好友
yusuo --json vault keygen --data-dir .\bob-data --public-out .\bob-vault-pub.json

# 2) 加密文件：输出 YUSUO-VAULT v1 密文与 owner 信封 JSON
yusuo --json vault encrypt .\secret.bin --output .\secret.yvlt `
  --envelope-out .\owner-envelope.json --data-dir .\alice-data

# 3) 用本机私钥解封自己的信封并恢复明文
yusuo --json vault decrypt .\secret.yvlt --envelope .\owner-envelope.json `
  --output .\restored.bin --data-dir .\alice-data

# 4) 解封自己的 owner 信封，把同一 DEK 重新封装给好友公钥（不重新加密密文）
yusuo --json vault rewrap --envelope .\owner-envelope.json `
  --recipient-public-key .\bob-vault-pub.json `
  --expected-recipient-fingerprint <经可信渠道核实的64位hex> `
  --output .\bob-envelope.json --data-dir .\alice-data

# 5) Bob 收到同一份密文 + 自己的专属信封后，用 Bob 私钥解密
yusuo --json vault decrypt .\secret.yvlt --envelope .\bob-envelope.json `
  --output .\bob-restored.bin --data-dir .\bob-data
```

- 这些 `vault` 子命令是**纯离线文件工具**：不读 `server.json`、不启动 Core、不联网、不要求登录；`--data-dir` 只定位本机密钥库。
- `rewrap` 强制要求 `--expected-recipient-fingerprint` 并重算公钥包指纹；仅比对 `recipient.fingerprint_sha256_hex()` 与参数。它防止在可信渠道获得指纹后，被错误/掉包的公钥包静默重封装。当前公钥包本身尚未用 ML-DSA-65 签名。
- **CLI 输出顺序**：`encrypt` 先把密文完整写入同目录隐藏暂存文件，再把 owner 信封原子发布到最终路径，最后用 no-clobber 原子发布密文；信封写入/发布失败会清理暂存密文，密文发布遇到竞争目标时会清理本次发布的信封。CLI 的所有新建输出（含 `public-out`/`rewrap`）均为“完整暂存 → 原子 no-clobber 发布”，不会覆盖已存在文件。若进程直接崩溃，仍可能留下孤儿信封或 `.staged` 文件，但不会留下“已发布最终密文而 owner 信封尚未落盘”的不可恢复窗口；两个文件不是跨文件事务。
- 免口令分享的密码学部分已具备：A 重封装后只需把 `bob-envelope.json` 中的 `envelope_b64` 提交给现有 `POST /v1/vault/files/{file_id}/share`；B 下载同一原密文并用自己私钥解封。**注意：本轮尚未把 `vault encrypt/rewrap` 与真实云端上传/分享 API 或桌面 UI 串起来**；CLI 也不会自动把本地产物上传，服务端授权 broker 行为本轮未改。

### 2. 自动化与真实进程验证

- Rust workspace 本机 Windows 全量：**44 passed**（core **34**、CLI **6**、client **3**、platform **1**；原 31 + 新增 13）。Linux CI 的 workspace 全量测试同样通过，额外实际运行 1 个 `cfg(unix)` 权限回退测试；Windows 专属的 DPAPI 测试不在 Linux 运行。`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --offline -- -D warnings`、`cargo check -p yusuo-core --no-default-features --offline` 均通过；另用 Android NDK 27 对 `aarch64-linux-android` 执行 `cargo clippy -p yusuo-core --lib --tests -- -D warnings`，验证非 Windows/Unix 分支与测试可编译。
- 新增/扩展 `vault::tests`（Windows 10 个、Linux 11 个）与 CLI 测试覆盖：
  1. 公钥包严格解析、错误格式/算法/版本/长度/未知字段/内部指纹不一致拒绝；
  2. 私钥载荷往返与错误魔数/截断拒绝；
  3. 信封往返、错误接收方、对魔数/版本/套件/指纹/`vault_id`/临时公钥/ML-KEM 密文/nonce/载荷首尾逐区域翻转 1 bit、截断/扩展/非规范 Base64 均拒绝；
  4. 0B、1B、4 KiB、4 MiB−1、4 MiB、4 MiB+1、8 MiB+17 边界往返；同明文两次加密的 `vault_id`/信封/密文均不同；
  5. 8 MiB+17 三块密文的位翻转、末标签翻转、截断、追加、前两块等长密文交换、密文头 `vault_id`/长度/摘要改写、信封 `vault_id` 改写、错误私钥均拒绝且无明文输出/无 `.partial` 残留；输出已存在不覆盖、输入输出同路径拒绝；
  6. 同一密文重封装给 Bob 后 Bob 可解密、Alice 不能解 Bob 信封、重封装不改密文、不能拿 Bob 信封再用 Alice 私钥重封；
  7. 密钥库幂等/重开恢复/指纹大小写、Windows DPAPI 文件头且不含原始私钥载荷、损坏私钥与损坏当前指针失败关闭；当前指针与公钥完好但匹配私钥缺失时，`current_public_key`/`ensure_current_key` 均失败而非返回 `ready`；
  8. 并发 `keygen`：8 个线程在同一密钥库竞争，全部得到同一指纹、当前密钥可解封、锁与临时文件清理完毕；
  9. 原子 no-clobber：`PartialOutput` 在暂存后模拟目标被竞争创建，提交失败且保留目标哨兵、无 `.partial` 残留；CLI 输出 helper 同样验证目标竞争不被覆盖、无 `.staged` 残留；
  10. Unix 回退（Linux CI 运行）：私钥 `0644`、密钥目录 `0755`、私钥路径被替换为 symlink 均拒绝，恢复 `0600/0700` 后可用；
  11. Python 独立实现生成的跨语言向量可由 Rust 解封/解密，翻转 Python 密文 1 bit 被拒绝。
- `yusuo-platform` 新增 Windows DPAPI 往返测试：密文不同于明文、篡改末字节后解封失败、空输入拒绝。
- CLI 新增命令解析与原子输出 helper 测试，并实测以下离线命令（隔离目录 `target/stage9-vault-cli`，未触碰用户 `%APPDATA%\Yusuo` 或任何既有运行实例）：
  - Alice/Bob 分别 `keygen`，均报告 `key_protection=windows-dpapi-current-user`，公钥指纹各为 64 位 hex；私钥文件头为 `YUSUO-VAULT-KEYSTORE-V1-DPAPI`。
  - 4,194,427B 随机明文 → 2 个分块；密文 4,194,529B（`70 + 4,194,427 + 32`）；Alice 解密 `integrity_verified=true` 且 SHA-256/字节一致。
  - Alice 用自己的 owner 信封重封装给 Bob 指纹后，Bob 用其密钥库解密同一份密文，明文 SHA-256 与原件一致。
  - 翻转密文 1 bit：退出码 1、无输出文件、报“第 0 个密文分块认证失败”；用 Bob 密钥库解 Alice 信封：退出码 1、无输出；错误 `--expected-recipient-fingerprint`：退出码 1、无输出；输出已存在：退出码 1、原文件哈希未变。
  - 8 个独立 `yusuo vault keygen` 进程同时冷启动：8/8 成功且输出同一指纹，`current.json` 存在、`.keygen.lock` 已清理；锁定修正后再做 4 轮 × 24 个独立进程冷启动，**96/96 成功**，每轮唯一指纹、`current.json` 存在且无锁/暂存残留。
  - 删除副本密钥库中的 `.key` 后再次 `keygen`：退出码 1，明确报“当前公钥对应的私钥不可用”，不再返回 `ready`；正常加密后的目录中无 `.staged`/`.partial`/`.keygen.lock` 残留。

#### 跨语言互操作证据（非自洽测试）

- 新增 [Python 独立向量生成/反向验证脚本](../../scripts/stage9_vault_interop.py) 与固定向量 [vault-v1-cross-language.json](../../crates/yusuo-core/tests/data/vault-v1-cross-language.json)。Python 侧使用 `cryptography 51` 的 X25519、ML-KEM-768、HKDF-SHA256、AES-256-GCM，按同一线格式独立实现，不调用 Rust；生成公开测试种子固定、固定向量指纹为 `76c423f3a4a2da592ab25c54c69e3907971bd62b2475754bbd522caff6b11a67`。
- 因 cryptography 51 的 `private_bytes_raw()` 只返回 64B 种子，而 `aws-lc-rs` 从原始展开私钥（2400B）构造解封装密钥，脚本在生成固定向量时调用本机 OpenSSL 3.6 CLI 读取同一 ML-KEM 私钥的 `dk` 字段，并校验其中内嵌 `ek` 等于 cryptography 公钥，再交由 Rust 解封；Rust 在生成新密钥时另行断言内嵌 `ek` 与 AWS-LC 生成公钥一致。
- **Python → Rust**：Rust 读取固定向量私钥解封 Python 信封、解密 Python 密文，`integrity_verified=true`，明文/摘要/`vault_id` 与向量一致；翻转该密文 1 bit 被拒绝且无输出。
- **Rust → Python**：`cargo run -p yusuo-core --example stage9_vault_interop -- <fixture> target/stage9-vault-interop` 用 Rust 对 Python 收件人公钥真实加密；随后脚本 `verify-rust` 用 Python 独立解封/解密并输出 `"verified": true`（本次运行明文 368B、密文 454B、1 块）。详见 [Rust 互操作示例](../../crates/yusuo-core/examples/stage9_vault_interop.rs)。

#### GitHub Actions 远端复核（提交 `14f6a17`）

本机门禁通过后推送 `main`，同一提交三条工作流全部成功：

| 工作流 | 结果 | 运行链接 |
| :--- | :--- | :--- |
| Server CI（Ruff / basedpyright / pytest；Dockerfile 构建） | **success** | <https://github.com/dasixasdw/Yusuo/actions/runs/50274382828> |
| Client & Rust Core CI（Linux rustfmt / strict Clippy / no-default-features / 全量 Rust 测试 / 前端） | **success** | <https://github.com/dasixasdw/Yusuo/actions/runs/50274382678> |
| Mobile CI（Android arm64 debug APK、iOS aarch64 静态编译检查） | **success** | <https://github.com/dasixasdw/Yusuo/actions/runs/50274382616> |

这条远端证据补齐了本机 Windows 无法覆盖的 Linux/Android/iOS 编译路径：Linux 实际执行了 `cfg(unix)` 权限回退测试；Android arm64 APK 与 iOS 静态检查均通过，确认新增 `yusuo-platform`（Unix `geteuid`）与 `vault` 模块可在移动端非 Windows 分支编译。它不改变“#1 仅客户端密码核心与离线 CLI 部分完成、Stage 9 未通过出口验收”的结论。

### 3. 仍缺失的 #1 边界

- **未接入云端/桌面闭环**：没有 `vault upload/download/share` 网络命令或 Tauri 命令/UI；`encrypt`/`rewrap` 产物仍需另行通过既有 HTTP API 上传、取回；未跑真实服务器 + 对象存储 + 两用户端到端验收。服务端公钥目录、`peer_cache` 公钥缓存/物理核验、二维码指纹展示均未实现；当前跨人分享需离线交换公钥包并核验指纹。另：离线 CLI 默认数据目录与 `yusuo serve` 相同（`dirs::data_local_dir()/Yusuo/data`），而 Tauri 客户端当前使用 `app_local_data_dir()`；两者尚未统一，CLI 与桌面 UI 尚不会自动共用同一密钥库，接入时须显式 `--data-dir` 或先统一路径。
- **崩溃原子性边界**：CLI 通过“暂存密文 → 发布信封 → 发布密文”的顺序与 no-clobber 发布消除了不可恢复的最终密文窗口，但两个文件不构成事务；进程在两步之间被强杀仍可能留下孤儿信封或隐藏 `.staged` 文件，未实现自动清理/journal。`encrypt_file` 单文件输出自身的原子 no-clobber 语义不受此影响。
- **整文件替换不在 v1 防护内**：`vault_id` 能阻止不同文件的块被拼接，但未锚定到服务端 `file_id`；能同时替换整份密文、密文头与匹配信封的恶意服务端，可把该位置替换为另一个完整有效的保险箱文件而不触发 AEAD 失败。客户端后续应本地 pin `vault_id` + 密文 SHA-256，或使用经签名的文件清单/服务端可信绑定；当前不宣称能检测这种整文件重放。
- **密钥生命周期有限**：私钥按设备保存，不支持导出/恢复、多设备解锁、密钥轮换 UI 或丢失恢复；Windows 仅当前用户 DPAPI（非 TPM/硬件不可导出密钥，也不隔离同用户恶意进程），非 Windows 仅校验后的 0600 回退；DPAPI 适配层尚未用于 `ensure_device_identity` 或能力令牌签发密钥持久化。设备身份仍是结构占位。
- **未做性能/耐久验收**：自动化最大 8 MiB+17、真实 CLI 冒烟约 4 MiB；未对 2 GiB 单文件上限或 5 GB 配额做耗时/内存/断点续传实测，解密尚不支持 Range 断点恢复。AAD 未绑定原始文件名/服务器 `file_id`，只绑定 `vault_id` 与内容元数据。
- **未改变 openHiTLS 边界**：客户端使用 AWS-LC 真实原语，不是 openHiTLS FFI 或 Polar-LAC；不能把本轮计作 `openHiTLS + PQCP` 网关或 FIPS 140 认证模块验收。
- 因此 #1 状态为“**服务端授权 broker + 客户端密码核心与离线 CLI 部分完成**”；Stage 9 整体仍未通过出口验收。

### 4. 建议的下一增量

1. 将 `vault` 模块接入 `YusuoCore` / 本地 API / Tauri 命令与最小 UI，并增加云端 `upload/download/share` 封装；用本地 FastAPI + LocalDiskStorage 或真实 COS 跑通 Alice/Bob 两用户真实上传、分享、撤销、下载、解密全链路。
2. 增加服务端/本地 `peer_cache`：发布与获取混合 KEM 公钥包，支持 ML-DSA-65 签名公钥包、首次物理指纹确认、指纹变化告警与二维码展示；阻止中间人替换公钥。
3. 将 `yusuo-platform` 的 DPAPI 保护扩展到真实设备身份私钥（随后挑战签名/扫码背书/高危审计）与能力令牌签发密钥；为 macOS/iOS/Android 接入各自安全区，禁止在安全区不可用时静默降级。

## 十三、后续增量：Vault 全链路、签名公钥目录/peer_cache 与设备/能力密钥安全区迁移（2026-12-18）

> 本节交付用户要求的三项连续增量：**① Vault 接入 YusuoCore / 本地 API / Tauri 与真实云端上传分享流程；② ML-DSA-65 + Ed25519 签名公钥包与服务端目录、本地 `peer_cache`；③ 设备身份与能力令牌签发密钥迁移到平台安全区。**
> 由于签名公钥包必须由真实设备身份签名，③中的设备身份部分先于②落地；最终对外能力覆盖三项。Stage 9 整体仍未通过出口验收，边界见 3。

### 1. 已交付

#### 1.1 Vault 云端业务门面（`vault_flow.rs`）

新增 `crates/yusuo-core/src/vault_flow.rs`，在 `YusuoCore` 上提供真实业务方法（Tauri、本地 API 与 E2E 共用同一实现）：

| YusuoCore 方法 | 行为 |
| :--- | :--- |
| `vault_local_key()` | 幂等确保本机 Vault KEM 密钥，返回公钥包/指纹/保护方式；不导出私钥 |
| `sign_vault_key_bundle(issued_at_ms?)` | 用真实设备混合签名密钥绑定当前用户、设备与 Vault KEM 公钥 |
| `publish_vault_key()` | 生成并 `PUT /v1/vault/keys/me` 发布签名公钥包 |
| `vault_refresh_peer_keys(user_id, accept_key_change)` | 拉取 `GET /v1/vault/keys/{user_id}`，逐个严格解析并双验签，写入 `peer_cache`；公钥变更默认 409 |
| `vault_list_peer_keys()` / `vault_verify_peer_key(...)` | 列出本地信任记录；用户核对 KEM/签名指纹后标记 `physically_verified` |
| `vault_upload_file(path, name?)` | 本地流式加密 → 计算密文 SHA-256/大小 → 服务端预占 → 单次或分片上传 → 合并/完成；失败尽力永久删除 PENDING 预占并清理本地临时密文 |
| `vault_download_file(file_id, output_path)` | 回读本人 owner 信封 → 按指纹解锁本机私钥 → 流式下载原密文到暂存 → 认证解密到输出（不覆盖） |
| `vault_share_file(file_id, recipient_user_id, recipient_device_id?, allow_unverified?, ttl?)` | 从 `peer_cache` 选择接收方公钥；默认要求已物理核验；解封 owner 信封并重封装 DEK；`POST /v1/vault/files/{id}/share` |
| `vault_list_shares(direction)` / `vault_revoke_share(grant_id)` | 列出有效 received/sent 授权；撤销仅限本人发出授权 |
| `vault_download_shared_file(grant_id, output_path)` | 从收到授权取接收方专属信封 → 解锁本机私钥 → 下载同一原密文 → 认证解密；撤销/到期/拉黑后服务端拒绝且不产生输出 |

- 上传严格使用服务端策略：`single` 读取完整密文（服务端仅对 ≤8 MiB 选单次），`multipart` 按服务端 `part_size_bytes`（限制 1B–64 MiB）顺序上传并处理 `{part_number}` 占位符，最多 10,000 片；`instant_dedup=true` 视为异常并回滚。认证 Bearer 令牌仅发送到 `resolve_api_endpoint` 接受的本服务相对 `/v1/...` 路径，绝不跟随服务端返回的任意外链。
- 全部文件加解密在 `spawn_blocking` 中调用第十二节真实密码实现；密文/明文读写采用临时路径和原子 no-clobber 发布，失败不留下明文/临时密文。

#### 1.2 本地 HTTP API、能力 Scope 与 Tauri 前端

- 新增 11 条本地 API 路由（均经既有五层安全守卫；请求体 `deny_unknown_fields`）：

| 方法与路径 | 所需精确 Scope | 说明 |
| :--- | :--- | :--- |
| `GET /v1/vault/key` | `vault:key:publish` | 本机公钥状态（无设备身份签发；不返回私钥） |
| `POST /v1/vault/key/publish` | `vault:key:publish` | 发布签名 KEM 公钥包 |
| `GET /v1/vault/peers` | `vault:peer:read` | 列出 `peer_cache` |
| `POST /v1/vault/peers/refresh` | `vault:peer:sync` | 拉取/验签/缓存并撤消失踪设备；`accept_key_change=true` 仅 Owner |
| `POST /v1/vault/peers/verify` | **Owner-only** | 指纹核对后标记物理核验（信任声明不可由能力代办） |
| `POST /v1/vault/files/upload` | **Owner-only** | 原始路径可读宿主任意文件，仅本机所有者可调用 |
| `POST /v1/vault/files/download` | **Owner-only** | 原始路径可写任意新文件，仅本机所有者可调用 |
| `POST /v1/vault/shares` | `vault:share:create` | 重封装并创建好友分享；`allow_unverified_recipient_key=true` 仅 Owner |
| `GET /v1/vault/shares?direction=received\|sent` | `vault:share:read` | 列出有效授权 |
| `DELETE /v1/vault/shares/{grant_id}` | `vault:share:revoke` | 撤销授权 |
| `POST /v1/vault/shares/{grant_id}/download` | **Owner-only** | 输出到任意新路径，仅本机所有者可调用 |

  - **安全边界**：原始路径上传/下载与“物理核验/允许未核验公钥/接受公钥变更”属于宿主任意文件访问或用户信任声明，只允许持有 `server.json` 全权限的本机 Owner 调用，绝不下放给能力令牌。`capability.rs` 封闭白名单新增 6 个可委派 Vault Scope：`vault:key:publish`、`vault:peer:read`、`vault:peer:sync`、`vault:share:create`、`vault:share:read`、`vault:share:revoke`；继续拒绝通配/继承/未知 scope（`vault:file:*`、`vault:peer:verify` 不是合法能力 Scope）。写/动作在调用业务前强制校验并落本地审计 `vault.*`（成功与失败均记，target 截断 128 字符）；`GET /v1/vault/key` 复用 `vault:key:publish`。能力令牌可列表/撤销授权、刷新/读取签名公钥、发布自有公钥，以及在既有已验证信任内分享。
- Tauri（`apps/client/src-tauri/src/lib.rs`）新增 11 个命令并注册：`vault_local_key`、`vault_publish_key`、`vault_refresh_peer_keys`、`vault_list_peer_keys`、`vault_verify_peer_key`、`vault_upload_file`、`vault_download_file`、`vault_share_file`、`vault_list_shares`、`vault_revoke_share`、`vault_download_shared_file`；前端 `core-bridge.ts` 增加完整类型化接口 + Tauri/浏览器预览两套实现。
- 云盘页（`app-shell.ts` + `app.css`）新增“Stage 9 量子保险箱”面板：本机指纹/保护方式/发布、文件路径加密上传、保险箱文件解密下载与分享、签名公钥刷新与指纹核验（含密钥变更显式确认）、收到/发出授权列表、下载解密与撤销、聚合错误提示；手机宽度响应式布局。`pnpm run build`（`tsc --noEmit && vite build`）通过。
- 数据目录说明：Tauri 使用 `app_local_data_dir()`；离线 `yusuo vault ... --data-dir` 默认使用 `dirs::data_local_dir()/Yusuo/data`（与 `yusuo serve` 一致）。两者未合并；使用离线 CLI 操作 Tauri 同一密钥库时须显式传入相同 `--data-dir`（或后续统一路径）。云端全链路由 Core/Tauri/本地 API 与示例验证，**未新增在线 `yusuo vault` 子命令**。

#### 1.3 签名 Vault KEM 公钥包（`vault_trust.rs`）

外层 JSON 严格 11 字段（`deny_unknown_fields`，版本化格式 `yusuo-vault-kem-signed-bundle` v1）：

```json
{
  "format": "yusuo-vault-kem-signed-bundle",
  "version": 1,
  "bundle": { "format": "yusuo-vault-kem-public", "version": 1, "algorithm": "X25519+ML-KEM-768", "x25519_public_key_b64": "…", "mlkem768_public_key_b64": "…", "fingerprint_sha256": "…" },
  "user_id": "<lowercase UUID>",
  "device_id": "<lowercase UUID>",
  "issued_at_ms": 1790000000000,
  "signer_ed25519_pub_b64": "…",
  "signer_mldsa65_pub_b64": "…",
  "signer_fingerprint_sha256": "…",
  "signature_ed25519_b64": "…",
  "signature_mldsa65_b64": "…"
}
```

签名消息（UTF-8，无换行）：
`"YUSUO-VAULT-KEM-BUNDLE-V1|" || user_id || "|" || device_id || "|" || issued_at_ms || "|" || x25519_public_key_b64 || "|" || mlkem768_public_key_b64 || "|" || fingerprint_sha256`

- 签名/验签用 `HybridSigningKey` / `HybridPublicKey` 的真实 Ed25519 + ML-DSA-65；**两个签名均须通过**。严格校验规范 UUID（小写带连字符）、规范带填充 Base64 精确长度、`signer_fingerprint_sha256 = SHA-256("YUSUO-HYBRID-PUB-V1|" || ed25519_pub || mldsa65_pub)`、内部 KEM 指纹重算一致、`issued_at_ms > 0`，并先验签再采信 claims；拒绝未知字段。空签名/签名载荷非法即使签名有效也拒绝。
- `sign_bundle` 在返回前自验签；Rust 与 Python 服务端按同一消息字节独立实现并通过真实跨语言 API 往返验证（Rust 签名 → FastAPI 验签 → 存储 → Rust 拉取再验签）。

#### 1.4 服务端签名公钥目录（`vault_key_bundles`）

- 新增可逆 Alembic 迁移 **`0009`** 与 `VaultKeyBundle` 表：`device_id` 主键/FK、`user_id`、`bundle_json`、`vault_fingerprint_sha256`、`signer_fingerprint_sha256`、`issued_at_ms`、`created_at/updated_at`；`idx_vault_key_bundles_user_id`。服务端仍不接触 DEK/Vault 私钥。
- 新路由：
  - `PUT /v1/vault/keys/me`：当前登录设备发布/更新；验证严格 JSON（含重复键拒绝）、Base64/长度/指纹、签名者公钥必须与 `user_devices` 当前设备登记完全一致、`user_id/device_id` 等于当前认证主体、`issued_at_ms` 不超前 5 分钟；用真实 `HybridSignatureVerifier` 双验签。旧 `issued_at` 降级或同时间不同内容返回 409；同一 bundle 幂等 200。成功响应 `VaultKeyPublishResponse`（含 bundle 与指纹），`Cache-Control: private, no-store`。
  - `GET /v1/vault/keys/me`：当前账号未吊销设备的公钥包（新→旧）。
  - `GET /v1/vault/keys/{user_id}`：仅自己或已接受好友且双向未拉黑/双方 active；否则统一 404。只返回未吊销设备包；无包返回空列表。
  - `/me` 路由声明在 `/{user_id}` 前，避免路径捕获。
  - 并发首次发布遇到 `IntegrityError` 时，重试循环使用进入事务前捕获的 `device_id` 局部变量，避免 SQLAlchemy rollback 过期 ORM 实例后触发 `MissingGreenlet` 500。
- `apps/server/openapi.json` 通过既有导出脚本重新生成（+355 行），未手改。服务端同时新增 3 个真实 ASGI 测试覆盖发布、好友可见性、陌生人/拉黑、设备吊销隐藏、降级/同时间篡改、签名/公钥/身份/未来时间/重复 JSON 键拒绝、幂等与数据库行不变。

#### 1.5 本地 `peer_cache`（TOFU + 物理核验）

- `sqlite.rs` 新增 `peer_cache` 表，保留设计文档字段并增加签名包索引列：
  `(peer_user_id, peer_device_id)` 主键、`ed25519_pub`/`mldsa65_pub`/`kem_pub`（由验证后的签名包派生）、`endorsement_sig`（当前 NULL）、`physically_verified`、`last_lan_addrs_json`、`allow_p2p`、`trust_refreshed_at`（Unix 秒）、`revoked`、`signed_bundle_json`、`kem_fingerprint_sha256`、`signer_fingerprint_sha256`、`bundle_issued_at_ms`、`updated_at_ms`。
- 写入/读取均重新完整验签并交叉校验索引列与原始 BLOB，发现 SQLite 被篡改即失败关闭。读取/选择只信任通过验签的记录；整个“读取→判定→写入”在单一 SQLite 事务中完成。
- **TOFU 与变更告警**：首次缓存 `physically_verified=false`；同指纹刷新保留本地物理核验状态并只接受更新的签名包；签名者或 KEM 指纹任一变化时默认返回 409 且不改变记录；显式 `accept_key_change=true` 才替换并清零 `physically_verified`、清空 LAN 地址、刷新时间，要求重新核验。已吊销记录永不自动重新导入。
- **权威目录对账**：每次 `vault_refresh_peer_keys` 以服务端返回的活跃设备全集为准；先对整批来包做验签、`user_id` 归属、重复设备与全部冲突预检（任一项失败都不产生部分写入），再应用缓存，并把本次缺席的既有未吊销设备在本地标记为 `revoked`。因此服务端已吊销/移除的设备不能再被 `select_peer_key` 选为分享目标；刷新结果返回该用户全部缓存记录（含 `revoked` 与 `physically_verified` 标志），云盘 UI 以整组替换方式更新该用户行。该对账仅在显式刷新时发生，尚无后台 24h 自动刷新。
- **物理核验**：`mark_peer_key_physically_verified` 必须匹配缓存 KEM 指纹；可选签名者指纹也必须匹配。分享默认要求 `physically_verified=true`，未核验时 Core 返回 403（本地 API/Tauri 可按参数显式允许未核验；云盘 UI 默认不暴露绕过）。`select_peer_key` 优先已验证、再按签名包新旧/刷新时间稳定选择；可指定 `recipient_device_id`。
- 该缓存当前用于保险箱接收方公钥；**并未实现 P2P QUIC/mDNS/STUN、24h 自动吊销刷新或直连传输**。

#### 1.6 设备身份真实密钥与安全区持久化

- `crypto.rs` 增加 `HybridSigningKey::generate_with_seed()`（64B：Ed25519 32B || ML-DSA-65 32B，OS CSPRNG）与 `from_seed_bytes()`；种子由 `Zeroizing` 持有。
- 新增 `crates/yusuo-core/src/secure_store.rs`：`<data_dir>/secrets/<name>.secret`，Windows 当前用户 DPAPI（应用熵域、释放前零化）；非 Windows 0600/0700 + `lstat` 属主/权限/非 symlink 校验 + `geteuid`，并追加**未密钥 SHA-256 完整性校验**以检测意外截断/位翻转（同用户可重写文件的恶意篡改不在此校验的防护范围）。原子暂存发布与跨进程锁；损坏/权限异常/格式不符失败关闭，不静默降级。
- `YusuoCore::ensure_device_identity` 不再是结构占位：
  - 真实密钥种子存入 `SecureSecretStore`（`device_identity_v1`），设备身份配置为 `identity_version=2`，包含真实 Ed25519/ML-DSA-65 公钥、`key_protection`。
  - `device_id` 由混合公钥指纹通过带域分离 SHA-256 确定性派生为 UUIDv7 形状；首次并发启动得到同一身份，且不会出现同 device_id 换公钥导致服务端拒绝。
  - 旧版占位身份（无 `identity_version=2`）在升级时被真实身份替换并生成新 `device_id`（旧占位公钥未用于真实签名，服务端禁止同 ID 静默换公钥）；v2 身份若安全区种子缺失/损坏或配置公钥被篡改则失败关闭，不静默轮换。
  - 密码登录发送给云端的设备载荷仍仅包含服务端约定字段（不透传本地元数据）。该真实设备身份现已用于签发 Vault 公钥包；**尚未接入无密码挑战登录/自动续期、扫码背书或高危二次签名链路**。

#### 1.7 能力令牌签发密钥持久化

- `start_local_api_server` 与测试用 `build_local_api_router` 改为从 `SecureSecretStore` 加载/首次生成 64B `capability_issuer_v1` 种子，通过 `HybridSigningKey::from_seed_bytes` 构造签发权威；不再每进程随机。
- 同一安全区种子跨进程重启得到同一 `kid` 与签发公钥：**重启后仍有效且未撤销的旧能力令牌继续可用**，撤销记录仍由 SQLite 实时生效并跨重启保持 401。种子文件缺失（如全新数据目录）会生成新签发权威、旧令牌失效；文件损坏/DPAPI 解封失败则启动失败，不降级明文。`server.json` 的 `capability_issuer` 仍只含公钥。
- 更新重启回归测试：重启后 `kid` 不变、有效旧令牌 200、撤销令牌仍 401；新增 Vault 本地路由精确 Scope 回归，覆盖全部 11 条路由的 Owner-only/精确 Scope 边界、被移除高危 Scope 不可签发、接受公钥变更与允许未核验公钥必须 Owner；能力 Scope 白名单单测覆盖 6 个可委派 Vault Scope 与通配拒绝。

### 2. 验证与真实链路证据

#### 2.1 自动化门禁

- Rust workspace：**63 passed**（core **53**、CLI **6**、client **3**、platform **1**）；`cargo fmt --check`、严格 `cargo clippy --workspace --all-targets --offline -- -D warnings`、`cargo check -p yusuo-core --no-default-features` 通过；Android NDK 27 `cargo clippy -p yusuo-core --lib --tests --target aarch64-linux-android -- -D warnings` 通过。WSL Ubuntu 上单独运行 `cargo test -p yusuo-core --features desktop-api` 为 **55 passed**（比 Windows 多 2 个 `cfg(unix)` 测试：Vault 与安全存储权限回退）。
- 新增测试：`secure_store` 4 个（幂等/损坏失败关闭/并发同一种子/非法名称长度，其中 Unix 权限回退 1 个仅 Linux 运行）；设备身份真实性与缺失种子/配置篡改/旧占位迁移；`vault_trust` 11 个（签名/全字段篡改/索引列篡改/TOFU/物理核验/变更冲突/吊销/选择排序）；`vault_flow` 2 个（服务端缺席设备本地撤销/禁止再选；冲突整批预检不部分写入与显式接受重核验）；能力签发跨重启保留；本地 API 11 路由授权矩阵；DPAPI 测试延续。
- 服务端：**51 passed**；Ruff lint/format 通过；basedpyright strict **0 errors / 0 warnings**；Alembic `0009` upgrade→downgrade→upgrade 通过。
- 前端：`pnpm run build` 通过（TypeScript + Vite；CSS 58.28 kB、JS 213.47 kB）。

#### 2.2 真实 FastAPI + SQLite + 本地磁盘对象存储端到端（非 mock）

新增可复现示例 `apps/cli/examples/stage9_vault_cloud_smoke.rs`（不进 CI，需显式运行），在隔离目录启动真实 `yusuo_server.main:app`（SQLite 迁移至 `0009`，LocalDiskStorage 网关）与真实 `YusuoCore`：

```powershell
cargo run -p yusuo-cli --example stage9_vault_cloud_smoke --offline -- <server_url> <work_dir>
```

本次 Windows 实测通过：

- 两个新账号及真实设备身份完成注册/登录与好友接受；双方设备 `identity_version=2`、`key_protection=windows-dpapi-current-user`；Alice/Bob 发布签名公钥包，Alice 从服务端目录拉取 Bob 包、双验签并写入 `peer_cache`，初始 `physically_verified=false`；刷新后指纹一致。
- 未物理核验时 `vault_share_file` 被 Core 403 拒绝（服务端未收到分享请求）；核对 KEM/签名指纹并 `vault_verify_peer_key` 后，再次刷新保留物理核验状态且 `key_changed=false`。
- 8,389,385B 明文（`8 MiB + 777B`）经客户端加密为 **8,389,503B / 3 块**密文，服务端返回 `multipart` 并成功完成分片上传；文件被标记为 `is_vault`、**密文不落明文**。Alice 回读 owner 信封并下载解密，完整性校验通过且字节一致。
- Alice 重封装分享给 Bob → Bob `vault_list_shares(received)` 得到接收方专属信封 → 下载同一原密文并解密，`integrity_verified=true` 且 8MB 明文 SHA 一致；说明无需口令、服务端零 DEK、零拷贝密文。
- **本地 API 实测**：启动真实 Axum 本地 API（Owner 令牌）调用 `GET /v1/vault/key`、`GET /v1/vault/peers`、`POST /v1/vault/files/upload`（第二份 4,127B 明文）、`POST /v1/vault/files/download`、`POST /v1/vault/shares`、Bob 下载解密、`DELETE /v1/vault/shares/{id}`；撤销后 Bob 再次下载失败且无输出。以上全部经真实 Core + 真实 HTTP 服务 + 真实磁盘/SQLite。
- 主授权撤销后 Bob 的 received 列表为空，旧 `grant_id` 下载失败且目标文件不存在。测试进程、隔离数据库/存储与 discovery 文件已清理，未触碰用户运行实例。

#### 2.3 能力令牌持久化真实重启烟雾

以真实独立 `yusuo serve --headless` 进程与隔离数据目录执行：首次启动签发 `kid=fe788d…` 与 `chat:read` 能力，`GET /v1/conversations` 200；强停并重启后 **`kid` 相同、旧令牌仍 200**；Owner 撤销后立即 401；再次强停重启后 **`kid` 仍相同、旧令牌仍 401**；安全区文件头为 `YUSUO-SECURE-SECRET-V1-DPAPI`。测试目录与进程清理完毕。

#### GitHub Actions 远端复核（提交 `313d5d7` → `4f6e9ff` → `0507dc2`）

| 工作流 | 提交 | 结果 | 运行链接 |
| :--- | :--- | :--- | :--- |
| Server CI (Stage 0 Quality Gate) | `313d5d7` | **success** | [50280078624](https://github.com/dasixasdw/Yusuo/actions/runs/50280078624) |
| Client & Rust Core CI (Stage 6) | `313d5d7` | **failure**（Linux 新 `secure_store` 损坏测试；见下） | [50280078597](https://github.com/dasixasdw/Yusuo/actions/runs/50280078597) |
| Client & Rust Core CI (Stage 6) | `4f6e9ff` | **success**（修复后） | [50284137442](https://github.com/dasixasdw/Yusuo/actions/runs/50284137442) |
| Mobile CI（旧 Android / iOS 工作流） | `4f6e9ff` | **cancelled**（取消 iOS 后旧运行被并发组取消） | [50284137578](https://github.com/dasixasdw/Yusuo/actions/runs/50284137578) |
| Client & Rust Core CI (Stage 6) | `0507dc2` | **success** | [50285490345](https://github.com/dasixasdw/Yusuo/actions/runs/50285490345) |
| Mobile CI (Stage 7 Android，仅 Android) | `0507dc2` | **success** | [50285488417](https://github.com/dasixasdw/Yusuo/actions/runs/50285488417) |

- **CI 失败与修复证据**：`313d5d7` 的 Client CI 在 Linux 上失败于 `secure_store::tests::load_or_create_is_idempotent_protected_and_corruption_fails_closed`——Windows DPAPI 能识别密文篡改，而非 Windows 0600 回退当时只保存裸秘密，翻转末字节后长度不变仍被读取。已在 `4f6e9ff` 为非 Windows 回退追加未密钥 SHA-256 完整性校验（仅检测意外损坏，不抗同用户恶意重写）；WSL Ubuntu 复现原失败后复跑 core **55 passed**，随后 `4f6e9ff` 与 `0507dc2` 的 Client CI 均 **success**，确认 Linux 路径修复。`4f6e9ff` 之后 Server 代码未变，因此 Server CI 只记录 `313d5d7` 的成功运行；文档提交不改变运行时代码。
- **平台范围取消生效**：旧 Mobile CI 在 `4f6e9ff` 上仍等待 macOS runner（iOS job）；提交 `0507dc2` 移除 iOS job 后，同 concurrency 组自动取消旧 run `50284137578`（conclusion **cancelled**），新 `Mobile CI (Stage 7 Android)` run `50285488417` **success**，Android debug APK 构建与上传正常。无 macOS runner 依赖。

### 3. 仍存在的边界（不得宣称完整 Stage 9）

- **平台安全区仍不完整**：Windows 为当前用户 DPAPI（非 TPM、非硬件不可导出密钥，不隔离同 OS 用户恶意进程）；Android/Linux 当前为经权限/属主校验的 0600 软件文件回退，**不是 Android Keystore / TPM**；其 SHA-256 完整性校验可发现意外损坏，但不能抵抗可写该文件的同用户攻击者重算校验和。`ensure_device_identity` 与能力签发种子尚未使用 TPM/Android Keystore；同用户可写 `secrets/` 或 `vault/keys/` 的恶意进程不在威胁模型内。iOS/macOS 支持计划已取消，不再列出其 Keychain/Secure Enclave 目标。
- **设备身份只完成密钥与签名接入**：真实设备密钥已用于 Vault 公钥包；无密码设备挑战登录/静默续期、二维码背书链、高危操作二次签名与设备吊销广播尚未接入；旧版占位设备在服务端可能残留旧记录；无设备密钥轮换/迁移仪式。
- **Vault 分享是单接收设备**：`vault_share_file` 默认选择一位对端设备并生成一个接收方信封；没有向同一用户多设备扇出、跨设备恢复/导出、密钥轮换 UI。`peer_cache` 物理核验是用户确认的本地标志，没有二维码生成/扫码自动核验；首次信任仍依赖服务端设备登记与用户核对指纹。设备吊销/移除仅在显式 `vault_refresh_peer_keys` 时对账并本地置 `revoked`；若从未刷新，旧缓存仍可能被选中（无后台 24h 自动刷新），因此分享前应刷新并检查 `revoked` 状态。
- **服务端目录信任边界**：服务端验证签名者公钥匹配该用户已登记设备，但客户端首次拉取仍依赖服务端给出的用户↔设备映射；TOFU 锁定后变更需显式重新核验。未做跨设备背书链验证。
- **本地 API 授权边界**：为防任意宿主文件读写，`POST /v1/vault/files/upload|download`、`POST /v1/vault/shares/{id}/download`、`POST /v1/vault/peers/verify` 以及 `accept_key_change=true`/`allow_unverified_recipient_key=true` 仅允许持有 `server.json` 全权限的 Owner 调用；受限能力令牌只有 6 个可委派 Vault Scope，不能代替用户建立物理信任、放宽未核验分享或读写任意本地路径。Tauri 云盘 UI 以 Owner 身份操作，等同本机用户授权。
- **P2P 未实现**：`peer_cache` 仅提供公钥缓存与选择，没有 mDNS 隐私指纹、STUN 信令、QUIC 直连、24h 自动吊销刷新或 2 秒服务端降级，不能计作 P2P 验收。
- **验收环境边界**：真实云端 E2E 使用本机 FastAPI + SQLite + LocalDiskStorage，不是生产 HTTPS/Tencent COS/PostgreSQL；Tauri 部分验证到 Rust 命令编译、前端 TypeScript 构建和浏览器级 mock IPC 交互检查，尚未在真实桌面 Tauri 窗口中手工点击验收。未新增在线 `yusuo vault` CLI 命令；离线 CLI 与 Tauri 默认数据目录仍未统一。
- **原有边界仍在**：整文件替换重放防护（`vault_id` 未 pin/未绑定服务端 file_id）、CLI 双文件崩溃原子性、2 GiB/5 GB 性能与断点续传验收、openHiTLS/PQCP `:8443`、E2EE（仍失败关闭）、SLH-DSA、.yusuo-proof 服务端时间戳/UI、#3 安全面板、Remote-SSH 实测、Release 签名等均未完成。

### 4. 建议的下一增量

1. 将真实设备身份接入 `POST /v1/auth/challenge` + `device/login` 无密码登录/续期与二维码背书/高危操作签名链，随后为 Android 接入 Keystore（不可用时失败关闭）；iOS/macOS 不再实施。
2. 为 Vault 增加多设备信封扇出/跨设备恢复与密钥轮换审计；在客户端 pin `vault_id` + 密文 SHA-256 或签名文件清单以抵抗整文件重放；把离线 CLI 与 Tauri 数据目录统一。
3. 将 `peer_cache` 扩展到 P2P（mDNS/STUN/QUIC、24h 吊销刷新与 2 秒回退），并推进 openHiTLS + PQCP 网关、E2EE Sender Keys 与真实桌面/远端验收。

### 5. 平台范围变更（2026-12-18）：取消 iOS 与 macOS 支持计划

- **决定**：用户明确要求取消 iOS 与 macOS 计划（原话重复两次：“取消 IOS 和 MacOS 的计划”）。后续开发、CI 与验收只面向 **Windows 桌面端 + Android 移动端**；Linux 仅保留本地开发/CI 构建兼容，不作为交付平台。
- **CI**：`.github/workflows/mobile-ci.yml` 移除 `ios`（macos-15 runner）作业，工作流更名为 `Mobile CI (Stage 7 Android)`，只保留 Android core 检查 + arm64 debug APK；原先卡在 macOS runner 的旧 Mobile CI run `50284137578` 已为 **cancelled**（新提交触发同 concurrency 组自动取消），Android-only 新 run `50285488417` 为 **success**（Client CI `50285490345` 亦 success）。Android 仍是移动端 CI 与发布目标。
- **Tauri/配置**：`apps/client/src-tauri/tauri.conf.json` 移除 `bundle.iOS` 最小系统版本块；`capabilities/mobile.json` 平台收窄为 `["android"]`；`capabilities/desktop.json` 收窄为 `["windows", "linux"]`（Linux 仅本地/CI）；`src-tauri/src/lib.rs` 与 `mobile.rs` 顶部说明同步更新。历史 `cfg(target_os = "ios"/"macos")` 分支为兼容保留，不再进行构建验证、发布或验收。
- **文档与路线图**：`docs/README.md`、`07-01`、`06-01`、`06-02`、`02-02`、`02-03`、`01-01`、`01-02`、`05-01`、`00-01`、`00-02` 与本节均已标注或改写为 Windows + Android 口径；iOS XCFramework、APNs、Secure Enclave/Keychain、Share Extension、iOS App Store 与 macOS Terminal 不再列入计划。历史 CI 成功记录保留作沿革证据，不代表后续承诺。
- **未删除的运行时代码**：服务端数据库中 `platform IN ('windows','macos','ios','android')` 历史兼容约束与移动/桌面 cfg 分支保留，不构成继续支持 iOS/macOS 的承诺；后续可单独做清理迁移，避免本轮破坏既有数据与 Android 构建。
- **影响**：取消 macOS runner 依赖后，Mobile CI 不再因等待昂贵/排队中的 macOS runner 阻塞；Android 新提交可独立执行与验收。iOS/macOS 若未来重启，需要重新立项、恢复 CI 与安全区/验收设计，不能沿用本次“已完成”表述。

## 十四、V1.0 增量：在线 `yusuo vault` CLI、经认证 QUIC P2P 与 Android Keystore（2026-12-18）

> 用户新的优先级：**在线 `yusuo vault` CLI 与 P2P 传输优先实现 → Android 接入 Keystore/TPM → 其他暂时放弃，准备收工发布 V1.0**。本节记录实际交付与边界；版本冻结为 `1.0.0`，发布状态、产物缺口与上线清单以 [V1.0.0 发布说明](./04-v1.0-release-notes.md) 为准。

### 1. 已交付

#### 1.1 在线 `yusuo vault` CLI 与本地 API 登录

- 现有 `yusuo vault keygen/encrypt/decrypt/rewrap` 离线子命令保留；新增在线子命令（默认经 `server.json` 发现本机 Core，使用 Owner 令牌；`--json` 全局有效）：

```text
yusuo vault login --username <USERNAME> [--password <PASSWORD> | --password-stdin]
yusuo vault logout
yusuo vault key
yusuo vault key publish
yusuo vault peers
yusuo vault peers refresh --user-id <UUID> [--accept-key-change]
yusuo vault peers verify --user-id <UUID> --device-id <UUID> --kem-fingerprint <HEX> [--signer-fingerprint <HEX>]
yusuo vault upload <PATH> [--name <NAME>]
yusuo vault download <FILE_ID> <OUTPUT_PATH>
yusuo vault share <FILE_ID> --recipient-user-id <UUID> [--recipient-device-id <UUID>] [--allow-unverified] [--ttl-seconds <U64>]
yusuo vault shares [--direction received|sent]
yusuo vault revoke <GRANT_ID>
yusuo vault download-share <GRANT_ID> <OUTPUT_PATH>
```

  - `peers verify` 的 `--kem-fingerprint` / `--signer-fingerprint` 同时支持 API 字段别名 `--expected-kem-fingerprint-sha256` / `--expected-signer-fingerprint-sha256`。
  - `--password-stdin` 只剥离行尾 CR/LF、保留其余空白；推荐脚本使用。`--password` 兼容但会暴露在进程参数中（帮助文本明确警告）；不提供口令时直接报错，不回显/记录口令；登录成功只输出 `SystemStatus`（不含 access token）。
  - 错误输出为 HTTP 状态 + 服务端 JSON 错误体；若响应体意外出现 discovery Owner 令牌或登录口令则替换为 `[REDACTED]`；`grant_id` 作为单个路径段 URL 编码。
  - 在线动作与离线动作一样，`--data-dir` 默认沿用 `dirs::data_local_dir()/Yusuo/data`；Tauri 的 `app_local_data_dir()` 仍未统一，在线命令需连接运行中的 Core 而非直接读 Tauri 数据目录（见边界）。
- 本地 API 新增 Owner-only 认证路由：
  - `POST /v1/auth/login`：严格 `{"username","password"}`（`deny_unknown_fields`）；Owner 校验先于请求体解析，能力令牌始终得到 `403 AUTH_FORBIDDEN_SCOPE`/`required_scope="owner-only"`；口令由 `Zeroizing<String>` 持有，成功/失败审计 `auth.local_login` 仅记录截断到 128 字符的用户名，绝不包含口令或云端令牌；成功返回与 `/v1/system/status` 相同的 `SystemStatus`。
  - `POST /v1/auth/logout`：Owner-only，调用 `Core::logout` 并返回最新状态；审计 `auth.local_logout`；未登录时幂等。
  - 新增路由测试覆盖：能力令牌（含全部 8 个可委派 Scope）被拒且零云端调用；非法/缺字段/多余字段请求 400/422；错口令 401；正确登录/注销 200 且云端收到正确 Bearer；审计 DB 与 `/v1/audit-logs` 均不含口令/Owner 令牌/云令牌；200 字符用户名审计截断为 128。

#### 1.2 经认证的 QUIC P2P 文件直传（`yusuo-core::p2p`）

- 新增 `crates/yusuo-core/src/p2p.rs`（+ `p2p/README.md`、`p2p/tests.rs`、共享静态传输证书/私钥 DER）与 CLI 顶层 `yusuo p2p` 命令：

```text
yusuo p2p listen --data-dir <DIR> --root <RECEIVE_DIR> [--bind 0.0.0.0:0] [--invite-host <HOST>] [--invite-out <new_invite.json>] [--max-files <N>] [--max-file-bytes <BYTES>]
yusuo p2p send <FILE> --data-dir <DIR> --invite <invite.json> [--addr <host:port>] [--name <SAFE_NAME>]
# 或：yusuo p2p send <FILE> --data-dir <DIR> --peer-device-id <UUID> --addr <host:port>
```

  - **真实传输**：`quinn 0.11` QUIC（ALPN `yusuo-p2p-v1`，TLS 1.3），一次连接一个文件；手动邀请（`device_id` + `host:port` 列表 + 端口）经可信渠道交给发送方，云端/服务端在传输时完全不参与。`--max-files` 只统计成功落盘数；失败/被拒连接不计数并继续监听。
  - **双向应用层认证（抗量子）**：双方必须在本机 `peer_cache` 中拥有对端的 `physically_verified=true`、`revoked=false`、`allow_p2p=true` 记录，且本机设备身份 `allow_p2p=true`；监听端按 ClientHello 声明 `sender_device_id` 查本机缓存，发送端按邀请 `device_id` 查本机缓存。使用真实 Ed25519 + ML-DSA-65 对绑定协议版本、双方 device_id、双方 32B CSPRNG nonce 的 transcript 签名；`server`/`client` 角色域分离；文件清单（文件名/大小/SHA-256）与接收方 `Done` 确认（实际落盘名/大小/SHA-256）也由双方混合密钥签名。未验证/吊销/禁止 P2P/未知设备、坏签名/角色混淆/重放 nonce 在接收文件前拒绝。
  - **TLS 通道绑定（阻止主动中间人中继）**：QUIC 建立后双方各自调用 `Connection::export_keying_material(32B, b"YUSUO-P2P-CHANNEL-BINDING-V1", b"")`，把 exporter 十六进制加入 transcript；任何终止/重建 TLS 的中继者得到不同 exporter，无法把一条连接上签出的握手签名转用到另一条连接。导出失败或全零材料失败关闭。
  - **文件落盘安全**：文件名为单一安全基础名（拒绝路径分隔符、`..`、NUL、Windows 保留名、过长等）；接收目录创建并规范化；随机独占临时文件（`create_new`）、256 KiB 有界分块流式写入与增量 SHA-256；大小/摘要校验通过后硬链接原子发布，同名冲突确定性命名为 `stem (n).ext`，绝不覆盖已有文件/符号链接/目录；失败清理临时文件。默认单文件上限 2 GiB；握手 20s、单块/控制帧 IO 30s、单文件总时长 1h，可配置。
  - **共享静态 TLS 证书的边界**：`transport_cert.der`/`transport_key.der` 为仓库内公开的共享自签传输材料，客户端跳过 CA/主机名校验，**TLS 本身不是身份锚点**；身份由上述应用层混合签名与 `peer_cache` 固定公钥保证。通道绑定后主动中继被阻止；仍存在 DoS/丢包、流量分析、受信对端混合私钥泄露后的冒充风险，以及 QUIC/TLS 自身实现风险。不是每设备证书/硬件绑定。
  - **V1.0 范围裁剪**：无 mDNS 匿名发现、无 STUN/信令/WAN 打洞、无 2 秒服务端自动回退、无 24h 自动吊销刷新、无聊天消息/HLC/撤回/多文件复用/断点续传/UI。邀请地址顺序：显式 `--invite-host` → 探测到的局域网 IPv4 → 回环 `127.0.0.1:<port>`；远端发送方应使用邀请中靠前的局域网地址或显式 `--addr`。

#### 1.3 Android Keystore 保护

- 新增 Kotlin 桥 `apps/client/src-tauri/gen/android/app/src/main/java/online/yusuo/client/YusuoKeystore.kt`：`AndroidKeyStore` 内 AES-256-GCM 密钥（`yusuo_v1_<name>`；设备支持时优先 StrongBox，`StrongBoxUnavailableException` 等回退到 TEE/常规 AndroidKeyStore）；密钥不可导出、无需用户认证；随机 IV（12B）、128-bit GCM tag；blob `[version=1][IV][ciphertext||tag]`；篡改/错误别名/错误版本/截断一律失败，不静默创建新密钥。
- 新增 `crates/yusuo-platform/src/android_keystore.rs`：JNI 从 `ndk_context::android_context()` 取 JavaVM，每次调用 attach 当前线程；**通过 app Context `getClassLoader().loadClass("online.yusuo.client.YusuoKeystore")`** 获取类（避免 native 线程 FindClass 的 classloader 问题）；调用静态 `encrypt/decrypt`；Java 异常清除后映射为固定错误码（不泄露秘密/异常文本）；JNI 不可用/上下文未初始化/Keystore 失败均失败关闭，不自动回退 0600。
- `yusuo-platform` 新增 `protect_named_user_secret`/`unprotect_named_user_secret`（每机密别名）；`user_secret_protection_available()`/label 在 Android 为 `android-keystore-aes-gcm`；Windows DPAPI 与其它 Unix 行为保持。
- `secure_store.rs` 与 `vault.rs` 增加 Android 专用文件魔数（`YUSUO-SECURE-SECRET-V1-ANDROID-KEYSTORE\n`、`YUSUO-VAULT-KEYSTORE-V1-ANDROID-KEYSTORE\n`），Android 上**拒绝** `...-FILE` 明文回退与 DPAPI 魔数；`protection_mode()` 与设备身份 `key_protection` 均自动显示 `android-keystore-aes-gcm`。设备身份种子、能力签发种子、Vault KEM 私钥（按指纹独立别名）均经 Android Keystore 保护；0600/0700 权限检查保留为纵深防御。
- 新增 `androidTest/.../YusuoKeystoreInstrumentedTest.kt`（roundtrip/随机 IV/别名隔离/篡改/错误版本/缺密钥失败关闭等）；**仅编译通过，未在真机/模拟器运行**。无可用模拟器/设备，StrongBox→TEE 实际运行时回退亦未真机验收。
- **TPM 未实现**：本增量只完成 Android Keystore；Windows 仍为当前用户 DPAPI（不是 TPM/硬件不可导出密钥），Linux 仍为 0600 开发回退。按用户“其他暂时放弃”的指示，TPM 与 Windows Keychain 等不纳入 V1.0。

#### 1.4 V1.0.0 版本冻结与发布准备

- 版本统一 `1.0.0`：`Cargo.toml` workspace / `Cargo.lock` 四个包、`apps/client/package.json`、`tauri.conf.json`、`apps/server/pyproject.toml`、`uv.lock`、`yusuo_server` `__version__`/默认 `app_version`、`openapi.json` `info.version`、客户端版本回退值；Android 生成文件在最终构建时刷新（`versionName=1.0.0`、`versionCode=1000000`）。
- 发布说明见 [04-v1.0-release-notes.md](./04-v1.0-release-notes.md)；根 `README.md`、官网 `apps/site` 平台卡片/映射、`scripts/sync_github_release.py` 已收窄为 Windows + Android；历史博客加 2026-12-18 更正说明。
- **已发布未签名预览**：`v1.0.0` 标签与 GitHub Release 已创建（<https://github.com/dasixasdw/Yusuo/releases/tag/v1.0.0>），附件为未签名 Windows x64 NSIS 安装包（`Yusuo_1.0.0_x64-setup.exe`，4,991,707B，Authenticode `NotSigned`）、Android universal debug 预览 APK（`Yusuo_1.0.0_android-universal-debug.apk`，189,862,964B，来自 `e4890f7` Mobile CI 工件）与 `SHA256SUMS`。**无 Windows 代码签名、无 Android 正式发布签名 APK/AAB、无 ML-DSA/Ed25519 发行签名、无更新器验签**；`sync-site-release.yml` 只同步清单，不构建产物。详见发布说明第四、五节。V1.0 是未签名预览发布，不虚报正式签名/Stage 9 全部完成。

### 2. 验证证据

#### 2.1 在线 CLI 真实云端端到端（31 个检查点，全部通过）

隔离 FastAPI（SQLite + LocalDiskStorage）+ 两个真实 `yusuo serve --headless` Core（独立数据目录/发现文件）+ 真实 `yusuo.exe` 子进程，完整验证：未登录查看本机 key；未登录发布 401；缺/错口令报错且不回显；Alice/Bob `vault login --password-stdin`/`--password`；双方 `key publish`；Alice `peers refresh` → `peers verify`（KEM/签名指纹）→ `peers refresh --accept-key-change` 保留核验；`upload` 314,573B 文件（明文 SHA-256 一致）；`download`（SHA-256 一致）；`share --ttl-seconds 3600`（接收方已核验）；sent/received `shares`；Bob `download-share`（SHA-256 一致）；Alice `revoke` 后 Bob 列表为空、`download-share` 404 且无输出文件；`logout` 后 `key publish` 401、`status` 显示未登录。进程、端口与全部临时目录已清理。

#### 2.2 P2P 真实双进程 CLI 直传（无云调用，通过）

新增可复现示例 `apps/cli/examples/stage9_p2p_cli_smoke.rs`（不进 CI）：两个隔离数据目录写入真实设备身份与互相物理核验的 `peer_cache`，真实启动 `yusuo p2p listen --invite-out` 子进程，再以 `yusuo p2p send --invite` 发送 1,200,037B 多块文件；监听端成功接收并退出，收发双方 `size_bytes`/`sha256_hex` 一致、落盘字节一致。本次实测 `sha256=d7f079e8…355f9e`；`cloud_calls=0`。运行：

```powershell
cargo build -p yusuo-cli --offline
cargo run -p yusuo-cli --example stage9_p2p_cli_smoke --offline -- target\stage9-p2p-cli-run
```

#### 2.3 自动化测试与 Android 构建（最终门禁）

- Rust workspace：**90 passed**（CLI **12**、client **3**、core **74**、platform **1**）；WSL Ubuntu `cargo test -p yusuo-core --features desktop-api` **77 passed**（Linux 多 3 个 `cfg(unix)` 测试：Vault 权限、安全存储权限、P2P 符号链接不覆盖）；`cargo fmt --check`、严格 `cargo clippy --workspace --all-targets --offline -- -D warnings`、`cargo check -p yusuo-core --no-default-features`、Android `cargo clippy -p yusuo-platform -p yusuo-core --lib --tests --target aarch64-linux-android -- -D warnings` 通过。
- P2P 新增 15 个测试（Windows 运行 15；Linux/Android 另多 1 个 `cfg(unix)` symlink 测试）；`cargo test -p yusuo-core p2p` 过滤输出 16 passed（含 1 个名称匹配的 `vault_trust` 测试）。覆盖多块文件、空/连续文件、未验证/吊销/未知发送方、超限、坏签名、nonce 重放、哈希/大小不符清理、符号链接不覆盖、通道绑定错误/中继拒绝等。
- 服务端：**51 passed**；Ruff lint/format 通过；basedpyright strict **0 errors / 0 warnings**；`openapi.json` 重新生成仅 `info.version=1.0.0` 变化；`uv lock --offline --check` 通过。
- 前端/站点：`pnpm run build` 通过（`yusuo-client@1.0.0`，11 modules）；`node --check apps/site/js/app.js`、`py_compile scripts/sync_github_release.py` 与 JSON 解析通过。
- Android：`cargo check/clippy -p yusuo-platform --target aarch64-linux-android`、`cargo clippy -p yusuo-core --lib --tests --target aarch64-linux-android -- -D warnings` 通过；`pnpm tauri android build --debug --target aarch64` 本地成功产出 debug APK（universal，~200MB）并编译 androidTest Kotlin；Final APK 版本以最终 CI Mobile 运行为准。
- Host：新增 Android 格式/魔数/平台标签测试、P2P 16 测试、CLI 解析/请求契约/口令脱敏测试、本地 API 认证路由测试；全部通过（见最终提交 CI）。

#### 2.4 GitHub Actions 远端复核（最终功能提交 `e4890f7`）

| 工作流 | 结果 | 运行链接 |
| :--- | :--- | :--- |
| Server CI (Stage 0 Quality Gate) | **success** | [50291049611](https://github.com/dasixasdw/Yusuo/actions/runs/50291049611) |
| Client & Rust Core CI (Stage 6 Quality Gate) | **success** | [50291049606](https://github.com/dasixasdw/Yusuo/actions/runs/50291049606) |
| Mobile CI (Stage 7 Android) | **success** | [50291049533](https://github.com/dasixasdw/Yusuo/actions/runs/50291049533) |

三条 CI 覆盖：服务端 Ruff/basedpyright/pytest 51/Docker build；前端构建、Rust fmt/strict Clippy、no-default-features 检查、workspace 90 测试；Android arm64 core 检查 + debug APK 构建/工件上传（含新增 `YusuoKeystore.kt` 与通道绑定 P2P）。`e4890f7` 之前远端 `main` 自动生成了 `fc5c0eb`（仅 `latest-release.json` 的 `synced_at`），已 rebase 后推送。最终文档提交为 docs-only，不改变运行时代码；随后在发布说明提交 `b3395dd` 上创建 `v1.0.0` 标签与未签名预览 Release（Windows 未签名 NSIS 安装包 + Android universal debug APK + `SHA256SUMS`）。`sync-site-release.yml` 已自动同步官网清单到 `main`（`latest-release.json` 的 `source=github_release`，windows/android 附件与 SHA-256 均正确；最新自动提交 `f8090e6`），见发布说明。

### 3. V1.0 明确暂缓/未完成项（按用户“其他暂时放弃”）

- P2P：仅手动邀请的已认证 QUIC 单文件直传；无 mDNS/STUN/WAN 打洞/服务端信令/自动回退/自动刷新/聊天消息/HLC/撤回/断点续传/UI。共享静态 TLS 证书不是身份锚点；通道绑定阻止主动中继，但 DoS/流量分析/受信对端设备密钥泄露风险仍在。
- Android：仅编译与 APK 构建验证；无真机/模拟器运行，StrongBox/TEE 实际回退、重启解锁、Keystore 密钥不可用失败关闭与 instrumentation 测试均未在设备上执行；**TPM 未实现**，Windows 仍为 DPAPI。
- Vault：仍为单接收设备信封；无多设备扇出/跨设备恢复/密钥轮换 UI/二维码自动核验；对账仅在显式刷新发生；未 pin `vault_id`/密文清单；离线 CLI 与 Tauri 默认数据目录未统一；真实云端 E2E 为本地 FastAPI+SQLite+LocalDiskStorage，非生产 HTTPS/PG/COS；Tauri 仍缺真实桌面窗口人工点验。
- 其他 Stage 9：openHiTLS/PQCP 网关、E2EE（仍失败关闭）、#3 安全面板、`.yusuo-proof` 服务端时间戳/UI、设备挑战登录/扫码背书/高危二次签名、多设备/QR、Remote-SSH 实测、Release 签名/更新器验签、TPM 均暂缓；Stage 9 整体未通过出口验收，不得把 V1.0 产品版本号表述为 Stage 9 全部完成。
- 发布：未签名预览已发布（Windows 安装包未签名、Android 为 debug APK，均附 `SHA256SUMS`）；正式签名发行仍需 Windows 代码签名证书/时间戳、Android 发布 keystore、可选的 ML-DSA 发行签名与发布工作流；Android Keystore 真机运行与 TPM 仍未完成。
