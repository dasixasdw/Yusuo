# Stage 9 进展记录：真实混合验签与 `.yusuo-proof` 离线验真基础（2026-12-18）

> **结论先行**：本轮完成了 Stage 9 的密码学信任根增量，但 **Stage 9 整体尚未通过出口验收**。  
> 已落地的是真实 FIPS 204 ML-DSA-65 + Ed25519 验签/签名原语，以及可独立运行的 v1 联署存证离线验真链路；
> `openHiTLS + PQCP` 网关、Polar-LAC 双 TLS 切换、设备安全区密钥迁移、P2P 与其余 Stage 9 交付物仍未完成，详见第五节。
> 后续已追加 **量子保险箱服务端授权 broker**、**本地 API 混合签名能力令牌** 与 **E2EE/沙箱失败关闭加固**（第五节表格保留最初审计状态，最新状态以第八至十一节为准）。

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
| ML-DSA-65 设备身份全量激活 | **部分完成** | 服务端真实验签已启用、Rust 签名原语已完成；`YusuoCore::ensure_device_identity` 仍是结构占位，尚未接入 Windows DPAPI/TPM、macOS/iOS Keychain、Android Keystore；扫码背书/高危审计/Rust 客户端自动签名链路未端到端联调；未使用 openHiTLS |
| Release `SHA256SUMS` ML-DSA 签名与更新器验签 | 未完成 | 无发布签名、更新器强制验签或移除伪造签名测试 |
| #1 量子保险箱与免口令分享 | **部分完成** | 后续增量已实现服务端信封回读、好友专属信封 broker、撤销/过期/拉黑/删除闭环与零拷贝 Range 下载；4 MiB 分块 AES-256-GCM、真实客户端 KEM 信封生成/解封与客户端 UI/CLI 仍未实现，不计作 #1 完整验收 |
| #3 安全面板 / 量子安全纹 / 握手测速 | 仅旧状态骨架 | 无实际 P2P 路径指标、无真实协商组 UI、无双方公钥指纹与物理核验状态、无并行冷握手测速 |
| #4 联署存证 | **部分完成** | 新核心 v1 可离线双签验真且已接入 CLI；尚未接入真实消息/附件一键导出、UI 拖入验真、服务端可信时间戳签发与签名、完整跨设备背书链、可选 SLH-DSA，未完成真实客户端全流程验收 |
| #6 本地 API 抗量子能力令牌 | **部分完成** | 后续增量已实现进程内 AWS-LC Ed25519 + ML-DSA-65 能力令牌、REST/MCP 精确 scope 强制、实时撤销、CLI 签发/列表/撤销/离线自验签；尚未接入 Tauri 授权弹窗、平台 Keystore 持久签发密钥、插件签名生态；旧 `server.json` 随机令牌仍为全权限所有者 |
| Remote-SSH（VS Code / Cursor） | 未本轮验收 | 仅有既有 `sandbox proxy` 入口；不等同于真实远端产品成功接入 |
| 可选 E2EE（Sender Keys） | **未交付，但已改为失败关闭** | 客户端加密协议、Sender Keys/KEM 信封/成员轮换仍未实现；已拒绝新建 `e2ee_enabled=true` 群并禁止向历史 E2EE 行发送任何明文或终端命令，沙箱访问也拒绝；详见第十节 |
| 用户层 `peer_cache` 三级 P2P QUIC | **未完成** | 未新增 Rust `peer_cache` Schema/缓存逻辑、mDNS 隐私指纹、STUN 信令端点、`quinn` 直连握手/文件流或 2 秒服务端降级；无 500 MB 断网秒传验收 |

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
  - 保险箱上传禁用 SHA-256 秒传及同 Key 覆盖，每次生成独立 `/vault/<uuid>/blobs/...` 对象 Key，避免 AES-GCM AAD 绑定 `file_id` 时新 ID 无法解旧密文。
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
- 客户端 4 MiB 分块 AES-256-GCM、每块 nonce/AAD 规则、真实 X25519 + ML-KEM-768 信封生成/解封、好友混合 KEM 公钥目录与二维码指纹核验、CLI/UI 操作均尚未实现；当前测试使用不透明测试密文/信封，不代表真实保险箱加密已验收。
- 因此状态为“#1 服务端授权/密文代理部分完成”，不能宣称量子保险箱或免口令加密分享全链路交付。

## 九、后续增量：桌面本地 API 抗量子能力令牌（2026-12-18）

### 1. 已交付

- **真实混合签发/验签**：新增 `desktop_api/capability.rs`，使用 AWS-LC `HybridSigningKey`（Ed25519 + ML-DSA-65）。每进程启动时随机生成临时签发密钥，不持久化种子；进程重启即轮换，旧能力令牌自动失效。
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
- 新增能力令牌相关 6 个 Rust 测试：离线往返、Ed25519/ML-DSA 两半签名位篡改、claims 篡改、错签发者/kid、过期边界 59,999/60,000ms、scope/TTL/client_id 白名单、所有权主体语义、SQLite 未到生效/到期/幂等撤销；Axum 真实路由覆盖 REST 精确 scope、MCP 工具拒绝且无发送副作用、不能越权签发/撤销/读审计/SSE、撤销后下一次请求 401、重启后旧令牌 401、旧 Owner 令牌继续可用。
- 额外以真实独立 `yusuo serve --headless` 进程和自定义隔离 `server.json` 端到端冒烟（不触碰既有用户运行文件）：CLI 签发 `chat:read,files:read` 成功；离线 `capability verify` 返回 `valid=true`；带能力令牌 `GET /v1/conversations` 200 / `GET /v1/system/status` 403 `AUTH_FORBIDDEN_SCOPE` / 自签发 403 / `/mcp tools/list` 200；Owner CLI 撤销后再请求 401；事后离线验签仍只能报告签名/时间窗有效并明确未检查撤销（符合边界）。测试进程与自定义临时发现文件已清理。

### 3. 边界与仍未完成

- 签发权威仅存在本机进程内存，重启即失效；尚未用 Windows DPAPI/TPM、macOS Keychain 等平台安全区持久签发种子。当前不是设备身份私钥，也未使用 openHiTLS FFI。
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
