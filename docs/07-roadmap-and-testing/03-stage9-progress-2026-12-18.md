# Stage 9 进展记录：真实混合验签、`.yusuo-proof` 离线验真与量子保险箱客户端加密（2026-12-18）

> **结论先行**：本轮完成了 Stage 9 的密码学信任根增量，但 **Stage 9 整体尚未通过出口验收**。  
> 已落地的是真实 FIPS 204 ML-DSA-65 + Ed25519 验签/签名原语，以及可独立运行的 v1 联署存证离线验真链路；
> `openHiTLS + PQCP` 网关、Polar-LAC 双 TLS 切换、设备身份安全区迁移、P2P 与其余 Stage 9 交付物仍未完成，详见第五节。
> 后续已追加 **量子保险箱服务端授权 broker**、**本地 API 混合签名能力令牌**、**E2EE/沙箱失败关闭加固** 与 **量子保险箱客户端真实分块加密/混合 KEM 信封**（第五节表格保留最初审计状态，最新状态以第八至十二节为准）。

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
| ML-DSA-65 设备身份全量激活 | **部分完成** | 服务端真实验签已启用、Rust 签名原语已完成；`YusuoCore::ensure_device_identity` 仍是结构占位。第十二节新增的 Windows DPAPI 适配层当前只保护 **Vault KEM 主私钥**，尚未迁移设备身份私钥到 Windows DPAPI/TPM、macOS/iOS Keychain、Android Keystore；扫码背书/高危审计/Rust 客户端自动签名链路未端到端联调；未使用 openHiTLS |
| Release `SHA256SUMS` ML-DSA 签名与更新器验签 | 未完成 | 无发布签名、更新器强制验签或移除伪造签名测试 |
| #1 量子保险箱与免口令分享 | **部分完成（密码核心已落地，产品闭环未完成）** | 已实现服务端信封回读/好友专属信封 broker/撤销/拉黑/删除闭环/零拷贝 Range 下载，以及第十二节的客户端 1292B X25519+ML-KEM-768 信封、4 MiB 分块 AES-256-GCM、Windows DPAPI 私钥保护与离线 CLI；尚未接入云端上传/下载/分享命令、Tauri UI、公钥目录/`peer_cache` 与跨设备恢复，不计作 #1 完整验收 |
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

## 十二、后续增量：量子保险箱客户端真实分块加密与混合 KEM 信封（2026-12-18）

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
