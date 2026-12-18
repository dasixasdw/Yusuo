# 02-02 身份认证、ML-DSA-65 设备管理与审计体系

> **平台范围决定（2026-12-18）**：iOS 与 macOS 支持计划已取消；交付与验收范围为 **Windows 桌面端 + Android 移动端**。以下包含 macOS/iOS 的条目仅作历史设计或既有数据库兼容值，不再实施/验收。

> **实现进展（2026-12-18）**：服务端混合验签已由结构占位升级为 `cryptography 51.0.1` 的真实 FIPS 204 ML-DSA-65 验签，Rust Core 已新增基于 `aws-lc-rs 1.19` 的真实 Ed25519 + ML-DSA-65 原语。`YusuoCore::ensure_device_identity` 已改为真实设备密钥并由 `SecureSecretStore` 持久化，设备身份现已用于签发 Vault KEM 公钥包；**V1.0 新增 Android Keystore**（AES-256-GCM，优先 StrongBox/TEE 回退，保护设备身份、能力签发与 Vault KEM 私钥；`android-keystore-aes-gcm`，失败关闭；尚未真机运行验收）；Windows 仍为当前用户 DPAPI（非 TPM），Linux 为本地/CI 0600 回退。无密码设备挑战登录/续期、扫码背书链、高危二次签名与设备吊销广播尚未接入；TPM 与 iOS/macOS（已取消）未实现；**不是 openHiTLS**。详见 [Stage 9 进展记录](../07-roadmap-and-testing/03-stage9-progress-2026-12-18.md)（第十三、十四节）。

## 一、定位与核心安全原则

本模块解决多端通信软件的身份防伪造、多设备信任链、高危操作防抵赖与客户端发布包防篡改问题，采用 **NIST FIPS 204 `ML-DSA-65` + 经典 `Ed25519` 混合签名**，同时严格遵循**“低频强签名 + 高频轻令牌”**的工程原则：

- **绝不把 3.3 KB 的 `ML-DSA-65` 签名塞进每次高频 HTTP 请求头**（避免代理 `431 Header Too Large` 与服务端 CPU 验签打满）；
- 日常高频 API 使用 **15 分钟短效 256-bit 抗量子对称令牌**（Grover 算法下保持 128-bit 抗量子安全强度，仅几十字节）；
- 所有低频关键安全节点强制执行 **`Ed25519 + ML-DSA-65` 混合签名**并记入不可抵赖审计表。

---

## 二、技术栈与算法规格

| 组件 | 选型与参数 | 说明 |
| :--- | :--- | :--- |
| **混合签名算法** | **`Ed25519`（32B 公钥 / 64B 签名） + `ML-DSA-65`（1,952B 公钥 / 3,309B 签名）** | 均由 **`openHiTLS`** 提供统一实现，服务端通过 Python CFFI/ctypes 绑定（重计算走 `asyncio.to_thread`），客户端由 Rust Core 静态链接 |
| **对称会话令牌** | 256-bit 随机不透明令牌（`secrets.token_urlsafe(32)`）+ 服务端存 `SHA-256(token)` | 15 分钟 TTL，可按设备/会话毫秒级吊销 |
| **口令哈希（主账号兜底）** | **Argon2id**（`argon2-cffi`，`time_cost=3, memory_cost=65536, parallelism=2`） | 仅用于首次注册/新设备首次绑定/账号找回 |
| **客户端私钥安全存储** | Windows **DPAPI**（当前用户；TPM 未实现）、Android **Keystore**（V1.0 已实现 AES-256-GCM，优先 StrongBox/TEE 回退；待真机运行验证）；Linux 开发构建为经校验的 0600 软件回退（iOS/macOS 支持计划已取消） | 设备身份、能力签发与 Vault KEM 私钥在 Android 上以 Keystore 包装密钥保护、失败关闭、不静默回退明文；Windows/Linux 边界见进展记录第十三、十四节 |

---

## 三、四大 `ML-DSA-65` 落地场景与实现细节

### 场景 1：无密码设备登录与 15 分钟会话静默刷新
1. **设备密钥生成与注册**：客户端首次登录账号后，在本地生成 `(Ed25519, ML-DSA-65)` 密钥对，将公钥注册到服务端 `user_devices`。
2. **挑战-响应鉴权流程**：
   - 客户端请求 `POST /v1/auth/challenge`（参数：`device_id`）→ 服务端生成 32 字节密码学随机 `nonce`（TTL 60 秒，单次使用后立即作废）。
   - 客户端对规范化字节串 `b"YUSUO-AUTH-V1|" || nonce || timestamp_ms || device_id || tls_group` 分别计算 `Ed25519` 与 `ML-DSA-65` 签名。
   - 客户端提交 `POST /v1/auth/device/login` → 服务端校验 `nonce` 有效、时间漂移 ≤ ±60 秒、设备未吊销、双签名全部通过 → 签发 **15 分钟短效对称 `access_token`**（并记录关联的 `device_id` 与 `tls_group`）。
3. **无感续期**：距过期前 2 分钟，客户端 Rust Core 在后台自动重跑一次挑战签名换取新令牌，用户无任何感知。

### 场景 2：移动端扫码登录与跨设备信任背书
- 桌面端展示登录二维码（包含临时 `qr_session_id` + 新桌面端的 `Ed25519 + ML-DSA-65` 公钥摘要）；
- 已登录的移动端扫码确认后，用**手机自身的身份私钥**对 `(new_device_id || new_ed25519_pub || new_mldsa65_pub || user_id || issued_at)` 签发**跨设备背书签名**（`endorsement_sig`）提交至 `POST /v1/auth/device/endorse`；
- **安全价值**：即使服务端数据库被攻破，攻击者也无法凭空向用户账号注入“幽灵设备”（其他端和好友在 `peer_cache` 校验背书链时会直接识别非法未背书公钥）。

### 场景 3：高危用户/群管/超管操作二次签名审计
以下操作强制要求请求体附带 `action_signature`（对规范化 JSON 摘要 `SHA-256(action || target_id || nonce || timestamp || params_canonical_json)` 的 `Ed25519 + ML-DSA-65` 混合签名），验签通过后原样写入 **`security_audit_logs`**：
- 群主转让、解散群组、重置群组 5 GB 沙箱（`/terminal reset`）；
- 吊销其他设备公钥、修改账号手机/邮箱绑定；
- 签发桌面端高危本地 API Scope 或云端开放 API PAT；
- **超级管理员一切写操作**（切换 AI 提供商/API Key、冻结用户、吊销他人设备、修改系统全局参数）。

### 场景 4：客户端发布包防篡改供应链签名
- GitHub Releases 发布 Windows / Android 安装包时，项目离线主密钥（`ML-DSA-65/87`）对 `SHA256SUMS` 生成 `SHA256SUMS.mldsa.sig` 一并上传 Release（macOS/iOS 支持计划已取消，不列入发布目标）；
- `apps/site/` 发布页同步展示校验摘要与签名下载入口；
- 客户端内置硬编码的发布根公钥，自动更新器下载安装包后**先验 `ML-DSA` 签名再验 `SHA-256` 哈希**，任一不通过直接拒绝安装。

---

## 四、账号恢复与丢失设备吊销（防丢手机丢号）

- **主账号可恢复**：每个账号必须绑定邮箱或手机号 + Argon2id 强密码用于账号找回与新主设备初始化；
- **一键吊销丢失设备**：用户通过其他已登录设备（或找回流程验证后）调用 `DELETE /v1/auth/devices/{device_id}`：
  1. 标记 `user_devices.revoked_at = now`；
  2. 立即失效该设备名下全部活跃的 15 分钟 `access_token` 与 WebSocket/PTY 连接；
  3. 向该用户其他设备及互为好友的在线端广播设备公钥吊销事件，确保 P2P `peer_cache` 及时作废丢失设备的直连信任。

---

## 五、核心数据库 DDL（PostgreSQL 17）

```sql
CREATE TABLE users (
    id                      UUID PRIMARY KEY,                 -- UUIDv7
    username                VARCHAR(64) NOT NULL UNIQUE,
    email                   VARCHAR(255) UNIQUE,
    phone                   VARCHAR(32) UNIQUE,
    password_hash           TEXT NOT NULL,                    -- Argon2id
    display_name            VARCHAR(64) NOT NULL,
    avatar_key              TEXT,
    role                    VARCHAR(16) NOT NULL DEFAULT 'user'
                            CHECK (role IN ('super_admin', 'admin', 'user')),
    status                  VARCHAR(16) NOT NULL DEFAULT 'active'
                            CHECK (status IN ('active', 'disabled')),
    must_change_password    BOOLEAN NOT NULL DEFAULT FALSE,
    drive_quota_bytes       BIGINT NOT NULL DEFAULT 5368709120, -- 5 GiB
    drive_used_bytes        BIGINT NOT NULL DEFAULT 0,
    drive_reserved_bytes    BIGINT NOT NULL DEFAULT 0,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE user_devices (
    device_id               UUID PRIMARY KEY,                 -- UUIDv7
    user_id                 UUID NOT NULL REFERENCES users(id),
    platform                VARCHAR(16) NOT NULL
                            CHECK (platform IN ('windows', 'macos', 'ios', 'android')), -- 保留历史兼容值；iOS/macOS 支持计划已取消
    device_name             VARCHAR(64) NOT NULL,
    ed25519_pub             BYTEA NOT NULL,                   -- 32 B
    mldsa65_pub             BYTEA NOT NULL,                   -- 1952 B
    kem_pub                 BYTEA,                            -- X25519 + ML-KEM-768 公钥 (用于保险箱/P2P)
    endorsement_sig         BYTEA,                            -- 跨设备 ML-DSA 背书
    endorsed_by_device_id   UUID REFERENCES user_devices(device_id),
    allow_p2p               BOOLEAN NOT NULL DEFAULT TRUE,
    last_seen_at            TIMESTAMPTZ,
    revoked_at              TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE device_sessions (
    token_hash              BYTEA PRIMARY KEY,                -- SHA-256(256-bit access_token)
    user_id                 UUID NOT NULL REFERENCES users(id),
    device_id               UUID NOT NULL REFERENCES user_devices(device_id),
    tls_group               VARCHAR(32) NOT NULL,             -- x25519mlkem768 / x25519-polarlac
    expires_at              TIMESTAMPTZ NOT NULL,             -- now + 15 min
    revoked_at              TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE auth_challenges (
    nonce                   BYTEA PRIMARY KEY,                -- 32 B 随机挑战
    device_id               UUID NOT NULL REFERENCES user_devices(device_id),
    purpose                 VARCHAR(32) NOT NULL,             -- login / refresh / high_risk_action
    expires_at              TIMESTAMPTZ NOT NULL,             -- now + 60s
    consumed_at             TIMESTAMPTZ
);

CREATE TABLE security_audit_logs (
    id                      UUID PRIMARY KEY,                 -- UUIDv7
    actor_user_id           UUID NOT NULL REFERENCES users(id),
    actor_device_id         UUID REFERENCES user_devices(device_id),
    action                  VARCHAR(64) NOT NULL,
    target_type             VARCHAR(32) NOT NULL,
    target_id               TEXT NOT NULL,
    target_digest           JSONB NOT NULL,
    signature               BYTEA,                            -- Ed25519 + ML-DSA-65 混合签名
    client_ip               INET,
    tls_group               VARCHAR(32),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_devices_user_active ON user_devices(user_id) WHERE revoked_at IS NULL;
CREATE INDEX idx_sessions_user_exp ON device_sessions(user_id, expires_at) WHERE revoked_at IS NULL;
CREATE INDEX idx_audit_created ON security_audit_logs(created_at DESC);
```

---

## 六、核心 API 与测试验收清单

```text
POST   /v1/auth/register                   # 注册账号（可选由超管控制是否开放公开注册）
POST   /v1/auth/password/login             # 首次密码登录并注册首台设备公钥（超管首次登录强制改密）
POST   /v1/auth/password/change            # 修改密码
POST   /v1/auth/challenge                  # 获取 32B 一次性随机 nonce（60s TTL）
POST   /v1/auth/device/login               # 提交 Ed25519 + ML-DSA-65 签名换取 15min 对称令牌
POST   /v1/auth/logout                     # 主动吊销当前 15min 会话令牌（TLS 切换时自动调用）
POST   /v1/auth/qr/create                  # 桌面端申请扫码登录临时会话
POST   /v1/auth/device/endorse             # 移动端扫码提交 ML-DSA 跨设备背书签名
GET    /v1/auth/devices                    # 列出本账号全部设备、指纹与背书状态
DELETE /v1/auth/devices/{device_id}        # 吊销设备（需高危二次签名，广播踢下线）
```

**测试验收标准**：
1. 重放同一个 `nonce` 必须返回 `401 AUTH_CHALLENGE_CONSUMED`。
2. 篡改混合签名中的任意 1 字节（无论 Ed25519 段还是 ML-DSA-65 段）均必须拒绝。
3. 吊销设备后，旧 15 分钟令牌与 WebSocket 须在 1 秒内全部失效。
4. 高危操作缺 `action_signature` 或摘要不匹配返回 `403 SIGNATURE_REQUIRED` / `403 SIGNATURE_INVALID`。
