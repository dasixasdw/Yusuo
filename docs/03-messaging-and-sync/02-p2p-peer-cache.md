# 03-02 用户层 Peer 缓存与三级无服务器 P2P 直连设计

## 一、定位与技术栈选型

一旦两名用户通过服务端成为好友并产生过通信，双方客户端本地 SQLite 便缓存了对端的 **`Ed25519 + ML-DSA-65` 设备公钥、跨设备背书链、可达网络端点与对话历史**。本模块让已建立信任的好友设备能够在**不经公网服务器转发**的情况下直接通信与传输大文件，同时保证在离线或对称 NAT 场景下自动无缝回退服务端中转。

| 组件 | 选型（Rust Core 内置） | 说明 |
| :--- | :--- | :--- |
| **直连传输协议** | **QUIC (`quinn`)** | 原生多路复用（消息流与大文件流互不阻塞）、0-RTT 恢复、弱网抗丢包与 UDP NAT 打洞友好 |
| **局域网零配置发现** | **mDNS / DNS-SD (`mdns-sd`)** | 局域网广播匿名化服务指纹（不暴露明文用户名），仅互为好友设备可识别匹配 |
| **跨公网 NAT 穿透** | **STUN（RFC 5389）+ 轻量信令转发** | 复用公共或自建极轻 STUN（仅几百字节），服务端仅做一次加密候选地址交换 |
| **直连身份与密钥协商** | **`ML-DSA-65` 双向互认 + 临时 `X25519 + ML-KEM-768`（可选 `Polar-LAC`）** | 即使公网服务器完全离线，依然具备完整抗量子认证与前向加密 |
| **分布式时钟合并** | **混合逻辑时钟（HLC, Hybrid Logical Clock）** | 将离线/局域网 P2P 消息与云端中转消息按因果顺序无冲突合并 |

---

## 二、三级自适应通信路由状态机

```mermaid
flowchart LR
    Send["发起单聊消息 / 文件传输"] --> CheckPrivacy{"检查本机与对端隐私配置"}
    CheckPrivacy -- "任一方开启隐藏 IP" --> Relay["层级 3: 服务端抗量子 TLS 中转 + 100GB 对象存储 + TPNS"]
    CheckPrivacy -- "允许 P2P (且互为好友)" --> CheckLAN{"同局域网 mDNS / 缓存局域网 IP 可达?"}
    CheckLAN -- "可达 (150ms 内探测成功)" --> LAN["层级 1: 局域网零服务器直连 (加密 QUIC, 0 云带宽)"]
    CheckLAN -- "不可达" --> CheckWAN{"双方同时在线且允许公网打洞?"}
    CheckWAN -- "是" --> Punch["层级 2: 经 /v1/p2p/signal 交换 STUN 候选并 UDP 打洞 (2s 超时)"]
    Punch -- "打洞成功" --> WAN["跨公网加密 QUIC 直连 (0 对象存储流量)"]
    Punch -- "打洞失败 / 对称 NAT" --> Relay
    CheckWAN -- "对端离线" --> Relay
```

| 层级 | 触发条件 | 对公网服务器依赖 | 典型收益 |
| :--- | :--- | :--- | :--- |
| **层级 1：局域网零服务器直连** | 同 Wi-Fi / 办公网内发现对端 | **完全不依赖**（断外网或云端维护时依然可用） | 百兆/千兆局域网秒传数 GB 文件、0 云流量费 |
| **层级 2：跨公网 P2P 打洞直连** | 双方同时在线、均开启 P2P、非对称 NAT | 仅建连前交换一次几百字节信令 | 跨网大文件与原图直传、超低延迟点对点对话 |
| **层级 3：服务端透明兜底中转** | 对方离线、对称 NAT 打洞失败或开启“隐藏 IP” | 走现有 FastAPI + 对象存储 + TPNS | 100% 可达性兜底与多设备云端一致同步 |

---

## 三、本地 SQLite `peer_cache` 表结构

```sql
CREATE TABLE peer_cache (
    peer_user_id          TEXT NOT NULL,
    peer_device_id        TEXT NOT NULL,
    ed25519_pub           BLOB NOT NULL,       -- 32 B
    mldsa65_pub           BLOB NOT NULL,       -- 1952 B
    kem_pub               BLOB NOT NULL,       -- X25519 + ML-KEM-768 公钥
    endorsement_sig       BLOB,                -- 跨设备背书签名
    physically_verified   INTEGER NOT NULL DEFAULT 0, -- 是否已扫码核对量子安全纹
    last_lan_addrs_json   TEXT,                -- 最近局域网 ip:port 列表
    allow_p2p             INTEGER NOT NULL DEFAULT 1,
    trust_refreshed_at    INTEGER NOT NULL,    -- Unix 秒 (默认 24h 刷新校验吊销与拉黑)
    revoked               INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (peer_user_id, peer_device_id)
);
```

---

## 四、直连加密握手、消息合并与安全边界

### 1. 零服务器双向抗量子握手（LAN / WAN 通用）
1. **匿名化局域网广播**：设备仅通过 mDNS 广播 `HMAC-SHA256(shared_friend_discovery_key, current_10min_bucket)`，陌生局域网嗅探者无法得知真实用户名或设备归属；只有好友设备能匹配到对应的 `peer_cache` 记录。
2. **双向认证与会话密钥派生**：
   - 发起方与接收方交换临时 `X25519 + ML-KEM-768`（实验开关打开时用 `Polar-LAC`）公钥与随机 32 字节 `nonce`；
   - 双方使用各自设备私钥对完整握手转录哈希计算 **`Ed25519 + ML-DSA-65`** 签名，并用本地 `peer_cache` 中已缓存（且未过期/未吊销）的对端公钥离线验签；
   - 派生 256-bit 会话密钥建立加密 QUIC 通道，同时开启两条逻辑流：Stream 0（控制帧 + 文本消息 + 撤回帧）与 Stream N（大文件分块流 + SHA-256 断点续传）。

### 2. 直连消息与云端消息的 HLC 无冲突合并
- 每条消息携带 **UUIDv7 `id`** 与 **混合逻辑时钟 `hlc_ts`**（物理毫秒时间戳 + 逻辑计数器 + 节点 ID）；
- 直连消息以 `delivery_origin = 'p2p_lan' | 'p2p_wan'` 直接写入双方本地 SQLite 即时上屏；
- 提供用户可控的**双模式云同步选项**：
  - **隐私直连模式（仅本地留存）**：P2P 消息永不上传云服务器，仅存于直连双方本机；
  - **多端协同回填模式（默认推荐）**：联网后自动以幂等 `client_msg_id` 异步回填至云端同步给用户自己的手机/另一台电脑（回填时遵守 E2EE 设置）。

### 3. 直连场景下的撤回、防重放与 IP 隐私红线
1. **无服务器 60 秒撤回**：发送方在直连通道发送带 `Ed25519 + ML-DSA-65` 签名的 `P2P_RECALL` 帧；接收端校验签名与时间窗口（**60 秒 + ±5 秒时钟漂移容差**），通过后立即清空本地 SQLite 原文与已收附件。
2. **24 小时吊销与拉黑刷新 TTL**：`peer_cache.trust_refreshed_at` 超过 24 小时后，联网时自动通过增量同步核验对端设备是否已吊销或已将自己拉黑；收到拉黑/吊销事件立即标记 `revoked = 1` 并断开活跃 QUIC 连接。
3. **IP 隐私保护开关**：跨公网打洞必然向对端暴露公网出口 IP，客户端明确提供**「隐藏我的 IP（禁用跨公网 P2P，仅允许同局域网直连或强制服务端中转）」**开关，且全链路**仅对已通过好友验证的设备**开放直连。

---

## 五、服务端轻量信令接口与测试验收

```text
POST /v1/p2p/signal     # 仅在双方互为好友、均在线且未开启隐藏 IP 时，经 WS 转发几百字节 STUN 候选包
```

**测试验收标准**：
1. 切断云服务器公网连接，同 Wi-Fi 下两台已缓存好友公钥的设备在 1 秒内通过 mDNS 互认，成功发送文本与 500 MB 文件并校验 SHA-256 一致。
2. 模拟对称 NAT 阻断 UDP 打洞，验证客户端在 2 秒超时后自动无缝降级至服务端中转，无重复消息、无丢消息。
3. 一方拉黑另一方或吊销设备后，联网刷新立即阻断直连握手。
