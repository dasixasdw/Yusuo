# Yusuo 聊天与群组模块设计（适配轻量化腾讯云架构）

本设计直接嵌入 [backend-stack-lite.md](./backend-stack-lite.md) 的 **服务端 PostgreSQL（同机 Docker）+ 桌面/移动端本地 SQLite 缓存 + FastAPI + 腾讯云 100 GB 轻量对象存储**体系中，仅桌面端与移动端支持通信（网页端仅为静态发布页与开发日志），传输层支持标准 TLS 1.3 `X25519MLKEM768` 与客户端可选的 `X25519 + Polar-LAC` TLS 1.3 通道，端到端加密（E2EE）作为独立可选项。

---

## 一、核心数据模型（服务端 PostgreSQL，客户端 SQLite 镜像缓存）

单聊与群组统一抽象为 **会话（Conversation）**，并引入 **用户级统一增量事件流（`sync_events`）** 与 **关系链/拉黑表（`friendships`、`user_blocks`）**，避免多会话重连 N+1 风暴与陌生人骚扰：

```mermaid
erDiagram
    conversations ||--o{ conversation_members : has
    conversations ||--o{ messages : contains
    messages ||--o| chat_attachments : attaches
    messages ||--o{ message_deletions : hidden_by
    users ||--o{ sync_events : receives
    users ||--o{ friendships : relates
    users ||--o{ user_blocks : blocks
    users ||--o{ user_devices : owns
    users ||--o{ security_audit_logs : signs

    user_devices {
        uuid device_id PK "UUIDv7"
        uuid user_id
        text platform "windows / macos / ios / android"
        bytea ed25519_pub "32B 经典公钥"
        bytea mldsa65_pub "1952B ML-DSA-65 公钥"
        bytea endorsement_sig "跨设备 ML-DSA 背书签名"
        uuid endorsed_by_device_id "背书来源设备"
        bool allow_p2p "是否允许 P2P 直连"
        datetime revoked_at "设备吊销时间"
    }

    security_audit_logs {
        uuid id PK "UUIDv7"
        uuid actor_user_id
        uuid actor_device_id
        text action "transfer_owner / dissolve_group / revoke_device / issue_pat"
        jsonb target_digest "被签名操作摘要"
        bytea signature "Ed25519 + ML-DSA-65 混合签名"
        datetime created_at
    }

    conversations {
        uuid id PK "UUIDv7"
        text type "direct / group"
        text direct_pair_key "单聊唯一键 min:max"
        text title "群名称"
        text avatar_key "群头像"
        uuid owner_id "群主"
        bool e2ee_enabled "是否启用可选 E2EE"
        int max_members "默认 200"
        int last_seq "会话内递增消息序号"
        int sync_version "变更版本(含撤回/群信息变更)"
        datetime last_message_at
    }

    conversation_members {
        uuid conversation_id PK
        uuid user_id PK
        text role "owner / admin / member"
        text sandbox_perms "read / write / exec 群沙箱权限"
        int joined_seq "入群时序号"
        int last_read_seq "已读位点(客户端防抖上报)"
        int cleared_before_seq "单方清空水位线"
        datetime hidden_at "从列表隐藏时间"
        datetime left_at "退群/被踢时间(空表示在群)"
    }

    messages {
        uuid id PK "UUIDv7(时间有序)"
        uuid conversation_id
        int seq "会话内严格递增"
        text client_msg_id "发送幂等键"
        uuid sender_id
        text msg_type "text / image / file / terminal_exec / system"
        text delivery_origin "server / p2p_lan / p2p_wan"
        text hlc_ts "混合逻辑时钟(用于 P2P 与云端消息合并排序)"
        text content "文本或系统事件 JSON(或 E2EE 密文)"
        uuid attachment_id "关联附件"
        uuid reply_to_msg_id "引用回复(不冗余复制原正文)"
        datetime created_at "服务端入库时间(撤回基准)"
        datetime recalled_at "撤回时间"
        uuid recalled_by "撤回操作者"
    }

    sync_events {
        bigint event_id PK "BIGSERIAL 全局单调游标"
        uuid user_id "目标用户"
        uuid conversation_id
        text event_type "message.new / recalled / deleted / read / group.*"
        jsonb payload "轻量事件载荷"
        datetime created_at "定期清理超过 30 天记录"
    }

    message_deletions {
        uuid user_id PK
        uuid message_id PK
        datetime deleted_at
    }

    chat_attachments {
        uuid id PK "UUIDv7"
        uuid conversation_id
        uuid uploader_id
        text kind "image / file"
        text status "pending / active / expired / purged"
        text object_key "原图或文件 Key"
        text thumb_key "图片压缩预览图 Key"
        text thumbhash "约 30 字节首帧模糊占位"
        text filename
        text mime_type
        bigint size_bytes
        int width "图片宽"
        int height "图片高"
        text sha256
        text upload_id "COS 分片上传 ID(断点续传)"
        int ref_count "零流量转发引用计数"
        datetime expires_at "聊天附件缓存过期时间"
    }

    friendships {
        uuid user_id PK
        uuid friend_id PK
        text status "pending / accepted / rejected"
        datetime updated_at
    }

    user_blocks {
        uuid blocker_id PK
        uuid blocked_id PK
        datetime created_at
    }
```

**关键索引与约束**：
- 高频写入主键（`messages.id`、`conversations.id`、`chat_attachments.id`）统一采用 **UUIDv7**，保证 PostgreSQL B-Tree 顺序追加写、降低索引页分裂。
- `conversations(direct_pair_key)` 唯一索引：确保任意两名用户并发发起单聊时只创建一个会话。
- `messages(conversation_id, seq)` 唯一索引：保证同一会话内消息顺序严格一致。
- `messages(conversation_id, sender_id, client_msg_id)` 唯一索引：弱网重试不产生重复消息。
- `sync_events(user_id, event_id)` 复合索引：支撑 `O(1)` 游标增量拉取。

---

## 二、核心功能与 P0/P1 优化设计

### 1. 用户聊天、统一增量同步与防骚扰（P0）

- **好友关系与黑名单校验**：发起单聊或发送单聊消息前校验 `user_blocks`（拉黑直接拒绝）与 `friendships` 策略（默认仅好友可发消息，支持用户设置是否接收陌生人申请），防止垃圾消息轰炸。
- **客户端消息状态机**：本地 SQLite 维护 `sending` → `sent`（服务端 ACK 返回 `seq` 与 `id`）→ `failed`（支持手动一键重发，复用同一 `client_msg_id` 保证绝对幂等）。
- **统一增量同步（消灭重连 N+1 风暴）**：
  - 每次新消息、撤回、单方跨端删除、群成员变更都会在事务内向受影响成员写入轻量 `sync_events(event_id, ...)`；
  - 客户端本地只记一个全局 `local_sync_cursor`（最大 `event_id`），切网或从后台恢复时只需调 **1 次** `GET /v1/sync/delta?cursor={local_sync_cursor}&limit=200`，即可一次性同步所有会话的新消息、离线撤回、已读状态和群变更；
  - 若离线超过 30 天（`cursor` 已被清理），返回 `full_resync_required: true`，客户端仅拉取会话列表摘要，具体历史消息等用户点开会话时按 `before_seq` 懒加载分页。
- **已读位点防抖合并**：客户端对 `POST /v1/conversations/{id}/read` 做 **1–2 秒防抖合并**，只上报最新最大 `last_read_seq`；服务端仅在 `new_seq > old_seq` 时执行 `UPDATE`，避免活跃大群高频写放大。
- **WebSocket 短期票据鉴权与防阻塞广播**：
  - 建连前先经 HTTPS 调用 `POST /v1/ws/ticket` 换取 **30 秒一次性短期票据**，再连 `wss://.../v1/ws?ticket=...`，杜绝长效 JWT 暴露在 URL 与网关日志中；
  - 服务端为每个在线 `WebSocket` 维护独立有界发送队列与 3–5 秒发送超时，慢设备自动断开重连，绝不拖累其他设备实时接收；对离线移动端经腾讯云 TPNS / APNs 下发不含明文正文的唤醒通知。

### 2. 删除聊天（单方生效，不影响他人）

提供两级删除，均为**单向删除**（只对当前用户生效，不破坏其他成员聊天记录）：

| 操作 | 实现方式 | 特点 |
| :--- | :--- | :--- |
| **删除单条消息** | 写入 `message_deletions(user_id, message_id)`，并向该用户的其他在线端写入 `message.deleted_for_me` 事件 | 只隐藏单条，桌面端与移动端同步删除本地副本 |
| **删除 / 清空整个聊天** | 更新 `conversation_members.cleared_before_seq = conversations.last_seq`，同时设置 `hidden_at = now`（收到新消息自动重新显示） | `O(1)` 写入，不删除历史行；之后拉取历史强制过滤 `seq > cleared_before_seq` |

> [!TIP]
> 当一个会话内所有成员的 `cleared_before_seq` 都已越过某条消息（或群已解散），定时清理任务可提前回收该消息对应的聊天附件空间。

### 3. 1 分钟内对话撤回（严格 60 秒 + 引用联动 + 重新编辑）（P1）

- **时间基准**：严格校验 `server_now - message.created_at <= 60 秒`，**绝不信任客户端时间**。
- **权限**：普通用户只能撤回自己发送的、未撤回的非 `system` 消息（群主/管理员是否允许不限时撤回他人消息可按需开启）。
- **彻底抹除敏感内容与引用回复联动**：
  1. 服务端事务更新 `recalled_at = now`、`recalled_by = user_id`，**清空 `content` 并将 `attachment_id` 置空**，同时递增 `conversations.sync_version` 并向所有成员写入 `message.recalled` 同步事件。
  2. **引用回复防泄露**：引用消息仅保存 `reply_to_msg_id`（不在服务端冗余固化原文），拉取或渲染时若发现原消息已撤回，自动展示为“原消息已撤回”；桌面/移动端收到 `message.recalled` 后同步清空本地 SQLite 原文、删除本地缓存附件，并刷新引用该消息的气泡预览。
  3. **发送者“重新编辑”**：撤回文本消息后，仅在**发送者本人客户端内存**临时保留 2 分钟草稿（不存服务端、不发他人），方便改错字重发。
  4. **推送与附件即时失效**：对离线移动端下发静默撤回推送撤销通知栏提醒；服务端立即拒绝再为原附件签发下载 URL，并标记进入下一个清理周期从对象存储物理删除。

### 4. 群组功能

| 功能 | 权限 | 说明 |
| :--- | :--- | :--- |
| 创建群组 | 任意用户 | 指定群名与初始成员，自动生成 `system` 建群消息 |
| 修改群名 / 群头像 / 群公告 | 群主、管理员 | 写入 `group.updated` 事件并广播 |
| 邀请成员入群 | 群主、管理员（可配全员可邀） | 写入成员记录，默认 `cleared_before_seq = joined_seq`（新成员看不到入群前历史，保护隐私） |
| 移出成员 | 群主（可踢所有人）、管理员（仅可踢普通成员） | 标记 `left_at = now`，**立即从内存房间推送集剔除**，禁止继续收发消息 |
| 设置 / 取消管理员、转让群主、解散群组 | 仅群主（**需附 `Ed25519 + ML-DSA-65` 二次签名写入审计表**） | 转让后原群主降为普通成员；解散后禁止新消息并推送 `group.dissolved` |
| 主动退群 | 任意成员（群主需先转让或解散） | 标记 `left_at = now` 并写入 `system` 提示 |
| 群组 5 GB 远程办公沙箱 | 任意群主自助开启（服务端实时评估存储与算力反馈） | 支持群内 `/terminal <cmd>` 流式终端卡片、5 GB 工作区文件上传、聊天附件零流量转存工作区以及本地终端 PTY / `tmux` / Remote-SSH 直连；成员按 `sandbox:read/write/exec` 细分授权，与 E2EE 互斥，详见 [group-sandbox-and-admin.md](./group-sandbox-and-admin.md) |

### 5. 图片发送 & 文件发送（ThumbHash 占位 + 断点续传 + 零流量转发 + 本地 LRU）（P1）

#### A. 存储分区策略（与 100 GB 桶 & 5 GB 云盘配合）

```text
<bucket-name>/
├── users/{user_id}/blobs/{sha256}       # 个人 5 GB 云盘（永久保存，计入个人 5 GB 配额）
├── chat-media/{yyyy-mm-dd}/{uuid}/      # 聊天图片/文件（定期过期清理，不占 5 GB 配额）
│   ├── thumb.webp                       #   图片压缩预览图（几十 KB，客户端生成）
│   └── payload                          #   原图或原始文件
├── cache/{yyyy-mm-dd}/{uuid}            # 服务器其他临时缓存（24h 清理）
└── backups/postgres/                    # PostgreSQL 定时压缩备份（7–14 天保留）
```

- **默认定期清理**：聊天附件在对象存储保留 **7 天或 14 天**（可配置），到期由定时清理任务自动删除；桌面端与移动端本地核心已自动缓存收过的文件，到期后本地仍可打开。
- **一键转存到 5 GB 云盘或群沙箱工作区**：用户点击“保存到我的云盘”或“转存到群工作区”时，服务端先校验对应 5 GB 配额，通过后走**腾讯云同地域内网 `CopyObject`** 把文件复制到 `users/{user_id}/blobs/{sha256}` 或 `sandboxes/{group_id}/files/`（0 流量费、毫秒级完成）。
- **零流量秒转发**：将聊天里已有的图片/文件转发给其他好友或群组时，客户端传入 `source_attachment_id`（服务端校验当前用户对其拥有合法访问权），后端直接递增引用计数或内网复用对象，**客户端无需重新上传**。

#### B. 图片发送流程（首帧防抖 + 省 90% 外网下行流量）

1. **客户端预处理**：发送前在本地读取图片宽高 `width`/`height`，生成约 **30 字节的 ThumbHash**（随消息体直接内联，列表滑动零跳动、弱网先出色彩轮廓），并生成压缩预览图 `thumb.webp`（长边 ≤ 1280px，30–100 KB）；仅用户勾选“原图”时才上传原图。
2. **预签名直传与确认**：调 `POST /v1/chat/attachments/presign` 直传轻量对象存储 → 调 `POST /v1/chat/attachments/{id}/complete`（内网 `HEAD` 校验真实大小与类型，按需触发腾讯云图片内容安全审核）→ 发送 `msg_type = "image"` 消息。
3. **接收渲染**：成员默认先展示内联 ThumbHash → 拉取 `thumb.webp` 并落盘本地缓存（永不重复下载），点“查看原图”才拉原图。

#### C. 文件发送、分片断点续传与客户端缓存管理

- **大文件分片断点续传**：聊天单文件上限建议 **100 MB**（可配置），超过 8 MB 的文件采用 COS 分片预签名上传（每片 4–8 MB）；客户端 SQLite 记录 `upload_id` 与已完成分片 `ETag`，移动端地铁/切网中断后从断点续传；超时未完成的上传由每小时清理任务自动 `AbortMultipartUpload`。
- **防越权下载**：绝不暴露永久公开 URL；下载前调 `GET /v1/chat/attachments/{id}/download-url`，服务端校验会话成员资格、未撤回、未过期后签发 **15 分钟短效预签名 URL**，强制 `Content-Disposition: attachment`。
- **客户端本地缓存 LRU 上限**：桌面端默认缓存上限 **5 GB**、移动端默认 **1 GB**（可在设置调整与一键清理），按最近访问时间自动淘汰旧媒体缓存，避免撑满用户手机存储。

### 6. 传输层 Polar-LAC、可选 E2EE 与用户层本地缓存 P2P 直连

#### A. 默认传输层与可选 E2EE
- **默认传输层保护**：所有聊天 REST 与 WebSocket 流量默认跑在 Caddy TLS 1.3 `X25519MLKEM768` 上；用户开启实验选项后切换至 `openHiTLS + PQCP` 的 **`X25519 + Polar-LAC` TLS 1.3** 通道（对聊天业务接口完全透明）。
- **可选 E2EE 模式**：用户可为私密单聊或受邀小群单独开启 E2EE（`conversations.e2ee_enabled = true`）；群聊采用 **Sender Keys** 机制（仅在成员变动时非对称轮换分发），媒体文件客户端本地先用随机一次性 `file_key` 加密后再走预签名直传。

#### B. 用户层 Peer 缓存与无服务端直连通信（P2P）
一旦用户 A 与 B 经服务端成为好友并建立会话，双方本地 SQLite 自动维护 **`peer_cache` 表**（缓存对端各设备的 `Ed25519 + ML-DSA-65` 公钥、跨设备背书、最近局域网/STUN 地址以及本地会话历史与 HLC 逻辑时钟）：

1. **本地缓存驱动的直连握手（零服务端依赖）**：
   - **同局域网直连（优先落地）**：同一 Wi-Fi / 局域网内通过 mDNS 或缓存的局域网 IP 发现对端，**即使公网服务器离线**，双方也能用本地缓存的 `ML-DSA-65` 公钥完成双向身份互认，并用临时 `X25519 + ML-KEM-768`（或实验性 `Polar-LAC`）协商加密 **QUIC** 直连通道，直接收发消息与高速传大文件（0 服务端带宽、0 对象存储流量）。
   - **跨公网 P2P 打洞直连（后续阶段）**：双方均在线且允许 P2P 时，通过服务端交换一次几百字节的 STUN 候选中继信令（`POST /v1/p2p/signal`），UDP 打洞建立加密 QUIC 直连；打洞失败（如对称 NAT）或对端离线时，**自动无缝回退服务端中转与 TPNS 推送**。
2. **直连与云端消息的一致性合并**：
   - 每条消息携带 **UUIDv7** 与 **混合逻辑时钟（`hlc_ts`）**；P2P 直连消息先以 `delivery_origin = 'p2p_lan' / 'p2p_wan'` 写入双方本地 SQLite 即时呈现；
   - 用户可选择**“直连仅本地留存（不上云）”**或**“联网后异步回填云端同步给自己的其他设备”**。
3. **直连场景下的撤回、拉黑与 IP 隐私保护**：
   - **撤回**：无服务端统一时钟时，接收端校验发送者的 `ML-DSA-65` 撤回签名及本地时间窗口（60 秒 + ±5 秒时钟漂移容差），通过后立即抹除本地 SQLite 原文与缓存附件。
   - **公钥吊销防重放**：`peer_cache` 中的对端设备公钥默认带 **24 小时信任刷新周期**，联网时增量同步设备吊销与拉黑列表，防止被拉黑或丢失设备长期继续直连。
   - **IP 隐私开关**：客户端明确提供“**隐藏我的 IP（禁用跨公网 P2P，仅允许局域网或强制服务器中转）**”选项，默认仅对好友开放直连。

---

## 三、核心 API 与 WebSocket 协议清单

### REST API（桌面端 / 移动端 / 本地 Core / CLI 统一风格）

```text
# 抗量子设备认证、跨端背书与会话刷新（ML-DSA-65）
POST   /v1/auth/challenge                          # 获取 32B 一次性随机 nonce 挑战值
POST   /v1/auth/device/login                       # 提交 Ed25519 + ML-DSA-65 挑战签名，换取 15min 抗量子对称令牌
POST   /v1/auth/device/endorse                     # 移动端扫码对新桌面端公钥提交 ML-DSA 背书证书
GET    /v1/auth/devices                            # 查看在线设备列表与公钥指纹
DELETE /v1/auth/devices/{device_id}                # 吊销指定设备（需 ML-DSA 二次签名，记入审计日志）

# P2P 直连轻量信令（仅打洞建连阶段使用，可选）
POST   /v1/p2p/signal                              # 向在线好友转发加密 ICE/STUN 候选地址与直连协商包

# 关系链与防骚扰
POST   /v1/friends/requests                        # 发送好友申请
POST   /v1/friends/requests/{id}/respond           # 同意或拒绝申请
GET    /v1/friends                                 # 好友列表
POST   /v1/blocks/{user_id}                        # 拉黑用户
DELETE /v1/blocks/{user_id}                        # 取消拉黑

# 统一增量同步与 WebSocket 票据
GET    /v1/sync/delta?cursor={event_id}&limit=200  # O(1) 拉取全会话新增消息、撤回、删除与群变更
POST   /v1/ws/ticket                               # 换取 30 秒一次性 WebSocket 连接票据

# 会话与群组
POST   /v1/conversations/direct                    # 发起/获取与某用户的单聊
POST   /v1/conversations/groups                    # 创建群组
GET    /v1/conversations                           # 会话列表（含未读数、最后一条消息）
PATCH  /v1/conversations/{id}                      # 修改群名/头像/公告
DELETE /v1/conversations/{id}/history              # 单方清空聊天记录并可选隐藏会话
POST   /v1/conversations/{id}/read                 # 防抖上报已读位点 last_read_seq

# 群成员管理
POST   /v1/conversations/{id}/members              # 邀请成员
PATCH  /v1/conversations/{id}/members/{uid}        # 设置管理员 / 修改群昵称
DELETE /v1/conversations/{id}/members/{uid}        # 踢人或主动退群
POST   /v1/conversations/{id}/transfer-owner       # 转让群主
DELETE /v1/conversations/{id}                      # 解散群组（仅群主）

# 消息、撤回与单条删除
POST   /v1/conversations/{id}/messages             # 发送文本/图片/文件/转发消息
GET    /v1/conversations/{id}/messages             # 按需分页拉取历史 (?before_seq= / ?after_seq=)
POST   /v1/messages/{id}/recall                    # 60 秒内撤回消息（联动引用回复）
DELETE /v1/messages/{id}                           # 仅对我删除该条消息

# 图片与文件附件（支持分片断点续传与零流量转发）
POST   /v1/chat/attachments/presign                # 申请单文件或分片直传预签名 URL
POST   /v1/chat/attachments/{id}/parts/presign     # 获取分片续传 URL
POST   /v1/chat/attachments/{id}/complete          # 内网 HEAD 校验并确认附件生效
GET    /v1/chat/attachments/{id}/download-url      # 鉴权后签发 15 分钟短效下载 URL
POST   /v1/chat/attachments/{id}/save-to-drive     # 内网 CopyObject 一键转存到个人 5 GB 云盘
POST   /v1/chat/attachments/{id}/save-to-sandbox   # 内网 CopyObject 一键转存到群组 5 GB 沙箱工作区

# 群组远程沙箱与 /terminal（完整清单见 group-sandbox-and-admin.md）
GET    /v1/groups/{id}/sandbox/preflight           # 实时评估存储与并发槽位反馈
POST   /v1/groups/{id}/sandbox/enable              # 群主自助开启 5 GB 群组沙箱
POST   /v1/groups/{id}/sandbox/exec                # 执行 /terminal 指令并流式输出终端卡片
POST   /v1/groups/{id}/sandbox/files/presign       # 工作区文件分片上传预签名 URL
POST   /v1/groups/{id}/sandbox/pty-ticket          # 换取 30s 本地终端 PTY / SSH 隧道票据
```

### WebSocket 推送事件（`/v1/ws?ticket=...`）

| 事件名 | 触发时机 | 关键载荷 |
| :--- | :--- | :--- |
| `message.new` | 新消息入库 | `event_id`、完整消息对象（含 `seq`、ThumbHash、缩略图元信息） |
| `message.recalled` | 60 秒内撤回 | `event_id`, `conversation_id`, `message_id`, `seq`, `recalled_by`, `recalled_at` |
| `message.deleted_for_me` | 用户其他端删除单条消息 | `event_id`, `conversation_id`, `message_id` |
| `conversation.cleared` | 用户其他端清空会话 | `event_id`, `conversation_id`, `cleared_before_seq` |
| `conversation.read` | 已读同步 | `event_id`, `conversation_id`, `user_id`, `last_read_seq` |
| `group.updated` / `group.member_changed` / `group.dissolved` | 群资料或成员变更 | `event_id`、变更详情与最新 `sync_version` |
| `sandbox.exec_chunk` / `sandbox.exec_done` / `sandbox.state_changed` | 群组 `/terminal` 实时流式输出或沙箱唤醒/休眠 | `conversation_id`, `message_id`, `stream`, `chunk`, `exit_code`, `sandbox_status` |

---

## 四、对 100 GB 存储预算与定时清理的更新

在原有清理任务上保持以下规则（共享同一个 `APScheduler`）：
1. **每日 03:05 清理过期聊天附件与旧同步事件**：扫描 `chat_attachments` 中 `expires_at < now` 或已撤回/无引用的记录，走内网批量删除 `chat-media/` 下对应原文件与缩略图；同步清理超过 30 天的 `sync_events` 记录。
2. **100 GB 桶容量分配**：用户 5 GB 永久云盘区预留约 **70 GB**、聊天图片/文件滚动缓存区（`chat-media/`）预留约 **15 GB**、安装包分发区（`releases/`）预留约 **5 GB**、服务端临时缓存 `cache/` ≤ **3 GB**、PostgreSQL 备份 ≤ **7 GB**。
