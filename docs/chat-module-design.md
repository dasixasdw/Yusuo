# Yusuo 聊天与群组模块设计（适配轻量化腾讯云架构）

本设计直接嵌入 [backend-stack-lite.md](./backend-stack-lite.md) 的 **服务端 PostgreSQL（同机 Docker）+ 桌面/移动端本地 SQLite 缓存 + FastAPI + 腾讯云 100 GB 轻量对象存储**体系中，仅桌面端与移动端支持通信（网页端仅为静态发布页与开发日志），无需引入 Redis 或独立 IM 服务。

---

## 一、核心数据模型（服务端 PostgreSQL，客户端 SQLite 镜像缓存）

单聊与群组统一抽象为 **会话（Conversation）**，所有实时推送、已读进度、删除、撤回、离线增量同步共用一套逻辑：

```mermaid
erDiagram
    conversations ||--o{ conversation_members : has
    conversations ||--o{ messages : contains
    messages ||--o| chat_attachments : attaches
    messages ||--o{ message_deletions : hidden_by

    conversations {
        text id PK
        text type "direct / group"
        text direct_pair_key "单聊唯一键 min:max"
        text title "群名称"
        text avatar_key "群头像"
        text owner_id "群主"
        int max_members "默认 200"
        int last_seq "会话内递增消息序号"
        int sync_version "变更版本(含撤回/群信息变更)"
        datetime last_message_at
    }

    conversation_members {
        text conversation_id PK
        text user_id PK
        text role "owner / admin / member"
        int joined_seq "入群时序号"
        int last_read_seq "已读位点"
        int cleared_before_seq "单方清空水位线"
        datetime hidden_at "从列表隐藏时间"
        datetime left_at "退群/被踢时间(空表示在群)"
    }

    messages {
        text id PK
        text conversation_id
        int seq "会话内严格递增"
        text client_msg_id "发送幂等键"
        text sender_id
        text msg_type "text / image / file / system"
        text content "文本或系统事件 JSON"
        text attachment_id "关联附件"
        text reply_to_msg_id "引用回复"
        datetime created_at "服务端入库时间(撤回基准)"
        datetime recalled_at "撤回时间"
        text recalled_by "撤回操作者"
    }

    message_deletions {
        text user_id PK
        text message_id PK
        datetime deleted_at
    }

    chat_attachments {
        text id PK
        text conversation_id
        text uploader_id
        text kind "image / file"
        text status "pending / active / expired / purged"
        text object_key "原图或文件 Key"
        text thumb_key "图片压缩预览图 Key"
        text filename
        text mime_type
        int size_bytes
        int width "图片宽"
        int height "图片高"
        text sha256
        datetime expires_at "聊天附件缓存过期时间"
    }
```

**关键索引与约束**：
- `conversations(direct_pair_key)` 唯一索引：确保任意两名用户并发发起单聊时只创建一个会话。
- `messages(conversation_id, seq)` 唯一索引：保证同一会话内消息顺序严格一致。
- `messages(conversation_id, sender_id, client_msg_id)` 唯一索引：弱网重试不产生重复消息。

---

## 二、六大功能详细设计

### 1. 用户聊天（单聊 + 离线补拉）

- **发送流程**：客户端带 `client_msg_id` 调用 `POST /v1/conversations/{id}/messages`（或经 WebSocket 发送），服务端在 PostgreSQL 事务内用行锁原子递增 `conversations.last_seq` 与 `sync_version`，写入消息并返回。
- **实时投递与移动端推送**：FastAPI 单进程维护内存连接表 `dict[user_id, set[WebSocket]]`（支持同一用户的桌面端与移动端同时在线，单连接独立发送队列防阻塞）。消息入库后向在线设备推送 `message.new`；对于当前未在线的移动端设备，经腾讯云 TPNS / APNs 下发不含明文正文的唤醒通知。
- **本地优先与断线补偿**：桌面端与移动端本地 SQLite 均保存各会话的 `local_max_seq` 与 `local_sync_version`。切网重连后调用增量同步接口拉取新增消息与撤回/变更记录，确保离线不丢消息。
- **可选抗量子加密兼容**：若双方开启应用层实验性 `X25519 + Polar-LAC` 混合加密，消息体载荷携带 `cipher_suite` 与密文信封；桌面端与移动端均通过原生动态库加解密，彻底摆脱浏览器 WASM 限制。

### 2. 删除聊天（单方生效，不影响他人）

提供两级删除，均为**单向删除**（只对当前用户生效，不破坏其他成员聊天记录）：

| 操作 | 实现方式 | 特点 |
| :--- | :--- | :--- |
| **删除单条消息** | 写入 `message_deletions(user_id, message_id)`；拉取消息时过滤，并同步推送 `message.deleted_for_me` 给该用户的其他在线端 | 只隐藏单条，其他设备同步删除本地副本 |
| **删除 / 清空整个聊天** | 更新 `conversation_members.cleared_before_seq = conversations.last_seq`，同时设置 `hidden_at = now`（从会话列表隐藏；收到新消息时自动重新显示） | `O(1)` 写入，不需要删几万行记录；之后拉取历史强制过滤 `seq > cleared_before_seq` |

> [!TIP]
> 当一个会话内所有成员的 `cleared_before_seq` 都已越过某条消息（或群已解散），定时清理任务可提前回收该消息对应的聊天附件空间。

### 3. 1 分钟内对话撤回（严格 60 秒）

- **时间基准**：严格校验 `server_now - message.created_at <= 60 秒`，**绝不信任客户端时间**。
- **权限**：普通用户只能撤回自己发送的、未撤回的非 `system` 消息（群主/管理员是否允许不限时撤回他人消息可按需开启）。
- **彻底抹除敏感内容**：
  1. 服务端事务更新 `recalled_at = now`、`recalled_by = user_id`，**清空 `content` 并将 `attachment_id` 置空**，同时递增 `conversations.sync_version` 并写入撤回事件记录。
  2. 立即通过 WebSocket 向会话全员广播 `message.recalled`；离线端重连同步时也会收到该撤回事件。
  3. **多端本地清理**：桌面端与移动端收到 `message.recalled` 后，立即将本地 SQLite 中对应消息原文清空并删除本地缓存的附件文件，UI 统一展示“xxx 撤回了一条消息”；同时向离线移动端发送静默推送撤销通知栏提醒。
  4. **附件即时失效**：撤回后服务端立即拒绝再为原附件签发下载 URL，并将该聊天附件标记为待清理，在下一个清理周期从对象存储物理删除。

### 4. 群组功能

| 功能 | 权限 | 说明 |
| :--- | :--- | :--- |
| 创建群组 | 任意用户 | 指定群名与初始成员，自动生成 `system` 建群消息 |
| 修改群名 / 群头像 / 群公告 | 群主、管理员 | 广播 `conversation.updated` |
| 邀请成员入群 | 群主、管理员（可配全员可邀） | 写入成员记录，默认 `cleared_before_seq = joined_seq`（新成员看不到入群前历史，保护隐私） |
| 移出成员 | 群主（可踢所有人）、管理员（仅可踢普通成员） | 标记 `left_at = now`，**立即从内存房间推送集剔除**，禁止继续收发消息 |
| 设置 / 取消管理员、转让群主、解散群组 | 仅群主 | 转让后原群主降为普通成员；解散后禁止新消息并推送 `group.dissolved` |
| 主动退群 | 任意成员（群主需先转让或解散） | 标记 `left_at = now` 并写入 `system` 提示 |

### 5. 图片发送 & 文件发送（省空间 + 省流量 + 防越权）

#### A. 存储分区策略（与 100 GB 桶 & 5 GB 云盘配合）

将**聊天媒体缓存**与**个人 5 GB 云盘**分离，避免群聊刷图瞬间撑爆个人配额和 100 GB 总桶：

```text
<bucket-name>/
├── users/{user_id}/blobs/{sha256}       # 个人 5 GB 云盘（永久保存，计入个人 5 GB 配额）
├── chat-media/{yyyy-mm-dd}/{uuid}/      # 聊天图片/文件（定期过期清理，不占 5 GB 配额）
│   ├── thumb.webp                       #   图片压缩预览图（几十 KB，客户端生成）
│   └── payload                          #   原图或原始文件
├── cache/{yyyy-mm-dd}/{uuid}            # 服务器其他临时缓存（24h 清理）
└── backups/postgres/                    # PostgreSQL 定时压缩备份（7–14 天保留）
```

- **默认定期清理**：聊天附件在对象存储保留 **7 天或 14 天**（可配置），到期由定时清理任务自动删除；桌面端与移动端本地核心服务已自动缓存收过的文件，到期后本地仍可打开。
- **一键转存到 5 GB 云盘**：用户点击“保存到我的云盘”时，服务端先校验其 5 GB 配额，通过后走**腾讯云同地域内网 `CopyObject`** 把文件复制到 `users/{user_id}/blobs/{sha256}`（0 流量费、毫秒级完成，不经过客户端重新上传）。

#### B. 图片发送流程（重点省外网下行流量）

1. **客户端预处理**：发送前在本地读取图片宽高 `width`/`height`，生成一张压缩预览图 `thumb.webp`（长边 ≤ 1280px，通常 30–100 KB）；仅在用户勾选“原图”时才同时上传原图。
2. **预签名直传**：调 `POST /v1/chat/attachments/presign` 获取带 `Content-Length` 上限约束的预签名 URL，直传到轻量对象存储（外网上行免费）。
3. **确认 + 发消息**：调 `POST /v1/chat/attachments/{id}/complete`（服务端内网 `HEAD` 校验真实大小与类型，按需触发腾讯云图片内容安全审核）→ 调 `POST /v1/conversations/{id}/messages` 发送 `msg_type = "image"` 消息。
4. **接收渲染**：群内成员默认先拉取几十 KB 的 `thumb.webp` 渲染（且客户端按 `attachment_id` 本地缓存，永不重复下载），点“查看原图”时才拉取原图，外网下行流量可节省 90% 以上。

#### C. 文件发送与安全下载

- **大小与类型限制**：建议限制聊天单文件上限（如 **100 MB**，可配置），大文件走 COS 分片预签名直传；超时未完成的上传由每小时清理任务自动 `AbortMultipartUpload`。
- **防越权 + 防 XSS 下载**：
  - 绝不向客户端暴露永久公开链接；下载前调用 `GET /v1/chat/attachments/{id}/download-url`。
  - 服务端校验：① 当前用户是所属会话有效成员；② 对应消息未被撤回且在当前用户的可见范围内；③ 附件未过期。
  - 签发 **15 分钟短效预签名 URL**，并在签名参数中强制 `response-content-disposition=attachment; filename*=UTF-8''...`。

---

## 三、核心 API 与 WebSocket 协议清单

### REST API（桌面端 / 移动端 / 本地 Core / CLI 统一风格）

```text
# 会话与群组
POST   /v1/conversations/direct                    # 发起/获取与某用户的单聊
POST   /v1/conversations/groups                    # 创建群组
GET    /v1/conversations                           # 会话列表（含未读数、最后一条消息）
PATCH  /v1/conversations/{id}                      # 修改群名/头像/公告
DELETE /v1/conversations/{id}/history              # 单方清空聊天记录并可选隐藏会话
POST   /v1/conversations/{id}/read                 # 上报已读位点 last_read_seq

# 群成员管理
POST   /v1/conversations/{id}/members              # 邀请成员
PATCH  /v1/conversations/{id}/members/{uid}        # 设置管理员 / 修改群昵称
DELETE /v1/conversations/{id}/members/{uid}        # 踢人或主动退群
POST   /v1/conversations/{id}/transfer-owner       # 转让群主
DELETE /v1/conversations/{id}                      # 解散群组（仅群主）

# 消息、撤回与单条删除
POST   /v1/conversations/{id}/messages             # 发送文本/图片/文件消息
GET    /v1/conversations/{id}/messages             # 历史消息与增量补拉 (?after_seq= / ?before_seq=)
POST   /v1/messages/{id}/recall                    # 1 分钟内撤回消息
DELETE /v1/messages/{id}                           # 仅对我删除该条消息

# 图片与文件附件
POST   /v1/chat/attachments/presign                # 申请图片/文件直传预签名 URL
POST   /v1/chat/attachments/{id}/complete          # 内网 HEAD 校验并确认附件生效
GET    /v1/chat/attachments/{id}/download-url      # 鉴权后签发 15 分钟短效下载 URL
POST   /v1/chat/attachments/{id}/save-to-drive     # 内网 CopyObject 一键转存到个人 5 GB 云盘
```

### WebSocket 推送事件（`/v1/ws`）

| 事件名 | 触发时机 | 关键载荷 |
| :--- | :--- | :--- |
| `message.new` | 新消息入库 | 完整消息对象（含 `seq`、缩略图元信息） |
| `message.recalled` | 1 分钟内撤回 | `conversation_id`, `message_id`, `seq`, `recalled_by`, `recalled_at` |
| `message.deleted_for_me` | 用户其他端删除单条消息 | `conversation_id`, `message_id` |
| `conversation.cleared` | 用户其他端清空会话 | `conversation_id`, `cleared_before_seq` |
| `conversation.read` | 已读同步 | `conversation_id`, `user_id`, `last_read_seq` |
| `group.updated` / `group.member_changed` / `group.dissolved` | 群资料或成员变更 | 变更详情与最新 `sync_version` |

---

## 四、对 100 GB 存储预算与定时清理的更新

在原有清理任务上新增两条规则（共享同一个 `APScheduler`）：
1. **每日 03:05 清理过期聊天附件**：扫描 `chat_attachments` 中 `expires_at < now` 或已撤回/全员已清空的记录，走内网批量删除 `chat-media/` 下对应原文件与缩略图，并将状态置为 `expired`/`purged`。
2. **100 GB 桶容量分配**：用户 5 GB 永久云盘区预留约 **70 GB**、聊天图片/文件滚动缓存区（`chat-media/`）预留约 **15 GB**、安装包分发区（`releases/`）预留约 **5 GB**、服务端临时缓存 `cache/` ≤ **3 GB**、PostgreSQL 备份 ≤ **7 GB**。
