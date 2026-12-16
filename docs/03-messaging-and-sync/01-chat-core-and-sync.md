# 03-01 聊天核心、统一增量同步与 14 项现代聊天体验

## 一、定位与技术栈选型

本模块是 Yusuo 的即时通信底座，负责单聊、群组、个人备忘（文件传输助手）、好友与黑名单、严格 60 秒撤回、单方删除、用户级 `O(1)` 统一增量同步以及已全量纳入的 **14 项现代聊天与远程办公基础功能**。

| 层次 | 选型 | 说明 |
| :--- | :--- | :--- |
| **服务端实时引擎** | **FastAPI WebSocket** + `asyncio` 有界发送队列 | 30 秒一次性短期票据鉴权，每连接独立发送队列（128 帧 + 3–5 秒超时防慢消费） |
| **服务端存储** | **PostgreSQL 17** + `SQLAlchemy 2.0 (asyncpg)` + **UUIDv7** | 顺序追加主键减少索引页分裂；事务保证消息序号 `seq` 与 `sync_events` 原子一致 |
| **客户端本地缓存与检索** | **Rust Core + SQLite (`rusqlite` WAL 模式 + FTS5)** | 离线可读、本地全文毫秒搜索（支持中文 bigram/trigram，兼容 E2EE/P2P） |
| **音频与媒体预处理** | **Opus**（短语音，1 分钟 ~200 KB）+ **ThumbHash**（30B 首帧占位）+ **WebP** 压缩图 | 节省 90% 外网下行流量，列表滚动零跳动 |
| **链接预览抓取** | `httpx.AsyncClient`（自定义 SSRF 校验 Resolver）+ `selectolax` | 仅抓取非 E2EE 消息 URL，24h 缓存 |

---

## 二、核心数据模型（ER 图与 PostgreSQL 索引约束）

```mermaid
erDiagram
    conversations ||--o{ conversation_members : has
    conversations ||--o{ messages : contains
    conversations ||--o{ pinned_messages : pins
    conversations ||--o{ group_invites : issues
    conversations ||--o{ group_join_requests : reviews
    messages ||--o| chat_attachments : attaches
    messages ||--o{ message_deletions : hidden_by
    messages ||--o{ message_reactions : reacts
    users ||--o{ sync_events : receives
    users ||--o{ friendships : relates
    users ||--o{ user_blocks : blocks
    users ||--o{ user_favorites : saves
    users ||--o{ user_stickers : collects

    conversations {
        uuid id PK "UUIDv7"
        text type "direct / group / self"
        text direct_pair_key "min:max 或 self:uid"
        text title
        text avatar_key
        uuid owner_id
        bool e2ee_enabled
        bool join_approval_required
        bool all_muted
        int max_members "默认 200"
        int last_seq
        int sync_version
        datetime last_message_at
    }

    conversation_members {
        uuid conversation_id PK
        uuid user_id PK
        text role "owner / admin / member"
        text sandbox_perms "read / write / exec"
        bool is_pinned
        datetime muted_until "免打扰截止"
        datetime chat_muted_until "群禁言截止"
        bool marked_unread
        int joined_seq
        int last_read_seq "防抖上报, 支撑<=50人群已读明细"
        int cleared_before_seq
        datetime hidden_at
        datetime left_at
    }

    messages {
        uuid id PK "UUIDv7"
        uuid conversation_id
        int seq "会话内严格递增"
        text client_msg_id "发送幂等键"
        uuid sender_id
        text msg_type "text / image / file / voice / sticker / forward_bundle / terminal_exec / system"
        text delivery_origin "server / p2p_lan / p2p_wan"
        text hlc_ts "混合逻辑时钟"
        text content "Markdown / JSON / 语音波形 / E2EE密文"
        jsonb mentions "user_ids + mention_all"
        jsonb link_preview
        uuid attachment_id
        uuid reply_to_msg_id
        datetime created_at
        datetime recalled_at
        uuid recalled_by
    }

    message_reactions {
        uuid message_id PK
        uuid user_id PK
        text emoji PK
        datetime created_at
    }

    pinned_messages {
        uuid conversation_id PK
        uuid message_id PK
        uuid pinned_by
        datetime pinned_at
    }

    group_invites {
        text code PK
        uuid conversation_id
        uuid created_by
        int max_uses
        int used_count
        datetime expires_at
        datetime revoked_at
    }

    group_join_requests {
        uuid id PK "UUIDv7"
        uuid conversation_id
        uuid applicant_id
        text invite_code
        text note
        text status "pending / approved / rejected"
        uuid reviewed_by
        datetime created_at
    }

    user_favorites {
        uuid id PK "UUIDv7"
        uuid user_id
        uuid source_conversation_id
        uuid source_message_id
        jsonb snapshot_json
        uuid attachment_id
        datetime created_at
    }

    user_stickers {
        uuid id PK "UUIDv7"
        uuid user_id
        text object_key "users/{uid}/stickers/{sha256}"
        text sha256
        text mime_type
        int width
        int height
        bigint size_bytes
        datetime created_at
    }

    sync_events {
        bigint event_id PK "BIGSERIAL 全局单调游标"
        uuid user_id
        uuid conversation_id
        text event_type
        jsonb payload
        datetime created_at
    }

    message_deletions {
        uuid user_id PK
        uuid message_id PK
        datetime deleted_at
    }
```

### 关键唯一索引与约束
- `UNIQUE (direct_pair_key)`：防止并发发起单聊或初始化自聊产生重复会话。
- `UNIQUE (conversation_id, seq)`：通过行锁 `UPDATE conversations SET last_seq = last_seq + 1 WHERE id = $1 RETURNING last_seq` 保证会话内序号严格单调递增、无空洞冲突。
- `UNIQUE (conversation_id, sender_id, client_msg_id)`：弱网自动重试绝对幂等，不产生双发消息。
- `INDEX idx_sync_events_user_cursor ON sync_events (user_id, event_id)`：保证每台客户端重连后 `O(1)` 游标增量拉取。

---

## 三、核心通信、同步、撤回与删除实现细节

### 1. 发送状态机与统一增量同步（消灭重连 N+1 风暴）
1. **客户端发送状态机**：本地 SQLite 立即写入 `local_status = 'sending'`（使用 UUIDv4/v7 `client_msg_id`）→ 收到服务端 ACK（带权威 `id`、`seq`、`created_at`）后更新为 `sent`；超时/断网标记 `failed` 允许手动一键重发（复用相同 `client_msg_id`）。
2. **用户级 `sync_events` 增量拉取**：
   - 所有跨端可见写操作（新消息、撤回、单方跨端删消息、清空会话、表情回应、置顶、已读、群变更）在**同一数据库事务内**为受影响成员写入 `sync_events`；
   - 客户端本地保存唯一整数游标 `local_sync_cursor`（最大 `event_id`），切网/冷启时仅调用 **1 次** `GET /v1/sync/delta?cursor={local_sync_cursor}&limit=200` 循环追平，避免 N 个群发 N 次请求的 N+1 风暴；
   - 若离线超过 30 天（旧事件已被定期清理），服务端返回 `full_resync_required: true`，客户端先拉会话列表摘要，各会话历史在点开时按 `?before_seq=` 懒加载分页。
3. **WebSocket 30 秒一次性票据**：建连前走 HTTPS `POST /v1/ws/ticket` 换取 30 秒一次性短票据再连 `wss://.../v1/ws?ticket=...`，杜绝令牌泄漏到网关访问日志；25 秒心跳保活 + 指数退避重连。

### 2. 严格 60 秒撤回（防泄露 + 引用联动 + 发送者重新编辑）
- **权威时间判断**：服务端强制校验 `NOW() - message.created_at <= INTERVAL '60 seconds'`（不信客户端时钟），仅允许撤回本人未撤回的非 `system` 消息。
- **彻底擦除与联动**：
  1. 事务内设置 `recalled_at = NOW()`、`recalled_by = user_id`，**立即将 `content` 置空、`attachment_id` 置空、`link_preview` 置空**；
  2. 若该消息曾被群置顶，联动删除 `pinned_messages` 记录；
  3. 递增 `conversations.sync_version` 并向所有成员写入 `message.recalled`；
  4. **引用回复不泄露**：引用消息只存 `reply_to_msg_id`，客户端收到 `message.recalled` 后自动抹除本地 SQLite 原文与本地媒体缓存，并将引用气泡刷新为“原消息已撤回”；
  5. **发送者 2 分钟重新编辑**：文本撤回前仅在发送者本地客户端**内存中**暂存 2 分钟草稿（不落库、不发他人），方便改错字重发；
  6. 离线移动端下发静默撤回推送撤销通知栏；附件标记过期禁止再签发下载 URL。

### 3. 单方删除与清空（零影响他人）
- **单条/批量单方删除**：写 `message_deletions(user_id, message_id)` + 向本人其他端推 `message.deleted_for_me`。
- **单方清空整个会话**：`O(1)` 更新 `conversation_members.cleared_before_seq = conversations.last_seq` 与 `hidden_at = NOW()`（新消息到达自动清除 `hidden_at` 重新浮现）；历史分页强制过滤 `seq > cleared_before_seq`。

---

## 四、14 项现代聊天与远程办公体验实现细节

| # | 功能 | 阶段 | 精确实现方案与安全/性能约束 |
| :--- | :--- | :--- | :--- |
| **1** | **`@提及`（`@某人` / `@所有人`）** | P1 | `messages.mentions = {"user_ids": [...], "mention_all": bool}`；仅 `owner`/`admin` 允许 `mention_all`；即使群已免打扰，被 `@` 仍强制高亮 `[有人@我]`、触发推送并支持一键定位跳转 |
| **2** | **会话置顶、免打扰、标为未读** | P1 | `conversation_members` 维护 `is_pinned`、`muted_until`、`marked_unread`，调用 `PATCH /v1/conversations/{id}/preferences` 写 `sync_events` 多端同步 |
| **3** | **消息快捷表情回应（Reactions）** | P1 | `PUT/DELETE /v1/messages/{id}/reactions/{emoji}`；单人单条消息上限 **6 个**表情防刷屏；触发 `message.reaction_updated` |
| **4** | **本地全文搜索（SQLite FTS5）** | P1 | 客户端 Rust Core 维护 `messages_fts` 虚表（`tokenize='trigram'` 适配中英文子串搜索），支持按关键词、发送人、日期、类型过滤；**0 服务端压力，支持离线与 E2EE/P2P 记录搜索** |
| **5** | **本地草稿 + 正在输入 / 在线状态** | P1 | 草稿持久化在本地 SQLite `conversation_drafts`；`typing` 与 `presence`（在线/忙碌/隐身）仅通过服务端**纯内存 WebSocket 临时帧**下发，3–5 秒节流、**绝不写库**，隐私开关可彻底关闭 |
| **6** | **个人备忘 / 文件传输助手** | P1 | 复用 `conversations`（`type = 'self'`，`direct_pair_key = 'self:{uid}'`），`GET /v1/conversations/self` 懒初始化，天然多端同步截图/笔记/文件 |
| **7** | **Markdown + 代码块高亮渲染** | P1 | 客户端支持 CommonMark + GFM 表格 + 语法高亮 + 一键复制代码；**严格禁止执行内嵌 HTML/JS 防 XSS** |
| **8** | **群消息置顶（Pinned Messages）** | P2 | `pinned_messages` 表，每群最多置顶 **10 条**；群顶栏轮播并点击直达原消息；原消息撤回时自动级联取消置顶 |
| **9** | **多选合并转发与跨端收藏** | P2 | 多选打包生成 `msg_type = 'forward_bundle'` 结构卡片（保留预览摘要与子消息，附件走零流量引用计数）；收藏写入 `user_favorites` 多端同步 |
| **10** | **群管理闭环（邀请码 / 审批 / 禁言）** | P2 | `group_invites`（短码 + 过期时间 + 次数上限）、`group_join_requests`（管理员审批流）、`conversations.all_muted` 与 `conversation_members.chat_muted_until`（群主/管理员豁免） |
| **11** | **网页链接预览（Link Preview）** | P2 | 服务端后台异步解析 URL 的 OG 标签并缓存 24h；**强制 SSRF 防护**（解析 DNS 后拦截所有私有网段、`127.0.0.0/8`、`169.254.169.254`、非 80/443 端口、最大 2 次重定向与 512 KB 响应上限）；E2EE/P2P 或用户关闭开关时绝不抓取 |
| **12** | **短语音消息（Opus + 波形）** | P2 | 客户端录 **Opus**（16–24 kbps，上限 120 秒，1 分钟 ~200 KB），本地提取 32–48 点归一化波形数组内联消息体；复用 `chat-media/` 临时桶预签名直传与过期清理；预留接入云端 AI/ASR 转文字 |
| **13** | **小群已读回执明细（≤ 50 人）** | P2 | **直接复用已有 `conversation_members.last_read_seq >= message.seq` 计算已读/未读人员清单，零新增明细表、零额外写放大**；仅对活跃成员 ≤ 50 人的会话开放；用户可在隐私设置关闭“展示已读状态” |
| **14** | **个人常用贴纸 / 表情包收藏** | P3 | `user_stickers` 表，存 `users/{uid}/stickers/{sha256}`（单张 ≤ 2 MB，支持 WebP/PNG/GIF/APNG，SHA-256 去重），计入个人 5 GB 云盘配额并强制通过腾讯云图片内容安全审核 |

---

## 五、完整 REST API 与 WebSocket 事件契约

### REST 接口清单
```text
# 关系链与防骚扰
POST   /v1/friends/requests                              # 发起好友申请
POST   /v1/friends/requests/{id}/respond                 # 同意 / 拒绝
GET    /v1/friends                                       # 好友列表
POST   /v1/blocks/{user_id}                              # 拉黑用户
DELETE /v1/blocks/{user_id}                              # 取消拉黑

# 统一增量同步与 WS 票据
GET    /v1/sync/delta?cursor={event_id}&limit=200        # O(1) 拉取全会话增量变更
POST   /v1/ws/ticket                                     # 换取 30s 一次性 WS 票据

# 会话、自聊备忘与偏好
POST   /v1/conversations/direct                          # 创建/获取单聊
GET    /v1/conversations/self                            # 获取个人备忘/文件传输助手
POST   /v1/conversations/groups                          # 创建群组
GET    /v1/conversations                                 # 会话列表
PATCH  /v1/conversations/{id}                            # 修改群资料/公告/入群审批/全员禁言
PATCH  /v1/conversations/{id}/preferences                # 置顶 / 免打扰 / 标为未读
DELETE /v1/conversations/{id}/history                    # 单方清空记录并隐藏
POST   /v1/conversations/{id}/read                       # 防抖上报 last_read_seq

# 群成员、邀请、审批与禁言
POST   /v1/conversations/{id}/members                    # 邀请成员
PATCH  /v1/conversations/{id}/members/{uid}              # 角色 / 群沙箱权限 / 单人禁言 / 群昵称
DELETE /v1/conversations/{id}/members/{uid}              # 踢人或主动退群
POST   /v1/conversations/{id}/invites                    # 生成群邀请链接/二维码
POST   /v1/groups/join/{code}                            # 扫码/邀请码入群或提交审批
GET    /v1/conversations/{id}/join-requests              # 查看待审申请
POST   /v1/conversations/{id}/join-requests/{rid}        # 审批通过/拒绝
POST   /v1/conversations/{id}/transfer-owner             # 转让群主 (需 ML-DSA 二次签名)
DELETE /v1/conversations/{id}                            # 解散群组 (需 ML-DSA 二次签名)

# 消息、撤回、回应、置顶、已读明细、收藏与贴纸
POST   /v1/conversations/{id}/messages                   # 发送消息 (含 @提及 / 合并转发)
GET    /v1/conversations/{id}/messages                   # 分页拉取 (?before_seq= / ?after_seq=)
POST   /v1/messages/{id}/recall                          # 严格 60s 撤回
DELETE /v1/messages/{id}                                 # 单方删除 (支持 POST /v1/messages/batch-delete)
PUT    /v1/messages/{id}/reactions/{emoji}               # 添加表情回应
DELETE /v1/messages/{id}/reactions/{emoji}               # 取消表情回应
GET    /v1/conversations/{id}/messages/{mid}/receipts    # 小群(<=50人)查看已读/未读明细
POST   /v1/conversations/{id}/pins/{message_id}          # 置顶群消息
DELETE /v1/conversations/{id}/pins/{message_id}          # 取消置顶
POST   /v1/favorites                                     # 添加收藏
GET    /v1/favorites                                     # 获取收藏列表
DELETE /v1/favorites/{fav_id}                            # 移除收藏
POST   /v1/stickers/presign                              # 上传个人贴纸 (<=2MB, 计 5GB 配额)
GET    /v1/stickers                                      # 获取个人贴纸列表
DELETE /v1/stickers/{sticker_id}                         # 删除个人贴纸
```

### WebSocket 推送事件总表（`/v1/ws?ticket=...`）
| 事件名 | 持久化 `sync_events` | 核心载荷 |
| :--- | :---: | :--- |
| `message.new` | 是 | `event_id`, 完整消息对象（`seq`, `mentions`, `link_preview`, `thumbhash`, 语音波形等） |
| `message.recalled` | 是 | `event_id`, `conversation_id`, `message_id`, `seq`, `recalled_by`, `recalled_at` |
| `message.reaction_updated` | 是 | `event_id`, `conversation_id`, `message_id`, `user_id`, `emoji`, `action` |
| `message.deleted_for_me` | 是 | `event_id`, `conversation_id`, `message_ids` |
| `conversation.cleared` / `conversation.pref_updated` | 是 | `event_id`, `conversation_id`, `cleared_before_seq` 或最新个人偏好 |
| `conversation.read` | 是 | `event_id`, `conversation_id`, `user_id`, `last_read_seq` |
| `conversation.pin_updated` | 是 | `event_id`, `conversation_id`, `message_id`, `action` |
| `group.updated` / `group.member_changed` / `group.join_request` / `group.dissolved` | 是 | `event_id`, 变更详情与 `sync_version` |
| `sandbox.exec_chunk` / `sandbox.exec_done` / `sandbox.state_changed` | 仅状态/结果 | `conversation_id`, `message_id`, `stream`, `chunk`, `exit_code`, `sandbox_status` |
| `typing` / `presence.updated` | **否（纯内存）** | `conversation_id` / `user_id`, `state`, `ts` |

---

## 六、测试验收标准

1. **高并发序号与幂等性**：20 并发协程同时向同一群发送消息，验证 `seq` 连续无重复；重复提交相同 `client_msg_id` 仅入库 1 条并返回原 `id/seq`。
2. **60 秒撤回边界**：第 59 秒撤回成功、清空 `content` 并自动取消置顶；第 61 秒撤回返回 `403 RECALL_WINDOW_EXPIRED`。
3. **SSRF 拦截测试**：发送包含 `http://127.0.0.1:8000/health`、`http://169.254.169.254/latest/meta-data/`、`http://10.0.0.1` 的消息，验证链接预览抓手直接跳过且零外发请求。
4. **本地 FTS5 搜索**：客户端断网状态下输入中文词组与代码关键词，验证能在 50ms 内命中 10 万条本地 SQLite 消息。
