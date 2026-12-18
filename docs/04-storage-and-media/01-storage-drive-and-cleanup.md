# 04-01 对象存储分区、5 GB 个人云盘、媒体传输与双层定时清理

## 一、定位与技术栈选型

本模块统筹管理 **腾讯云 100 GB 轻量对象存储（与 2C4G 轻量服务器同地域免费内网）**，承载个人 5 GB 永久云盘、个人贴纸、群组 5 GB 远程沙箱工作区、聊天图片/文件/Opus 语音滚动缓存、客户端安装包发布以及 PostgreSQL 定时压缩备份，并通过严格的事务预占与双层定时清理保证**永不超配、永不爆盘、外网流量最省**。

| 组件 | 选型 | 说明 |
| :--- | :--- | :--- |
| **云存储** | **腾讯云 100 GB 轻量对象存储**（同地域内网访问） | `HEAD` 校验、`CopyObject` 零流量转发/转存、沙箱快照与 `pg_dump` 备份全部走内网 **0 流量费** |
| **访问与隔离模式** | **私有读写 + 仅服务端访问（默认 `server_proxy`）** | 桶 ACL 强制私有读写，仅服务端持最小权限管理员/CAM 密钥经同地域免费内网调用对象存储；客户端全量流式经抗量子 TLS 网关由服务端代理读写（64 KB 异步流式零内存堆积 + 并发信号量护栏），客户端绝不直接触碰对象存储端点 |
| **服务端 SDK** | `cos-python-sdk-v5`（通过 `asyncio.to_thread` 封装） | 同地域 HTTPS 内网流式上传/下载、分片合并、`HEAD` 校验、`CopyObject` 与批量清理（预留大带宽扩容期可选切 `presigned_direct`） |
| **配额强一致** | **PostgreSQL 行锁 `SELECT ... FOR UPDATE`** | 严防同一账号并发多传突破 5 GB 上限 |
| **定时调度** | **FastAPI 内置 `APScheduler`** + 宿主机 `docker` / `logrotate` | 15 分钟 / 30 分钟 / 每小时 / 每日分层清理与水位告警 |
| **客户端缓存** | **Rust Core LRU 磁盘缓存**（桌面 5 GB / 移动 1 GB 上限） | 自动淘汰久未访问的聊天媒体，绝不撑爆手机存储 |

---

## 二、100 GB 对象存储前缀隔离与水位保护

```text
<bucket-name>/
├── users/{user_id}/blobs/{sha256}       # 个人 5 GB 永久云盘（私有读，同用户 SHA-256 去重秒传）
├── users/{user_id}/stickers/{sha256}    # 个人贴纸（<=2MB/张，计入个人 5 GB 配额）
├── sandboxes/{group_id}/                # 群组 5 GB 沙箱工作区与休眠快照（与个人云盘共享 ~70 GB 薄配置池）
├── chat-media/{yyyy-mm-dd}/{uuid}/      # 聊天图片/文件/Opus 语音滚动缓存（7–14 天清理，不占 5 GB 配额） ~15 GB
│   ├── thumb.webp                       #   图片压缩预览图（长边<=1280px，30–100 KB）
│   └── payload                          #   原图 / 原始文件 / Opus 音频
├── releases/{version}/                  # 客户端安装包 + SHA256SUMS + ML-DSA 签名文件 ~5 GB
├── cache/{yyyy-mm-dd}/{uuid}            # 服务端临时中转缓存（24h 清理） <= 3 GB
└── backups/postgres/                    # PostgreSQL 每日 zstd 压缩备份（保留 7–14 天） <= 7 GB
```

### 四级总桶水位防线
| 水位阈值 | 自动响应动作 |
| :--- | :--- |
| **70%** | 向超级管理员推送空间提醒，管理后台标黄 |
| **75% – 85%** | 群主新开 5 GB 群组沙箱触发 `warning` 黄色预警反馈（详见 [01-group-remote-sandbox.md](../05-sandbox-ai-and-admin/01-group-remote-sandbox.md)） |
| **≥ 85%** | 触发**紧急缓存清理**（提前缩短 `chat-media/` 与 `cache/` TTL），并**拒绝新开群组沙箱** |
| **≥ 95%** | 暂停非关键大文件上传，**死守最后 5 GB 保障 PostgreSQL 每日备份不断链** |

---

## 三、5 GB 个人云盘事务配额闭环（含量子保险箱与同用户秒传）

### 1. 核心数据表（PostgreSQL）
```sql
CREATE TABLE drive_files (
    id                 UUID PRIMARY KEY,                 -- UUIDv7
    user_id            UUID NOT NULL REFERENCES users(id),
    parent_id          UUID REFERENCES drive_files(id),  -- 虚拟目录树
    name               VARCHAR(255) NOT NULL,
    is_folder          BOOLEAN NOT NULL DEFAULT FALSE,
    is_vault           BOOLEAN NOT NULL DEFAULT FALSE,   -- 是否为量子保险箱零知识密文
    status             VARCHAR(16) NOT NULL
                       CHECK (status IN ('pending', 'active', 'trashed', 'purged')),
    object_key         TEXT,                             -- 普通文件 users/{uid}/blobs/{sha256}；保险箱独立 users/{uid}/vault/{uuid}/blobs/{sha256}
    sha256             CHAR(64),
    mime_type          VARCHAR(128),
    size_bytes         BIGINT NOT NULL DEFAULT 0,        -- 保险箱按密文实际字节计费
    upload_id          TEXT,                             -- COS 分片上传 ID
    vault_envelope     BYTEA,                            -- 客户端生成的固定 1292B X25519+ML-KEM-768 信封（含认证元数据）
    trashed_at         TIMESTAMPTZ,                      -- 进回收站时间 (14 天后物理删除)
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_drive_user_parent ON drive_files(user_id, parent_id) WHERE status = 'active';
CREATE INDEX idx_drive_user_sha ON drive_files(user_id, sha256) WHERE status = 'active';
CREATE INDEX idx_drive_trash_exp ON drive_files(trashed_at) WHERE status = 'trashed';
```

### 2. 防超配与服务端独占存储访问闭环（默认 `server_proxy` 模式）
1. **同用户 SHA-256 秒传检测**：客户端先提交元数据（`sha256`、`size_bytes`、`name`）；若该用户已有同 `sha256` 的 `active` 文件，直接创建元数据引用不重复落桶。
2. **行锁预占**：事务内执行 `SELECT drive_quota_bytes, drive_used_bytes, drive_reserved_bytes FROM users WHERE id = $1 FOR UPDATE`，严格校验 `drive_used_bytes + drive_reserved_bytes + size_bytes <= drive_quota_bytes`；通过后增加 `drive_reserved_bytes` 并创建 `status = 'pending'` 上传会话。
3. **仅服务端流式写私有桶（零暴露桶地址与密钥）**：
   - 客户端在现有抗量子 TLS 1.3 信道（`:443` / `:8443`）上按 4–8 MB 分片流式上传至 FastAPI（受并发信号量与真实字节计数器约束，边收边经**广州同地域免费内网**写入私有 COS 桶，内存中仅保留 64 KB 缓冲块）；
   - 上传过程中一旦实际接收字节超过预占 `size_bytes` 立即中断拒绝并返回 `400 STORAGE_SIZE_MISMATCH`；全部完成并校验 `SHA-256` / 真实字节后转正扣减 `drive_used_bytes`。
   - **下载同样仅由服务端代理**：`GET /v1/files/{id}/content` 与 `GET /v1/chat/attachments/{id}/content` 在校验成员/所有权、未撤回、未过期后，由服务端内网流式读取私有桶并附带 `Content-Disposition: attachment` 返回给客户端（支持 `Range` 断点续下）。
   - *注：如未来公网带宽成为瓶颈，`StorageGateway` 抽象层预留 `YUSUO_STORAGE_ACCESS_MODE=presigned_direct` 平滑切换能力，默认保持最严格的 `server_proxy` 模式。*
4. **回收站与彻底删除**：用户删除默认进入回收站（`status = 'trashed'`，保留 14 天方便误删找回，期间仍计入已用配额）；用户点击「彻底删除」或 14 天到期后，仅当该用户已无其他文件引用同一 `object_key` 时物理删除 COS 对象并立即释放 `drive_used_bytes`。

---

## 四、聊天图片、文件与 Opus 语音的高效传输细节

### 1. 图片传输（省 90% 下行流量 + 列表零跳动）
1. 客户端本地读取 `width`/`height`，生成约 **30 字节 ThumbHash** 随消息 JSON 内联；同时压缩生成 `thumb.webp`（长边 ≤ 1280px，30–100 KB）。
2. 仅用户明确勾选“发送原图”时上传原图 `payload`；接收方先渲染内联 ThumbHash → 拉取并本地缓存 `thumb.webp` → 点击“查看原图”才拉取原图。

### 2. 大文件分片断点续传、防越权下载与零流量转存
- **分片断点续传**：聊天单文件默认上限 **100 MB**（云盘与群工作区单文件可达 **2 GB**），超过 8 MB 走分片上传（默认 `server_proxy` 模式下客户端将 4–8 MB 分片发送至 FastAPI，服务端经广州内网流式转存到私有桶分片接口）；客户端 SQLite 记录 `upload_session_id` 与已完成分片序号，切网/进地铁中断后从断点续传。
- **防越权下载（私有桶零直连暴露）**：对象存储桶全程保持**私有读写**，且默认仅允许服务端经同地域免费内网调用对象存储（`YUSUO_STORAGE_ACCESS_MODE=server_proxy`）。下载时客户端直接调用 `GET /v1/chat/attachments/{id}/content` 或 `GET /v1/files/{id}/content`（走既有抗量子 TLS 网关），服务端校验成员资格/所有权、未撤回、未过期后，从内网流式拉取并返回（支持 `Range` 断点续下，强制附带 `Content-Disposition: attachment` 与 `X-Content-Type-Options: nosniff` 防止恶意 HTML/SVG 在浏览器上下文执行）。仅在显式开启 `presigned_direct` 模式时才签发 15 分钟短效签名 URL。
- **零流量秒转发与一键转存**：
  - 转发已有聊天附件时传入 `source_attachment_id`，服务端校验权限后递增 `ref_count`，**0 上传流量**；
  - 「转存到个人 5 GB 云盘」或「转存到群 5 GB 沙箱工作区」全部经同地域免费内网 `CopyObject` 毫秒完成。

---

## 五、双层定时清理调度表（`APScheduler` + 宿主机维护）

| 周期 | 任务名 | 具体执行内容 |
| :--- | :--- | :--- |
| **每 15 分钟** | `sandbox_idle_reaper` | 扫描活跃群组沙箱，将超过 15 分钟无活动容器同步快照至 `sandboxes/{group_id}/` 并销毁本地容器及 5 GB 稀疏 ext4 镜像 |
| **每 30 分钟** | `host_cache_lru_clean` | 清理宿主机 `/app/cache` 中超过 2 小时 TTL 或总容量超过 2 GB 的最旧临时文件 |
| **每小时** | `orphan_upload_abort` | 清理超过 2 小时未完成的 `pending` 记录，调用 COS `AbortMultipartUpload` 回收碎片并退还 `reserved_bytes` |
| **每日 03:00** | `postgres_backup` | 执行 `pg_dump \| zstd` 内网上传至 `backups/postgres/yyyy-mm-dd.sql.zst`，删除超过 14 天的旧备份 |
| **每日 03:05** | `chat_media_and_events_purge` | 内网批量删除过期（7–14 天）或已撤回/全员已清空的 `chat-media/` 对象；清理超过 30 天的 `sync_events` 旧游标 |
| **每日 03:15** | `trash_and_quota_reconcile` | 物理清理回收站超 14 天文件；核对用户/群组配额表与实际文件总和；扫描 100 GB 桶总占用并触发 70%/85%/95% 告警 |
| **宿主机常驻** | Docker 与系统日志护栏 | 容器配置 `logging: max-size=20m, max-file=5`；CI/CD 每次部署后执行 `docker image prune -f` |

---

## 六、测试验收标准

1. **并发防超配压测**：对仅剩 200 MB 额度的账号并发发起 5 个 100 MB 的上传预占（`init`）请求，仅允许 2 个成功预占，其余 3 个严格返回 `403 STORAGE_QUOTA_EXCEEDED`。
2. **谎报大小与篡改拦截**：`init` 申报 10 KB，实际向流式上传端点灌入 50 KB，服务端边读边计数在超过预占字节瞬间即刻中断拒绝，清理临时/碎片对象、释放预占并返回 `400 STORAGE_SIZE_MISMATCH`；若申报 SHA-256 与实际内容不一致则拒绝转正并回滚预占。
3. **私有桶零暴露与防越权下载**：任何上传/下载接口返回体中绝不包含真实桶域名、COS 密钥或公开直链；未授权用户或访问已删除/已过期的附件返回 `403`/`404`；合法用户支持 `Range` 分片下载并携带 `Content-Disposition: attachment`。
4. **断点续传与碎片回收**：分片上传到 50% 后强制断网，重连后仅补传剩余 50% 并合并成功；超时放弃的 `pending` 上传在清理任务执行后 `reserved_bytes` 精确归零。
