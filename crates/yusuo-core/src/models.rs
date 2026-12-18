//! 模块职责: 定义跨四端共享的核心数据契约（与服务端 OpenAPI snake_case 字段严格一致）。
//! 关键依赖: serde, serde_json。
//! 安全不变量: 严禁在可序列化的公开状态结构中暴露明文私钥或云端主密钥。
//! 运维关联: 直接支撑 Tauri IPC、桌面本地 HTTP API、SSE 事件流、MCP 工具与 CLI `--json`。

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 桌面端默认本地媒体 LRU 磁盘缓存上限（5 GiB）。
pub const DESKTOP_LRU_CAP_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// 移动端默认本地媒体 LRU 磁盘缓存上限（1 GiB）。
pub const MOBILE_LRU_CAP_BYTES: u64 = 1024 * 1024 * 1024;
/// 聊天单个附件上限（与云端 ChatAttachmentInitRequest 的 100 MiB 约束保持一致）。
pub const MAX_CHAT_ATTACHMENT_BYTES: u64 = 100 * 1024 * 1024;
/// 单个本地表情包图片字节上限（8 MiB，足够容纳常见动图且避免 SQLite 过度膨胀）。
pub const MAX_STICKER_BYTES: u64 = 8 * 1024 * 1024;

/// 运行平台形态（决定本地 API 启停与 LRU 上限）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformKind {
    /// 桌面端（Windows / macOS / Linux）：允许启动 127.0.0.1 本地 API 与 MCP。
    Desktop,
    /// 移动端（Android / iOS）：静态链接零子进程、零本地监听端口、1 GB 缓存上限。
    Mobile,
}

/// 客户端可选抗量子 TLS 1.3 传输栈配置档。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsProfile {
    /// 默认标准网关 `:443`（Caddy TLS 1.3 X25519MLKEM768）。
    #[serde(rename = "x25519mlkem768")]
    StandardMlKem,
    /// 实验抗量子网关 `:8443`（openHiTLS + PQCP X25519 + Polar-LAC）。
    #[serde(rename = "x25519-polarlac")]
    ExperimentalPolarLac,
}

impl TlsProfile {
    /// 返回存储于 SQLite `app_config` 与 HTTP 头的标准字符串标识。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::StandardMlKem => "x25519mlkem768",
            Self::ExperimentalPolarLac => "x25519-polarlac",
        }
    }

    /// 返回该配置档对应的云端 API 默认端口。
    pub fn default_port(&self) -> u16 {
        match self {
            Self::StandardMlKem => 443,
            Self::ExperimentalPolarLac => 8443,
        }
    }

    /// 从持久化字符串解析 TLS 配置档。
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim() {
            "x25519mlkem768" => Some(Self::StandardMlKem),
            "x25519-polarlac" => Some(Self::ExperimentalPolarLac),
            _ => None,
        }
    }
}

/// 客户端本地发送状态机状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalSendStatus {
    /// 已落本地 SQLite 正在等待云端/P2P 确认。
    Sending,
    /// 已收到权威 ACK（带服务端 id 与 seq）。
    Sent,
    /// 弱网超时或发送失败，可复用同一 client_msg_id 一键重发。
    Failed,
}

impl LocalSendStatus {
    /// 转换为 SQLite 持久化文本。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sending => "sending",
            Self::Sent => "sent",
            Self::Failed => "failed",
        }
    }
}

/// 本地 SQLite 镜像会话摘要。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalConversation {
    /// 会话 UUIDv7。
    pub id: String,
    /// 会话类型：`direct` / `group` / `self`。
    #[serde(rename = "type")]
    pub conv_type: String,
    /// 会话展示标题。
    pub title: String,
    /// 是否置顶。
    pub is_pinned: bool,
    /// 免打扰截止毫秒时间戳（None 表示未免打扰）。
    pub muted_until_ms: Option<i64>,
    /// 是否手动标为未读。
    pub marked_unread: bool,
    /// 未读消息数。
    pub unread_count: i64,
    /// 是否有人 @我。
    pub has_mention: bool,
    /// 最新消息序号。
    pub last_seq: i64,
    /// 本地已读序号。
    pub last_read_seq: i64,
    /// 最新消息摘要预览。
    pub last_message_preview: Option<String>,
    /// 最新消息时间（UTC 毫秒时间戳）。
    pub last_message_at_ms: Option<i64>,
    /// 是否开启端到端加密（E2EE 与群沙箱互斥）。
    pub e2ee_enabled: bool,
}

/// 本地 SQLite 镜像消息记录（支撑离线浏览、FTS5 检索与发送状态机）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalMessage {
    /// 权威消息 UUIDv7（sending 阶段暂用本地 UUIDv7，ACK 后替换为权威 ID）。
    pub id: String,
    /// 所属会话 ID。
    pub conversation_id: String,
    /// 会话内权威递增序号（sending/failed 阶段可为 None）。
    pub seq: Option<i64>,
    /// 客户端幂等键（弱网重试复用同一键）。
    pub client_msg_id: String,
    /// 发送者用户 ID。
    pub sender_id: String,
    /// 发送者展示名。
    pub sender_name: String,
    /// 消息类型：`text` / `image` / `file` / `voice` / `sticker` / `forward_bundle` / `terminal_exec` / `system`。
    pub msg_type: String,
    /// 投递路径：`server` / `p2p_lan` / `p2p_wan`。
    pub delivery_origin: String,
    /// 混合逻辑时钟。
    pub hlc_ts: String,
    /// 本地状态：`sending` / `sent` / `failed`。
    pub local_status: String,
    /// 解密后正文明文（撤回后彻底置为 None 并从 FTS5 抹除）。
    pub content_plain: Option<String>,
    /// `@提及` JSON 字符串。
    pub mentions_json: Option<String>,
    /// 表情回应 JSON 聚合（可选）。
    pub reactions_json: Option<String>,
    /// 撤回时间（UTC 毫秒时间戳）。
    pub recalled_at_ms: Option<i64>,
    /// 创建时间（UTC 毫秒时间戳）。
    pub created_at_ms: i64,
    /// 附件元数据 JSON（kind / file_name / mime_type / size_bytes / sha256 / object_id）；纯文本消息为 None。
    #[serde(default)]
    pub attachment_json: Option<String>,
    /// 引用回复指向的原消息 ID；None 表示普通消息。
    #[serde(default)]
    pub reply_to_msg_id: Option<String>,
}

/// 本地消息表情评价聚合项；`reacted_by_me` 用于标识本机用户是否已添加该表情。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct LocalReaction {
    /// 表情字符（如 👍 / ❤️）。
    pub emoji: String,
    /// 该表情的评价总数。
    pub count: i64,
    /// 当前本机用户是否已对该消息添加此表情。
    pub reacted_by_me: bool,
}

/// 本地表情包元数据；图片 / GIF 原始字节保存在 `local_stickers` 表，独立于媒体 LRU 缓存。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSticker {
    /// 表情包本地 ID；历史消息通过该 ID 关联原始图片。
    pub id: String,
    /// 添加时的文件展示名。
    pub file_name: String,
    /// 经字节魔数识别的图片 MIME 类型（PNG / JPEG / GIF / WebP / BMP）。
    pub mime_type: String,
    /// 图片字节数。
    pub size_bytes: i64,
    /// 图片内容 SHA-256，用于去重。
    pub sha256: String,
    /// 首次添加到表情包的时间。
    pub created_at_ms: i64,
    /// 最近一次发送该表情包的时间。
    pub last_used_at_ms: Option<i64>,
}

/// 本地收藏的消息快照；原消息之后被撤回或单方删除时，收藏仍保留独立副本。
///
/// 字段命名与服务端 `user_favorites.snapshot_json` 的多端同步结构保持 snake_case 一致。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalFavorite {
    /// 收藏记录 ID（UUIDv7）。
    pub id: String,
    /// 原消息所属会话 ID。
    pub source_conversation_id: String,
    /// 原消息 ID。
    pub source_message_id: String,
    /// 原消息发送者展示名。
    pub source_sender_name: String,
    /// 原消息创建时间（UTC 毫秒）。
    pub source_created_at_ms: i64,
    /// 原消息类型（`text` / `sticker` / `image` / `file` / `forward_bundle` 等）。
    pub msg_type: String,
    /// 收藏时的正文快照；合并转发消息为 `ForwardBundle` JSON。
    pub content_snapshot: Option<String>,
    /// 收藏时的附件元数据快照（仅元数据，不复制媒体字节）。
    pub attachment_json: Option<String>,
    /// 收藏时间（UTC 毫秒）。
    pub created_at_ms: i64,
}

/// 合并转发卡片中的单条记录快照（仅保留展示所需信息，不复制附件字节）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardRecord {
    /// 原消息发送者展示名。
    pub sender_name: String,
    /// 原消息类型。
    pub msg_type: String,
    /// 可读文本摘要（文本消息保留原文，附件消息转为 `[图片] 文件名` 形式）。
    pub content: String,
    /// 原消息创建时间（UTC 毫秒）。
    pub created_at_ms: i64,
}

/// `msg_type = "forward_bundle"` 消息的 `content_plain` JSON 载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardBundle {
    /// 卡片标题（如「语梭抗量子架构群」的聊天记录）。
    pub title: String,
    /// 按原会话时间顺序排列的子消息快照。
    pub records: Vec<ForwardRecord>,
}

/// FTS5 本地全文搜索查询条件。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchQuery {
    /// 关键词（支持中文词组、代码标识符与子串检索）。
    pub q: String,
    /// 可选限定会话 ID。
    pub conversation_id: Option<String>,
    /// 可选限定发送人 ID。
    pub sender_id: Option<String>,
    /// 可选限定消息类型。
    pub msg_type: Option<String>,
    /// 可选起始时间（UTC 毫秒）。
    pub since_ms: Option<i64>,
    /// 可选结束时间（UTC 毫秒）。
    pub until_ms: Option<i64>,
    /// 返回条数上限（默认 50，最大 200）。
    pub limit: Option<usize>,
}

/// FTS5 本地搜索命中条目。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchHit {
    /// 命中的完整消息记录。
    pub message: LocalMessage,
    /// 高亮摘要片段（若来自 FTS5 snippet）。
    pub snippet: String,
}

/// 会话未发送草稿。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationDraft {
    /// 会话 ID。
    pub conversation_id: String,
    /// 草稿文本。
    pub draft_text: String,
    /// 更新时间（UTC 毫秒）。
    pub updated_at_ms: i64,
}

/// 本地个人资料（与云端账号解耦，优先保证离线可用与隐私留在本机）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UserProfile {
    /// 展示昵称（必填，最多 32 个字符）。
    pub display_name: String,
    /// 个性签名（最多 80 个字符）。
    pub signature: String,
    /// 所在地区（最多 32 个字符）。
    pub region: String,
    /// 头像图片的 Data URL（仅允许 png/jpeg/webp/gif，最大 512 KiB）。
    pub avatar_data_url: Option<String>,
}

impl Default for UserProfile {
    fn default() -> Self {
        Self {
            display_name: "语梭用户".to_string(),
            signature: String::new(),
            region: String::new(),
            avatar_data_url: None,
        }
    }
}

/// 客户端本地偏好设置（设置中心修改后立即持久化并影响界面行为）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientPreferences {
    /// 输入框按 Enter 发送、Shift+Enter 换行；关闭后改用 Ctrl/Cmd+Enter 发送。
    pub enter_to_send: bool,
    /// 会话列表未读会话是否展示消息内容预览；关闭后仅展示「有新消息」。
    pub show_message_preview: bool,
    /// 打开会话时是否自动清除未读与 @ 我 提醒。
    pub auto_mark_read_on_open: bool,
    /// 主导航「消息」是否展示未读汇总数字。
    pub show_unread_badge: bool,
}

impl Default for ClientPreferences {
    fn default() -> Self {
        Self {
            enter_to_send: true,
            show_message_preview: true,
            auto_mark_read_on_open: true,
            show_unread_badge: true,
        }
    }
}

/// 本地媒体 LRU 磁盘缓存统计。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LruCacheStats {
    /// 缓存上限字节数（桌面 5 GiB / 移动 1 GiB）。
    pub cap_bytes: u64,
    /// 当前已占字节数。
    pub used_bytes: u64,
    /// 当前缓存条目数。
    pub item_count: usize,
}

/// 本地 API / MCP 写操作审计条目。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAuditEntry {
    /// 自增审计 ID。
    pub id: i64,
    /// 调用方来源（如 `local_api` / `mcp` / `cli`）。
    pub caller: String,
    /// 动作名称。
    pub action: String,
    /// 目标资源标识。
    pub target_id: String,
    /// 是否放行。
    pub allowed: bool,
    /// 发生时间（UTC 毫秒）。
    pub created_at_ms: i64,
}

/// 本地 API 能力令牌的非秘密签发/撤销元数据（绝不存令牌原文或私钥）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalApiCapability {
    /// 唯一令牌 ID（随机 UUIDv7 simple 十六进制，用于实时撤销核验）。
    pub jti: String,
    /// 客户端名称标签（仅用于审计，不参与授权决策）。
    pub client_id: String,
    /// 已签名的精确 Scope 列表。
    pub scopes: Vec<String>,
    /// 签发时间 UTC 毫秒。
    pub issued_at_ms: i64,
    /// 过期时间 UTC 毫秒。
    pub expires_at_ms: i64,
    /// 首次撤销时间 UTC 毫秒；未撤销为 None。
    pub revoked_at_ms: Option<i64>,
}

/// 客户端实时系统状态（对应 `GET /v1/system/status` 与 `yusuo status --json`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemStatus {
    /// Core 版本号。
    pub version: String,
    /// 运行形态：`desktop` 或 `mobile`。
    pub platform: PlatformKind,
    /// 当前云端 API 基础地址。
    pub server_url: String,
    /// 是否已登录有效云端会话。
    pub logged_in: bool,
    /// 当前登录用户 UUID（离线/未登录时为 None）。
    #[serde(default)]
    pub current_user_id: Option<String>,
    /// 当前登录用户名（离线/未登录时为 None）。
    pub current_username: Option<String>,
    /// 当前用户角色（`super_admin` / `admin` / `user`）。
    pub current_role: Option<String>,
    /// 当前登录用户的展示昵称（未登录时为 None）。
    #[serde(default)]
    pub display_name: Option<String>,
    /// 是否必须首次修改口令（服务端下发的强制标记）。
    #[serde(default)]
    pub must_change_password: bool,
    /// 访问令牌过期时间（UTC 毫秒；未登录或未知时为 None）。
    #[serde(default)]
    pub token_expires_at_ms: Option<i64>,
    /// 当前本地增量同步游标 `local_sync_cursor`。
    pub local_sync_cursor: i64,
    /// 用户选择的抗量子 TLS 传输栈。
    pub tls_profile: TlsProfile,
    /// 最近一次与云端握手实测回传的 `X-Yusuo-TLS-Group`。
    pub negotiated_tls_group: String,
    /// 桌面本地 API 监听地址（移动端恒为 None）。
    pub local_api_address: Option<String>,
    /// 本地媒体 LRU 缓存统计。
    pub media_cache: LruCacheStats,
}

/// 进程内实时事件（推送给桌面 SSE `/v1/events` 与 Tauri 前端事件监听器）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreEvent {
    /// 全局单调事件序号。
    pub seq: u64,
    /// 事件名称（如 `message.new` / `message.recalled` / `tls.profile_changed`）。
    pub event: String,
    /// 事件结构化载荷。
    pub data: Value,
}

/// TLS 传输栈切换结果（保留本地 SQLite 数据并指示 UI 自动退回登录界面重登）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsSwitchResult {
    /// 切换后的目标 TLS 配置档。
    pub tls_profile: TlsProfile,
    /// 是否已清除旧会话并要求自动退回登录页一键重登。
    pub relogin_required: bool,
    /// 明确承诺本地 SQLite 消息/草稿/缓存 100% 保留。
    pub local_data_preserved: bool,
}

/// 单次抗量子 TLS 端点连通性与协商组探测结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsProbeResult {
    /// 探测的目标基础地址。
    pub endpoint: String,
    /// 目标 TLS 配置档。
    pub expected_profile: TlsProfile,
    /// 目标端点是否可达且满足抗降级校验。
    pub ok: bool,
    /// 实测网关回传的 `X-Yusuo-TLS-Group`。
    pub negotiated_tls_group: String,
    /// 单次冷握手 + `/healthz` 往返耗时（毫秒）。
    pub latency_ms: f64,
    /// 估计密钥交换载荷字节开销（如 X25519MLKEM768=1216B、X25519+Polar-LAC=1152B、X25519=32B）。
    pub key_exchange_overhead_bytes: u32,
    /// 失败或降级阻断时的标准错误码（如 `TLS_PORT_BLOCKED` / `TLS_GROUP_MISMATCH`）。
    pub error_code: Option<String>,
    /// 面向用户的中文诊断说明。
    pub message: String,
}

/// 抗量子握手对比测速单项通道统计。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsBenchmarkChannelResult {
    /// 通道标签（`standard` 或 `polarlac_experimental`）。
    pub profile: TlsProfile,
    /// 测试端点地址。
    pub endpoint: String,
    /// 执行轮数。
    pub rounds: usize,
    /// 成功轮数。
    pub succeeded: usize,
    /// 平均冷握手往返耗时（毫秒；无成功轮次时为 None）。
    pub avg_ms: Option<f64>,
    /// 最快冷握手往返耗时（毫秒）。
    pub min_ms: Option<f64>,
    /// 最慢冷握手往返耗时（毫秒）。
    pub max_ms: Option<f64>,
    /// 实测协商组。
    pub negotiated_tls_group: String,
    /// 密钥交换字节开销。
    pub key_exchange_overhead_bytes: u32,
    /// 失败时的错误码（如 `TLS_PORT_BLOCKED` / `TLS_GROUP_MISMATCH`）。
    pub error_code: Option<String>,
    /// 逐轮原始耗时样本（毫秒）。
    pub samples_ms: Vec<f64>,
}

/// 抗量子握手对比测速完整结果（`:443` 标准 vs `:8443` 实验）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsHandshakeBenchmarkResult {
    /// 测速执行时间（ISO-8601 UTC）。
    pub measured_at: String,
    /// 标准通道（`:443` `X25519MLKEM768`）统计。
    pub standard: TlsBenchmarkChannelResult,
    /// 实验通道（`:8443` `X25519 + Polar-LAC`）统计。
    pub experimental: TlsBenchmarkChannelResult,
}

/// 实时密码安全面板（功能 #3）快照。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityPanelStatus {
    /// 当前通信通路（`server_relay` / `lan_quic_p2p` / `offline`）。
    pub transport_path: String,
    /// 用户选择的 TLS 传输配置档。
    pub tls_profile: TlsProfile,
    /// 实测服务端回传的 TLS 协商组。
    pub negotiated_tls_group: String,
    /// 协商组是否与所选配置档一致（实验模式下必须为 `x25519-polarlac`）。
    pub tls_group_verified: bool,
    /// 本机设备 ID。
    pub device_id: String,
    /// 本机设备 Ed25519 公钥 SHA-256 指纹（16 进制）。
    pub ed25519_fingerprint: String,
    /// 本机设备 ML-DSA-65 公钥 SHA-256 指纹（16 进制）。
    pub mldsa65_fingerprint: String,
    /// 本机设备私钥保护方式（如 `windows-tpm2-cng` / `windows-dpapi-current-user` / `android-keystore-aes-gcm`）。
    pub key_protection: String,
    /// 本机 Vault 混合 KEM 公钥指纹（若已初始化）。
    pub vault_kem_fingerprint: Option<String>,
    /// 已物理核验的对端设备数量。
    pub verified_peer_count: usize,
    /// 本地已缓存的对端设备总数。
    pub total_peer_count: usize,
    /// 当前云端网关基础地址。
    pub server_url: String,
}

/// 抗量子安全纹（Quantum Fingerprint，功能 #3）确定性核验数据。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuantumFingerprintView {
    /// 对端用户 ID。
    pub peer_user_id: String,
    /// 对端设备 ID。
    pub peer_device_id: String,
    /// 双方公钥排序后拼接的 SHA-256 摘要（64 位小写 Hex）。
    pub digest_hex: String,
    /// 6 组 5 位数字语音核验码（如 `["12345", ...]`）。
    pub numeric_groups: Vec<String>,
    /// 确定性量子粒子晶格种子（8 个 0..255 字节，供前端绘制对称粒子纹）。
    pub lattice_seed: Vec<u8>,
    /// 该对端设备当前是否已在 `peer_cache` 标记为物理核验。
    pub physically_verified: bool,
    /// 该对端设备公钥是否已发生变更冲突。
    pub key_changed_conflict: bool,
}
