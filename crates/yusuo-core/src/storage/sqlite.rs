//! 模块职责: 管理本地 SQLite 镜像库（WAL 模式、FTS5 trigram 中英文全文检索、草稿、发送状态机、收藏快照与本地 API 审计表）。
//! 关键依赖: rusqlite (bundled SQLite + FTS5)。
//! 安全不变量:
//!   1. 消息撤回时立即清空 content_plain，并由 SQLite AFTER UPDATE 触发器从 local_messages_fts 同步抹除原文。
//!   2. 所有 SQL 查询严格使用参数绑定，彻底杜绝 SQL 注入与 FTS5 语法注入。
//!
//! 运维关联: 支撑断网离线浏览、10 万条本地消息 < 50ms 检索与多端草稿留存。

use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};

use crate::error::{CoreError, CoreResult};
use crate::models::{
    ClientPreferences, ConversationDraft, ForwardBundle, LocalApiCapability, LocalAuditEntry,
    LocalConversation, LocalFavorite, LocalMessage, LocalReaction, LocalSendStatus, LocalSticker,
    SearchHit, SearchQuery, TlsProfile, UserProfile,
};
use crate::vault_trust::{PeerVaultKeyRecord, VaultSignedPublicKeyBundle};

const MAX_PROFILE_AVATAR_DATA_URL_LEN: usize = 720_000;

fn map_sticker_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LocalSticker> {
    Ok(LocalSticker {
        id: row.get(0)?,
        file_name: row.get(1)?,
        mime_type: row.get(2)?,
        size_bytes: row.get(3)?,
        sha256: row.get(4)?,
        created_at_ms: row.get(5)?,
        last_used_at_ms: row.get(6)?,
    })
}

fn map_favorite_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LocalFavorite> {
    Ok(LocalFavorite {
        id: row.get(0)?,
        source_conversation_id: row.get(1)?,
        source_message_id: row.get(2)?,
        source_sender_name: row.get(3)?,
        source_created_at_ms: row.get(4)?,
        msg_type: row.get(5)?,
        content_snapshot: row.get(6)?,
        attachment_json: row.get(7)?,
        created_at_ms: row.get(8)?,
    })
}

/// `peer_cache` 读取列顺序（与 [`map_raw_peer_key_row`] 的索引一一对应）。
const PEER_KEY_COLUMNS: &str = "peer_user_id, peer_device_id, ed25519_pub, mldsa65_pub, kem_pub, \
    physically_verified, last_lan_addrs_json, allow_p2p, trust_refreshed_at, revoked, \
    signed_bundle_json, kem_fingerprint_sha256, signer_fingerprint_sha256, bundle_issued_at_ms";

/// `peer_cache` 一行原始列值；在 SQLite 闭包外再做签名验签与列间一致性校验。
struct RawPeerKeyRow {
    peer_user_id: String,
    peer_device_id: String,
    ed25519_pub: Vec<u8>,
    mldsa65_pub: Vec<u8>,
    kem_pub: Vec<u8>,
    physically_verified: bool,
    last_lan_addrs_json: Option<String>,
    allow_p2p: bool,
    trust_refreshed_at: i64,
    revoked: bool,
    signed_bundle_json: String,
    kem_fingerprint_sha256: String,
    signer_fingerprint_sha256: String,
    bundle_issued_at_ms: i64,
}

fn map_raw_peer_key_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawPeerKeyRow> {
    Ok(RawPeerKeyRow {
        peer_user_id: row.get(0)?,
        peer_device_id: row.get(1)?,
        ed25519_pub: row.get(2)?,
        mldsa65_pub: row.get(3)?,
        kem_pub: row.get(4)?,
        physically_verified: row.get::<_, i64>(5)? != 0,
        last_lan_addrs_json: row.get(6)?,
        allow_p2p: row.get::<_, i64>(7)? != 0,
        trust_refreshed_at: row.get(8)?,
        revoked: row.get::<_, i64>(9)? != 0,
        signed_bundle_json: row.get(10)?,
        kem_fingerprint_sha256: row.get(11)?,
        signer_fingerprint_sha256: row.get(12)?,
        bundle_issued_at_ms: row.get(13)?,
    })
}

fn peer_key_validation_error(context: &str) -> CoreError {
    CoreError::Validation(format!("peer_cache 记录校验失败：{context}"))
}

/// 从 `peer_cache` 的已签名公钥包解码出 `X25519_pub || ML-KEM-768_pub` 原始拼接字节。
///
/// 只在调用方已确认签名包通过严格解析/验签后使用；长度由内层公钥包校验保证（32 + 1184 = 1216B）。
fn decode_signed_kem_public_bytes(signed: &VaultSignedPublicKeyBundle) -> CoreResult<Vec<u8>> {
    let x25519 = BASE64_STANDARD
        .decode(&signed.bundle.x25519_public_key_b64)
        .map_err(|_| peer_key_validation_error("内层 X25519 公钥 Base64 无效"))?;
    let mlkem = BASE64_STANDARD
        .decode(&signed.bundle.mlkem768_public_key_b64)
        .map_err(|_| peer_key_validation_error("内层 ML-KEM-768 公钥 Base64 无效"))?;
    let mut kem_pub = Vec::with_capacity(x25519.len() + mlkem.len());
    kem_pub.extend_from_slice(&x25519);
    kem_pub.extend_from_slice(&mlkem);
    Ok(kem_pub)
}

/// 将一行原始 `peer_cache` 列值还原为可信记录：重新验签 `signed_bundle_json`，并要求所有索引列
/// （UUID、指纹、签发时间、签名者公钥、KEM 原始公钥 BLOB）与已认证签名包逐项一致。
///
/// 任何不一致都失败关闭（`CoreError::Validation`），不返回未经验证的记录。
fn decode_peer_key_row(raw: RawPeerKeyRow) -> CoreResult<PeerVaultKeyRecord> {
    let signed_bundle: VaultSignedPublicKeyBundle =
        serde_json::from_str(&raw.signed_bundle_json)
            .map_err(|_| peer_key_validation_error("signed_bundle_json 无法解析"))?;
    let verified = signed_bundle.verify().map_err(|error| {
        peer_key_validation_error(&format!("signed_bundle_json 无效（{error}）"))
    })?;

    if raw.peer_user_id != verified.user_id()
        || raw.peer_device_id != verified.device_id()
        || raw.kem_fingerprint_sha256 != verified.kem_fingerprint()
        || raw.signer_fingerprint_sha256 != verified.signer_fingerprint()
        || raw.bundle_issued_at_ms != verified.issued_at_ms()
    {
        return Err(peer_key_validation_error(
            "索引列（UUID/指纹/签发时间）与已签名公钥包不一致",
        ));
    }
    if raw.ed25519_pub.as_slice() != verified.signer_public_key.ed25519_bytes()
        || raw.mldsa65_pub.as_slice() != verified.signer_public_key.mldsa65_bytes()
    {
        return Err(peer_key_validation_error(
            "签名者公钥列与已签名公钥包不一致",
        ));
    }
    if raw.kem_pub != decode_signed_kem_public_bytes(&signed_bundle)? {
        return Err(peer_key_validation_error("KEM 公钥列与已签名公钥包不一致"));
    }

    Ok(PeerVaultKeyRecord {
        peer_user_id: raw.peer_user_id,
        peer_device_id: raw.peer_device_id,
        ed25519_pub_b64: signed_bundle.signer_ed25519_pub_b64.clone(),
        mldsa65_pub_b64: signed_bundle.signer_mldsa65_pub_b64.clone(),
        signer_fingerprint_sha256: raw.signer_fingerprint_sha256,
        kem_fingerprint_sha256: raw.kem_fingerprint_sha256,
        signed_bundle,
        physically_verified: raw.physically_verified,
        trust_refreshed_at: raw.trust_refreshed_at,
        revoked: raw.revoked,
        allow_p2p: raw.allow_p2p,
        last_lan_addrs_json: raw.last_lan_addrs_json,
    })
}

/// 生成会话列表中展示的最新消息摘要；合并转发消息解析标题后转为可读预览。
fn message_preview_text(message: &LocalMessage) -> String {
    if message.msg_type == "forward_bundle" {
        if let Some(raw) = message.content_plain.as_deref() {
            if let Ok(bundle) = serde_json::from_str::<ForwardBundle>(raw) {
                return format!(
                    "[聊天记录] {}",
                    bundle.title.chars().take(40).collect::<String>()
                );
            }
        }
        return "[聊天记录]".to_string();
    }
    message
        .content_plain
        .as_deref()
        .unwrap_or("[消息]")
        .chars()
        .take(64)
        .collect()
}

type CapabilityRow = (String, String, String, i64, i64, Option<i64>);

fn capability_from_row(row: CapabilityRow) -> CoreResult<LocalApiCapability> {
    let (jti, client_id, scopes_json, issued_at_ms, expires_at_ms, revoked_at_ms) = row;
    Ok(LocalApiCapability {
        jti,
        client_id,
        scopes: serde_json::from_str::<Vec<String>>(&scopes_json)?,
        issued_at_ms,
        expires_at_ms,
        revoked_at_ms,
    })
}

/// 按主键读取并完整校验一条 `peer_cache` 记录；不存在返回 `Ok(None)`，记录损坏/被篡改返回错误。
fn load_peer_key_from(
    conn: &Connection,
    peer_user_id: &str,
    peer_device_id: &str,
) -> CoreResult<Option<PeerVaultKeyRecord>> {
    let sql = format!(
        "SELECT {} FROM peer_cache WHERE peer_user_id = ?1 AND peer_device_id = ?2",
        PEER_KEY_COLUMNS
    );
    let raw = conn
        .query_row(
            &sql,
            params![peer_user_id, peer_device_id],
            map_raw_peer_key_row,
        )
        .optional()?;
    raw.map(decode_peer_key_row).transpose()
}

/// 校验并整行写入（UPSERT）一条 `peer_cache` 记录。
///
/// 写入前重新对 `record.signed_bundle` 完成完整验签，并要求记录中的 UUID、签名者公钥字符串与指纹
/// 均与已认证签名包一致；原始 `ed25519_pub`/`mldsa65_pub`/`kem_pub` BLOB 只从该已认证签名包解码，
/// 绝不信任调用方另行提供的字节。`endorsement_sig` 不在记录模型内，插入为 NULL、更新时保持不变。
fn write_peer_key(conn: &Connection, record: &PeerVaultKeyRecord, now_ms: i64) -> CoreResult<()> {
    let verified = record.signed_bundle.verify().map_err(|error| {
        peer_key_validation_error(&format!("拒绝写入未通过验签的签名公钥包（{error}）"))
    })?;
    if record.peer_user_id != verified.user_id()
        || record.peer_device_id != verified.device_id()
        || record.ed25519_pub_b64 != record.signed_bundle.signer_ed25519_pub_b64
        || record.mldsa65_pub_b64 != record.signed_bundle.signer_mldsa65_pub_b64
        || record.signer_fingerprint_sha256 != verified.signer_fingerprint()
        || record.kem_fingerprint_sha256 != verified.kem_fingerprint()
    {
        return Err(peer_key_validation_error(
            "待写入记录的标识/公钥/指纹与已签名公钥包不一致",
        ));
    }
    let ed25519_pub = verified.signer_public_key.ed25519_bytes();
    let mldsa65_pub = verified.signer_public_key.mldsa65_bytes();
    let kem_pub = decode_signed_kem_public_bytes(&record.signed_bundle)?;
    let signed_bundle_json = serde_json::to_string(&record.signed_bundle)?;

    conn.execute(
        "INSERT INTO peer_cache (
            peer_user_id, peer_device_id, ed25519_pub, mldsa65_pub, kem_pub,
            physically_verified, last_lan_addrs_json, allow_p2p, trust_refreshed_at,
            revoked, signed_bundle_json, kem_fingerprint_sha256, signer_fingerprint_sha256,
            bundle_issued_at_ms, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
         ON CONFLICT(peer_user_id, peer_device_id) DO UPDATE SET
            ed25519_pub = excluded.ed25519_pub,
            mldsa65_pub = excluded.mldsa65_pub,
            kem_pub = excluded.kem_pub,
            physically_verified = excluded.physically_verified,
            last_lan_addrs_json = excluded.last_lan_addrs_json,
            allow_p2p = excluded.allow_p2p,
            trust_refreshed_at = excluded.trust_refreshed_at,
            revoked = excluded.revoked,
            signed_bundle_json = excluded.signed_bundle_json,
            kem_fingerprint_sha256 = excluded.kem_fingerprint_sha256,
            signer_fingerprint_sha256 = excluded.signer_fingerprint_sha256,
            bundle_issued_at_ms = excluded.bundle_issued_at_ms,
            updated_at_ms = excluded.updated_at_ms",
        params![
            record.peer_user_id,
            record.peer_device_id,
            ed25519_pub,
            mldsa65_pub,
            kem_pub,
            i64::from(record.physically_verified),
            record.last_lan_addrs_json,
            i64::from(record.allow_p2p),
            record.trust_refreshed_at,
            i64::from(record.revoked),
            signed_bundle_json,
            record.kem_fingerprint_sha256,
            record.signer_fingerprint_sha256,
            verified.issued_at_ms(),
            now_ms,
        ],
    )?;
    Ok(())
}

/// 线程安全的本地 SQLite 存储封装（内部使用单写连接 + WAL 并发读模式）。
#[derive(Clone)]
pub struct LocalStore {
    conn: Arc<Mutex<Connection>>,
}

impl LocalStore {
    /// 打开或初始化指定路径的本地 SQLite 数据库并建全量表与 FTS5 触发器。
    pub fn open(db_path: &Path) -> CoreResult<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    /// 打开内存 SQLite 数据库（专供高速单元测试使用）。
    pub fn open_in_memory() -> CoreResult<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn lock(&self) -> CoreResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| CoreError::Validation("本地数据库锁状态异常".to_string()))
    }

    fn init_schema(&self) -> CoreResult<()> {
        let conn = self.lock()?;
        // WHY: 启用 WAL 日志模式避免前台 UI 渲染与后台同步线程互相阻塞；
        // synchronous=NORMAL 在 WAL 下兼顾崩溃安全与高吞吐批量入库。
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA temp_store = MEMORY;

            CREATE TABLE IF NOT EXISTS app_config (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS local_conversations (
                id                   TEXT PRIMARY KEY,
                conv_type            TEXT NOT NULL,
                title                TEXT NOT NULL,
                is_pinned            INTEGER NOT NULL DEFAULT 0,
                muted_until_ms       INTEGER,
                marked_unread        INTEGER NOT NULL DEFAULT 0,
                unread_count         INTEGER NOT NULL DEFAULT 0,
                has_mention          INTEGER NOT NULL DEFAULT 0,
                last_seq             INTEGER NOT NULL DEFAULT 0,
                last_read_seq        INTEGER NOT NULL DEFAULT 0,
                last_message_preview TEXT,
                last_message_at_ms   INTEGER,
                e2ee_enabled         INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS local_messages (
                id              TEXT PRIMARY KEY,
                conversation_id TEXT NOT NULL,
                seq             INTEGER,
                client_msg_id   TEXT NOT NULL,
                sender_id       TEXT NOT NULL,
                sender_name     TEXT NOT NULL DEFAULT '',
                msg_type        TEXT NOT NULL,
                delivery_origin TEXT NOT NULL DEFAULT 'server',
                hlc_ts          TEXT NOT NULL DEFAULT '',
                local_status    TEXT NOT NULL DEFAULT 'sent',
                content_plain   TEXT,
                mentions_json   TEXT,
                reactions_json  TEXT,
                recalled_at_ms  INTEGER,
                created_at_ms   INTEGER NOT NULL,
                attachment_json TEXT,
                reply_to_msg_id TEXT
            );

            CREATE UNIQUE INDEX IF NOT EXISTS uq_local_messages_client_id
                ON local_messages(conversation_id, client_msg_id);
            CREATE INDEX IF NOT EXISTS idx_local_messages_conv_seq
                ON local_messages(conversation_id, seq, created_at_ms);

            -- WHY: 使用 FTS5 trigram 分词器原生支持中文任意子串、英文代码符号与离线零服务端压力检索，
            -- 通过外部内容表 (content='local_messages') + 三个触发器保证索引与主表事务原子一致且不存双份正文。
            CREATE VIRTUAL TABLE IF NOT EXISTS local_messages_fts USING fts5(
                content_plain,
                content='local_messages',
                content_rowid='rowid',
                tokenize='trigram'
            );

            CREATE TRIGGER IF NOT EXISTS trg_local_messages_ai
            AFTER INSERT ON local_messages BEGIN
                INSERT INTO local_messages_fts(rowid, content_plain)
                VALUES (new.rowid, COALESCE(new.content_plain, ''));
            END;

            CREATE TRIGGER IF NOT EXISTS trg_local_messages_ad
            AFTER DELETE ON local_messages BEGIN
                INSERT INTO local_messages_fts(local_messages_fts, rowid, content_plain)
                VALUES ('delete', old.rowid, COALESCE(old.content_plain, ''));
            END;

            CREATE TRIGGER IF NOT EXISTS trg_local_messages_au
            AFTER UPDATE OF content_plain ON local_messages BEGIN
                INSERT INTO local_messages_fts(local_messages_fts, rowid, content_plain)
                VALUES ('delete', old.rowid, COALESCE(old.content_plain, ''));
                INSERT INTO local_messages_fts(rowid, content_plain)
                VALUES (new.rowid, COALESCE(new.content_plain, ''));
            END;

            CREATE TABLE IF NOT EXISTS conversation_drafts (
                conversation_id TEXT PRIMARY KEY,
                draft_text      TEXT NOT NULL,
                updated_at_ms   INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS local_api_scopes (
                client_id     TEXT NOT NULL,
                scope         TEXT NOT NULL,
                granted_at_ms INTEGER NOT NULL,
                PRIMARY KEY (client_id, scope)
            );

            -- WHY: 能力令牌是短时委派凭据，只保存可撤销元数据，绝不存储 token 原文。
            CREATE TABLE IF NOT EXISTS local_api_capabilities (
                jti           TEXT PRIMARY KEY,
                client_id     TEXT NOT NULL,
                scopes_json   TEXT NOT NULL,
                issued_at_ms  INTEGER NOT NULL,
                expires_at_ms INTEGER NOT NULL,
                revoked_at_ms INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_local_api_capabilities_expires
                ON local_api_capabilities(expires_at_ms);

            CREATE TABLE IF NOT EXISTS local_api_audit_logs (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                caller        TEXT NOT NULL,
                action        TEXT NOT NULL,
                target_id     TEXT NOT NULL,
                allowed       INTEGER NOT NULL,
                created_at_ms INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS media_cache_entries (
                object_id        TEXT PRIMARY KEY,
                local_path       TEXT NOT NULL,
                size_bytes       INTEGER NOT NULL,
                last_accessed_ms INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_media_cache_lru
                ON media_cache_entries(last_accessed_ms ASC);

            CREATE TABLE IF NOT EXISTS local_stickers (
                id               TEXT PRIMARY KEY,
                file_name        TEXT NOT NULL,
                mime_type        TEXT NOT NULL,
                size_bytes       INTEGER NOT NULL,
                sha256           TEXT NOT NULL UNIQUE,
                data             BLOB NOT NULL,
                in_pack          INTEGER NOT NULL DEFAULT 1,
                created_at_ms    INTEGER NOT NULL,
                last_used_at_ms  INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_local_stickers_recent
                ON local_stickers(in_pack, last_used_at_ms DESC, created_at_ms DESC);

            -- WHY: 收藏存独立快照而非仅存 source_message_id 外键，原消息被撤回或单方删除后收藏仍可离线阅读。
            CREATE TABLE IF NOT EXISTS local_favorites (
                id                      TEXT PRIMARY KEY,
                source_conversation_id  TEXT NOT NULL,
                source_message_id       TEXT NOT NULL UNIQUE,
                source_sender_name      TEXT NOT NULL,
                source_created_at_ms    INTEGER NOT NULL,
                msg_type                TEXT NOT NULL,
                content_snapshot        TEXT,
                attachment_json         TEXT,
                created_at_ms           INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_local_favorites_created
                ON local_favorites(created_at_ms DESC, id DESC);

            -- WHY: 用户层 P2P peer_cache（见 docs/03-messaging-and-sync/02-p2p-peer-cache.md）：
            -- 保存对端设备混合签名公钥、已签名的保险箱 KEM 公钥包与本地信任状态。
            -- 只存公开材料（公钥/签名/指纹/局域网地址），绝不保存私钥、DEK 或任何明文秘密；
            -- 原始公钥 BLOB 与索引列在写入/读取时都从已验签的 signed_bundle 派生并交叉校验。
            CREATE TABLE IF NOT EXISTS peer_cache (
                peer_user_id              TEXT NOT NULL,
                peer_device_id            TEXT NOT NULL,
                ed25519_pub               BLOB NOT NULL,
                mldsa65_pub               BLOB NOT NULL,
                kem_pub                   BLOB NOT NULL,
                endorsement_sig           BLOB,
                physically_verified       INTEGER NOT NULL DEFAULT 0,
                last_lan_addrs_json       TEXT,
                allow_p2p                 INTEGER NOT NULL DEFAULT 1,
                trust_refreshed_at        INTEGER NOT NULL,
                revoked                   INTEGER NOT NULL DEFAULT 0,
                signed_bundle_json        TEXT NOT NULL,
                kem_fingerprint_sha256    TEXT NOT NULL,
                signer_fingerprint_sha256 TEXT NOT NULL,
                bundle_issued_at_ms       INTEGER NOT NULL,
                updated_at_ms             INTEGER NOT NULL,
                PRIMARY KEY (peer_user_id, peer_device_id)
            );
            CREATE INDEX IF NOT EXISTS idx_peer_cache_user
                ON peer_cache(peer_user_id, revoked, physically_verified, bundle_issued_at_ms DESC);
            ",
        )?;

        // WHY: 旧版本本地库缺少 attachment_json 列，CREATE TABLE IF NOT EXISTS 不会补列，需幂等 ALTER 迁移
        let has_attachment_col = {
            let mut stmt = conn.prepare("PRAGMA table_info(local_messages)")?;
            let names = stmt.query_map([], |r| r.get::<_, String>(1))?;
            let mut found = false;
            for name in names {
                if name? == "attachment_json" {
                    found = true;
                }
            }
            found
        };
        if !has_attachment_col {
            conn.execute_batch("ALTER TABLE local_messages ADD COLUMN attachment_json TEXT")?;
        }
        // WHY: 旧版本本地库缺少 reply_to_msg_id 列，幂等补列以保留既有聊天记录。
        let has_reply_col = {
            let mut stmt = conn.prepare("PRAGMA table_info(local_messages)")?;
            let names = stmt.query_map([], |r| r.get::<_, String>(1))?;
            let mut found = false;
            for name in names {
                if name? == "reply_to_msg_id" {
                    found = true;
                }
            }
            found
        };
        if !has_reply_col {
            conn.execute_batch("ALTER TABLE local_messages ADD COLUMN reply_to_msg_id TEXT")?;
        }
        Ok(())
    }

    // -------------------- app_config 配置项 --------------------

    /// 读取持久化键值配置。
    pub fn get_config(&self, key: &str) -> CoreResult<Option<String>> {
        let conn = self.lock()?;
        let val = conn
            .query_row(
                "SELECT value FROM app_config WHERE key = ?1",
                params![key],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(val)
    }

    /// 写入或更新持久化键值配置。
    pub fn set_config(&self, key: &str, value: &str) -> CoreResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO app_config(key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// 删除指定键值配置（如退出登录时移除内存外残留态）。
    pub fn delete_config(&self, key: &str) -> CoreResult<()> {
        let conn = self.lock()?;
        conn.execute("DELETE FROM app_config WHERE key = ?1", params![key])?;
        Ok(())
    }

    /// 读取当前持久化抗量子 TLS 配置档（默认 X25519MLKEM768）。
    pub fn get_tls_profile(&self) -> CoreResult<TlsProfile> {
        Ok(self
            .get_config("tls_profile")?
            .and_then(|v| TlsProfile::parse_str(&v))
            .unwrap_or(TlsProfile::StandardMlKem))
    }

    /// 写入用户选择的抗量子 TLS 配置档。
    pub fn set_tls_profile(&self, profile: TlsProfile) -> CoreResult<()> {
        self.set_config("tls_profile", profile.as_str())
    }

    /// 读取本地统一增量同步游标 `local_sync_cursor`。
    pub fn get_sync_cursor(&self) -> CoreResult<i64> {
        Ok(self
            .get_config("local_sync_cursor")?
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0))
    }

    /// 推进本地统一增量同步游标（单调递增）。
    pub fn set_sync_cursor(&self, cursor: i64) -> CoreResult<()> {
        let prev = self.get_sync_cursor()?;
        if cursor > prev {
            self.set_config("local_sync_cursor", &cursor.to_string())?;
        }
        Ok(())
    }

    // -------------------- 本地个人资料与客户端偏好 --------------------

    /// 读取本地个人资料；从未设置时返回默认资料，不依赖云端登录态。
    pub fn get_user_profile(&self) -> CoreResult<UserProfile> {
        match self.get_config("user_profile")? {
            Some(raw) => Ok(serde_json::from_str(&raw)?),
            None => Ok(UserProfile::default()),
        }
    }

    /// 校验、裁剪空白并持久化本地个人资料。
    pub fn save_user_profile(&self, profile: &UserProfile) -> CoreResult<UserProfile> {
        let display_name = profile.display_name.trim();
        if display_name.is_empty() {
            return Err(CoreError::Validation("昵称不能为空".to_string()));
        }
        if display_name.chars().count() > 32 {
            return Err(CoreError::Validation("昵称最多 32 个字符".to_string()));
        }
        let signature = profile.signature.trim();
        if signature.chars().count() > 80 {
            return Err(CoreError::Validation("个性签名最多 80 个字符".to_string()));
        }
        let region = profile.region.trim();
        if region.chars().count() > 32 {
            return Err(CoreError::Validation("地区最多 32 个字符".to_string()));
        }
        let avatar_data_url = match profile.avatar_data_url.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(value) => {
                let allowed_prefixes = [
                    "data:image/png;base64,",
                    "data:image/jpeg;base64,",
                    "data:image/webp;base64,",
                    "data:image/gif;base64,",
                ];
                if !allowed_prefixes
                    .iter()
                    .any(|prefix| value.starts_with(prefix))
                {
                    return Err(CoreError::Validation(
                        "头像仅支持 png、jpeg、webp 或 gif 图片".to_string(),
                    ));
                }
                if value.len() > MAX_PROFILE_AVATAR_DATA_URL_LEN {
                    return Err(CoreError::Validation(
                        "头像图片过大，请选择 512 KiB 以内的图片".to_string(),
                    ));
                }
                Some(value.to_string())
            }
        };
        let normalized = UserProfile {
            display_name: display_name.to_string(),
            signature: signature.to_string(),
            region: region.to_string(),
            avatar_data_url,
        };
        self.set_config("user_profile", &serde_json::to_string(&normalized)?)?;
        Ok(normalized)
    }

    /// 读取客户端本地偏好设置，未配置时返回默认值。
    pub fn get_client_preferences(&self) -> CoreResult<ClientPreferences> {
        match self.get_config("client_preferences")? {
            Some(raw) => Ok(serde_json::from_str(&raw)?),
            None => Ok(ClientPreferences::default()),
        }
    }

    /// 持久化客户端本地偏好设置。
    pub fn save_client_preferences(&self, preferences: &ClientPreferences) -> CoreResult<()> {
        self.set_config("client_preferences", &serde_json::to_string(preferences)?)
    }

    // -------------------- 会话与草稿 --------------------

    /// 幂等写入或更新本地会话摘要。
    pub fn upsert_conversation(&self, conv: &LocalConversation) -> CoreResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO local_conversations (
                id, conv_type, title, is_pinned, muted_until_ms, marked_unread,
                unread_count, has_mention, last_seq, last_read_seq,
                last_message_preview, last_message_at_ms, e2ee_enabled
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(id) DO UPDATE SET
                conv_type = excluded.conv_type,
                title = excluded.title,
                is_pinned = excluded.is_pinned,
                muted_until_ms = excluded.muted_until_ms,
                marked_unread = excluded.marked_unread,
                unread_count = excluded.unread_count,
                has_mention = excluded.has_mention,
                last_seq = MAX(local_conversations.last_seq, excluded.last_seq),
                last_read_seq = MAX(local_conversations.last_read_seq, excluded.last_read_seq),
                last_message_preview = COALESCE(excluded.last_message_preview, local_conversations.last_message_preview),
                last_message_at_ms = COALESCE(excluded.last_message_at_ms, local_conversations.last_message_at_ms),
                e2ee_enabled = excluded.e2ee_enabled",
            params![
                conv.id,
                conv.conv_type,
                conv.title,
                i64::from(conv.is_pinned),
                conv.muted_until_ms,
                i64::from(conv.marked_unread),
                conv.unread_count,
                i64::from(conv.has_mention),
                conv.last_seq,
                conv.last_read_seq,
                conv.last_message_preview,
                conv.last_message_at_ms,
                i64::from(conv.e2ee_enabled),
            ],
        )?;
        Ok(())
    }

    /// 列出本地所有会话（置顶优先，其次按最新消息时间倒序）。
    pub fn list_conversations(&self) -> CoreResult<Vec<LocalConversation>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT id, conv_type, title, is_pinned, muted_until_ms, marked_unread,
                    unread_count, has_mention, last_seq, last_read_seq,
                    last_message_preview, last_message_at_ms, e2ee_enabled
             FROM local_conversations
             ORDER BY is_pinned DESC, COALESCE(last_message_at_ms, 0) DESC, id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(LocalConversation {
                id: r.get(0)?,
                conv_type: r.get(1)?,
                title: r.get(2)?,
                is_pinned: r.get::<_, i64>(3)? != 0,
                muted_until_ms: r.get(4)?,
                marked_unread: r.get::<_, i64>(5)? != 0,
                unread_count: r.get(6)?,
                has_mention: r.get::<_, i64>(7)? != 0,
                last_seq: r.get(8)?,
                last_read_seq: r.get(9)?,
                last_message_preview: r.get(10)?,
                last_message_at_ms: r.get(11)?,
                e2ee_enabled: r.get::<_, i64>(12)? != 0,
            })
        })?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item?);
        }
        Ok(list)
    }

    /// 更新会话个人偏好（置顶 / 免打扰 / 标为未读）。
    pub fn update_conversation_prefs(
        &self,
        conversation_id: &str,
        is_pinned: Option<bool>,
        muted_until_ms: Option<Option<i64>>,
        marked_unread: Option<bool>,
    ) -> CoreResult<()> {
        let conn = self.lock()?;
        if let Some(pinned) = is_pinned {
            conn.execute(
                "UPDATE local_conversations SET is_pinned = ?1 WHERE id = ?2",
                params![i64::from(pinned), conversation_id],
            )?;
        }
        if let Some(muted) = muted_until_ms {
            conn.execute(
                "UPDATE local_conversations SET muted_until_ms = ?1 WHERE id = ?2",
                params![muted, conversation_id],
            )?;
        }
        if let Some(unread) = marked_unread {
            conn.execute(
                "UPDATE local_conversations SET marked_unread = ?1 WHERE id = ?2",
                params![i64::from(unread), conversation_id],
            )?;
        }
        Ok(())
    }

    /// 保存或清空指定会话的本地未发送草稿。
    pub fn set_draft(&self, conversation_id: &str, draft_text: &str) -> CoreResult<()> {
        let conn = self.lock()?;
        if draft_text.is_empty() {
            conn.execute(
                "DELETE FROM conversation_drafts WHERE conversation_id = ?1",
                params![conversation_id],
            )?;
        } else {
            let now_ms = Utc::now().timestamp_millis();
            conn.execute(
                "INSERT INTO conversation_drafts(conversation_id, draft_text, updated_at_ms)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(conversation_id) DO UPDATE SET
                    draft_text = excluded.draft_text,
                    updated_at_ms = excluded.updated_at_ms",
                params![conversation_id, draft_text, now_ms],
            )?;
        }
        Ok(())
    }

    /// 获取指定会话草稿。
    pub fn get_draft(&self, conversation_id: &str) -> CoreResult<Option<ConversationDraft>> {
        let conn = self.lock()?;
        let draft = conn
            .query_row(
                "SELECT conversation_id, draft_text, updated_at_ms
                 FROM conversation_drafts WHERE conversation_id = ?1",
                params![conversation_id],
                |r| {
                    Ok(ConversationDraft {
                        conversation_id: r.get(0)?,
                        draft_text: r.get(1)?,
                        updated_at_ms: r.get(2)?,
                    })
                },
            )
            .optional()?;
        Ok(draft)
    }

    /// 列出全部非空本地会话草稿（用于会话列表直接标红「[草稿]」）。
    pub fn list_drafts(&self) -> CoreResult<Vec<ConversationDraft>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            "SELECT conversation_id, draft_text, updated_at_ms
             FROM conversation_drafts ORDER BY updated_at_ms DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ConversationDraft {
                conversation_id: r.get(0)?,
                draft_text: r.get(1)?,
                updated_at_ms: r.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// 清空指定会话的全部消息与草稿并重置摘要计数；会话本身保留（类似微信「清空聊天记录」）。
    pub fn clear_conversation_messages(&self, conversation_id: &str) -> CoreResult<usize> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let exists: i64 = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_conversations WHERE id = ?1)",
            params![conversation_id],
            |row| row.get(0),
        )?;
        if exists == 0 {
            return Err(CoreError::NotFound("会话不存在或已被删除".to_string()));
        }
        let deleted = tx.execute(
            "DELETE FROM local_messages WHERE conversation_id = ?1",
            params![conversation_id],
        )?;
        tx.execute(
            "DELETE FROM conversation_drafts WHERE conversation_id = ?1",
            params![conversation_id],
        )?;
        tx.execute(
            "UPDATE local_conversations
             SET unread_count = 0,
                 has_mention = 0,
                 marked_unread = 0,
                 last_seq = 0,
                 last_read_seq = 0,
                 last_message_preview = NULL,
                 last_message_at_ms = NULL
             WHERE id = ?1",
            params![conversation_id],
        )?;
        tx.commit()?;
        Ok(deleted)
    }

    /// 删除指定会话及其全部本地消息、草稿与 FTS5 索引记录（类似微信「删除聊天」）。
    pub fn delete_conversation(&self, conversation_id: &str) -> CoreResult<bool> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let exists: i64 = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_conversations WHERE id = ?1)",
            params![conversation_id],
            |row| row.get(0),
        )?;
        if exists == 0 {
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM local_messages WHERE conversation_id = ?1",
            params![conversation_id],
        )?;
        tx.execute(
            "DELETE FROM conversation_drafts WHERE conversation_id = ?1",
            params![conversation_id],
        )?;
        tx.execute(
            "DELETE FROM local_conversations WHERE id = ?1",
            params![conversation_id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    // -------------------- 消息存储、发送状态机与批量入库 --------------------

    /// 事务批量写入或更新本地消息（FTS5 触发器同步建索引，适合增量追平与 10 万级灌入）。
    pub fn upsert_messages_batch(&self, messages: &[LocalMessage]) -> CoreResult<usize> {
        if messages.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock()?;
        // WHY: 单事务包裹批量插入可将 10 万条 SQLite + FTS5 写入从数分钟压缩到亚秒/秒级
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO local_messages (
                    id, conversation_id, seq, client_msg_id, sender_id, sender_name,
                    msg_type, delivery_origin, hlc_ts, local_status, content_plain,
                    mentions_json, reactions_json, recalled_at_ms, created_at_ms, attachment_json,
                    reply_to_msg_id
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
                 ON CONFLICT(conversation_id, client_msg_id) DO UPDATE SET
                    id = excluded.id,
                    seq = COALESCE(excluded.seq, local_messages.seq),
                    msg_type = excluded.msg_type,
                    local_status = excluded.local_status,
                    content_plain = excluded.content_plain,
                    mentions_json = COALESCE(excluded.mentions_json, local_messages.mentions_json),
                    reactions_json = COALESCE(excluded.reactions_json, local_messages.reactions_json),
                    recalled_at_ms = COALESCE(excluded.recalled_at_ms, local_messages.recalled_at_ms),
                    attachment_json = COALESCE(excluded.attachment_json, local_messages.attachment_json),
                    reply_to_msg_id = COALESCE(excluded.reply_to_msg_id, local_messages.reply_to_msg_id)",
            )?;
            for msg in messages {
                stmt.execute(params![
                    msg.id,
                    msg.conversation_id,
                    msg.seq,
                    msg.client_msg_id,
                    msg.sender_id,
                    msg.sender_name,
                    msg.msg_type,
                    msg.delivery_origin,
                    msg.hlc_ts,
                    msg.local_status,
                    msg.content_plain,
                    msg.mentions_json,
                    msg.reactions_json,
                    msg.recalled_at_ms,
                    msg.created_at_ms,
                    msg.attachment_json,
                    msg.reply_to_msg_id,
                ])?;
            }
        }
        tx.commit()?;
        Ok(messages.len())
    }

    /// 将本地 sending 消息流转为 sent（回填权威 id 与 seq）或 failed。
    pub fn transition_local_message_status(
        &self,
        conversation_id: &str,
        client_msg_id: &str,
        new_status: LocalSendStatus,
        authoritative_id: Option<&str>,
        authoritative_seq: Option<i64>,
    ) -> CoreResult<bool> {
        let conn = self.lock()?;
        let affected = conn.execute(
            "UPDATE local_messages
             SET local_status = ?1,
                 id = COALESCE(?2, id),
                 seq = COALESCE(?3, seq)
             WHERE conversation_id = ?4 AND client_msg_id = ?5",
            params![
                new_status.as_str(),
                authoritative_id,
                authoritative_seq,
                conversation_id,
                client_msg_id,
            ],
        )?;
        Ok(affected > 0)
    }

    /// 收到撤回事件时立即抹除本地正文（自动触发 FTS5 索引删除，杜绝已撤回内容仍能被搜索命中）。
    pub fn apply_message_recall(&self, message_id: &str, recalled_at_ms: i64) -> CoreResult<bool> {
        let conn = self.lock()?;
        let affected = conn.execute(
            "UPDATE local_messages
             SET content_plain = NULL,
                 attachment_json = NULL,
                 recalled_at_ms = ?1
             WHERE id = ?2",
            params![recalled_at_ms, message_id],
        )?;
        Ok(affected > 0)
    }

    /// 拉取指定会话的本地镜像消息（按时间轴升序返回）。
    pub fn list_messages(
        &self,
        conversation_id: &str,
        limit: usize,
    ) -> CoreResult<Vec<LocalMessage>> {
        let conn = self.lock()?;
        let capped = limit.clamp(1, 500) as i64;
        let mut stmt = conn.prepare(
            "SELECT id, conversation_id, seq, client_msg_id, sender_id, sender_name,
                    msg_type, delivery_origin, hlc_ts, local_status, content_plain,
                    mentions_json, reactions_json, recalled_at_ms, created_at_ms, attachment_json,
                    reply_to_msg_id
             FROM (
                SELECT * FROM local_messages
                WHERE conversation_id = ?1
                ORDER BY COALESCE(seq, 9223372036854775807) DESC, created_at_ms DESC
                LIMIT ?2
             )
             ORDER BY COALESCE(seq, 9223372036854775807) ASC, created_at_ms ASC",
        )?;
        let rows = stmt.query_map(params![conversation_id, capped], Self::map_message_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// 本地离线全文检索（3 字符及以上直走 SQLite FTS5 trigram 索引；1–2 字符自动降级安全子串匹配）。
    pub fn search_messages(&self, query: &SearchQuery) -> CoreResult<Vec<SearchHit>> {
        let trimmed = query.q.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let limit = query.limit.unwrap_or(50).clamp(1, 200) as i64;
        let conn = self.lock()?;

        // WHY: SQLite FTS5 trigram 分词最小单元为 3 字符；>=3 字符时直走倒排索引（10万行 < 15ms），
        // 1–2 字符中文短词回退 INSTR 子串扫描确保不漏召回。
        if trimmed.chars().count() >= 3 {
            let escaped = format!("\"{}\"", trimmed.replace('"', "\"\""));
            let mut stmt = conn.prepare(
                "SELECT m.id, m.conversation_id, m.seq, m.client_msg_id, m.sender_id, m.sender_name,
                        m.msg_type, m.delivery_origin, m.hlc_ts, m.local_status, m.content_plain,
                        m.mentions_json, m.reactions_json, m.recalled_at_ms, m.created_at_ms,
                        m.attachment_json, m.reply_to_msg_id,
                        snippet(local_messages_fts, 0, '[', ']', '...', 16) AS snip
                 FROM local_messages_fts
                 JOIN local_messages m ON m.rowid = local_messages_fts.rowid
                 WHERE local_messages_fts MATCH ?1
                   AND m.recalled_at_ms IS NULL
                   AND (?2 IS NULL OR m.conversation_id = ?2)
                   AND (?3 IS NULL OR m.sender_id = ?3)
                   AND (?4 IS NULL OR m.msg_type = ?4)
                   AND (?5 IS NULL OR m.created_at_ms >= ?5)
                   AND (?6 IS NULL OR m.created_at_ms <= ?6)
                 ORDER BY m.created_at_ms DESC
                 LIMIT ?7",
            )?;
            let rows = stmt.query_map(
                params![
                    escaped,
                    query.conversation_id,
                    query.sender_id,
                    query.msg_type,
                    query.since_ms,
                    query.until_ms,
                    limit,
                ],
                |r| {
                    let message = Self::map_message_row(r)?;
                    let snippet: String = r.get(17)?;
                    Ok(SearchHit { message, snippet })
                },
            )?;
            let mut hits = Vec::new();
            for item in rows {
                hits.push(item?);
            }
            return Ok(hits);
        }

        let needle_lower = trimmed.to_lowercase();
        let mut stmt = conn.prepare(
            "SELECT m.id, m.conversation_id, m.seq, m.client_msg_id, m.sender_id, m.sender_name,
                    m.msg_type, m.delivery_origin, m.hlc_ts, m.local_status, m.content_plain,
                    m.mentions_json, m.reactions_json, m.recalled_at_ms, m.created_at_ms,
                    m.attachment_json, m.reply_to_msg_id
             FROM local_messages m
             WHERE m.recalled_at_ms IS NULL
               AND m.content_plain IS NOT NULL
               AND INSTR(LOWER(m.content_plain), ?1) > 0
               AND (?2 IS NULL OR m.conversation_id = ?2)
               AND (?3 IS NULL OR m.sender_id = ?3)
               AND (?4 IS NULL OR m.msg_type = ?4)
               AND (?5 IS NULL OR m.created_at_ms >= ?5)
               AND (?6 IS NULL OR m.created_at_ms <= ?6)
             ORDER BY m.created_at_ms DESC
             LIMIT ?7",
        )?;
        let rows = stmt.query_map(
            params![
                needle_lower,
                query.conversation_id,
                query.sender_id,
                query.msg_type,
                query.since_ms,
                query.until_ms,
                limit,
            ],
            |r| {
                let message = Self::map_message_row(r)?;
                let snippet = message
                    .content_plain
                    .clone()
                    .unwrap_or_default()
                    .chars()
                    .take(80)
                    .collect();
                Ok(SearchHit { message, snippet })
            },
        )?;
        let mut hits = Vec::new();
        for item in rows {
            hits.push(item?);
        }
        Ok(hits)
    }

    fn map_message_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<LocalMessage> {
        Ok(LocalMessage {
            id: r.get(0)?,
            conversation_id: r.get(1)?,
            seq: r.get(2)?,
            client_msg_id: r.get(3)?,
            sender_id: r.get(4)?,
            sender_name: r.get(5)?,
            msg_type: r.get(6)?,
            delivery_origin: r.get(7)?,
            hlc_ts: r.get(8)?,
            local_status: r.get(9)?,
            content_plain: r.get(10)?,
            mentions_json: r.get(11)?,
            reactions_json: r.get(12)?,
            recalled_at_ms: r.get(13)?,
            created_at_ms: r.get(14)?,
            attachment_json: r.get(15)?,
            reply_to_msg_id: r.get(16)?,
        })
    }

    /// 按 ID 读取单条本地消息（撤回前定位附件缓存对象等场景使用）。
    pub fn get_message_by_id(&self, message_id: &str) -> CoreResult<Option<LocalMessage>> {
        let conn = self.lock()?;
        let msg = conn
            .query_row(
                "SELECT id, conversation_id, seq, client_msg_id, sender_id, sender_name,
                        msg_type, delivery_origin, hlc_ts, local_status, content_plain,
                        mentions_json, reactions_json, recalled_at_ms, created_at_ms, attachment_json,
                        reply_to_msg_id
                 FROM local_messages WHERE id = ?1",
                params![message_id],
                Self::map_message_row,
            )
            .optional()?;
        Ok(msg)
    }

    /// 切换当前本机用户对指定消息的某个表情评价（添加或取消），并返回最新聚合结果。
    pub fn toggle_message_reaction(
        &self,
        message_id: &str,
        emoji: &str,
    ) -> CoreResult<Vec<LocalReaction>> {
        let clean = emoji.trim();
        if clean.is_empty() || clean.chars().count() > 32 || clean.chars().any(char::is_control) {
            return Err(CoreError::Validation(
                "表情评价必须是 1–32 个可见字符".to_string(),
            ));
        }
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT reactions_json, recalled_at_ms FROM local_messages WHERE id = ?1",
                params![message_id],
                |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<i64>>(1)?)),
            )
            .optional()?;
        let (raw, recalled_at_ms) =
            row.ok_or_else(|| CoreError::NotFound("消息不存在或已被删除".to_string()))?;
        if recalled_at_ms.is_some() {
            return Err(CoreError::Validation(
                "已撤回的消息不能添加表情评价".to_string(),
            ));
        }
        let mut reactions: Vec<LocalReaction> = raw
            .as_deref()
            .map(serde_json::from_str::<Vec<LocalReaction>>)
            .transpose()?
            .unwrap_or_default();

        if let Some(index) = reactions.iter().position(|item| item.emoji == clean) {
            if reactions[index].reacted_by_me {
                reactions[index].count -= 1;
                reactions[index].reacted_by_me = false;
            } else {
                if reactions.iter().filter(|item| item.reacted_by_me).count() >= 6 {
                    return Err(CoreError::Validation(
                        "单条消息最多添加 6 个表情评价".to_string(),
                    ));
                }
                reactions[index].count += 1;
                reactions[index].reacted_by_me = true;
            }
        } else {
            if reactions.iter().filter(|item| item.reacted_by_me).count() >= 6 {
                return Err(CoreError::Validation(
                    "单条消息最多添加 6 个表情评价".to_string(),
                ));
            }
            reactions.push(LocalReaction {
                emoji: clean.to_string(),
                count: 1,
                reacted_by_me: true,
            });
        }
        reactions.retain(|item| item.count > 0);
        let new_raw = if reactions.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&reactions)?)
        };
        conn.execute(
            "UPDATE local_messages SET reactions_json = ?1 WHERE id = ?2",
            params![new_raw, message_id],
        )?;
        Ok(reactions)
    }

    /// 将会话标记为已读：清零未读数、@提及与手动未读标记，并把 last_read_seq 推进到 last_seq。
    ///
    /// 返回推进后的 last_read_seq；会话不存在时返回 None。
    pub fn mark_conversation_read(&self, conversation_id: &str) -> CoreResult<Option<i64>> {
        let conn = self.lock()?;
        let affected = conn.execute(
            "UPDATE local_conversations
             SET unread_count = 0,
                 has_mention = 0,
                 marked_unread = 0,
                 last_read_seq = MAX(last_read_seq, last_seq)
             WHERE id = ?1",
            params![conversation_id],
        )?;
        if affected == 0 {
            return Ok(None);
        }
        let seq: i64 = conn.query_row(
            "SELECT last_read_seq FROM local_conversations WHERE id = ?1",
            params![conversation_id],
            |r| r.get(0),
        )?;
        Ok(Some(seq))
    }

    /// 删除单个媒体缓存索引并返回其物理路径（供撤回附件时清理磁盘文件）。
    pub fn remove_cache_entry(&self, object_id: &str) -> CoreResult<Option<String>> {
        let conn = self.lock()?;
        let path = conn
            .query_row(
                "SELECT local_path FROM media_cache_entries WHERE object_id = ?1",
                params![object_id],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        if path.is_some() {
            conn.execute(
                "DELETE FROM media_cache_entries WHERE object_id = ?1",
                params![object_id],
            )?;
        }
        Ok(path)
    }

    // -------------------- 本地 API Scope 授权与审计日志 --------------------

    /// 授予指定本地脚本/Agent 最小权限 Scope。
    pub fn grant_scope(&self, client_id: &str, scope: &str) -> CoreResult<()> {
        let conn = self.lock()?;
        let now_ms = Utc::now().timestamp_millis();
        conn.execute(
            "INSERT INTO local_api_scopes(client_id, scope, granted_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(client_id, scope) DO UPDATE SET granted_at_ms = excluded.granted_at_ms",
            params![client_id, scope, now_ms],
        )?;
        Ok(())
    }

    /// 校验指定客户端是否已被授权给定 Scope。
    pub fn has_scope(&self, client_id: &str, scope: &str) -> CoreResult<bool> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM local_api_scopes WHERE client_id = ?1 AND (scope = ?2 OR scope = '*')",
            params![client_id, scope],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    /// 写入新签发能力令牌的可撤销元数据（调用方保证 jti 随机唯一；绝不保存 token 原文）。
    pub fn insert_capability(&self, capability: &LocalApiCapability) -> CoreResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO local_api_capabilities(
                 jti, client_id, scopes_json, issued_at_ms, expires_at_ms, revoked_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                capability.jti,
                capability.client_id,
                serde_json::to_string(&capability.scopes)?,
                capability.issued_at_ms,
                capability.expires_at_ms,
                capability.revoked_at_ms,
            ],
        )?;
        Ok(())
    }

    /// 实时判断能力是否已签发、已生效、未过期且未撤销；任何数据库错误由调用方失败关闭。
    pub fn is_capability_active(&self, jti: &str, now_ms: i64) -> CoreResult<bool> {
        let conn = self.lock()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(1) FROM local_api_capabilities
             WHERE jti = ?1 AND issued_at_ms <= ?2
               AND revoked_at_ms IS NULL AND expires_at_ms > ?2",
            params![jti, now_ms],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// 读取单个能力元数据；未知 jti 返回 None。
    pub fn get_capability(&self, jti: &str) -> CoreResult<Option<LocalApiCapability>> {
        let conn = self.lock()?;
        let row = conn
            .query_row(
                "SELECT jti, client_id, scopes_json, issued_at_ms, expires_at_ms, revoked_at_ms
                 FROM local_api_capabilities WHERE jti = ?1",
                params![jti],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                    ))
                },
            )
            .optional()?;
        row.map(capability_from_row).transpose()
    }

    /// 幂等撤销能力并保留首次撤销时间；未知 jti 返回 None。
    pub fn revoke_capability(
        &self,
        jti: &str,
        now_ms: i64,
    ) -> CoreResult<Option<LocalApiCapability>> {
        let conn = self.lock()?;
        let changed = conn.execute(
            "UPDATE local_api_capabilities
             SET revoked_at_ms = COALESCE(revoked_at_ms, ?2)
             WHERE jti = ?1",
            params![jti, now_ms],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        let row = conn.query_row(
            "SELECT jti, client_id, scopes_json, issued_at_ms, expires_at_ms, revoked_at_ms
             FROM local_api_capabilities WHERE jti = ?1",
            params![jti],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                ))
            },
        )?;
        Ok(Some(capability_from_row(row)?))
    }

    /// 列出最近签发的非秘密能力元数据（绝不返回 token）。
    pub fn list_capabilities(&self, limit: usize) -> CoreResult<Vec<LocalApiCapability>> {
        let conn = self.lock()?;
        let capped = limit.clamp(1, 200) as i64;
        let mut statement = conn.prepare(
            "SELECT jti, client_id, scopes_json, issued_at_ms, expires_at_ms, revoked_at_ms
             FROM local_api_capabilities ORDER BY issued_at_ms DESC, jti ASC LIMIT ?1",
        )?;
        let rows = statement.query_map(params![capped], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Option<i64>>(5)?,
            ))
        })?;
        let mut capabilities = Vec::new();
        for row in rows {
            capabilities.push(capability_from_row(row?)?);
        }
        Ok(capabilities)
    }

    /// 写入本地 API / MCP 审计日志。
    pub fn append_audit_log(
        &self,
        caller: &str,
        action: &str,
        target_id: &str,
        allowed: bool,
    ) -> CoreResult<()> {
        let conn = self.lock()?;
        let now_ms = Utc::now().timestamp_millis();
        conn.execute(
            "INSERT INTO local_api_audit_logs(caller, action, target_id, allowed, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![caller, action, target_id, i64::from(allowed), now_ms],
        )?;
        Ok(())
    }

    /// 查询最近本地 API / MCP 审计日志。
    pub fn list_audit_logs(&self, limit: usize) -> CoreResult<Vec<LocalAuditEntry>> {
        let conn = self.lock()?;
        let capped = limit.clamp(1, 200) as i64;
        let mut stmt = conn.prepare(
            "SELECT id, caller, action, target_id, allowed, created_at_ms
             FROM local_api_audit_logs
             ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![capped], |r| {
            Ok(LocalAuditEntry {
                id: r.get(0)?,
                caller: r.get(1)?,
                action: r.get(2)?,
                target_id: r.get(3)?,
                allowed: r.get::<_, i64>(4)? != 0,
                created_at_ms: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    // -------------------- 媒体 LRU 缓存元数据操作 --------------------

    /// 写入或刷新媒体缓存索引，并返回超出 cap_bytes 需淘汰的旧文件列表。
    pub fn record_cache_entry_and_evict(
        &self,
        object_id: &str,
        local_path: &str,
        size_bytes: u64,
        cap_bytes: u64,
    ) -> CoreResult<Vec<String>> {
        let mut conn = self.lock()?;
        let now_ms = Utc::now().timestamp_millis();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO media_cache_entries(object_id, local_path, size_bytes, last_accessed_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(object_id) DO UPDATE SET
                local_path = excluded.local_path,
                size_bytes = excluded.size_bytes,
                last_accessed_ms = excluded.last_accessed_ms",
            params![object_id, local_path, size_bytes as i64, now_ms],
        )?;

        let mut total: u64 = tx.query_row(
            "SELECT COALESCE(SUM(size_bytes), 0) FROM media_cache_entries",
            [],
            |r| Ok(r.get::<_, i64>(0)?.max(0) as u64),
        )?;

        let mut evicted_paths = Vec::new();
        if total > cap_bytes {
            let candidates: Vec<(String, String, u64)> = {
                let mut stmt = tx.prepare(
                    "SELECT object_id, local_path, size_bytes
                     FROM media_cache_entries
                     WHERE object_id <> ?1
                     ORDER BY last_accessed_ms ASC",
                )?;
                let rows = stmt.query_map(params![object_id], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?.max(0) as u64,
                    ))
                })?;
                let mut items = Vec::new();
                for row in rows {
                    items.push(row?);
                }
                items
            };

            for (oid, path, sz) in candidates {
                if total <= cap_bytes {
                    break;
                }
                tx.execute(
                    "DELETE FROM media_cache_entries WHERE object_id = ?1",
                    params![oid],
                )?;
                evicted_paths.push(path);
                total = total.saturating_sub(sz);
            }
        }
        tx.commit()?;
        Ok(evicted_paths)
    }

    /// 刷新某媒体对象的最近访问时间并返回本地路径。
    pub fn touch_cache_entry(&self, object_id: &str) -> CoreResult<Option<String>> {
        let conn = self.lock()?;
        let path = conn
            .query_row(
                "SELECT local_path FROM media_cache_entries WHERE object_id = ?1",
                params![object_id],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        if path.is_some() {
            let now_ms = Utc::now().timestamp_millis();
            conn.execute(
                "UPDATE media_cache_entries SET last_accessed_ms = ?1 WHERE object_id = ?2",
                params![now_ms, object_id],
            )?;
        }
        Ok(path)
    }

    /// 统计当前本地媒体缓存占用字节数与条目数。
    pub fn media_cache_usage(&self) -> CoreResult<(u64, usize)> {
        let conn = self.lock()?;
        let (used, count) = conn.query_row(
            "SELECT COALESCE(SUM(size_bytes), 0), COUNT(1) FROM media_cache_entries",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?.max(0) as u64,
                    r.get::<_, i64>(1)?.max(0) as usize,
                ))
            },
        )?;
        Ok((used, count))
    }

    /// 清空全部媒体缓存索引并返回需删除的物理路径列表。
    pub fn clear_media_cache_entries(&self) -> CoreResult<Vec<String>> {
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let paths: Vec<String> = {
            let mut stmt = tx.prepare("SELECT local_path FROM media_cache_entries")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut items = Vec::new();
            for row in rows {
                items.push(row?);
            }
            items
        };
        tx.execute("DELETE FROM media_cache_entries", [])?;
        tx.commit()?;
        Ok(paths)
    }

    // -------------------- 本地表情包（图片 / GIF 字节独立于媒体 LRU 缓存） --------------------

    const STICKER_COLUMNS: &'static str =
        "id, file_name, mime_type, size_bytes, sha256, created_at_ms, last_used_at_ms";

    /// 列出当前表情包面板中的表情（最近使用的排在前面）。
    pub fn list_stickers(&self) -> CoreResult<Vec<LocalSticker>> {
        let conn = self.lock()?;
        let sql = format!(
            "SELECT {} FROM local_stickers WHERE in_pack = 1
             ORDER BY COALESCE(last_used_at_ms, 0) DESC, created_at_ms DESC, id DESC",
            Self::STICKER_COLUMNS
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], map_sticker_row)?;
        let mut stickers = Vec::new();
        for row in rows {
            stickers.push(row?);
        }
        Ok(stickers)
    }

    /// 获取一个仍在表情包面板中的表情（发送表情包消息时使用）。
    pub fn get_active_sticker(&self, sticker_id: &str) -> CoreResult<Option<LocalSticker>> {
        let conn = self.lock()?;
        let sql = format!(
            "SELECT {} FROM local_stickers WHERE id = ?1 AND in_pack = 1",
            Self::STICKER_COLUMNS
        );
        let sticker = conn
            .query_row(&sql, params![sticker_id], map_sticker_row)
            .optional()?;
        Ok(sticker)
    }

    /// 按内容 SHA-256 查找表情包（包括已从面板移除但历史消息仍引用的记录）。
    pub fn find_sticker_by_sha(&self, sha256: &str) -> CoreResult<Option<LocalSticker>> {
        let conn = self.lock()?;
        let sql = format!(
            "SELECT {} FROM local_stickers WHERE sha256 = ?1",
            Self::STICKER_COLUMNS
        );
        let sticker = conn
            .query_row(&sql, params![sha256], map_sticker_row)
            .optional()?;
        Ok(sticker)
    }

    /// 新保存一个表情包（字节写入 SQLite BLOB，不依赖媒体 LRU 的自动淘汰）。
    pub fn insert_sticker(&self, sticker: &LocalSticker, data: &[u8]) -> CoreResult<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO local_stickers (
                id, file_name, mime_type, size_bytes, sha256, data, in_pack, created_at_ms, last_used_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8)",
            params![
                sticker.id,
                sticker.file_name,
                sticker.mime_type,
                sticker.size_bytes,
                sticker.sha256,
                data,
                sticker.created_at_ms,
                sticker.last_used_at_ms,
            ],
        )?;
        Ok(())
    }

    /// 将已有表情包重新放回面板（再次添加相同图片时复用原 ID，保持历史消息可显示）。
    pub fn set_sticker_in_pack(&self, sticker_id: &str, in_pack: bool) -> CoreResult<bool> {
        let conn = self.lock()?;
        let affected = conn.execute(
            "UPDATE local_stickers SET in_pack = ?1 WHERE id = ?2",
            params![if in_pack { 1_i64 } else { 0_i64 }, sticker_id],
        )?;
        Ok(affected > 0)
    }

    /// 读取表情包图片 / GIF 原始字节（包括已从面板移除、但历史消息仍需要的表情）。
    pub fn read_sticker_bytes(&self, sticker_id: &str) -> CoreResult<Option<Vec<u8>>> {
        let conn = self.lock()?;
        let data = conn
            .query_row(
                "SELECT data FROM local_stickers WHERE id = ?1",
                params![sticker_id],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        Ok(data)
    }

    /// 刷新表情包最近使用时间，用于面板内“最近使用优先”排序。
    pub fn touch_sticker_last_used(&self, sticker_id: &str, used_at_ms: i64) -> CoreResult<bool> {
        let conn = self.lock()?;
        let affected = conn.execute(
            "UPDATE local_stickers SET last_used_at_ms = ?1 WHERE id = ?2 AND in_pack = 1",
            params![used_at_ms, sticker_id],
        )?;
        Ok(affected > 0)
    }

    // -------------------- 消息多选管理：收藏快照、合并转发与单方批量删除 --------------------

    const FAVORITE_COLUMNS: &'static str = "id, source_conversation_id, source_message_id, source_sender_name, source_created_at_ms, msg_type, content_snapshot, attachment_json, created_at_ms";

    /// 为一条未撤回的本地消息建立独立收藏快照；同一原消息重复收藏时幂等返回已有记录。
    ///
    /// Args:
    /// - `message_id`: 原消息 ID。
    /// - `favorite_id`: 新收藏记录 ID（UUIDv7，仅在首次收藏时使用）。
    /// - `created_at_ms`: 收藏时间（UTC 毫秒）。
    ///
    /// Returns:
    /// 新建或已存在的收藏快照。
    ///
    /// Errors:
    /// 原消息不存在返回 `NOT_FOUND`；已撤回消息返回 `VALIDATION_ERROR`。
    pub fn add_favorite(
        &self,
        message_id: &str,
        favorite_id: &str,
        created_at_ms: i64,
    ) -> CoreResult<LocalFavorite> {
        let conn = self.lock()?;
        let existing_sql = format!(
            "SELECT {} FROM local_favorites WHERE source_message_id = ?1",
            Self::FAVORITE_COLUMNS
        );
        let existing = conn
            .query_row(&existing_sql, params![message_id], map_favorite_row)
            .optional()?;
        if let Some(favorite) = existing {
            return Ok(favorite);
        }
        let message = conn
            .query_row(
                "SELECT id, conversation_id, seq, client_msg_id, sender_id, sender_name,
                        msg_type, delivery_origin, hlc_ts, local_status, content_plain,
                        mentions_json, reactions_json, recalled_at_ms, created_at_ms, attachment_json,
                        reply_to_msg_id
                 FROM local_messages WHERE id = ?1",
                params![message_id],
                Self::map_message_row,
            )
            .optional()?
            .ok_or_else(|| CoreError::NotFound("消息不存在或已被删除".to_string()))?;
        if message.recalled_at_ms.is_some() {
            return Err(CoreError::Validation("已撤回的消息不能收藏".to_string()));
        }
        let favorite = LocalFavorite {
            id: favorite_id.to_string(),
            source_conversation_id: message.conversation_id,
            source_message_id: message.id,
            source_sender_name: message.sender_name,
            source_created_at_ms: message.created_at_ms,
            msg_type: message.msg_type,
            content_snapshot: message.content_plain,
            attachment_json: message.attachment_json,
            created_at_ms,
        };
        conn.execute(
            "INSERT INTO local_favorites (
                id, source_conversation_id, source_message_id, source_sender_name,
                source_created_at_ms, msg_type, content_snapshot, attachment_json, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                favorite.id,
                favorite.source_conversation_id,
                favorite.source_message_id,
                favorite.source_sender_name,
                favorite.source_created_at_ms,
                favorite.msg_type,
                favorite.content_snapshot,
                favorite.attachment_json,
                favorite.created_at_ms,
            ],
        )?;
        Ok(favorite)
    }

    /// 按收藏时间倒序列出本地收藏快照。
    pub fn list_favorites(&self, limit: usize) -> CoreResult<Vec<LocalFavorite>> {
        let conn = self.lock()?;
        let capped = limit.clamp(1, 500) as i64;
        let sql = format!(
            "SELECT {} FROM local_favorites ORDER BY created_at_ms DESC, id DESC LIMIT ?1",
            Self::FAVORITE_COLUMNS
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![capped], map_favorite_row)?;
        let mut favorites = Vec::new();
        for row in rows {
            favorites.push(row?);
        }
        Ok(favorites)
    }

    /// 删除一条收藏记录；返回是否确实删除了记录。
    pub fn remove_favorite(&self, favorite_id: &str) -> CoreResult<bool> {
        let conn = self.lock()?;
        let affected = conn.execute(
            "DELETE FROM local_favorites WHERE id = ?1",
            params![favorite_id],
        )?;
        Ok(affected > 0)
    }

    /// 单方批量删除指定会话中的若干消息（仅影响本机，FTS5 索引由 DELETE 触发器同步抹除）。
    ///
    /// 删除后会重算会话的最新消息摘要与时间；会话本身、草稿与收藏快照保持不变。
    /// `last_seq` 保持单调不回退，避免重同步时复用序号。
    pub fn delete_messages_for_me(
        &self,
        conversation_id: &str,
        message_ids: &[String],
    ) -> CoreResult<usize> {
        if message_ids.is_empty() {
            return Err(CoreError::Validation("请选择要删除的消息".to_string()));
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let exists: i64 = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM local_conversations WHERE id = ?1)",
            params![conversation_id],
            |row| row.get(0),
        )?;
        if exists == 0 {
            return Err(CoreError::NotFound("会话不存在或已被删除".to_string()));
        }
        let mut deleted = 0usize;
        {
            let mut stmt =
                tx.prepare("DELETE FROM local_messages WHERE conversation_id = ?1 AND id = ?2")?;
            for message_id in message_ids {
                deleted += stmt.execute(params![conversation_id, message_id])?;
            }
        }
        if deleted > 0 {
            let latest = tx
                .query_row(
                    "SELECT id, conversation_id, seq, client_msg_id, sender_id, sender_name,
                            msg_type, delivery_origin, hlc_ts, local_status, content_plain,
                            mentions_json, reactions_json, recalled_at_ms, created_at_ms,
                            attachment_json, reply_to_msg_id
                     FROM local_messages
                     WHERE conversation_id = ?1
                     ORDER BY COALESCE(seq, 9223372036854775807) DESC, created_at_ms DESC
                     LIMIT 1",
                    params![conversation_id],
                    Self::map_message_row,
                )
                .optional()?;
            match latest {
                Some(message) => {
                    tx.execute(
                        "UPDATE local_conversations
                         SET last_message_preview = ?1, last_message_at_ms = ?2
                         WHERE id = ?3",
                        params![
                            message_preview_text(&message),
                            message.created_at_ms,
                            conversation_id
                        ],
                    )?;
                }
                None => {
                    tx.execute(
                        "UPDATE local_conversations
                         SET last_message_preview = NULL,
                             last_message_at_ms = NULL,
                             unread_count = 0,
                             has_mention = 0,
                             marked_unread = 0
                         WHERE id = ?1",
                        params![conversation_id],
                    )?;
                }
            }
        }
        tx.commit()?;
        Ok(deleted)
    }

    // -------------------- 用户层 Peer 公钥缓存 (peer_cache) --------------------

    /// 按 `(peer_user_id, peer_device_id)` 读取并完整校验一条对端公钥缓存记录。
    ///
    /// 两个标识必须是已规范化的小写 UUID（`vault_trust` 的公开接口会先规范化）。
    /// 读取时重新验签 `signed_bundle_json` 并核对全部索引列/公钥 BLOB；行不存在返回 `Ok(None)`，
    /// 行损坏或被篡改返回 `CoreError::Validation`（失败关闭）。
    pub fn get_peer_key(
        &self,
        peer_user_id: &str,
        peer_device_id: &str,
    ) -> CoreResult<Option<PeerVaultKeyRecord>> {
        let conn = self.lock()?;
        load_peer_key_from(&conn, peer_user_id, peer_device_id)
    }

    /// 列出全部 `peer_cache` 记录（含已吊销），按 `(peer_user_id, peer_device_id)` 升序。
    pub fn list_peer_keys(&self) -> CoreResult<Vec<PeerVaultKeyRecord>> {
        let conn = self.lock()?;
        let sql = format!(
            "SELECT {} FROM peer_cache ORDER BY peer_user_id ASC, peer_device_id ASC",
            PEER_KEY_COLUMNS
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], map_raw_peer_key_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(decode_peer_key_row(row?)?);
        }
        Ok(out)
    }

    /// 列出指定用户（规范化小写 UUID）的全部 `peer_cache` 记录（含已吊销与未物理验证）。
    ///
    /// 排序：未吊销优先 → 物理已验证优先 → 签名包 `issued_at_ms` 降序 →
    /// `trust_refreshed_at` 降序 → `peer_device_id` 升序（完全确定）。
    pub fn list_peer_keys_for_user(
        &self,
        peer_user_id: &str,
    ) -> CoreResult<Vec<PeerVaultKeyRecord>> {
        let conn = self.lock()?;
        let sql = format!(
            "SELECT {} FROM peer_cache WHERE peer_user_id = ?1
             ORDER BY revoked ASC, physically_verified DESC, bundle_issued_at_ms DESC,
                      trust_refreshed_at DESC, peer_device_id ASC",
            PEER_KEY_COLUMNS
        );
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params![peer_user_id], map_raw_peer_key_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(decode_peer_key_row(row?)?);
        }
        Ok(out)
    }

    /// 整行写入（UPSERT）一条已验签的 `peer_cache` 记录，并记录 `updated_at_ms = now_ms`。
    ///
    /// 写入前重新验签并要求记录字段与签名包一致；原始公钥 BLOB 只从已认证签名包解码。
    /// `endorsement_sig` 不在记录模型内：插入时为 NULL，更新既有行时保持原值。
    /// 记录不合法或签名包未通过验签时返回 `CoreError::Validation` 且不写库。
    pub fn upsert_peer_key(&self, record: &PeerVaultKeyRecord, now_ms: i64) -> CoreResult<()> {
        if now_ms <= 0 {
            return Err(CoreError::Validation(
                "peer_cache 写入时间 now_ms 必须为正整数毫秒时间戳".to_string(),
            ));
        }
        let conn = self.lock()?;
        write_peer_key(&conn, record, now_ms)
    }

    /// 在单一 SQLite 事务与连接锁内，对指定 `(peer_user_id, peer_device_id)` 行执行原子的
    /// “读取并校验 → 调用方决策 → 整行写入 / 不写入”。
    ///
    /// `decide` 收到当前已存在且已通过完整验签的记录（不存在为 `None`），返回
    /// `(需要写入的完整记录或 None, 调用方结果)`。返回 `Err` 时事务回滚、不产生任何修改；
    /// 写入的记录会再次经过 `write_peer_key` 的验签与字段一致性校验，并以 `now_ms` 更新
    /// `updated_at_ms`。本方法供 `vault_trust` 的缓存刷新/标记/吊销流程串行化读改写使用。
    pub fn transact_peer_key<F, T>(
        &self,
        peer_user_id: &str,
        peer_device_id: &str,
        now_ms: i64,
        decide: F,
    ) -> CoreResult<T>
    where
        F: FnOnce(Option<PeerVaultKeyRecord>) -> CoreResult<(Option<PeerVaultKeyRecord>, T)>,
    {
        if now_ms <= 0 {
            return Err(CoreError::Validation(
                "peer_cache 写入时间 now_ms 必须为正整数毫秒时间戳".to_string(),
            ));
        }
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let existing = load_peer_key_from(&tx, peer_user_id, peer_device_id)?;
        let (write, outcome) = decide(existing)?;
        if let Some(record) = write {
            write_peer_key(&tx, &record, now_ms)?;
        }
        tx.commit()?;
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_conversation() -> LocalConversation {
        LocalConversation {
            id: "conv-manage-test".to_string(),
            conv_type: "group".to_string(),
            title: "管理测试群".to_string(),
            is_pinned: false,
            muted_until_ms: None,
            marked_unread: true,
            unread_count: 2,
            has_mention: true,
            last_seq: 2,
            last_read_seq: 0,
            last_message_preview: Some("待清空的消息".to_string()),
            last_message_at_ms: Some(2),
            e2ee_enabled: false,
        }
    }

    fn sample_message(id: &str, seq: i64, content: &str) -> LocalMessage {
        LocalMessage {
            id: id.to_string(),
            conversation_id: "conv-manage-test".to_string(),
            seq: Some(seq),
            client_msg_id: format!("client-{id}"),
            sender_id: "self".to_string(),
            sender_name: "我".to_string(),
            msg_type: "text".to_string(),
            delivery_origin: "server".to_string(),
            hlc_ts: format!("{seq}:0"),
            local_status: "sent".to_string(),
            content_plain: Some(content.to_string()),
            mentions_json: None,
            reactions_json: None,
            recalled_at_ms: None,
            created_at_ms: seq,
            attachment_json: None,
            reply_to_msg_id: None,
        }
    }

    #[test]
    fn profile_preferences_roundtrip_and_validation() -> Result<(), Box<dyn std::error::Error>> {
        let store = LocalStore::open_in_memory()?;
        assert_eq!(store.get_user_profile()?, UserProfile::default());
        assert_eq!(
            store.get_client_preferences()?,
            ClientPreferences::default()
        );

        let saved = store.save_user_profile(&UserProfile {
            display_name: "  小语  ".to_string(),
            signature: "  保持好奇  ".to_string(),
            region: "  深圳  ".to_string(),
            avatar_data_url: Some("data:image/png;base64,AAAA".to_string()),
        })?;
        assert_eq!(saved.display_name, "小语");
        assert_eq!(saved.signature, "保持好奇");
        assert_eq!(saved.region, "深圳");
        assert_eq!(store.get_user_profile()?, saved);
        assert!(store
            .save_user_profile(&UserProfile {
                display_name: "   ".to_string(),
                ..UserProfile::default()
            })
            .is_err());
        assert!(store
            .save_user_profile(&UserProfile {
                avatar_data_url: Some("https://example.com/avatar.png".to_string()),
                ..UserProfile::default()
            })
            .is_err());

        let changed = ClientPreferences {
            enter_to_send: false,
            show_message_preview: false,
            auto_mark_read_on_open: false,
            show_unread_badge: false,
        };
        store.save_client_preferences(&changed)?;
        assert_eq!(store.get_client_preferences()?, changed);
        Ok(())
    }

    #[test]
    fn clear_and_delete_conversation_remove_messages_drafts_and_fts(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let store = LocalStore::open_in_memory()?;
        store.upsert_conversation(&sample_conversation())?;
        store.update_conversation_prefs("conv-manage-test", None, Some(Some(123_456)), None)?;
        let muted = store
            .list_conversations()?
            .into_iter()
            .next()
            .ok_or_else(|| std::io::Error::other("muted conversation disappeared"))?;
        assert_eq!(muted.muted_until_ms, Some(123_456));
        store.update_conversation_prefs("conv-manage-test", None, Some(None), None)?;
        let unmuted = store
            .list_conversations()?
            .into_iter()
            .next()
            .ok_or_else(|| std::io::Error::other("unmuted conversation disappeared"))?;
        assert_eq!(unmuted.muted_until_ms, None);
        store.upsert_messages_batch(&[
            sample_message("msg-1", 1, "部署脚本检索测试"),
            sample_message("msg-2", 2, "另一条消息"),
        ])?;
        store.set_draft("conv-manage-test", "尚未发送的草稿")?;
        assert_eq!(
            store
                .search_messages(&SearchQuery {
                    q: "部署脚本".to_string(),
                    ..SearchQuery::default()
                })?
                .len(),
            1
        );

        assert_eq!(store.clear_conversation_messages("conv-manage-test")?, 2);
        assert!(store.list_messages("conv-manage-test", 100)?.is_empty());
        assert!(store.get_draft("conv-manage-test")?.is_none());
        assert!(store
            .search_messages(&SearchQuery {
                q: "部署脚本".to_string(),
                ..SearchQuery::default()
            })?
            .is_empty());
        let cleared = store
            .list_conversations()?
            .into_iter()
            .next()
            .ok_or_else(|| std::io::Error::other("cleared conversation disappeared"))?;
        assert_eq!(cleared.last_seq, 0);
        assert_eq!(cleared.unread_count, 0);
        assert!(!cleared.has_mention);
        assert!(cleared.last_message_preview.is_none());
        assert!(store.clear_conversation_messages("missing").is_err());

        store.upsert_conversation(&sample_conversation())?;
        store.upsert_messages_batch(&[sample_message("msg-3", 1, "将随会话一起删除")])?;
        store.set_draft("conv-manage-test", "草稿也要删除")?;
        assert!(store.delete_conversation("conv-manage-test")?);
        assert!(store.list_conversations()?.is_empty());
        assert!(store.list_messages("conv-manage-test", 100)?.is_empty());
        assert!(store.get_draft("conv-manage-test")?.is_none());
        assert!(store
            .search_messages(&SearchQuery {
                q: "一起删除".to_string(),
                ..SearchQuery::default()
            })?
            .is_empty());
        assert!(!store.delete_conversation("conv-manage-test")?);
        Ok(())
    }
}
