//! 模块职责: 提供跨桌面与移动端 100% 共享的核心业务门面 YusuoCore。
//! 关键依赖: LocalStore, MediaLruCache, CloudApiClient, tokio::sync::broadcast。
//! 安全不变量:
//!   1. 切换抗量子 TLS 传输栈时立即清除活动会话令牌强制退回登录页重登，但 100% 保留本地 SQLite 数据。
//!   2. 移动端实例化时绝不启动任何本地监听端口，且默认强制 1 GiB 媒体 LRU 上限。
//!
//! 运维关联: Tauri 桌面/移动 Commands、桌面本地 HTTP/MCP API 与 CLI 全部通过本门面访问核心能力。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use chrono::Utc;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::crypto::{HybridSigningKey, HYBRID_SIGNING_SEED_BYTES};
use crate::error::{CoreError, CoreResult};
use crate::models::{
    ClientPreferences, ConversationDraft, CoreEvent, ForwardBundle, ForwardRecord, LocalAuditEntry,
    LocalConversation, LocalFavorite, LocalMessage, LocalReaction, LocalSendStatus, LocalSticker,
    PlatformKind, QuantumFingerprintView, SearchHit, SearchQuery, SecurityPanelStatus,
    SystemStatus, TlsBenchmarkChannelResult, TlsHandshakeBenchmarkResult, TlsProbeResult,
    TlsProfile, TlsSwitchResult, UserProfile, DESKTOP_LRU_CAP_BYTES, MAX_CHAT_ATTACHMENT_BYTES,
    MAX_STICKER_BYTES, MOBILE_LRU_CAP_BYTES,
};
use crate::secure_store::SecureSecretStore;
use crate::storage::lru_cache::MediaLruCache;
use crate::storage::sqlite::LocalStore;
use crate::sync::client::{tls_group_matches_profile, CloudApiClient};

/// Core 初始化配置。
#[derive(Debug, Clone)]
pub struct CoreConfig {
    /// 数据根目录（存放 SQLite 数据库与媒体 LRU 缓存）。
    pub data_dir: PathBuf,
    /// 云端 API 基础地址（默认 `https://yusuo.online` 或自定义测试地址）。
    pub server_url: String,
    /// 当前运行形态（桌面端或移动端）。
    pub platform: PlatformKind,
    /// 可选覆盖本地媒体 LRU 缓存上限（默认桌面 5 GiB / 移动 1 GiB）。
    pub lru_cap_bytes: Option<u64>,
}

impl CoreConfig {
    /// 构建带平台默认 LRU 上限的标准配置。
    pub fn new(data_dir: PathBuf, server_url: impl Into<String>, platform: PlatformKind) -> Self {
        Self {
            data_dir,
            server_url: server_url.into(),
            platform,
            lru_cap_bytes: None,
        }
    }

    /// 计算最终生效的媒体 LRU 上限字节数。
    pub fn effective_lru_cap_bytes(&self) -> u64 {
        self.lru_cap_bytes.unwrap_or(match self.platform {
            PlatformKind::Desktop => DESKTOP_LRU_CAP_BYTES,
            PlatformKind::Mobile => MOBILE_LRU_CAP_BYTES,
        })
    }
}

fn validate_sandbox_group_id(group_id: &str) -> CoreResult<()> {
    let cleaned = group_id.trim();
    if cleaned.is_empty()
        || cleaned.len() > 64
        || !cleaned
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err(CoreError::Validation("群组 ID 格式不合法".to_string()));
    }
    Ok(())
}

/// 按文件头魔数识别可作为表情包的图片类型，避免仅信任调用方传入的 MIME。
fn sniff_sticker_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(b"BM") {
        Some("image/bmp")
    } else {
        None
    }
}

/// 部分系统文件选择器不填 MIME；按扩展名回退识别常见图片 / 视频，确保 GIF 能以动图渲染。
fn infer_attachment_mime(file_name: &str, declared_mime: &str) -> String {
    let declared = declared_mime.trim().to_ascii_lowercase();
    if !declared.is_empty() && declared != "application/octet-stream" {
        return declared;
    }
    let lower_name = file_name.to_ascii_lowercase();
    let inferred = if lower_name.ends_with(".gif") {
        "image/gif"
    } else if lower_name.ends_with(".png") {
        "image/png"
    } else if lower_name.ends_with(".jpg") || lower_name.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower_name.ends_with(".webp") {
        "image/webp"
    } else if lower_name.ends_with(".bmp") {
        "image/bmp"
    } else if lower_name.ends_with(".mp4") {
        "video/mp4"
    } else if lower_name.ends_with(".webm") {
        "video/webm"
    } else if lower_name.ends_with(".mov") {
        "video/quicktime"
    } else {
        "application/octet-stream"
    };
    inferred.to_string()
}

#[derive(Debug, Clone, Default)]
struct SessionMemoryState {
    access_token: Option<String>,
    user_id: Option<String>,
    username: Option<String>,
    role: Option<String>,
    display_name: Option<String>,
    must_change_password: bool,
    token_expires_at_ms: Option<i64>,
    local_api_address: Option<String>,
}

/// 标准 Base64（带 `=` 填充）编码，用于构造设备公钥注册载荷。
fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((triple >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((triple >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(triple & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

const DEVICE_IDENTITY_CONFIG_KEY: &str = "device.identity";
const DEVICE_IDENTITY_SECRET_NAME: &str = "device_identity_v1";
const DEVICE_IDENTITY_VERSION: u64 = 2;

fn current_device_platform_label(platform: PlatformKind) -> &'static str {
    match platform {
        PlatformKind::Mobile => {
            if cfg!(target_os = "ios") {
                "ios"
            } else {
                "android"
            }
        }
        PlatformKind::Desktop => {
            if cfg!(target_os = "macos") {
                "macos"
            } else {
                "windows"
            }
        }
    }
}

/// 从混合设备公钥指纹确定性派生 UUIDv7 形状的设备标识。
///
/// WHY: 设备种子已由安全区持久化；确定性 ID 让并发的首次创建得到同一 device_id，
/// 避免两个进程各自写入不同设备标识。版本/变体位按 RFC 9562 设置，值本身由 SHA-256 派生。
fn derive_device_id_from_fingerprint(fingerprint_sha256_hex: &str) -> String {
    let digest = Sha256::digest(format!("YUSUO-DEVICE-ID-V1|{fingerprint_sha256_hex}").as_bytes());
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes).to_string()
}

fn validate_device_identity_value(value: &Value, key: &HybridSigningKey) -> CoreResult<()> {
    if value.get("identity_version").and_then(Value::as_u64) != Some(DEVICE_IDENTITY_VERSION) {
        return Err(CoreError::Validation(
            "设备身份配置版本不受支持，拒绝使用".to_string(),
        ));
    }
    let public = key.public_key();
    let expected_device_id = derive_device_id_from_fingerprint(&public.fingerprint_sha256_hex());
    if value.get("device_id").and_then(Value::as_str) != Some(expected_device_id.as_str()) {
        return Err(CoreError::Validation(
            "设备身份配置中的 device_id 与安全区私钥不匹配，拒绝使用".to_string(),
        ));
    }
    if value.get("ed25519_pub").and_then(Value::as_str)
        != Some(base64_encode(public.ed25519_bytes()).as_str())
        || value.get("mldsa65_pub").and_then(Value::as_str)
            != Some(base64_encode(public.mldsa65_bytes()).as_str())
    {
        return Err(CoreError::Validation(
            "设备身份配置中的公钥与安全区私钥不匹配，拒绝使用".to_string(),
        ));
    }
    Ok(())
}

/// 语梭跨端共享本地核心实例。
pub struct YusuoCore {
    platform: PlatformKind,
    data_dir: PathBuf,
    store: LocalStore,
    media_cache: MediaLruCache,
    cloud: CloudApiClient,
    session: RwLock<SessionMemoryState>,
    secure_secrets: SecureSecretStore,
    identity_key: RwLock<Option<Arc<HybridSigningKey>>>,
    events_tx: broadcast::Sender<CoreEvent>,
    event_seq: AtomicU64,
}

impl YusuoCore {
    /// 初始化共享 Rust Core（自动建库、初始化 FTS5 与媒体 LRU 缓存目录）。
    pub fn init(config: CoreConfig) -> CoreResult<Self> {
        std::fs::create_dir_all(&config.data_dir)?;
        let db_path = config.data_dir.join("yusuo_local.db");
        let cache_dir = config.data_dir.join("media_cache");
        let secure_secrets = SecureSecretStore::for_data_dir(&config.data_dir);
        let store = LocalStore::open(&db_path)?;
        let media_cache =
            MediaLruCache::new(cache_dir, config.effective_lru_cap_bytes(), store.clone())?;
        let resolved_server_url = if std::env::var("YUSUO_SERVER_URL")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .is_some()
        {
            config.server_url
        } else {
            store
                .get_config("server_url")?
                .filter(|saved| !saved.trim().is_empty())
                .unwrap_or(config.server_url)
        };
        let cloud = CloudApiClient::new(resolved_server_url)?;
        let (events_tx, _) = broadcast::channel(256);

        Ok(Self {
            platform: config.platform,
            data_dir: config.data_dir.clone(),
            store,
            media_cache,
            cloud,
            session: RwLock::new(SessionMemoryState::default()),
            secure_secrets,
            identity_key: RwLock::new(None),
            events_tx,
            event_seq: AtomicU64::new(1),
        })
    }

    /// 返回当前平台类型。
    pub fn platform(&self) -> PlatformKind {
        self.platform
    }

    /// 返回本机数据目录（SQLite、Vault 密钥库与安全存储的共同根）。
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// 返回本机安全存储句柄（供桌面本地 API 的能力签发权威复用）。
    #[cfg(feature = "desktop-api")]
    pub(crate) fn secure_secret_store(&self) -> &SecureSecretStore {
        &self.secure_secrets
    }

    /// 返回底层本地 SQLite 存储句柄（供高级测试与迁移使用）。
    pub fn store(&self) -> &LocalStore {
        &self.store
    }

    /// 返回本地磁盘媒体 LRU 缓存管理器。
    pub fn media_cache(&self) -> &MediaLruCache {
        &self.media_cache
    }

    /// 返回云端 HTTP 客户端句柄。
    pub fn cloud(&self) -> &CloudApiClient {
        &self.cloud
    }

    /// 订阅本地实时事件流（供桌面 SSE `/v1/events` 与 Tauri 前端监听）。
    pub fn subscribe_events(&self) -> broadcast::Receiver<CoreEvent> {
        self.events_tx.subscribe()
    }

    /// 向所有订阅方广播进程内实时事件。
    pub fn emit_local_event(&self, event: &str, data: Value) {
        let seq = self.event_seq.fetch_add(1, Ordering::Relaxed);
        let _ = self.events_tx.send(CoreEvent {
            seq,
            event: event.to_string(),
            data,
        });
    }

    /// 记录桌面本地 API 实际监听地址（仅桌面端调用；移动端严禁设置）。
    pub fn set_local_api_address(&self, addr: Option<String>) {
        if self.platform == PlatformKind::Mobile {
            return;
        }
        if let Ok(mut guard) = self.session.write() {
            guard.local_api_address = addr;
        }
    }

    /// 写入内存会话态（登录成功后调用；进程退出自动消失，不落明文数据库）。
    pub fn set_active_session(
        &self,
        access_token: String,
        user_id: String,
        username: String,
        role: String,
    ) {
        if let Ok(mut guard) = self.session.write() {
            guard.access_token = Some(access_token);
            guard.user_id = Some(user_id);
            guard.username = Some(username);
            guard.role = Some(role);
        }
    }

    /// 清除内存会话态（退出登录或切换 TLS 配置档时调用，绝不删除本地 SQLite 数据）。
    pub fn clear_active_session(&self) {
        if let Ok(mut guard) = self.session.write() {
            guard.access_token = None;
            guard.user_id = None;
            guard.username = None;
            guard.role = None;
            guard.display_name = None;
            guard.must_change_password = false;
            guard.token_expires_at_ms = None;
        }
    }

    /// 读取当前活动会话的云端令牌；未登录或已过期时返回 `401 UNAUTHORIZED`。
    pub(crate) fn require_active_token(&self) -> CoreResult<String> {
        let guard = self
            .session
            .read()
            .map_err(|_| CoreError::Validation("会话状态锁异常".to_string()))?;
        let token = guard.access_token.clone().ok_or_else(|| {
            CoreError::Unauthorized("尚未登录云端账号，请先登录后再试。".to_string())
        })?;
        if let Some(expires_at) = guard.token_expires_at_ms {
            if Utc::now().timestamp_millis() >= expires_at {
                return Err(CoreError::Unauthorized(
                    "登录会话已过期，请重新登录。".to_string(),
                ));
            }
        }
        Ok(token)
    }

    /// 返回当前已登录用户 ID；无活动会话或令牌过期时返回 401。
    pub(crate) fn active_user_id(&self) -> CoreResult<String> {
        let _ = self.require_active_token()?;
        let guard = self
            .session
            .read()
            .map_err(|_| CoreError::Validation("会话状态锁异常".to_string()))?;
        guard.user_id.clone().ok_or_else(|| {
            CoreError::Unauthorized("尚未登录云端账号，请先登录后再试。".to_string())
        })
    }

    /// 返回本机设备签名密钥句柄（供 Vault 公钥包等域分离签名使用）。
    pub(crate) fn device_signing_key(&self) -> CoreResult<Arc<HybridSigningKey>> {
        self.ensure_device_signing_key()
    }

    /// 要求当前会话具备超级管理员角色（服务端仍会再次强制鉴权）。
    fn require_super_admin(&self) -> CoreResult<()> {
        let guard = self
            .session
            .read()
            .map_err(|_| CoreError::Validation("会话状态锁异常".to_string()))?;
        match guard.role.as_deref() {
            Some("super_admin") => Ok(()),
            _ => Err(CoreError::Forbidden(
                "仅超级管理员可访问该管理接口。".to_string(),
            )),
        }
    }

    /// 加载或首次生成真实本机设备身份（Ed25519 + ML-DSA-65 公钥 + 设备 ID）。
    ///
    /// 私钥种子只保存在 `SecureSecretStore`（Windows 当前用户 DPAPI；非 Windows 经权限校验的 0600）。
    /// 旧版结构占位身份（无 `identity_version=2`）会被真实密钥身份替换；若 v2 私钥或公钥映射损坏则失败关闭，
    /// 绝不静默轮换设备身份。
    pub fn ensure_device_identity(&self) -> CoreResult<Value> {
        let key = self.ensure_device_signing_key()?;
        let raw = self
            .store
            .get_config(DEVICE_IDENTITY_CONFIG_KEY)?
            .ok_or_else(|| CoreError::Validation("设备身份配置缺失".to_string()))?;
        let value: Value = serde_json::from_str(&raw)
            .map_err(|_| CoreError::Validation("设备身份配置损坏".to_string()))?;
        validate_device_identity_value(&value, &key)?;
        Ok(value)
    }

    /// 加载或创建设备签名密钥（内存缓存仅保存公钥可导出的真实混合私钥对象；不落明文磁盘）。
    fn ensure_device_signing_key(&self) -> CoreResult<Arc<HybridSigningKey>> {
        if let Some(cached) = self
            .identity_key
            .read()
            .map_err(|_| CoreError::Validation("设备身份缓存锁异常".to_string()))?
            .clone()
        {
            return Ok(cached);
        }
        let existing_raw = self.store.get_config(DEVICE_IDENTITY_CONFIG_KEY)?;
        let existing_value = existing_raw
            .as_deref()
            .and_then(|raw| serde_json::from_str::<Value>(raw).ok());
        let has_v2_identity = existing_value
            .as_ref()
            .and_then(|value| value.get("identity_version").and_then(Value::as_u64))
            == Some(DEVICE_IDENTITY_VERSION);
        let seed = if has_v2_identity {
            // SECURITY: 已是 v2 身份时，安全区种子缺失/损坏必须失败关闭，不能换新密钥并冒用旧设备身份。
            self.secure_secrets
                .load(DEVICE_IDENTITY_SECRET_NAME, HYBRID_SIGNING_SEED_BYTES)?
                .ok_or_else(|| {
                    CoreError::Validation(
                        "设备身份私钥在安全存储中缺失，拒绝静默轮换设备身份".to_string(),
                    )
                })?
        } else {
            // 旧占位身份或首次启动：在安全区生成/载入真实种子，随后重建真实公钥身份。
            self.secure_secrets
                .load_or_create(DEVICE_IDENTITY_SECRET_NAME, HYBRID_SIGNING_SEED_BYTES)?
        };
        let key = Arc::new(HybridSigningKey::from_seed_bytes(&seed[..])?);
        let public = key.public_key();
        if has_v2_identity {
            let existing = existing_value
                .as_ref()
                .ok_or_else(|| CoreError::Validation("设备身份配置损坏".to_string()))?;
            validate_device_identity_value(existing, &key)?;
        } else {
            let platform = current_device_platform_label(self.platform);
            let fingerprint = public.fingerprint_sha256_hex();
            let identity = json!({
                "identity_version": DEVICE_IDENTITY_VERSION,
                "device_id": derive_device_id_from_fingerprint(&fingerprint),
                "platform": platform,
                "device_name": format!("语梭 {} 客户端", if platform == "ios" || platform == "android" { "移动端" } else { "桌面端" }),
                "ed25519_pub": base64_encode(public.ed25519_bytes()),
                "mldsa65_pub": base64_encode(public.mldsa65_bytes()),
                "allow_p2p": true,
                "key_protection": self.secure_secrets.protection_mode(),
            });
            validate_device_identity_value(&identity, &key)?;
            self.store
                .set_config(DEVICE_IDENTITY_CONFIG_KEY, &identity.to_string())?;
        }
        let mut guard = self
            .identity_key
            .write()
            .map_err(|_| CoreError::Validation("设备身份缓存锁异常".to_string()))?;
        *guard = Some(key.clone());
        Ok(key)
    }

    /// 注册普通用户账号（成功后由 UI 继续调用 `login_with_password` 完成自动登录）。
    pub async fn register_account(
        &self,
        username: &str,
        password: &str,
        display_name: &str,
        email: Option<&str>,
    ) -> CoreResult<Value> {
        let username = username.trim();
        let display_name = display_name.trim();
        if !(3..=64).contains(&username.len())
            || !username
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-'))
        {
            return Err(CoreError::Validation(
                "用户名需为 3–64 位字母、数字或 _ . -".to_string(),
            ));
        }
        if !(10..=128).contains(&password.len()) {
            return Err(CoreError::Validation("口令长度需为 10–128 位".to_string()));
        }
        if display_name.is_empty() || display_name.chars().count() > 64 {
            return Err(CoreError::Validation(
                "昵称不能为空且不超过 64 个字符".to_string(),
            ));
        }
        let registered = self
            .cloud
            .register_account(username, password, display_name, email)
            .await?;
        self.emit_local_event(
            "auth.registered",
            json!({ "username": username, "user_id": registered.get("id") }),
        );
        Ok(registered)
    }

    /// 使用账号口令登录云端并写入内存会话（15 分钟短效令牌，不落盘明文）。
    pub async fn login_with_password(
        &self,
        username: &str,
        password: &str,
    ) -> CoreResult<SystemStatus> {
        let username = username.trim();
        if username.is_empty() || password.is_empty() {
            return Err(CoreError::Validation("请输入账号与口令".to_string()));
        }
        let mut device = self.ensure_device_identity()?;
        // WHY: 本地身份元数据（identity_version/key_protection）不进入云端设备注册请求体，
        // 只发送服务端 DeviceRegistrationInput 约定的字段，保持严格契约。
        if let Some(object) = device.as_object_mut() {
            object.remove("identity_version");
            object.remove("key_protection");
        }
        let result = self
            .cloud
            .password_login(username, password, device)
            .await?;
        let active_profile = self.store.get_tls_profile()?;
        if !tls_group_matches_profile(active_profile, &result.negotiated_tls_group) {
            return Err(CoreError::CloudApi {
                status: 495,
                code: "TLS_GROUP_MISMATCH".to_string(),
                message: format!(
                    "服务端协商组 ({}) 与当前所选模式 ({}) 不符，已阻断静默降级登录",
                    result.negotiated_tls_group,
                    active_profile.as_str()
                ),
            });
        }
        let user = &result.user;
        let user_id = user
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let resolved_username = user
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or(username)
            .to_string();
        let role = user
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("user")
            .to_string();
        let display_name = user
            .get("display_name")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let must_change_password = user
            .get("must_change_password")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let expires_at_ms =
            Utc::now().timestamp_millis() + result.expires_in_seconds.max(1) * 1_000;
        {
            let mut guard = self
                .session
                .write()
                .map_err(|_| CoreError::Validation("会话状态锁异常".to_string()))?;
            guard.access_token = Some(result.access_token);
            guard.user_id = Some(user_id);
            guard.username = Some(resolved_username.clone());
            guard.role = Some(role.clone());
            guard.display_name = display_name;
            guard.must_change_password = must_change_password;
            guard.token_expires_at_ms = Some(expires_at_ms);
        }
        self.emit_local_event(
            "auth.login",
            json!({
                "username": resolved_username,
                "role": role,
                "must_change_password": must_change_password,
                "expires_at_ms": expires_at_ms,
            }),
        );
        self.system_status()
    }

    /// 登出当前云端会话：通知服务端注销令牌并清除本机内存会话（本地聊天记录保留）。
    pub async fn logout(&self) -> CoreResult<()> {
        let token = self
            .session
            .read()
            .ok()
            .and_then(|guard| guard.access_token.clone());
        if let Some(token) = token {
            // OPS: 网络异常不阻塞本地登出；令牌本身 15 分钟自动过期。
            let _ = self.cloud.logout(&token).await;
        }
        self.clear_active_session();
        self.emit_local_event("auth.logout", json!({}));
        Ok(())
    }

    /// 保存移动端离线推送令牌登记（仅本机持久化；推送载荷永不包含聊天明文）。
    ///
    /// TODO(P2): 服务端 TPNS 推送分发接口将在 Stage 7 服务端推送模块落地后替换为云端登记。
    pub fn save_push_registration(&self, provider: &str, token: &str) -> CoreResult<Value> {
        let provider = provider.trim().to_ascii_lowercase();
        if !matches!(provider.as_str(), "tpns" | "apns" | "fcm") {
            return Err(CoreError::Validation(
                "推送通道仅支持 tpns / apns / fcm".to_string(),
            ));
        }
        let token = token.trim();
        if token.len() < 8
            || token.len() > 4096
            || token
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(CoreError::Validation("推送令牌格式不合法".to_string()));
        }
        let record = json!({
            "provider": provider,
            "token": token,
            "platform": if cfg!(target_os = "ios") { "ios" } else if cfg!(target_os = "android") { "android" } else { "desktop-preview" },
            "registered_at_ms": Utc::now().timestamp_millis(),
        });
        self.store
            .set_config("push.registration", &record.to_string())?;
        Ok(record)
    }

    /// 读取本机已登记的移动端推送令牌信息。
    pub fn get_push_registration(&self) -> CoreResult<Option<Value>> {
        Ok(self
            .store
            .get_config("push.registration")?
            .and_then(|raw| serde_json::from_str::<Value>(&raw).ok()))
    }

    /// 清除本机推送令牌登记（退出登录或设备吊销时调用）。
    pub fn clear_push_registration(&self) -> CoreResult<()> {
        self.store.delete_config("push.registration")
    }

    /// 读取云端 5 GB 个人云盘文件列表与配额（需要已登录）。
    pub async fn list_drive_files(&self) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        self.cloud.list_drive_files(&token).await
    }

    /// 读取指定群组沙箱状态与 5 GB 配额用量。
    pub async fn sandbox_status(&self, group_id: &str) -> CoreResult<Value> {
        validate_sandbox_group_id(group_id)?;
        let token = self.require_active_token()?;
        self.cloud.sandbox_status(&token, group_id).await
    }

    /// 读取指定群组沙箱三维容量预检。
    pub async fn sandbox_preflight(&self, group_id: &str) -> CoreResult<Value> {
        validate_sandbox_group_id(group_id)?;
        let token = self.require_active_token()?;
        self.cloud.sandbox_preflight(&token, group_id).await
    }

    /// 群主开启指定群组 5 GB 沙箱。
    pub async fn sandbox_enable(&self, group_id: &str) -> CoreResult<Value> {
        validate_sandbox_group_id(group_id)?;
        let token = self.require_active_token()?;
        self.cloud.sandbox_enable(&token, group_id).await
    }

    /// 群主/管理员快照并休眠指定群组沙箱。
    pub async fn sandbox_stop(&self, group_id: &str) -> CoreResult<Value> {
        validate_sandbox_group_id(group_id)?;
        let token = self.require_active_token()?;
        self.cloud.sandbox_stop(&token, group_id).await
    }

    /// 执行群沙箱非交互命令 `/terminal <cmd>` 并返回已完成卡片摘要。
    pub async fn sandbox_exec(&self, group_id: &str, command: &str) -> CoreResult<Value> {
        validate_sandbox_group_id(group_id)?;
        let cleaned = command.trim();
        if cleaned.is_empty() || cleaned.chars().count() > 4096 {
            return Err(CoreError::Validation(
                "沙箱命令不能为空且不超过 4096 字符".to_string(),
            ));
        }
        let token = self.require_active_token()?;
        self.cloud.sandbox_exec(&token, group_id, cleaned).await
    }

    /// 浏览群沙箱工作区指定目录。
    pub async fn sandbox_list_files(&self, group_id: &str, path: &str) -> CoreResult<Value> {
        validate_sandbox_group_id(group_id)?;
        if path.len() > 512 {
            return Err(CoreError::Validation("工作区路径过长".to_string()));
        }
        let token = self.require_active_token()?;
        self.cloud
            .sandbox_list_files(&token, group_id, path.trim())
            .await
    }

    /// 申请 30 秒一次性 PTY/tmux 终端 WebSocket 票据。
    pub async fn sandbox_pty_ticket(
        &self,
        group_id: &str,
        mode: &str,
        session: &str,
    ) -> CoreResult<Value> {
        validate_sandbox_group_id(group_id)?;
        if !matches!(mode, "shell" | "pair" | "watch") {
            return Err(CoreError::Validation(
                "PTY 模式只能是 shell / pair / watch".to_string(),
            ));
        }
        let cleaned_session = session.trim();
        if cleaned_session.is_empty()
            || cleaned_session.len() > 32
            || !cleaned_session
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
        {
            return Err(CoreError::Validation(
                "tmux 会话名仅允许 1–32 位字母、数字、_ 或 -".to_string(),
            ));
        }
        let token = self.require_active_token()?;
        self.cloud
            .sandbox_pty_ticket(&token, group_id, mode, cleaned_session)
            .await
    }

    /// 超管列出全部群组沙箱与出网策略。
    pub async fn admin_list_sandboxes(&self) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        self.require_super_admin()?;
        self.cloud.admin_list_sandboxes(&token).await
    }

    /// 超管一键切换目标群组出网策略。
    pub async fn admin_set_sandbox_egress(
        &self,
        group_id: &str,
        policy: &str,
        reason: Option<&str>,
    ) -> CoreResult<Value> {
        validate_sandbox_group_id(group_id)?;
        if !matches!(policy, "public" | "blocked") {
            return Err(CoreError::Validation(
                "出网策略只能是 public 或 blocked".to_string(),
            ));
        }
        let token = self.require_active_token()?;
        self.require_super_admin()?;
        self.cloud
            .admin_set_sandbox_egress(&token, group_id, policy, reason)
            .await
    }

    /// 超管立即强制停止并暂停目标群组沙箱。
    pub async fn admin_force_stop_sandbox(&self, group_id: &str) -> CoreResult<Value> {
        validate_sandbox_group_id(group_id)?;
        let token = self.require_active_token()?;
        self.require_super_admin()?;
        self.cloud.admin_force_stop_sandbox(&token, group_id).await
    }

    /// 聚合调用云端唯一 AI 网关（需要已登录，返回 `content/model/total_tokens`）。
    pub async fn ai_chat_collect(&self, messages: Value) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        let Some(items) = messages.as_array() else {
            return Err(CoreError::Validation(
                "AI 对话 messages 必须是消息数组".to_string(),
            ));
        };
        if items.is_empty() || items.len() > 64 {
            return Err(CoreError::Validation(
                "AI 对话消息数量需为 1–64 条".to_string(),
            ));
        }
        for item in items {
            let content = item.get("content").and_then(Value::as_str).unwrap_or("");
            if content.trim().is_empty() || content.chars().count() > 32_000 {
                return Err(CoreError::Validation(
                    "AI 对话消息内容不能为空且不超过 32000 字符".to_string(),
                ));
            }
        }
        self.cloud.ai_chat_collect(&token, messages).await
    }

    /// 超管读取系统健康与对象存储水位。
    pub async fn admin_system_health(&self) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        self.require_super_admin()?;
        self.cloud.admin_system_health(&token).await
    }

    /// 超管读取唯一 AI 提供商脱敏配置。
    pub async fn admin_ai_config(&self) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        self.require_super_admin()?;
        self.cloud.admin_ai_config(&token).await
    }

    /// 超管分页检索全站用户。
    pub async fn admin_list_users(&self, limit: usize) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        self.require_super_admin()?;
        self.cloud.admin_list_users(&token, limit).await
    }

    /// 超管检索全站安全审计日志。
    pub async fn admin_audit_logs(&self, limit: usize) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        self.require_super_admin()?;
        self.cloud.admin_audit_logs(&token, limit).await
    }

    /// 返回完整系统实时状态快照（供 `GET /v1/system/status`、CLI 与 UI 顶栏使用）。
    pub fn system_status(&self) -> CoreResult<SystemStatus> {
        let mut session = self
            .session
            .read()
            .map_err(|_| CoreError::Validation("会话状态锁异常".to_string()))?
            .clone();
        let expired = session
            .token_expires_at_ms
            .map(|expires_at| Utc::now().timestamp_millis() >= expires_at)
            .unwrap_or(false);
        // OPS: 15 分钟短效令牌过期后自动退回未登录态，本地 SQLite 消息与草稿保持完整。
        if expired {
            self.clear_active_session();
            session = SessionMemoryState::default();
        }
        let tls_profile = self.store.get_tls_profile()?;
        let local_sync_cursor = self.store.get_sync_cursor()?;
        let media_cache = self.media_cache.stats()?;

        Ok(SystemStatus {
            version: env!("CARGO_PKG_VERSION").to_string(),
            platform: self.platform,
            server_url: self.cloud.base_url(),
            logged_in: session.access_token.is_some(),
            current_user_id: session.user_id,
            current_username: session.username,
            current_role: session.role,
            display_name: session.display_name,
            must_change_password: session.must_change_password,
            token_expires_at_ms: session.token_expires_at_ms,
            local_sync_cursor,
            tls_profile,
            negotiated_tls_group: self.cloud.last_negotiated_tls_group(),
            local_api_address: if self.platform == PlatformKind::Desktop {
                session.local_api_address
            } else {
                None
            },
            media_cache,
        })
    }

    /// 切换抗量子 TLS 传输栈配置档：优雅断开旧会话、100% 保留本地 SQLite 并通知 UI 自动退回登录页。
    pub fn switch_tls_profile(&self, target: TlsProfile) -> CoreResult<TlsSwitchResult> {
        self.store.set_tls_profile(target)?;
        let was_logged_in = self
            .session
            .read()
            .map(|g| g.access_token.is_some())
            .unwrap_or(false);
        self.clear_active_session();
        self.cloud.reset_negotiated_tls_group();
        self.emit_local_event(
            "tls.profile_changed",
            json!({
                "tls_profile": target.as_str(),
                "default_port": target.default_port(),
                "relogin_required": was_logged_in,
            }),
        );
        Ok(TlsSwitchResult {
            tls_profile: target,
            relogin_required: was_logged_in,
            local_data_preserved: true,
        })
    }

    /// 更新并持久化云端服务端入口地址（写入本地 SQLite `app_config`），重启后自动生效。
    pub fn set_server_url(&self, raw_url: &str) -> CoreResult<SystemStatus> {
        let trimmed = raw_url.trim().trim_end_matches('/');
        let after_scheme = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .ok_or_else(|| {
                CoreError::Validation("服务端入口必须以 https:// 或 http:// 开头".to_string())
            })?;
        let host_part = after_scheme.split('/').next().unwrap_or("");
        if host_part.is_empty()
            || trimmed.len() > 256
            || trimmed
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        {
            return Err(CoreError::Validation(
                "服务端入口格式无效，请输入合法的域名或 IP 地址（例如 https://1.12.238.52）"
                    .to_string(),
            ));
        }
        self.store.set_config("server_url", trimmed)?;
        self.cloud.set_base_url(trimmed);
        self.cloud.reset_negotiated_tls_group();
        self.emit_local_event(
            "server.url_changed",
            json!({
                "server_url": trimmed,
            }),
        );
        self.system_status()
    }

    /// 探测目标 TLS 端点的连通性与协商组（3 秒超时，失败返回 `TLS_PORT_BLOCKED` 或 `TLS_GROUP_MISMATCH`）。
    pub async fn probe_tls_endpoint(
        &self,
        endpoint: Option<&str>,
        target: TlsProfile,
    ) -> TlsProbeResult {
        let resolved = endpoint
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| match target {
                TlsProfile::StandardMlKem => self.cloud.base_url(),
                TlsProfile::ExperimentalPolarLac => {
                    default_experimental_endpoint(&self.cloud.base_url())
                }
            });
        self.cloud.probe_tls_endpoint(&resolved, target).await
    }

    /// 并行对 `:443` 标准通道与 `:8443` 实验通道执行 N 次冷握手对比测速（默认 5 轮，上限 10 轮）。
    pub async fn benchmark_tls_handshakes(
        &self,
        standard_url: Option<&str>,
        experimental_url: Option<&str>,
        rounds: usize,
    ) -> TlsHandshakeBenchmarkResult {
        let rounds = rounds.clamp(1, 10);
        let std_endpoint = standard_url
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| self.cloud.base_url());
        let exp_endpoint = experimental_url
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| default_experimental_endpoint(&std_endpoint));

        let run_channel = |endpoint: String, profile: TlsProfile| async move {
            let mut samples_ms = Vec::with_capacity(rounds);
            let mut last_group = "unknown".to_string();
            let mut last_overhead = 0_u32;
            let mut last_error: Option<String> = None;

            for _ in 0..rounds {
                let probe = self.cloud.probe_tls_endpoint(&endpoint, profile).await;
                last_group = probe.negotiated_tls_group;
                if probe.key_exchange_overhead_bytes > 0 {
                    last_overhead = probe.key_exchange_overhead_bytes;
                }
                if probe.ok {
                    samples_ms.push(probe.latency_ms);
                } else {
                    last_error = probe.error_code;
                }
            }

            let succeeded = samples_ms.len();
            let avg_ms = if succeeded > 0 {
                let sum: f64 = samples_ms.iter().sum();
                Some(((sum / succeeded as f64) * 100.0).round() / 100.0)
            } else {
                None
            };
            let min_ms = samples_ms.iter().copied().reduce(f64::min);
            let max_ms = samples_ms.iter().copied().reduce(f64::max);

            TlsBenchmarkChannelResult {
                profile,
                endpoint,
                rounds,
                succeeded,
                avg_ms,
                min_ms,
                max_ms,
                negotiated_tls_group: last_group,
                key_exchange_overhead_bytes: last_overhead,
                error_code: if succeeded == 0 { last_error } else { None },
                samples_ms,
            }
        };

        let (standard, experimental) = tokio::join!(
            run_channel(std_endpoint, TlsProfile::StandardMlKem),
            run_channel(exp_endpoint, TlsProfile::ExperimentalPolarLac)
        );
        TlsHandshakeBenchmarkResult {
            measured_at: Utc::now().to_rfc3339(),
            standard,
            experimental,
        }
    }

    /// 返回功能 #3 实时密码安全面板快照（通路、协商组、本机混合身份指纹、硬件保护方式与对端核验统计）。
    pub fn security_panel_status(&self) -> CoreResult<SecurityPanelStatus> {
        let status = self.system_status()?;
        let identity = self.ensure_device_identity()?;
        let device_id = identity
            .get("device_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let ed25519_pub = identity
            .get("ed25519_pub")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let mldsa65_pub = identity
            .get("mldsa65_pub")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let key_protection = identity
            .get("key_protection")
            .and_then(Value::as_str)
            .unwrap_or_else(|| self.secure_secrets.protection_mode())
            .to_string();

        let ed25519_fingerprint = hex_sha256_bytes(ed25519_pub.as_bytes());
        let mldsa65_fingerprint = hex_sha256_bytes(mldsa65_pub.as_bytes());
        let vault_kem_fingerprint = crate::vault::VaultKeyStore::for_data_dir(&self.data_dir)
            .current_public_key()
            .ok()
            .flatten()
            .map(|pk| pk.fingerprint_sha256_hex());
        let peers = crate::vault_trust::list_cached_peer_keys(&self.store).unwrap_or_default();
        let total_peer_count = peers.len();
        let verified_peer_count = peers
            .iter()
            .filter(|peer| peer.physically_verified && !peer.revoked)
            .count();

        let transport_path = if status.logged_in {
            "server_relay".to_string()
        } else {
            "offline".to_string()
        };
        let tls_group_verified =
            tls_group_matches_profile(status.tls_profile, &status.negotiated_tls_group);

        Ok(SecurityPanelStatus {
            transport_path,
            tls_profile: status.tls_profile,
            negotiated_tls_group: status.negotiated_tls_group,
            tls_group_verified,
            device_id,
            ed25519_fingerprint,
            mldsa65_fingerprint,
            key_protection,
            vault_kem_fingerprint,
            verified_peer_count,
            total_peer_count,
            server_url: status.server_url,
        })
    }

    /// 计算与指定对端设备的确定性「抗量子安全纹」（对称 SHA-256 摘要 + 6×5 数字校验码 + 粒子晶格种子）。
    pub fn compute_quantum_fingerprint(
        &self,
        peer_user_id: &str,
        peer_device_id: &str,
    ) -> CoreResult<QuantumFingerprintView> {
        let local_identity = self.ensure_device_identity()?;
        let local_mldsa = local_identity
            .get("mldsa65_pub")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let local_kem = crate::vault::VaultKeyStore::for_data_dir(&self.data_dir)
            .ensure_current_key()?
            .fingerprint_sha256_hex();
        let local_material = format!("{local_mldsa}|{local_kem}");

        let peer = crate::vault_trust::list_cached_peer_keys(&self.store)?
            .into_iter()
            .find(|item| {
                item.peer_user_id.eq_ignore_ascii_case(peer_user_id)
                    && item.peer_device_id.eq_ignore_ascii_case(peer_device_id)
            })
            .ok_or_else(|| {
                CoreError::NotFound(format!(
                    "本地 peer_cache 未找到对端设备 {peer_user_id}/{peer_device_id}，请先刷新对端公钥目录"
                ))
            })?;
        let peer_material = format!("{}|{}", peer.mldsa65_pub_b64, peer.kem_fingerprint_sha256);

        let (first, second) = if local_material <= peer_material {
            (local_material, peer_material)
        } else {
            (peer_material, local_material)
        };
        let mut hasher = Sha256::new();
        hasher.update(b"YUSUO-QUANTUM-FINGERPRINT-V1|");
        hasher.update(first.as_bytes());
        hasher.update(b"|");
        hasher.update(second.as_bytes());
        let digest = hasher.finalize();
        let digest_hex = digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        let mut numeric_groups = Vec::with_capacity(6);
        for index in 0..6 {
            let offset = index * 4;
            let raw = u32::from_be_bytes([
                digest[offset],
                digest[offset + 1],
                digest[offset + 2],
                digest[offset + 3],
            ]);
            numeric_groups.push(format!("{:05}", raw % 100_000));
        }
        let lattice_seed = digest[24..32].to_vec();

        Ok(QuantumFingerprintView {
            peer_user_id: peer.peer_user_id,
            peer_device_id: peer.peer_device_id,
            digest_hex,
            numeric_groups,
            lattice_seed,
            physically_verified: peer.physically_verified,
            key_changed_conflict: peer.revoked,
        })
    }

    /// 列出本地所有镜像会话（离线毫秒秒返）。
    pub fn list_conversations(&self) -> CoreResult<Vec<LocalConversation>> {
        self.store.list_conversations()
    }

    /// 获取当前登录用户的好友列表（含实时在线状态）与待处理申请。
    pub async fn list_friends(&self) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        self.cloud.list_friends(&token).await
    }

    /// 发起好友申请。
    pub async fn send_friend_request(
        &self,
        target_user_id: &str,
        note: Option<&str>,
    ) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        if target_user_id.trim().is_empty() {
            return Err(CoreError::Validation("请输入对方用户 UUID".to_string()));
        }
        self.cloud
            .send_friend_request(&token, target_user_id, note)
            .await
    }

    /// 同意或拒绝好友申请（`accept` / `reject`）。
    pub async fn respond_friend_request(
        &self,
        request_id: &str,
        action: &str,
    ) -> CoreResult<Value> {
        let token = self.require_active_token()?;
        if !matches!(action, "accept" | "reject") {
            return Err(CoreError::Validation(
                "好友申请操作仅支持 accept 或 reject".to_string(),
            ));
        }
        self.cloud
            .respond_friend_request(&token, request_id, action)
            .await
    }

    /// 创建或打开单聊会话并立即镜像到本地 SQLite。
    pub async fn create_direct_conversation(
        &self,
        target_user_id: &str,
        e2ee_enabled: bool,
        display_title: Option<&str>,
    ) -> CoreResult<LocalConversation> {
        let token = self.require_active_token()?;
        let val = self
            .cloud
            .create_direct_conversation(&token, target_user_id, e2ee_enabled)
            .await?;
        let conv =
            self.upsert_conversation_from_cloud(&val, display_title.unwrap_or("单聊会话"))?;
        Ok(conv)
    }

    /// 创建群聊会话并立即镜像到本地 SQLite。
    pub async fn create_group_conversation(
        &self,
        title: &str,
        member_ids: &[String],
        e2ee_enabled: bool,
    ) -> CoreResult<LocalConversation> {
        let token = self.require_active_token()?;
        let clean_title = title.trim();
        if clean_title.is_empty() {
            return Err(CoreError::Validation("请输入群聊名称".to_string()));
        }
        let val = self
            .cloud
            .create_group_conversation(&token, clean_title, member_ids, e2ee_enabled)
            .await?;
        let conv = self.upsert_conversation_from_cloud(&val, clean_title)?;
        Ok(conv)
    }

    fn upsert_conversation_from_cloud(
        &self,
        val: &Value,
        fallback_title: &str,
    ) -> CoreResult<LocalConversation> {
        let id = val
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| CoreError::Validation("云端会话响应缺少 id".to_string()))?
            .to_string();
        let conv_type = val
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("group")
            .to_string();
        let title = val
            .get("title")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(fallback_title)
            .to_string();
        let now_ms = Utc::now().timestamp_millis();
        let conv = LocalConversation {
            id,
            conv_type,
            title,
            is_pinned: val
                .get("is_pinned")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            muted_until_ms: None,
            marked_unread: val
                .get("marked_unread")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            unread_count: val.get("unread_count").and_then(Value::as_i64).unwrap_or(0),
            has_mention: false,
            last_seq: val.get("last_seq").and_then(Value::as_i64).unwrap_or(0),
            last_read_seq: val
                .get("last_read_seq")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            last_message_preview: Some("会话已创建，开始聊天吧".to_string()),
            last_message_at_ms: Some(now_ms),
            e2ee_enabled: val
                .get("e2ee_enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };
        self.store.upsert_conversation(&conv)?;
        self.emit_local_event("conversation.updated", serde_json::to_value(&conv)?);
        Ok(conv)
    }

    /// 拉取指定会话的本地消息列表。
    pub fn list_messages(
        &self,
        conversation_id: &str,
        limit: usize,
    ) -> CoreResult<Vec<LocalMessage>> {
        self.store.list_messages(conversation_id, limit)
    }

    /// 离线本地 FTS5 全文检索（支持中文词组、代码标识符、发送人与时间过滤）。
    pub fn search_messages(&self, query: &SearchQuery) -> CoreResult<Vec<SearchHit>> {
        self.store.search_messages(query)
    }

    /// 读写本地会话草稿。
    pub fn set_draft(&self, conversation_id: &str, draft_text: &str) -> CoreResult<()> {
        self.store.set_draft(conversation_id, draft_text)
    }

    /// 获取全部本地非空会话草稿。
    pub fn list_drafts(&self) -> CoreResult<Vec<ConversationDraft>> {
        self.store.list_drafts()
    }

    /// 读取本地个人资料（未设置时返回默认昵称，不依赖云端登录态）。
    pub fn get_user_profile(&self) -> CoreResult<UserProfile> {
        self.store.get_user_profile()
    }

    /// 校验并保存本地个人资料，返回裁剪空白后的最终资料。
    pub fn save_user_profile(&self, profile: &UserProfile) -> CoreResult<UserProfile> {
        self.store.save_user_profile(profile)
    }

    /// 读取客户端本地偏好设置。
    pub fn get_client_preferences(&self) -> CoreResult<ClientPreferences> {
        self.store.get_client_preferences()
    }

    /// 保存客户端本地偏好设置并返回规范化后的最终值。
    pub fn save_client_preferences(
        &self,
        preferences: &ClientPreferences,
    ) -> CoreResult<ClientPreferences> {
        self.store.save_client_preferences(preferences)?;
        Ok(*preferences)
    }

    /// 清空单个会话的消息、草稿和摘要计数，但保留会话本身。
    pub fn clear_conversation_messages(&self, conversation_id: &str) -> CoreResult<usize> {
        self.store.clear_conversation_messages(conversation_id)
    }

    /// 从本地删除会话及其全部消息与草稿。
    pub fn delete_conversation(&self, conversation_id: &str) -> CoreResult<bool> {
        self.store.delete_conversation(conversation_id)
    }

    /// 切换本机用户对一条消息的某个表情评价（添加 / 取消）。
    pub fn toggle_message_reaction(
        &self,
        message_id: &str,
        emoji: &str,
    ) -> CoreResult<Vec<LocalReaction>> {
        self.store.toggle_message_reaction(message_id, emoji)
    }

    /// 将可选引用目标裁剪为 `None` 或已校验的同会话未撤回消息 ID。
    fn resolve_reply_target(
        &self,
        conversation_id: &str,
        reply_to_msg_id: Option<&str>,
    ) -> CoreResult<Option<String>> {
        let reply_to_msg_id = reply_to_msg_id
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToString::to_string);
        if let Some(target_id) = &reply_to_msg_id {
            let target = self
                .store
                .get_message_by_id(target_id)?
                .ok_or_else(|| CoreError::NotFound("引用的原消息不存在".to_string()))?;
            if target.conversation_id != conversation_id {
                return Err(CoreError::Validation(
                    "只能引用当前会话中的消息".to_string(),
                ));
            }
            if target.recalled_at_ms.is_some() {
                return Err(CoreError::Validation("已撤回的消息不能被引用".to_string()));
            }
        }
        Ok(reply_to_msg_id)
    }

    /// 客户端发送状态机：先原子落本地 SQLite (`sending`)，在线时上送云端转 `sent`，失败标记 `failed` 可一键重发。
    pub async fn send_text_message(
        &self,
        conversation_id: &str,
        content: &str,
        existing_client_msg_id: Option<String>,
    ) -> CoreResult<LocalMessage> {
        self.send_text_message_with_metadata(
            conversation_id,
            content,
            existing_client_msg_id,
            None,
            None,
        )
        .await
    }

    /// 带 `@提及` 与引用回复元数据的本地优先文本发送入口。
    pub async fn send_text_message_with_metadata(
        &self,
        conversation_id: &str,
        content: &str,
        existing_client_msg_id: Option<String>,
        mentions_json: Option<String>,
        reply_to_msg_id: Option<String>,
    ) -> CoreResult<LocalMessage> {
        let trimmed = content.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Validation("消息内容不能为空".to_string()));
        }
        let normalized_mentions = match mentions_json.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(raw) => {
                if raw.len() > 8_192 {
                    return Err(CoreError::Validation("@提及元数据超过大小限制".to_string()));
                }
                let parsed: Value = serde_json::from_str(raw)?;
                if !parsed.is_object() {
                    return Err(CoreError::Validation(
                        "@提及元数据必须是 JSON 对象".to_string(),
                    ));
                }
                Some(parsed.to_string())
            }
        };
        let reply_to_msg_id =
            self.resolve_reply_target(conversation_id, reply_to_msg_id.as_deref())?;

        let now_ms = Utc::now().timestamp_millis();
        let client_msg_id = existing_client_msg_id.unwrap_or_else(|| Uuid::now_v7().to_string());
        let local_id = Uuid::now_v7().to_string();
        let mut preview_text = trimmed.to_string();

        let (token_opt, sender_id, sender_name) = {
            let guard = self
                .session
                .read()
                .map_err(|_| CoreError::Validation("会话状态锁异常".to_string()))?;
            (
                guard.access_token.clone(),
                guard
                    .user_id
                    .clone()
                    .unwrap_or_else(|| "local-self".to_string()),
                guard
                    .username
                    .clone()
                    .unwrap_or_else(|| "本机用户".to_string()),
            )
        };

        // 1) 立即写入本地 SQLite (local_status = sending)，确保弱网/断网零丢字
        let mut local_msg = LocalMessage {
            id: local_id,
            conversation_id: conversation_id.to_string(),
            seq: None,
            client_msg_id: client_msg_id.clone(),
            sender_id,
            sender_name,
            msg_type: "text".to_string(),
            delivery_origin: "server".to_string(),
            hlc_ts: format!("{now_ms}:0"),
            local_status: LocalSendStatus::Sending.as_str().to_string(),
            content_plain: Some(trimmed.to_string()),
            mentions_json: normalized_mentions.clone(),
            reactions_json: None,
            recalled_at_ms: None,
            created_at_ms: now_ms,
            attachment_json: None,
            reply_to_msg_id: reply_to_msg_id.clone(),
        };
        self.store.upsert_messages_batch(&[local_msg.clone()])?;
        // 清空该会话已发送草稿
        let _ = self.store.set_draft(conversation_id, "");

        // 2) 若持有有效云端令牌则上送云端；离线模式保留 sent(local) 或 failed 供稍后重发
        if let Some(token) = token_opt {
            let mut target_cloud_conv_id = conversation_id.to_string();
            if Uuid::parse_str(&target_cloud_conv_id).is_err() {
                // WHY: 离线首屏预置的 `self-memo` 会话不是 UUID；发往云端前自动解析为真实个人备忘 UUID，
                // 避免云端 FastAPI 返回 422 COMMON_VALIDATION_ERROR。
                if conversation_id == "self-memo" {
                    if let Ok(self_conv) = self.cloud.get_self_conversation(&token).await {
                        if let Some(real_id) = self_conv.get("id").and_then(Value::as_str) {
                            target_cloud_conv_id = real_id.to_string();
                        }
                    }
                }
                if Uuid::parse_str(&target_cloud_conv_id).is_err() {
                    let _ = self.store.transition_local_message_status(
                        conversation_id,
                        &client_msg_id,
                        LocalSendStatus::Sent,
                        None,
                        None,
                    );
                    local_msg.local_status = LocalSendStatus::Sent.as_str().to_string();
                    self.emit_local_event(
                        "message.new",
                        serde_json::to_value(&local_msg).unwrap_or(Value::Null),
                    );
                    return Ok(local_msg);
                }
            }
            match self
                .cloud
                .send_message(
                    &token,
                    &target_cloud_conv_id,
                    &client_msg_id,
                    trimmed,
                    normalized_mentions.as_deref(),
                    reply_to_msg_id.as_deref(),
                )
                .await
            {
                Ok(resp) => {
                    let auth_id = resp
                        .get("id")
                        .and_then(Value::as_str)
                        .map(ToString::to_string);
                    let auth_seq = resp.get("seq").and_then(Value::as_i64);
                    let auth_type = resp
                        .get("msg_type")
                        .and_then(Value::as_str)
                        .unwrap_or("text")
                        .to_string();
                    self.store.transition_local_message_status(
                        conversation_id,
                        &client_msg_id,
                        LocalSendStatus::Sent,
                        auth_id.as_deref(),
                        auth_seq,
                    )?;
                    if let Some(id_val) = auth_id {
                        local_msg.id = id_val;
                    }
                    local_msg.seq = auth_seq;
                    local_msg.local_status = LocalSendStatus::Sent.as_str().to_string();
                    local_msg.msg_type = auth_type.clone();
                    if auth_type == "terminal_exec" {
                        local_msg.content_plain = resp
                            .get("content")
                            .and_then(Value::as_str)
                            .map(ToString::to_string);
                        let command_preview = trimmed
                            .trim_start_matches("/terminal")
                            .trim_start_matches("/term")
                            .trim();
                        preview_text = format!("⌨️ /terminal {command_preview}");
                    }
                    // WHY: 服务端可能把 /terminal 文本改写为终态 terminal_exec 卡片，
                    // 必须用权威响应覆盖本地占位消息，UI 才会呈现输出与退出码。
                    self.store
                        .upsert_messages_batch(std::slice::from_ref(&local_msg))?;
                }
                Err(err) => {
                    self.store.transition_local_message_status(
                        conversation_id,
                        &client_msg_id,
                        LocalSendStatus::Failed,
                        None,
                        None,
                    )?;
                    return Err(err);
                }
            }
        } else {
            // 本地离线/未登录演示模式：直接标记为 local sent 以便完整体验本地 FTS5 与撤回
            let next_seq = self
                .store
                .list_messages(conversation_id, 500)?
                .iter()
                .filter_map(|m| m.seq)
                .max()
                .unwrap_or(0)
                + 1;
            self.store.transition_local_message_status(
                conversation_id,
                &client_msg_id,
                LocalSendStatus::Sent,
                None,
                Some(next_seq),
            )?;
            local_msg.seq = Some(next_seq);
            local_msg.local_status = LocalSendStatus::Sent.as_str().to_string();
        }

        // 更新本地会话预览摘要
        if let Some(mut conv) = self
            .store
            .list_conversations()?
            .into_iter()
            .find(|c| c.id == conversation_id)
        {
            conv.last_seq = conv.last_seq.max(local_msg.seq.unwrap_or(conv.last_seq));
            conv.last_message_preview = Some(if reply_to_msg_id.is_some() {
                format!(
                    "回复：{}",
                    preview_text.chars().take(58).collect::<String>()
                )
            } else {
                preview_text.chars().take(64).collect()
            });
            conv.last_message_at_ms = Some(now_ms);
            self.store.upsert_conversation(&conv)?;
        }

        self.emit_local_event("message.new", serde_json::to_value(&local_msg)?);
        Ok(local_msg)
    }

    /// 60 秒内撤回消息：在线先通知云端，随后立即抹除本地 SQLite 原文、FTS5 索引与本地媒体缓存。
    pub async fn recall_message(&self, message_id: &str) -> CoreResult<bool> {
        let token_opt = self
            .session
            .read()
            .ok()
            .and_then(|g| g.access_token.clone());
        if let Some(token) = token_opt {
            self.cloud.recall_message(&token, message_id).await?;
        }
        // SECURITY: 若消息附带本地缓存的图片/视频/文件，撤回时一并从本地磁盘抹除防残留
        if let Ok(Some(existing)) = self.store.get_message_by_id(message_id) {
            if let Some(att_str) = existing.attachment_json {
                if let Ok(att_val) = serde_json::from_str::<Value>(&att_str) {
                    if let Some(oid) = att_val.get("object_id").and_then(Value::as_str) {
                        let _ = self.media_cache.remove(oid);
                    }
                }
            }
        }
        let now_ms = Utc::now().timestamp_millis();
        let updated = self.store.apply_message_recall(message_id, now_ms)?;
        if updated {
            self.emit_local_event(
                "message.recalled",
                json!({ "message_id": message_id, "recalled_at_ms": now_ms }),
            );
        }
        Ok(updated)
    }

    /// 标记指定会话已读（立即消除未读数气泡、@提醒与手动未读标记）。
    pub fn mark_conversation_read(&self, conversation_id: &str) -> CoreResult<Option<i64>> {
        let seq_opt = self.store.mark_conversation_read(conversation_id)?;
        if let Some(seq) = seq_opt {
            self.emit_local_event(
                "conversation.read",
                json!({ "conversation_id": conversation_id, "last_read_seq": seq }),
            );
        }
        Ok(seq_opt)
    }

    /// 发送图片、视频或通用文件附件（上限 100 MiB），写入本地 LRU 媒体缓存并落库 local_messages。
    pub fn send_attachment_message(
        &self,
        conversation_id: &str,
        file_name: &str,
        mime_type: &str,
        bytes: &[u8],
    ) -> CoreResult<LocalMessage> {
        let clean_name = file_name.trim();
        if clean_name.is_empty() || clean_name.contains(['/', '\\', '\0']) {
            return Err(CoreError::Validation("附件文件名不合法".to_string()));
        }
        if bytes.is_empty() {
            return Err(CoreError::Validation("附件内容不能为空".to_string()));
        }
        if (bytes.len() as u64) > MAX_CHAT_ATTACHMENT_BYTES {
            return Err(CoreError::Validation(
                "单个聊天附件不能超过 100 MiB".to_string(),
            ));
        }

        let mime_lower = infer_attachment_mime(clean_name, mime_type);
        let (msg_type, kind, preview_tag) = if mime_lower.starts_with("image/") {
            ("image", "image", "[图片]")
        } else if mime_lower.starts_with("video/") {
            ("file", "video", "[视频]")
        } else {
            ("file", "file", "[文件]")
        };

        let sha256 = hex::encode(Sha256::digest(bytes));
        let object_id = format!("att_{sha256}");
        self.media_cache.put_bytes(&object_id, bytes)?;

        let now_ms = Utc::now().timestamp_millis();
        let local_id = Uuid::now_v7().to_string();
        let client_msg_id = Uuid::now_v7().to_string();
        let (sender_id, sender_name) = {
            let guard = self
                .session
                .read()
                .map_err(|_| CoreError::Validation("会话状态锁异常".to_string()))?;
            (
                guard
                    .user_id
                    .clone()
                    .unwrap_or_else(|| "local-self".to_string()),
                guard
                    .username
                    .clone()
                    .unwrap_or_else(|| "本机用户".to_string()),
            )
        };

        let next_seq = self
            .store
            .list_messages(conversation_id, 500)?
            .iter()
            .filter_map(|m| m.seq)
            .max()
            .unwrap_or(0)
            + 1;

        let attachment_meta = json!({
            "kind": kind,
            "file_name": clean_name,
            "mime_type": mime_lower,
            "size_bytes": bytes.len(),
            "sha256": sha256,
            "object_id": object_id,
        });

        let msg = LocalMessage {
            id: local_id,
            conversation_id: conversation_id.to_string(),
            seq: Some(next_seq),
            client_msg_id,
            sender_id,
            sender_name,
            msg_type: msg_type.to_string(),
            delivery_origin: "server".to_string(),
            hlc_ts: format!("{now_ms}:0"),
            local_status: LocalSendStatus::Sent.as_str().to_string(),
            content_plain: Some(format!("{preview_tag} {clean_name}")),
            mentions_json: None,
            reactions_json: None,
            recalled_at_ms: None,
            created_at_ms: now_ms,
            attachment_json: Some(attachment_meta.to_string()),
            reply_to_msg_id: None,
        };

        self.store
            .upsert_messages_batch(std::slice::from_ref(&msg))?;
        if let Some(mut conv) = self
            .store
            .list_conversations()?
            .into_iter()
            .find(|c| c.id == conversation_id)
        {
            conv.last_seq = conv.last_seq.max(next_seq);
            conv.last_read_seq = conv.last_read_seq.max(next_seq);
            conv.unread_count = 0;
            conv.last_message_preview = Some(format!("{preview_tag} {clean_name}"));
            conv.last_message_at_ms = Some(now_ms);
            self.store.upsert_conversation(&conv)?;
        }

        self.emit_local_event("message.new", serde_json::to_value(&msg)?);
        Ok(msg)
    }

    /// 读取本地媒体缓存字节（供前端在线预览图片、视频或下载文件）。
    pub fn read_cached_media(&self, object_id: &str) -> CoreResult<Option<Vec<u8>>> {
        self.media_cache.read_bytes(object_id)
    }

    // -------------------- 本地表情包（独立于媒体 LRU 缓存，支持 PNG / JPEG / GIF / WebP / BMP） --------------------

    /// 列出自定义表情包，最近发送过的排在前面。
    pub fn list_stickers(&self) -> CoreResult<Vec<LocalSticker>> {
        self.store.list_stickers()
    }

    /// 读取表情包图片 / GIF 原始字节，供 Tauri 界面生成本地 Blob URL。
    pub fn read_sticker_bytes(&self, sticker_id: &str) -> CoreResult<Option<Vec<u8>>> {
        self.store.read_sticker_bytes(sticker_id)
    }

    /// 从媒体缓存中的聊天图片 / GIF 创建表情包（按内容 SHA-256 幂等去重，8 MiB 上限）。
    pub fn add_sticker_from_media(
        &self,
        object_id: &str,
        file_name: &str,
    ) -> CoreResult<LocalSticker> {
        let clean_name = file_name.trim();
        if clean_name.is_empty() || clean_name.contains(['/', '\\', '\0']) {
            return Err(CoreError::Validation("表情包文件名不合法".to_string()));
        }
        let bytes = self
            .media_cache
            .read_bytes(object_id)?
            .ok_or_else(|| CoreError::NotFound("原图片缓存已失效，无法添加为表情包".to_string()))?;
        if bytes.len() as u64 > MAX_STICKER_BYTES {
            return Err(CoreError::Validation(
                "表情包图片不能超过 8 MiB".to_string(),
            ));
        }
        let mime_type = sniff_sticker_mime(&bytes).ok_or_else(|| {
            CoreError::Validation("表情包仅支持 PNG、JPEG、GIF、WebP 或 BMP 图片".to_string())
        })?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        if let Some(existing) = self.store.find_sticker_by_sha(&sha256)? {
            // 相同图片此前可能被移出面板；复用原 ID 与字节，历史表情消息仍可显示。
            self.store.set_sticker_in_pack(&existing.id, true)?;
            return Ok(existing);
        }
        let sticker = LocalSticker {
            id: Uuid::now_v7().to_string(),
            file_name: clean_name.to_string(),
            mime_type: mime_type.to_string(),
            size_bytes: bytes.len() as i64,
            sha256,
            created_at_ms: Utc::now().timestamp_millis(),
            last_used_at_ms: None,
        };
        self.store.insert_sticker(&sticker, &bytes)?;
        Ok(sticker)
    }

    /// 将表情包从输入栏上方表情包面板移除；保留原始字节，确保历史消息仍能正常显示。
    pub fn remove_sticker(&self, sticker_id: &str) -> CoreResult<bool> {
        self.store.set_sticker_in_pack(sticker_id, false)
    }

    /// 发送一条本地表情包消息；图片 / GIF 字节由 `local_stickers` 持久保存，不受媒体 LRU 淘汰影响。
    pub fn send_sticker_message(
        &self,
        conversation_id: &str,
        sticker_id: &str,
        reply_to_msg_id: Option<String>,
    ) -> CoreResult<LocalMessage> {
        let sticker = self
            .store
            .get_active_sticker(sticker_id)?
            .ok_or_else(|| CoreError::NotFound("表情包不存在或已从表情包中移除".to_string()))?;
        let reply_to_msg_id =
            self.resolve_reply_target(conversation_id, reply_to_msg_id.as_deref())?;
        let now_ms = Utc::now().timestamp_millis();
        let (sender_id, sender_name) = {
            let guard = self
                .session
                .read()
                .map_err(|_| CoreError::Validation("会话状态锁异常".to_string()))?;
            (
                guard
                    .user_id
                    .clone()
                    .unwrap_or_else(|| "local-self".to_string()),
                guard
                    .username
                    .clone()
                    .unwrap_or_else(|| "本机用户".to_string()),
            )
        };
        let next_seq = self
            .store
            .list_messages(conversation_id, 500)?
            .iter()
            .filter_map(|message| message.seq)
            .max()
            .unwrap_or(0)
            + 1;
        let attachment_meta = json!({
            "kind": "sticker",
            "file_name": sticker.file_name,
            "mime_type": sticker.mime_type,
            "size_bytes": sticker.size_bytes,
            "sha256": sticker.sha256,
            "object_id": format!("sticker_{}", sticker.sha256),
            "sticker_id": sticker.id,
        });
        let msg = LocalMessage {
            id: Uuid::now_v7().to_string(),
            conversation_id: conversation_id.to_string(),
            seq: Some(next_seq),
            client_msg_id: Uuid::now_v7().to_string(),
            sender_id,
            sender_name,
            msg_type: "sticker".to_string(),
            delivery_origin: "server".to_string(),
            hlc_ts: format!("{now_ms}:0"),
            local_status: LocalSendStatus::Sent.as_str().to_string(),
            content_plain: Some("[表情包]".to_string()),
            mentions_json: None,
            reactions_json: None,
            recalled_at_ms: None,
            created_at_ms: now_ms,
            attachment_json: Some(attachment_meta.to_string()),
            reply_to_msg_id: reply_to_msg_id.clone(),
        };
        self.store
            .upsert_messages_batch(std::slice::from_ref(&msg))?;
        self.store.touch_sticker_last_used(sticker_id, now_ms)?;
        if let Some(mut conv) = self
            .store
            .list_conversations()?
            .into_iter()
            .find(|conv| conv.id == conversation_id)
        {
            conv.last_seq = conv.last_seq.max(next_seq);
            conv.last_read_seq = conv.last_read_seq.max(next_seq);
            conv.unread_count = 0;
            conv.has_mention = false;
            conv.marked_unread = false;
            conv.last_message_preview = Some(if reply_to_msg_id.is_some() {
                "回复：[表情包]".to_string()
            } else {
                "[表情包]".to_string()
            });
            conv.last_message_at_ms = Some(now_ms);
            self.store.upsert_conversation(&conv)?;
        }
        self.emit_local_event("message.new", serde_json::to_value(&msg)?);
        Ok(msg)
    }

    // -------------------- 消息多选管理：收藏快照、合并转发与单方批量删除 --------------------

    /// 单方批量删除当前会话中选中的消息（仅影响本机，其他成员不受影响）。
    ///
    /// 删除会同步经 SQLite 触发器从 FTS5 索引抹除原文，并重算会话预览摘要；
    /// 会话本身、草稿与已保存的收藏快照不受影响。
    pub fn delete_messages_for_me(
        &self,
        conversation_id: &str,
        message_ids: Vec<String>,
    ) -> CoreResult<usize> {
        let mut seen = std::collections::HashSet::new();
        let cleaned: Vec<String> = message_ids
            .into_iter()
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty() && seen.insert(id.clone()))
            .collect();
        if cleaned.is_empty() {
            return Err(CoreError::Validation("请选择要删除的消息".to_string()));
        }
        if cleaned.len() > 200 {
            return Err(CoreError::Validation("单次最多删除 200 条消息".to_string()));
        }
        let deleted = self
            .store
            .delete_messages_for_me(conversation_id, &cleaned)?;
        if deleted > 0 {
            self.emit_local_event(
                "message.deleted_for_me",
                json!({
                    "conversation_id": conversation_id,
                    "message_ids": cleaned,
                    "deleted": deleted,
                }),
            );
        }
        Ok(deleted)
    }

    /// 为一条未撤回消息创建本地收藏快照；同一消息重复收藏幂等返回已有快照。
    pub fn add_favorite(&self, message_id: &str) -> CoreResult<LocalFavorite> {
        let now_ms = Utc::now().timestamp_millis();
        let favorite = self
            .store
            .add_favorite(message_id, &Uuid::now_v7().to_string(), now_ms)?;
        self.emit_local_event("favorite.added", serde_json::to_value(&favorite)?);
        Ok(favorite)
    }

    /// 按收藏时间倒序列出本地收藏快照（最多 200 条）。
    pub fn list_favorites(&self) -> CoreResult<Vec<LocalFavorite>> {
        self.store.list_favorites(200)
    }

    /// 移除一条本地收藏记录；原消息与收藏快照互不影响。
    pub fn remove_favorite(&self, favorite_id: &str) -> CoreResult<bool> {
        let removed = self.store.remove_favorite(favorite_id)?;
        if removed {
            self.emit_local_event("favorite.removed", json!({ "favorite_id": favorite_id }));
        }
        Ok(removed)
    }

    /// 将选中消息合并为一张「聊天记录」卡片转发到一个或多个会话。
    ///
    /// 仅保留发送者、时间、类型与文本摘要快照（不复制附件媒体字节）；已撤回消息会被跳过。
    /// 每个目标会话写入一条 `msg_type = "forward_bundle"` 的本地已发送消息。
    pub fn forward_messages(
        &self,
        source_conversation_id: &str,
        message_ids: &[String],
        target_conversation_ids: &[String],
    ) -> CoreResult<Vec<LocalMessage>> {
        let mut seen_targets = std::collections::HashSet::new();
        let targets: Vec<String> = target_conversation_ids
            .iter()
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty() && seen_targets.insert(id.clone()))
            .collect();
        if targets.is_empty() {
            return Err(CoreError::Validation(
                "请选择至少一个转发目标会话".to_string(),
            ));
        }
        if targets.len() > 20 {
            return Err(CoreError::Validation(
                "单次最多同时转发到 20 个会话".to_string(),
            ));
        }
        let conversations = self.store.list_conversations()?;
        let source = conversations
            .iter()
            .find(|conv| conv.id == source_conversation_id)
            .ok_or_else(|| CoreError::NotFound("原会话不存在或已被删除".to_string()))?;
        for target in &targets {
            if !conversations.iter().any(|conv| &conv.id == target) {
                return Err(CoreError::NotFound(
                    "转发目标会话不存在或已被删除".to_string(),
                ));
            }
        }

        let selected: std::collections::HashSet<&str> =
            message_ids.iter().map(String::as_str).collect();
        if selected.is_empty() {
            return Err(CoreError::Validation("请选择要转发的消息".to_string()));
        }
        if selected.len() > 100 {
            return Err(CoreError::Validation(
                "单次最多合并转发 100 条消息".to_string(),
            ));
        }
        // WHY: 直接按会话时间轴顺序构造记录，确保合并转发卡片内的子消息顺序与原文一致。
        let source_messages = self.store.list_messages(source_conversation_id, 500)?;
        let mut records = Vec::new();
        for message in &source_messages {
            if !selected.contains(message.id.as_str()) || message.recalled_at_ms.is_some() {
                continue;
            }
            let mut content = if message.msg_type == "forward_bundle" {
                message
                    .content_plain
                    .as_deref()
                    .and_then(|raw| serde_json::from_str::<ForwardBundle>(raw).ok())
                    .map(|bundle| {
                        format!("[聊天记录] {}（{} 条）", bundle.title, bundle.records.len())
                    })
                    .unwrap_or_else(|| "[聊天记录]".to_string())
            } else {
                message
                    .content_plain
                    .clone()
                    .filter(|text| !text.trim().is_empty())
                    .unwrap_or_else(|| "[消息]".to_string())
            };
            // WHY: 限制单条快照长度，避免把超长 Markdown 全文复制 N 份写入每条转发消息。
            if content.chars().count() > 2_000 {
                content = content.chars().take(2_000).collect::<String>() + "…";
            }
            records.push(ForwardRecord {
                sender_name: if message.sender_name.trim().is_empty() {
                    message.sender_id.clone()
                } else {
                    message.sender_name.clone()
                },
                msg_type: message.msg_type.clone(),
                content,
                created_at_ms: message.created_at_ms,
            });
        }
        if records.is_empty() {
            return Err(CoreError::Validation(
                "所选消息已撤回或不在当前会话中，无法转发".to_string(),
            ));
        }
        let bundle = ForwardBundle {
            title: format!("{}的聊天记录", source.title),
            records,
        };
        let bundle_json = serde_json::to_string(&bundle)?;
        if bundle_json.len() > 262_144 {
            return Err(CoreError::Validation(
                "合并转发内容过大，请减少选中的消息数量".to_string(),
            ));
        }

        let now_ms = Utc::now().timestamp_millis();
        let (sender_id, sender_name) = {
            let guard = self
                .session
                .read()
                .map_err(|_| CoreError::Validation("会话状态锁异常".to_string()))?;
            (
                guard
                    .user_id
                    .clone()
                    .unwrap_or_else(|| "local-self".to_string()),
                guard
                    .username
                    .clone()
                    .unwrap_or_else(|| "本机用户".to_string()),
            )
        };
        let preview = format!(
            "[聊天记录] {}",
            source.title.chars().take(40).collect::<String>()
        );
        let mut created = Vec::new();
        for (index, target_id) in targets.iter().enumerate() {
            let target = conversations
                .iter()
                .find(|conv| &conv.id == target_id)
                .ok_or_else(|| CoreError::NotFound("转发目标会话不存在".to_string()))?;
            let next_seq = self
                .store
                .list_messages(target_id, 500)?
                .iter()
                .filter_map(|message| message.seq)
                .max()
                .unwrap_or(0)
                .max(target.last_seq)
                + 1;
            let created_at_ms = now_ms + index as i64;
            let message = LocalMessage {
                id: Uuid::now_v7().to_string(),
                conversation_id: target_id.clone(),
                seq: Some(next_seq),
                client_msg_id: Uuid::now_v7().to_string(),
                sender_id: sender_id.clone(),
                sender_name: sender_name.clone(),
                msg_type: "forward_bundle".to_string(),
                delivery_origin: "server".to_string(),
                hlc_ts: format!("{created_at_ms}:0"),
                local_status: LocalSendStatus::Sent.as_str().to_string(),
                content_plain: Some(bundle_json.clone()),
                mentions_json: None,
                reactions_json: None,
                recalled_at_ms: None,
                created_at_ms,
                attachment_json: None,
                reply_to_msg_id: None,
            };
            self.store
                .upsert_messages_batch(std::slice::from_ref(&message))?;
            if let Some(mut conv) = self
                .store
                .list_conversations()?
                .into_iter()
                .find(|conv| &conv.id == target_id)
            {
                conv.last_seq = conv.last_seq.max(next_seq);
                conv.last_message_preview = Some(preview.clone());
                conv.last_message_at_ms = Some(created_at_ms);
                self.store.upsert_conversation(&conv)?;
            }
            self.emit_local_event("message.new", serde_json::to_value(&message)?);
            created.push(message);
        }
        Ok(created)
    }

    /// 增量追平云端 `GET /v1/sync/delta?cursor={local_sync_cursor}` 并落本地 SQLite。
    pub async fn sync_delta_once(&self) -> CoreResult<i64> {
        let token = self
            .session
            .read()
            .ok()
            .and_then(|g| g.access_token.clone())
            .ok_or_else(|| CoreError::Unauthorized("尚未登录云端账号".to_string()))?;

        let cursor = self.store.get_sync_cursor()?;
        let delta = self.cloud.get_sync_delta(&token, cursor, 200).await?;
        let mut to_upsert = Vec::new();
        for ev in &delta.items {
            let ev_type = ev.get("event_type").and_then(Value::as_str).unwrap_or("");
            let payload = ev.get("payload").unwrap_or(&Value::Null);
            match ev_type {
                "message.new" => {
                    if let (Some(id), Some(conv_id), Some(client_id), Some(sender_id)) = (
                        payload.get("id").and_then(Value::as_str),
                        payload.get("conversation_id").and_then(Value::as_str),
                        payload.get("client_msg_id").and_then(Value::as_str),
                        payload.get("sender_id").and_then(Value::as_str),
                    ) {
                        to_upsert.push(LocalMessage {
                            id: id.to_string(),
                            conversation_id: conv_id.to_string(),
                            seq: payload.get("seq").and_then(Value::as_i64),
                            client_msg_id: client_id.to_string(),
                            sender_id: sender_id.to_string(),
                            sender_name: sender_id.chars().take(8).collect(),
                            msg_type: payload
                                .get("msg_type")
                                .and_then(Value::as_str)
                                .unwrap_or("text")
                                .to_string(),
                            delivery_origin: payload
                                .get("delivery_origin")
                                .and_then(Value::as_str)
                                .unwrap_or("server")
                                .to_string(),
                            hlc_ts: payload
                                .get("hlc_ts")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            local_status: LocalSendStatus::Sent.as_str().to_string(),
                            content_plain: payload
                                .get("content")
                                .and_then(Value::as_str)
                                .map(ToString::to_string),
                            mentions_json: payload.get("mentions").map(|v| v.to_string()),
                            reactions_json: payload.get("reactions").map(|v| v.to_string()),
                            recalled_at_ms: None,
                            created_at_ms: Utc::now().timestamp_millis(),
                            attachment_json: None,
                            reply_to_msg_id: payload
                                .get("reply_to_msg_id")
                                .and_then(Value::as_str)
                                .map(ToString::to_string),
                        });
                    }
                }
                "message.recalled" => {
                    if let Some(mid) = payload.get("message_id").and_then(Value::as_str) {
                        let _ = self
                            .store
                            .apply_message_recall(mid, Utc::now().timestamp_millis());
                    }
                }
                _ => {}
            }
        }
        if !to_upsert.is_empty() {
            self.store.upsert_messages_batch(&to_upsert)?;
        }
        self.store.set_sync_cursor(delta.next_cursor)?;
        self.emit_local_event(
            "sync.updated",
            json!({
                "next_cursor": delta.next_cursor,
                "applied_events": delta.items.len(),
                "full_resync_required": delta.full_resync_required,
            }),
        );
        Ok(delta.next_cursor)
    }

    /// 读取最近本地 API / MCP 审计记录。
    pub fn list_local_audit_logs(&self, limit: usize) -> CoreResult<Vec<LocalAuditEntry>> {
        self.store.list_audit_logs(limit)
    }
}

fn default_experimental_endpoint(standard_url: &str) -> String {
    let trimmed = standard_url.trim().trim_end_matches('/');
    if trimmed.contains(":8443") {
        return trimmed.to_string();
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let host = rest.split('/').next().unwrap_or(rest);
        let host_no_port = host.split(':').next().unwrap_or(host);
        if host_no_port == "api.yusuo.online" || host_no_port == "yusuo.online" {
            return "https://pqc.yusuo.online:8443".to_string();
        }
        return format!("https://{host_no_port}:8443");
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let host = rest.split('/').next().unwrap_or(rest);
        let host_no_port = host.split(':').next().unwrap_or(host);
        return format!("http://{host_no_port}:8443");
    }
    "https://pqc.yusuo.online:8443".to_string()
}

fn hex_sha256_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}
