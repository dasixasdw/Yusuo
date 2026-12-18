//! 模块职责: 语梭 Yusuo Tauri v2 桌面端与移动端统一宿主库，将共享 yusuo-core 暴露为强类型 Tauri IPC Commands。
//! 关键依赖: tauri v2, yusuo-core, tokio。
//! 安全不变量:
//!   1. 桌面端自动在 127.0.0.1:<随机端口> 拉起本地 API/MCP 并写仅当前用户可读 server.json；
//!   2. 移动端（Android）通过条件编译彻底剔除本地 TCP 监听与外部子进程，严格遵循安卓商店审核规范；iOS 计划已取消。
//!
//! 运维关联: 支持 `cargo tauri dev` (Windows 桌面) 与 `cargo tauri android dev`；iOS/macOS 支持计划已取消。

pub mod mobile;

use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde::Deserialize;
use tauri::{Emitter, Manager, State};
use yusuo_core::{
    ClientPreferences, ConversationDraft, CoreConfig, LocalAuditEntry, LocalConversation,
    LocalFavorite, LocalMessage, LocalReaction, LocalSticker, PlatformKind, QuantumFingerprintView,
    SearchHit, SearchQuery, SecurityPanelStatus, SystemStatus, TlsHandshakeBenchmarkResult,
    TlsProbeResult, TlsProfile, TlsSwitchResult, UserProfile, YusuoCore,
};

#[cfg(not(any(target_os = "android", target_os = "ios")))]
use yusuo_core::desktop_api::discovery::default_discovery_path;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use yusuo_core::desktop_api::server::{start_local_api_server, RunningLocalApiServer};

use crate::mobile::{
    parse_push_wake_payload, parse_yusuo_deep_link, DeepLinkAction, PushWakePayload,
};

/// 托管在 Tauri App 状态中的共享核心与桌面本地 API 句柄。
struct ClientAppState {
    core: Arc<YusuoCore>,
    /// 冷启动阶段原生入口上报、等待前端消费的深度链接队列。
    pending_deep_link: Mutex<Option<String>>,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    _local_server: Mutex<Option<RunningLocalApiServer>>,
}

#[derive(Debug, Deserialize)]
struct UpdatePrefsInput {
    conversation_id: String,
    is_pinned: Option<bool>,
    muted_until_ms: Option<i64>,
    clear_muted: Option<bool>,
    marked_unread: Option<bool>,
}

fn resolved_muted_until(input: &UpdatePrefsInput) -> Option<Option<i64>> {
    // WHY: Tauri IPC JSON 的 null 无法区分 Option<Option<i64>> 的「不更新」与「清空」；
    // 使用显式 clear_muted 标志保证「恢复提醒」能真正把 muted_until_ms 置空。
    if input.clear_muted.unwrap_or(false) {
        Some(None)
    } else {
        input.muted_until_ms.map(Some)
    }
}

fn map_err(err: yusuo_core::CoreError) -> String {
    format!("[{}] {}", err.error_code(), err)
}

#[tauri::command]
fn get_system_status(state: State<'_, ClientAppState>) -> Result<SystemStatus, String> {
    state.core.system_status().map_err(map_err)
}

#[tauri::command]
fn list_conversations(state: State<'_, ClientAppState>) -> Result<Vec<LocalConversation>, String> {
    state.core.list_conversations().map_err(map_err)
}

#[tauri::command]
async fn list_friends(state: State<'_, ClientAppState>) -> Result<serde_json::Value, String> {
    state.core.list_friends().await.map_err(map_err)
}

#[tauri::command]
async fn send_friend_request(
    state: State<'_, ClientAppState>,
    target_user_id: String,
    note: Option<String>,
) -> Result<serde_json::Value, String> {
    state
        .core
        .send_friend_request(&target_user_id, note.as_deref())
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn respond_friend_request(
    state: State<'_, ClientAppState>,
    request_id: String,
    action: String,
) -> Result<serde_json::Value, String> {
    state
        .core
        .respond_friend_request(&request_id, &action)
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn create_direct_conversation(
    state: State<'_, ClientAppState>,
    target_user_id: String,
    e2ee_enabled: Option<bool>,
    display_title: Option<String>,
) -> Result<LocalConversation, String> {
    state
        .core
        .create_direct_conversation(
            &target_user_id,
            e2ee_enabled.unwrap_or(false),
            display_title.as_deref(),
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn create_group_conversation(
    state: State<'_, ClientAppState>,
    title: String,
    member_ids: Vec<String>,
    e2ee_enabled: Option<bool>,
) -> Result<LocalConversation, String> {
    state
        .core
        .create_group_conversation(&title, &member_ids, e2ee_enabled.unwrap_or(false))
        .await
        .map_err(map_err)
}

#[tauri::command]
fn list_messages(
    state: State<'_, ClientAppState>,
    conversation_id: String,
    limit: Option<usize>,
) -> Result<Vec<LocalMessage>, String> {
    state
        .core
        .list_messages(&conversation_id, limit.unwrap_or(100))
        .map_err(map_err)
}

#[tauri::command]
async fn send_message(
    state: State<'_, ClientAppState>,
    conversation_id: String,
    content: String,
    client_msg_id: Option<String>,
    mentions_json: Option<String>,
    reply_to_msg_id: Option<String>,
) -> Result<LocalMessage, String> {
    state
        .core
        .send_text_message_with_metadata(
            &conversation_id,
            &content,
            client_msg_id,
            mentions_json,
            reply_to_msg_id,
        )
        .await
        .map_err(map_err)
}

#[tauri::command]
async fn recall_message(
    state: State<'_, ClientAppState>,
    message_id: String,
) -> Result<bool, String> {
    state
        .core
        .recall_message(&message_id)
        .await
        .map_err(map_err)
}

#[tauri::command]
fn toggle_message_reaction(
    state: State<'_, ClientAppState>,
    message_id: String,
    emoji: String,
) -> Result<Vec<LocalReaction>, String> {
    state
        .core
        .toggle_message_reaction(&message_id, &emoji)
        .map_err(map_err)
}

#[tauri::command]
fn search_messages(
    state: State<'_, ClientAppState>,
    query: SearchQuery,
) -> Result<Vec<SearchHit>, String> {
    state.core.search_messages(&query).map_err(map_err)
}

#[tauri::command]
fn set_draft(
    state: State<'_, ClientAppState>,
    conversation_id: String,
    draft_text: String,
) -> Result<(), String> {
    state
        .core
        .set_draft(&conversation_id, &draft_text)
        .map_err(map_err)
}

#[tauri::command]
fn list_drafts(state: State<'_, ClientAppState>) -> Result<Vec<ConversationDraft>, String> {
    state.core.list_drafts().map_err(map_err)
}

#[tauri::command]
fn get_user_profile(state: State<'_, ClientAppState>) -> Result<UserProfile, String> {
    state.core.get_user_profile().map_err(map_err)
}

#[tauri::command]
fn save_user_profile(
    state: State<'_, ClientAppState>,
    profile: UserProfile,
) -> Result<UserProfile, String> {
    state.core.save_user_profile(&profile).map_err(map_err)
}

#[tauri::command]
fn get_client_preferences(state: State<'_, ClientAppState>) -> Result<ClientPreferences, String> {
    state.core.get_client_preferences().map_err(map_err)
}

#[tauri::command]
fn save_client_preferences(
    state: State<'_, ClientAppState>,
    preferences: ClientPreferences,
) -> Result<ClientPreferences, String> {
    state
        .core
        .save_client_preferences(&preferences)
        .map_err(map_err)
}

#[tauri::command]
fn update_conversation_prefs(
    state: State<'_, ClientAppState>,
    input: UpdatePrefsInput,
) -> Result<(), String> {
    let muted_until_ms = resolved_muted_until(&input);
    state
        .core
        .store()
        .update_conversation_prefs(
            &input.conversation_id,
            input.is_pinned,
            muted_until_ms,
            input.marked_unread,
        )
        .map_err(map_err)
}

#[tauri::command]
fn clear_conversation_messages(
    state: State<'_, ClientAppState>,
    conversation_id: String,
) -> Result<usize, String> {
    state
        .core
        .clear_conversation_messages(&conversation_id)
        .map_err(map_err)
}

#[tauri::command]
fn delete_conversation(
    state: State<'_, ClientAppState>,
    conversation_id: String,
) -> Result<bool, String> {
    state
        .core
        .delete_conversation(&conversation_id)
        .map_err(map_err)
}

#[tauri::command]
fn switch_tls_profile(
    state: State<'_, ClientAppState>,
    target: TlsProfile,
) -> Result<TlsSwitchResult, String> {
    state.core.switch_tls_profile(target).map_err(map_err)
}

#[tauri::command]
fn set_server_url(state: State<'_, ClientAppState>, url: String) -> Result<SystemStatus, String> {
    state.core.set_server_url(&url).map_err(map_err)
}

#[tauri::command]
fn get_security_panel_status(
    state: State<'_, ClientAppState>,
) -> Result<SecurityPanelStatus, String> {
    state.core.security_panel_status().map_err(map_err)
}

#[tauri::command]
async fn probe_tls_endpoint(
    state: State<'_, ClientAppState>,
    endpoint: Option<String>,
    target: TlsProfile,
) -> Result<TlsProbeResult, String> {
    Ok(state
        .core
        .probe_tls_endpoint(endpoint.as_deref(), target)
        .await)
}

#[tauri::command]
async fn benchmark_tls_handshakes(
    state: State<'_, ClientAppState>,
    standard_url: Option<String>,
    experimental_url: Option<String>,
    rounds: Option<usize>,
) -> Result<TlsHandshakeBenchmarkResult, String> {
    Ok(state
        .core
        .benchmark_tls_handshakes(
            standard_url.as_deref(),
            experimental_url.as_deref(),
            rounds.unwrap_or(5),
        )
        .await)
}

#[tauri::command]
fn compute_quantum_fingerprint(
    state: State<'_, ClientAppState>,
    peer_user_id: String,
    peer_device_id: String,
) -> Result<QuantumFingerprintView, String> {
    state
        .core
        .compute_quantum_fingerprint(&peer_user_id, &peer_device_id)
        .map_err(map_err)
}

#[tauri::command]
fn clear_media_cache(state: State<'_, ClientAppState>) -> Result<usize, String> {
    state.core.media_cache().clear_all().map_err(map_err)
}

#[tauri::command]
fn list_local_audit_logs(
    state: State<'_, ClientAppState>,
    limit: Option<usize>,
) -> Result<Vec<LocalAuditEntry>, String> {
    state
        .core
        .list_local_audit_logs(limit.unwrap_or(50))
        .map_err(map_err)
}

#[tauri::command]
fn mark_conversation_read(
    state: State<'_, ClientAppState>,
    conversation_id: String,
) -> Result<Option<i64>, String> {
    state
        .core
        .mark_conversation_read(&conversation_id)
        .map_err(map_err)
}

#[tauri::command]
fn send_attachment(
    state: State<'_, ClientAppState>,
    conversation_id: String,
    file_name: String,
    mime_type: String,
    bytes: Vec<u8>,
) -> Result<LocalMessage, String> {
    state
        .core
        .send_attachment_message(&conversation_id, &file_name, &mime_type, &bytes)
        .map_err(map_err)
}

#[tauri::command]
fn read_cached_media(
    state: State<'_, ClientAppState>,
    object_id: String,
) -> Result<Option<Vec<u8>>, String> {
    state.core.read_cached_media(&object_id).map_err(map_err)
}

#[tauri::command]
fn list_stickers(state: State<'_, ClientAppState>) -> Result<Vec<LocalSticker>, String> {
    state.core.list_stickers().map_err(map_err)
}

#[tauri::command]
fn read_sticker_bytes(
    state: State<'_, ClientAppState>,
    sticker_id: String,
) -> Result<Option<Vec<u8>>, String> {
    state.core.read_sticker_bytes(&sticker_id).map_err(map_err)
}

#[tauri::command]
fn add_sticker_from_media(
    state: State<'_, ClientAppState>,
    object_id: String,
    file_name: String,
) -> Result<LocalSticker, String> {
    state
        .core
        .add_sticker_from_media(&object_id, &file_name)
        .map_err(map_err)
}

#[tauri::command]
fn remove_sticker(state: State<'_, ClientAppState>, sticker_id: String) -> Result<bool, String> {
    state.core.remove_sticker(&sticker_id).map_err(map_err)
}

#[tauri::command]
fn send_sticker(
    state: State<'_, ClientAppState>,
    conversation_id: String,
    sticker_id: String,
    reply_to_message_id: Option<String>,
) -> Result<LocalMessage, String> {
    state
        .core
        .send_sticker_message(&conversation_id, &sticker_id, reply_to_message_id)
        .map_err(map_err)
}

/// 单方批量删除会话内选中的消息（仅本机，不影响其他成员）。
#[tauri::command]
fn delete_messages(
    state: State<'_, ClientAppState>,
    conversation_id: String,
    message_ids: Vec<String>,
) -> Result<usize, String> {
    state
        .core
        .delete_messages_for_me(&conversation_id, message_ids)
        .map_err(map_err)
}

/// 为指定消息创建本地收藏快照（重复收藏幂等）。
#[tauri::command]
fn add_favorite(
    state: State<'_, ClientAppState>,
    message_id: String,
) -> Result<LocalFavorite, String> {
    state.core.add_favorite(&message_id).map_err(map_err)
}

/// 按收藏时间倒序列出本地收藏快照。
#[tauri::command]
fn list_favorites(state: State<'_, ClientAppState>) -> Result<Vec<LocalFavorite>, String> {
    state.core.list_favorites().map_err(map_err)
}

/// 移除一条本地收藏记录。
#[tauri::command]
fn remove_favorite(state: State<'_, ClientAppState>, favorite_id: String) -> Result<bool, String> {
    state.core.remove_favorite(&favorite_id).map_err(map_err)
}

/// 将选中消息合并为「聊天记录」卡片转发到目标会话列表。
#[tauri::command]
fn forward_messages(
    state: State<'_, ClientAppState>,
    source_conversation_id: String,
    message_ids: Vec<String>,
    target_conversation_ids: Vec<String>,
) -> Result<Vec<LocalMessage>, String> {
    state
        .core
        .forward_messages(
            &source_conversation_id,
            &message_ids,
            &target_conversation_ids,
        )
        .map_err(map_err)
}

#[tauri::command]
fn parse_deep_link(raw_url: String) -> Option<DeepLinkAction> {
    parse_yusuo_deep_link(&raw_url)
}

/// 接收来自 Android Intent / iOS URL Scheme 的 `yusuo://` 深度链接（冷启动或热启动）。
///
/// 合法链接会进入待处理队列并向前端广播 `yusuo://deep-link` 事件；非法链接直接忽略。
#[tauri::command]
fn receive_deep_link(
    state: State<'_, ClientAppState>,
    app: tauri::AppHandle,
    raw_url: String,
) -> Option<DeepLinkAction> {
    let action = parse_yusuo_deep_link(&raw_url)?;
    if let Ok(mut guard) = state.pending_deep_link.lock() {
        *guard = Some(raw_url.clone());
    }
    let _ = app.emit("yusuo://deep-link", raw_url);
    Some(action)
}

/// 取出冷启动阶段缓存的待处理深度链接（前端挂载完成后消费一次）。
#[tauri::command]
fn take_pending_deep_link(state: State<'_, ClientAppState>) -> Option<String> {
    state
        .pending_deep_link
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
}

/// 校验移动端推送唤醒载荷（# SECURITY: 拒绝任何携带聊天正文字段的负载）。
#[tauri::command]
fn parse_push_payload(raw_json: String) -> Result<PushWakePayload, String> {
    parse_push_wake_payload(&raw_json)
}

/// 保存移动端离线推送令牌登记（仅本机持久化）。
#[tauri::command]
fn save_push_registration(
    state: State<'_, ClientAppState>,
    provider: String,
    token: String,
) -> Result<serde_json::Value, String> {
    state
        .core
        .save_push_registration(&provider, &token)
        .map_err(map_err)
}

/// 读取本机移动端推送令牌登记。
#[tauri::command]
fn get_push_registration(
    state: State<'_, ClientAppState>,
) -> Result<Option<serde_json::Value>, String> {
    state.core.get_push_registration().map_err(map_err)
}

/// 前台恢复 / 重连后执行一次 O(1) 云端增量同步并返回最新同步游标。
#[tauri::command]
async fn sync_now(state: State<'_, ClientAppState>) -> Result<i64, String> {
    state.core.sync_delta_once().await.map_err(map_err)
}

/// 注册普通用户账号（成功后由前端继续调用 `login_account` 自动登录）。
#[tauri::command]
async fn register_account(
    state: State<'_, ClientAppState>,
    username: String,
    password: String,
    display_name: String,
    email: Option<String>,
) -> Result<serde_json::Value, String> {
    state
        .core
        .register_account(&username, &password, &display_name, email.as_deref())
        .await
        .map_err(map_err)
}

/// 账号口令登录云端并建立 15 分钟内存会话。
#[tauri::command]
async fn login_account(
    state: State<'_, ClientAppState>,
    username: String,
    password: String,
) -> Result<SystemStatus, String> {
    state
        .core
        .login_with_password(&username, &password)
        .await
        .map_err(map_err)
}

/// 注销云端会话并清除内存令牌（本地聊天记录与草稿保留）。
#[tauri::command]
async fn logout_account(state: State<'_, ClientAppState>) -> Result<(), String> {
    state.core.logout().await.map_err(map_err)
}

/// 读取云端 5 GB 个人云盘文件列表与配额。
#[tauri::command]
async fn list_drive_files(state: State<'_, ClientAppState>) -> Result<serde_json::Value, String> {
    state.core.list_drive_files().await.map_err(map_err)
}

/// 读取/初始化本机真实设备身份与 Vault KEM 密钥状态（不含私钥）。
#[tauri::command]
fn vault_local_key(state: State<'_, ClientAppState>) -> Result<serde_json::Value, String> {
    state.core.vault_local_key().map_err(map_err)
}

/// 生成并发布当前设备签名的 Vault KEM 公钥包（ML-DSA-65 + Ed25519 混合签名）。
#[tauri::command]
async fn vault_publish_key(state: State<'_, ClientAppState>) -> Result<serde_json::Value, String> {
    state.core.publish_vault_key().await.map_err(map_err)
}

/// 从云端目录拉取并验签指定用户的 Vault 公钥包，写入本地 peer_cache。
#[tauri::command]
async fn vault_refresh_peer_keys(
    state: State<'_, ClientAppState>,
    user_id: String,
    accept_key_change: Option<bool>,
) -> Result<serde_json::Value, String> {
    state
        .core
        .vault_refresh_peer_keys(&user_id, accept_key_change.unwrap_or(false))
        .await
        .map_err(map_err)
}

/// 列出本地 peer_cache 中缓存的对端 Vault 公钥记录。
#[tauri::command]
fn vault_list_peer_keys(state: State<'_, ClientAppState>) -> Result<serde_json::Value, String> {
    state
        .core
        .vault_list_peer_keys()
        .map(|items| serde_json::json!({ "items": items }))
        .map_err(map_err)
}

/// 用户核对指纹后标记对端公钥为物理核验通过。
#[tauri::command]
fn vault_verify_peer_key(
    state: State<'_, ClientAppState>,
    user_id: String,
    device_id: String,
    expected_kem_fingerprint_sha256: String,
    expected_signer_fingerprint_sha256: Option<String>,
) -> Result<serde_json::Value, String> {
    state
        .core
        .vault_verify_peer_key(
            &user_id,
            &device_id,
            &expected_kem_fingerprint_sha256,
            expected_signer_fingerprint_sha256.as_deref(),
        )
        .and_then(|record| serde_json::to_value(record).map_err(Into::into))
        .map_err(map_err)
}

/// 本地加密并上传保险箱文件（4 MiB 分块 AES-256-GCM，密文直传服务端代理）。
#[tauri::command]
async fn vault_upload_file(
    state: State<'_, ClientAppState>,
    path: String,
    name: Option<String>,
) -> Result<serde_json::Value, String> {
    state
        .core
        .vault_upload_file(std::path::Path::new(&path), name.as_deref())
        .await
        .map_err(map_err)
}

/// 下载本人保险箱密文并用安全区私钥解密到指定输出路径。
#[tauri::command]
async fn vault_download_file(
    state: State<'_, ClientAppState>,
    file_id: String,
    output_path: String,
) -> Result<serde_json::Value, String> {
    state
        .core
        .vault_download_file(&file_id, std::path::Path::new(&output_path))
        .await
        .map_err(map_err)
}

/// 从 peer_cache 选择接收方签名公钥，重封装 DEK 并创建免口令分享授权。
#[tauri::command]
async fn vault_share_file(
    state: State<'_, ClientAppState>,
    file_id: String,
    recipient_user_id: String,
    recipient_device_id: Option<String>,
    allow_unverified_recipient_key: Option<bool>,
    ttl_seconds: Option<u64>,
) -> Result<serde_json::Value, String> {
    state
        .core
        .vault_share_file(
            &file_id,
            &recipient_user_id,
            recipient_device_id.as_deref(),
            allow_unverified_recipient_key.unwrap_or(false),
            ttl_seconds,
        )
        .await
        .map_err(map_err)
}

/// 列出本人收到/发出的有效保险箱授权。
#[tauri::command]
async fn vault_list_shares(
    state: State<'_, ClientAppState>,
    direction: Option<String>,
) -> Result<serde_json::Value, String> {
    state
        .core
        .vault_list_shares(direction.as_deref().unwrap_or("received"))
        .await
        .map_err(map_err)
}

/// 撤销本人发出的保险箱授权。
#[tauri::command]
async fn vault_revoke_share(
    state: State<'_, ClientAppState>,
    grant_id: String,
) -> Result<serde_json::Value, String> {
    state
        .core
        .vault_revoke_share(&grant_id)
        .await
        .map_err(map_err)
}

/// 下载并解密好友分享的保险箱文件（只取接收方专属信封与同一原密文）。
#[tauri::command]
async fn vault_download_shared_file(
    state: State<'_, ClientAppState>,
    grant_id: String,
    output_path: String,
) -> Result<serde_json::Value, String> {
    state
        .core
        .vault_download_shared_file(&grant_id, std::path::Path::new(&output_path))
        .await
        .map_err(map_err)
}

/// 调用云端唯一 AI 网关并返回聚合后的回答文本。
#[tauri::command]
async fn ai_chat(
    state: State<'_, ClientAppState>,
    messages: serde_json::Value,
) -> Result<serde_json::Value, String> {
    state.core.ai_chat_collect(messages).await.map_err(map_err)
}

/// 超管：读取系统健康与对象存储水位。
#[tauri::command]
async fn admin_system_health(
    state: State<'_, ClientAppState>,
) -> Result<serde_json::Value, String> {
    state.core.admin_system_health().await.map_err(map_err)
}

/// 超管：读取唯一 AI 提供商脱敏配置。
#[tauri::command]
async fn admin_ai_config(state: State<'_, ClientAppState>) -> Result<serde_json::Value, String> {
    state.core.admin_ai_config().await.map_err(map_err)
}

/// 超管：分页列出全站用户。
#[tauri::command]
async fn admin_list_users(
    state: State<'_, ClientAppState>,
    limit: Option<usize>,
) -> Result<serde_json::Value, String> {
    state
        .core
        .admin_list_users(limit.unwrap_or(50))
        .await
        .map_err(map_err)
}

/// 超管：检索全站安全审计日志。
#[tauri::command]
async fn admin_audit_logs(
    state: State<'_, ClientAppState>,
    limit: Option<usize>,
) -> Result<serde_json::Value, String> {
    state
        .core
        .admin_audit_logs(limit.unwrap_or(30))
        .await
        .map_err(map_err)
}

/// 读取指定群组 5 GB 沙箱状态与配额消耗。
#[tauri::command]
async fn sandbox_status(
    state: State<'_, ClientAppState>,
    group_id: String,
) -> Result<serde_json::Value, String> {
    state.core.sandbox_status(&group_id).await.map_err(map_err)
}

/// 读取指定群组沙箱三维容量预检。
#[tauri::command]
async fn sandbox_preflight(
    state: State<'_, ClientAppState>,
    group_id: String,
) -> Result<serde_json::Value, String> {
    state
        .core
        .sandbox_preflight(&group_id)
        .await
        .map_err(map_err)
}

/// 群主自助开启指定群组 5 GB 沙箱。
#[tauri::command]
async fn sandbox_enable(
    state: State<'_, ClientAppState>,
    group_id: String,
) -> Result<serde_json::Value, String> {
    state.core.sandbox_enable(&group_id).await.map_err(map_err)
}

/// 群主/管理员立即快照并休眠群沙箱。
#[tauri::command]
async fn sandbox_stop(
    state: State<'_, ClientAppState>,
    group_id: String,
) -> Result<serde_json::Value, String> {
    state.core.sandbox_stop(&group_id).await.map_err(map_err)
}

/// 执行群沙箱 `/terminal` 命令并返回最终卡片结果。
#[tauri::command]
async fn sandbox_exec(
    state: State<'_, ClientAppState>,
    group_id: String,
    command: String,
) -> Result<serde_json::Value, String> {
    state
        .core
        .sandbox_exec(&group_id, &command)
        .await
        .map_err(map_err)
}

/// 浏览群沙箱工作区目录。
#[tauri::command]
async fn sandbox_list_files(
    state: State<'_, ClientAppState>,
    group_id: String,
    path: Option<String>,
) -> Result<serde_json::Value, String> {
    state
        .core
        .sandbox_list_files(&group_id, path.as_deref().unwrap_or("/"))
        .await
        .map_err(map_err)
}

/// 超管列出全部群组沙箱与出网策略。
#[tauri::command]
async fn admin_list_sandboxes(
    state: State<'_, ClientAppState>,
) -> Result<serde_json::Value, String> {
    state.core.admin_list_sandboxes().await.map_err(map_err)
}

/// 超管一键切换群组沙箱出网策略。
#[tauri::command]
async fn admin_set_sandbox_egress(
    state: State<'_, ClientAppState>,
    group_id: String,
    policy: String,
    reason: Option<String>,
) -> Result<serde_json::Value, String> {
    state
        .core
        .admin_set_sandbox_egress(&group_id, &policy, reason.as_deref())
        .await
        .map_err(map_err)
}

/// 超管立即强制停止并暂停目标群组沙箱。
#[tauri::command]
async fn admin_force_stop_sandbox(
    state: State<'_, ClientAppState>,
    group_id: String,
) -> Result<serde_json::Value, String> {
    state
        .core
        .admin_force_stop_sandbox(&group_id)
        .await
        .map_err(map_err)
}

/// 在系统终端中一键启动 `yusuo sandbox shell`（Windows Terminal / Terminal.app / Linux 终端）。
#[tauri::command]
fn open_sandbox_terminal(
    group_id: String,
    mode: Option<String>,
    session: Option<String>,
) -> Result<(), String> {
    let gid = group_id.trim();
    if gid.is_empty()
        || gid.len() > 64
        || !gid
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err("群组 ID 格式不合法".to_string());
    }
    let normalized_mode = mode.unwrap_or_else(|| "shell".to_string());
    if !matches!(normalized_mode.as_str(), "shell" | "pair" | "watch") {
        return Err("终端模式只能是 shell / pair / watch".to_string());
    }
    let normalized_session = session.unwrap_or_else(|| "main".to_string());
    if normalized_session.is_empty()
        || normalized_session.len() > 32
        || !normalized_session
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        return Err("tmux 会话名格式不合法".to_string());
    }
    // SECURITY: 所有参数都经过白名单校验后才拼入终端启动命令，杜绝 shell 元字符注入。
    let mut shell_command = format!("yusuo sandbox shell {gid}");
    match normalized_mode.as_str() {
        "pair" => shell_command.push_str(&format!(" --pair {normalized_session}")),
        "watch" => shell_command.push_str(&format!(" --watch {normalized_session}")),
        _ => {}
    }

    #[cfg(target_os = "windows")]
    {
        let launched = std::process::Command::new("wt.exe")
            .args(["pwsh", "-NoExit", "-Command", &shell_command])
            .spawn();
        if launched.is_err() {
            std::process::Command::new("pwsh.exe")
                .args(["-NoExit", "-Command", &shell_command])
                .spawn()
                .map_err(|err| format!("无法启动本地终端：{err}"))?;
        }
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        let script = format!("tell application \"Terminal\" to do script \"{shell_command}\"");
        std::process::Command::new("osascript")
            .args(["-e", &script])
            .spawn()
            .map_err(|err| format!("无法启动 Terminal.app：{err}"))?;
        return Ok(());
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("x-terminal-emulator")
            .args(["-e", "sh", "-lc", &shell_command])
            .spawn()
            .map_err(|err| format!("无法启动本地终端：{err}"))?;
        return Ok(());
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = shell_command;
        return Err("移动端不支持唤起本机 PTY 终端，请使用桌面端".to_string());
    }
    #[allow(unreachable_code)]
    Err("当前平台不支持唤起本地终端".to_string())
}

/// 当本地 SQLite 尚为空库时注入个人备忘（文件传输助手）与演示研发群，方便首开体验 FTS5 检索与 Markdown。
fn seed_initial_local_workspace(core: &YusuoCore) {
    let existing = core.list_conversations().unwrap_or_default();
    if !existing.is_empty() {
        return;
    }
    let now = Utc::now().timestamp_millis();
    let _ = core.store().upsert_conversation(&LocalConversation {
        id: "self-memo".to_string(),
        conv_type: "self".to_string(),
        title: "文件传输助手".to_string(),
        is_pinned: true,
        muted_until_ms: None,
        marked_unread: false,
        unread_count: 0,
        has_mention: false,
        last_seq: 1,
        last_read_seq: 1,
        last_message_preview: Some("跨桌面端与移动端同步备忘、截图与 5 GB 云盘文件".to_string()),
        last_message_at_ms: Some(now),
        e2ee_enabled: false,
    });
    let _ = core.store().upsert_conversation(&LocalConversation {
        id: "grp-yusuo-core".to_string(),
        conv_type: "group".to_string(),
        title: "语梭抗量子架构群".to_string(),
        is_pinned: false,
        muted_until_ms: None,
        marked_unread: false,
        unread_count: 1,
        has_mention: true,
        last_seq: 2,
        last_read_seq: 1,
        last_message_preview: Some(
            "@你 已切换私有读写 COS server_proxy 模式与 FTS5 检索".to_string(),
        ),
        last_message_at_ms: Some(now - 30_000),
        e2ee_enabled: false,
    });

    let _ = core.store().upsert_messages_batch(&[
        LocalMessage {
            id: "seed-msg-01".to_string(),
            conversation_id: "self-memo".to_string(),
            seq: Some(1),
            client_msg_id: "seed-client-01".to_string(),
            sender_id: "local-self".to_string(),
            sender_name: "我".to_string(),
            msg_type: "text".to_string(),
            delivery_origin: "server".to_string(),
            hlc_ts: format!("{now}:1"),
            local_status: "sent".to_string(),
            content_plain: Some(
                "欢迎使用 **语梭 Yusuo**（Tauri v2 桌面+移动统一客户端）。\n\n支持离线 SQLite **FTS5** 中文与代码检索：\n```powershell\nyusuo status --json\nyusuo search \"部署脚本\" --json\n```"
                    .to_string(),
            ),
            mentions_json: None,
            reactions_json: None,
            recalled_at_ms: None,
            created_at_ms: now - 60_000,
            attachment_json: None,
            reply_to_msg_id: None,
        },
        LocalMessage {
            id: "seed-msg-02".to_string(),
            conversation_id: "grp-yusuo-core".to_string(),
            seq: Some(1),
            client_msg_id: "seed-client-02".to_string(),
            sender_id: "peer-arch".to_string(),
            sender_name: "架构守护".to_string(),
            msg_type: "text".to_string(),
            delivery_origin: "server".to_string(),
            hlc_ts: format!("{now}:2"),
            local_status: "sent".to_string(),
            content_plain: Some(
                "服务端 Stage 0–5 已就绪：默认 `:443` 使用 `X25519MLKEM768`，私有对象存储仅由服务端经广州免费内网流式代理。".to_string(),
            ),
            mentions_json: None,
            reactions_json: None,
            recalled_at_ms: None,
            created_at_ms: now - 45_000,
            attachment_json: None,
            reply_to_msg_id: None,
        },
    ]);
}

/// Tauri v2 桌面端与移动端统一启动入口。
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default()
        .setup(|app| {
            let app_data_dir = app
                .path()
                .app_local_data_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("yusuo_client"));

            #[cfg(any(target_os = "android", target_os = "ios"))]
            let platform = PlatformKind::Mobile;
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            let platform = PlatformKind::Desktop;

            let server_url = std::env::var("YUSUO_SERVER_URL")
                .unwrap_or_else(|_| "https://yusuo.online".to_string());
            let core = Arc::new(
                YusuoCore::init(CoreConfig::new(app_data_dir, server_url, platform))
                    .map_err(|e| std::io::Error::other(e.to_string()))?,
            );
            seed_initial_local_workspace(&core);

            // 将 Core 内部广播事件转发给前端 WebView
            let handle_for_events = app.handle().clone();
            let mut rx = core.subscribe_events();
            tauri::async_runtime::spawn(async move {
                while let Ok(ev) = rx.recv().await {
                    let _ = handle_for_events.emit("yusuo://event", ev);
                }
            });

            // SECURITY: 仅桌面端启动 127.0.0.1:<随机端口> 本地 API + MCP Server；移动端完全剔除此路径
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            let local_server_slot = {
                let slot: Mutex<Option<RunningLocalApiServer>> = Mutex::new(None);
                let core_clone = core.clone();
                let disc_path = default_discovery_path().ok();
                if let Ok(running) =
                    tauri::async_runtime::block_on(start_local_api_server(core_clone, disc_path))
                {
                    if let Ok(mut guard) = slot.lock() {
                        *guard = Some(running);
                    }
                }
                slot
            };

            app.manage(ClientAppState {
                core,
                pending_deep_link: Mutex::new(None),
                #[cfg(not(any(target_os = "android", target_os = "ios")))]
                _local_server: local_server_slot,
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_system_status,
            list_conversations,
            list_friends,
            send_friend_request,
            respond_friend_request,
            create_direct_conversation,
            create_group_conversation,
            list_messages,
            send_message,
            toggle_message_reaction,
            delete_conversation,
            clear_conversation_messages,
            recall_message,
            search_messages,
            set_draft,
            list_drafts,
            get_user_profile,
            save_user_profile,
            get_client_preferences,
            save_client_preferences,
            update_conversation_prefs,
            switch_tls_profile,
            set_server_url,
            get_security_panel_status,
            probe_tls_endpoint,
            benchmark_tls_handshakes,
            compute_quantum_fingerprint,
            clear_media_cache,
            list_local_audit_logs,
            mark_conversation_read,
            send_attachment,
            read_cached_media,
            list_stickers,
            read_sticker_bytes,
            add_sticker_from_media,
            remove_sticker,
            send_sticker,
            delete_messages,
            add_favorite,
            list_favorites,
            remove_favorite,
            forward_messages,
            register_account,
            login_account,
            logout_account,
            list_drive_files,
            vault_local_key,
            vault_publish_key,
            vault_refresh_peer_keys,
            vault_list_peer_keys,
            vault_verify_peer_key,
            vault_upload_file,
            vault_download_file,
            vault_share_file,
            vault_list_shares,
            vault_revoke_share,
            vault_download_shared_file,
            ai_chat,
            admin_system_health,
            admin_ai_config,
            admin_list_users,
            admin_audit_logs,
            sandbox_status,
            sandbox_preflight,
            sandbox_enable,
            sandbox_stop,
            sandbox_exec,
            sandbox_list_files,
            admin_list_sandboxes,
            admin_set_sandbox_egress,
            admin_force_stop_sandbox,
            open_sandbox_terminal,
            parse_deep_link,
            receive_deep_link,
            take_pending_deep_link,
            parse_push_payload,
            save_push_registration,
            get_push_registration,
            sync_now,
        ]);

    if let Err(err) = builder.run(tauri::generate_context!()) {
        eprintln!("Yusuo Tauri runtime exited with error: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::{resolved_muted_until, UpdatePrefsInput};

    fn base_input() -> UpdatePrefsInput {
        UpdatePrefsInput {
            conversation_id: "conv-test".to_string(),
            is_pinned: None,
            muted_until_ms: None,
            clear_muted: None,
            marked_unread: None,
        }
    }

    #[test]
    fn muted_preferences_distinguish_clear_from_no_change() {
        assert_eq!(resolved_muted_until(&base_input()), None);
        assert_eq!(
            resolved_muted_until(&UpdatePrefsInput {
                muted_until_ms: Some(123),
                ..base_input()
            }),
            Some(Some(123))
        );
        assert_eq!(
            resolved_muted_until(&UpdatePrefsInput {
                clear_muted: Some(true),
                ..base_input()
            }),
            Some(None)
        );
    }
}
