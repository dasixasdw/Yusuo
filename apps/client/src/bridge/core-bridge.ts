/**
 * 模块职责: 封装桌面/移动端统一的 Tauri v2 IPC 桥接层（直连静态链接的 crates/yusuo-core），
 *          并在非 Tauri 浏览器预览模式下提供等价的内存演示核心便于界面联调与回归。
 * 关键依赖: @tauri-apps/api/core。
 * 安全不变量: 前端 UI 层绝不直连 SQLite 或对象存储；所有核心数据、FTS5 检索与抗量子 TLS 切换统一经本桥接交由 Rust Core 执行。
 */

import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

export type PlatformKind = "desktop" | "mobile";
export type TlsProfile = "x25519mlkem768" | "x25519-polarlac";

export interface LruCacheStats {
  cap_bytes: number;
  used_bytes: number;
  item_count: number;
}

export interface SystemStatus {
  version: string;
  platform: PlatformKind;
  server_url: string;
  logged_in: boolean;
  current_user_id?: string | null;
  current_username: string | null;
  current_role: string | null;
  local_sync_cursor: number;
  tls_profile: TlsProfile;
  negotiated_tls_group: string;
  local_api_address: string | null;
  media_cache: LruCacheStats;
  display_name?: string | null;
  must_change_password?: boolean;
  token_expires_at_ms?: number | null;
}

export interface LocalConversation {
  id: string;
  type: "direct" | "group" | "self" | string;
  title: string;
  is_pinned: boolean;
  muted_until_ms: number | null;
  marked_unread: boolean;
  unread_count: number;
  has_mention: boolean;
  last_seq: number;
  last_read_seq: number;
  last_message_preview: string | null;
  last_message_at_ms: number | null;
  e2ee_enabled: boolean;
}

export interface FriendListItem {
  friendship_id: string;
  friend_user_id: string;
  username: string;
  display_name: string;
  presence: string;
  created_at: string;
}

export interface IncomingFriendRequest {
  id: string;
  requester_id: string;
  addressee_id: string;
  status: string;
  note: string | null;
  created_at: string;
  updated_at: string;
}

export interface FriendListPayload {
  friends: FriendListItem[];
  incoming_requests: IncomingFriendRequest[];
}

export interface AttachmentMeta {
  kind: "image" | "video" | "file" | string;
  file_name: string;
  mime_type: string;
  size_bytes: number;
  sha256: string;
  object_id: string;
  sticker_id?: string | null;
}

export interface LocalMessage {
  id: string;
  conversation_id: string;
  seq: number | null;
  client_msg_id: string;
  sender_id: string;
  sender_name: string;
  msg_type: string;
  delivery_origin: string;
  hlc_ts: string;
  local_status: "sending" | "sent" | "failed" | string;
  content_plain: string | null;
  mentions_json: string | null;
  reactions_json: string | null;
  recalled_at_ms: number | null;
  created_at_ms: number;
  attachment_json?: string | null;
  reply_to_msg_id?: string | null;
}

export interface MessageReaction {
  emoji: string;
  count: number;
  reacted_by_me?: boolean;
}

export interface SendMessageOptions {
  mentionsJson?: string | null;
  replyToMessageId?: string | null;
}

export interface LocalSticker {
  id: string;
  file_name: string;
  mime_type: string;
  size_bytes: number;
  sha256: string;
  created_at_ms: number;
  last_used_at_ms: number | null;
}

export interface SendStickerOptions {
  replyToMessageId?: string | null;
}

export interface LocalFavorite {
  id: string;
  source_conversation_id: string;
  source_message_id: string;
  source_sender_name: string;
  source_created_at_ms: number;
  msg_type: string;
  content_snapshot: string | null;
  attachment_json: string | null;
  created_at_ms: number;
}

export interface ForwardRecord {
  sender_name: string;
  msg_type: string;
  content: string;
  created_at_ms: number;
}

export interface ForwardBundle {
  title: string;
  records: ForwardRecord[];
}

export interface SearchHit {
  message: LocalMessage;
  snippet: string;
}

export interface UserProfile {
  display_name: string;
  signature: string;
  region: string;
  avatar_data_url: string | null;
}

export interface ClientPreferences {
  enter_to_send: boolean;
  show_message_preview: boolean;
  auto_mark_read_on_open: boolean;
  show_unread_badge: boolean;
}

export interface ConversationDraft {
  conversation_id: string;
  draft_text: string;
  updated_at_ms: number;
}

export interface TlsSwitchResult {
  tls_profile: TlsProfile;
  relogin_required: boolean;
  local_data_preserved: boolean;
}

export interface TlsProbeResult {
  endpoint: string;
  expected_profile: TlsProfile;
  ok: boolean;
  negotiated_tls_group: string;
  latency_ms: number;
  key_exchange_overhead_bytes: number;
  error_code: string | null;
  message: string;
}

export interface TlsBenchmarkChannelResult {
  profile: TlsProfile;
  endpoint: string;
  rounds: number;
  succeeded: number;
  avg_ms: number | null;
  min_ms: number | null;
  max_ms: number | null;
  negotiated_tls_group: string;
  key_exchange_overhead_bytes: number;
  error_code: string | null;
  samples_ms: number[];
}

export interface TlsHandshakeBenchmarkResult {
  measured_at: string;
  standard: TlsBenchmarkChannelResult;
  experimental: TlsBenchmarkChannelResult;
}

export interface SecurityPanelStatus {
  transport_path: string;
  tls_profile: TlsProfile;
  negotiated_tls_group: string;
  tls_group_verified: boolean;
  device_id: string;
  ed25519_fingerprint: string;
  mldsa65_fingerprint: string;
  key_protection: string;
  vault_kem_fingerprint: string | null;
  verified_peer_count: number;
  total_peer_count: number;
  server_url: string;
}

export interface QuantumFingerprintView {
  peer_user_id: string;
  peer_device_id: string;
  digest_hex: string;
  numeric_groups: string[];
  lattice_seed: number[];
  physically_verified: boolean;
  key_changed_conflict: boolean;
}

export interface StorageQuota {
  quota_bytes: number;
  used_bytes: number;
  reserved_bytes: number;
  available_bytes: number;
  access_mode: string;
}

export interface DriveFileItem {
  id: string;
  parent_id: string | null;
  name: string;
  is_folder: boolean;
  is_vault: boolean;
  status: string;
  sha256: string | null;
  mime_type: string | null;
  size_bytes: number;
  content_endpoint: string | null;
  trashed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface DriveFilesPayload {
  items: DriveFileItem[];
  quota: StorageQuota;
}

/** Stage 9：可公开交换的保险箱 KEM 公钥包（X25519 + ML-KEM-768），不含任何私钥材料。 */
export interface VaultPublicKeyBundle {
  format: string;
  version: number;
  algorithm: string;
  x25519_public_key_b64: string;
  mlkem768_public_key_b64: string;
  fingerprint_sha256: string;
}

/** Stage 9：由设备 Ed25519 + ML-DSA-65 混合签名密钥签名的 Vault KEM 公钥包。 */
export interface VaultSignedPublicKeyBundle {
  format: string;
  version: number;
  bundle: VaultPublicKeyBundle;
  user_id: string;
  device_id: string;
  issued_at_ms: number;
  signer_ed25519_pub_b64: string;
  signer_mldsa65_pub_b64: string;
  signer_fingerprint_sha256: string;
  signature_ed25519_b64: string;
  signature_mldsa65_b64: string;
}

/** 本机 Vault KEM 密钥状态（仅公开材料，私钥永不导出）。 */
export interface VaultLocalKeyState {
  fingerprint_sha256: string;
  public_bundle: VaultPublicKeyBundle;
  key_protection: string;
  key_store: string;
  private_key_exported: boolean;
}

/** 发布签名公钥包的结果。 */
export interface VaultPublishKeyResult {
  published: boolean;
  signed_bundle: VaultSignedPublicKeyBundle;
  response: unknown;
}

/** 本地 peer_cache 中的一条对端 Vault 公钥信任记录。 */
export interface VaultPeerKeyRecord {
  peer_user_id: string;
  peer_device_id: string;
  ed25519_pub_b64: string;
  mldsa65_pub_b64: string;
  signer_fingerprint_sha256: string;
  kem_fingerprint_sha256: string;
  signed_bundle: VaultSignedPublicKeyBundle;
  physically_verified: boolean;
  trust_refreshed_at: number;
  revoked: boolean;
  allow_p2p: boolean;
  last_lan_addrs_json: string | null;
}

export interface VaultPeerKeysPayload {
  items: VaultPeerKeyRecord[];
}

/** 从云端目录拉取并验签指定用户公钥包的结果；key_changed 仅在显式接受变更后为 true。 */
export interface VaultRefreshPeerKeysResult {
  user_id: string;
  items: VaultPeerKeyRecord[];
  key_changed: boolean;
}

/** 加密上传结果（仅公开元数据，不含 DEK 或明文）。 */
export interface VaultUploadResult {
  status: "uploaded";
  file_id: string;
  name: string;
  drive_file: DriveFileItem;
  vault_id: string;
  owner_fingerprint_sha256: string;
  plaintext_size: number;
  ciphertext_size: number;
  plaintext_sha256: string;
  ciphertext_sha256: string;
  chunk_size_bytes: number;
  chunk_count: number;
  upload_strategy: string;
}

/** 保险箱解密完成后的完整性报告。 */
export interface VaultDecryptReport {
  envelope_version: string;
  vault_id: string;
  recipient_fingerprint_sha256: string;
  plaintext_size: number;
  ciphertext_size: number;
  plaintext_sha256: string;
  chunk_size_bytes: number;
  chunk_count: number;
  integrity_verified: boolean;
}

/** 解密本人保险箱文件的结果。 */
export interface VaultDownloadResult {
  status: "downloaded";
  file_id: string;
  output: string;
  report: VaultDecryptReport;
}

export type VaultShareDirection = "received" | "sent";

/** 保险箱免口令分享授权（接收方响应含专属信封与下载端点，发送方响应不含）。 */
export interface VaultShareItem {
  id: string;
  file_id: string;
  file_name: string;
  file_size_bytes: number;
  grantor_id: string;
  recipient_id: string;
  envelope_version: string;
  envelope_b64?: string | null;
  download_endpoint?: string | null;
  created_at: string;
  expires_at: string;
}

export interface VaultShareList {
  direction: VaultShareDirection;
  items: VaultShareItem[];
}

/** 创建分享授权的结果（包含所选接收方设备的已验签公钥指纹）。 */
export interface VaultShareResult {
  grant: VaultShareItem;
  file_id: string;
  vault_id: string;
  recipient_user_id: string;
  recipient_device_id: string;
  recipient_kem_fingerprint_sha256: string;
  recipient_signer_fingerprint_sha256: string;
  recipient_physically_verified: boolean;
  ttl_seconds: number;
}

export interface VaultRevokeShareResult {
  id: string;
  revoked_at: string;
}

/** 下载并解密好友分享的结果。 */
export interface VaultSharedDownloadResult {
  status: "downloaded";
  grant_id: string;
  file_id: string | null;
  file_name: string | null;
  grantor_id: string | null;
  expires_at: string | null;
  output: string;
  report: VaultDecryptReport;
}

export interface AiChatMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

export interface AiChatResult {
  content: string;
  model?: string | null;
  total_tokens?: number;
  tls_group?: string;
}

export interface AdminHealth {
  database_ready: boolean;
  storage_ready: boolean;
  storage_backend: string;
  storage_access_mode: string;
  storage_bucket_used_bytes: number;
  storage_bucket_capacity_bytes: number;
  storage_bucket_usage_ratio: number;
  storage_watermark_level: string;
  scheduler_running: boolean;
  ai_enabled: boolean;
  ai_default_model: string;
  total_users: number;
  active_users: number;
  active_super_admins: number;
  active_devices: number;
  audit_log_count: number;
  host_disk_total_gb?: number;
  host_disk_free_gb?: number;
}

export interface AdminAiConfig {
  enabled: boolean;
  provider_preset: string;
  base_url: string;
  default_model: string;
  temperature?: number;
  max_tokens?: number;
  daily_user_request_limit?: number;
  daily_user_token_limit?: number;
  content_moderation_enabled?: boolean;
  has_api_key: boolean;
  api_key_masked?: string | null;
  updated_at?: string | null;
}

export interface AdminUserSummary {
  id: string;
  username: string;
  display_name: string;
  role: string;
  status: string;
  must_change_password: boolean;
  drive_quota_bytes: number;
  drive_used_bytes: number;
}

export interface AdminUsersPayload {
  items: AdminUserSummary[];
  total: number;
  has_more: boolean;
}

export interface AdminAuditLog {
  id: string;
  actor_user_id: string;
  actor_device_id?: string | null;
  action: string;
  target_type: string;
  target_id: string;
  has_hybrid_signature?: boolean;
  client_ip?: string | null;
  tls_group?: string | null;
  created_at: string;
}

export interface AdminAuditPayload {
  items: AdminAuditLog[];
  has_more: boolean;
}

export interface SandboxStatus {
  group_id: string;
  enabled: boolean;
  status: string;
  image_tag: string;
  quota_bytes: number;
  used_bytes: number;
  reserved_bytes: number;
  egress_policy: string;
  container_id?: string | null;
  snapshot_key?: string | null;
  last_active_at?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  runner_available: boolean;
}

export interface SandboxPreflight {
  allowed: boolean;
  level: string;
  reason_code: string;
  message: string;
  metrics: {
    group_quota_gb: number;
    bucket_total_gb: number;
    bucket_used_gb: number;
    bucket_usage_pct: number;
    host_disk_free_gb: number;
    active_sandboxes: number;
    max_active_sandboxes: number;
    available_memory_mb: number;
  };
}

export interface SandboxFileEntry {
  name: string;
  path: string;
  is_dir: boolean;
  size_bytes: number;
}

export interface SandboxFileList {
  path: string;
  items: SandboxFileEntry[];
}

export interface SandboxExecResult {
  log_id: string;
  group_id: string;
  command: string;
  exit_code: number;
  duration_ms: number;
  stdout: string;
  stderr: string;
  truncated: boolean;
  status: string;
}

export interface SandboxListPayload {
  items: SandboxStatus[];
}

export interface CoreBridge {
  readonly isTauriRuntime: boolean;
  getSystemStatus(): Promise<SystemStatus>;
  getUserProfile(): Promise<UserProfile>;
  saveUserProfile(profile: UserProfile): Promise<UserProfile>;
  getClientPreferences(): Promise<ClientPreferences>;
  saveClientPreferences(preferences: ClientPreferences): Promise<ClientPreferences>;
  listConversations(): Promise<LocalConversation[]>;
  listFriends(): Promise<FriendListPayload>;
  sendFriendRequest(targetUserId: string, note?: string): Promise<IncomingFriendRequest>;
  respondFriendRequest(requestId: string, action: "accept" | "reject"): Promise<IncomingFriendRequest>;
  createDirectConversation(
    targetUserId: string,
    e2eeEnabled?: boolean,
    displayTitle?: string,
  ): Promise<LocalConversation>;
  createGroupConversation(
    title: string,
    memberIds: string[],
    e2eeEnabled?: boolean,
  ): Promise<LocalConversation>;
  listMessages(conversationId: string, limit?: number): Promise<LocalMessage[]>;
  sendMessage(
    conversationId: string,
    content: string,
    options?: SendMessageOptions,
  ): Promise<LocalMessage>;
  toggleMessageReaction(messageId: string, emoji: string): Promise<MessageReaction[]>;
  sendAttachment(conversationId: string, file: File): Promise<LocalMessage>;
  getMediaObjectUrl(objectId: string, mimeType: string): Promise<string | null>;
  listStickers(): Promise<LocalSticker[]>;
  addStickerFromMedia(objectId: string, fileName: string): Promise<LocalSticker>;
  getStickerObjectUrl(stickerId: string, mimeType: string): Promise<string | null>;
  removeSticker(stickerId: string): Promise<boolean>;
  sendStickerMessage(
    conversationId: string,
    stickerId: string,
    options?: SendStickerOptions,
  ): Promise<LocalMessage>;
  deleteMessages(conversationId: string, messageIds: string[]): Promise<number>;
  addFavorite(messageId: string): Promise<LocalFavorite>;
  listFavorites(): Promise<LocalFavorite[]>;
  removeFavorite(favoriteId: string): Promise<boolean>;
  forwardMessages(
    sourceConversationId: string,
    messageIds: string[],
    targetConversationIds: string[],
  ): Promise<LocalMessage[]>;
  markConversationRead(conversationId: string): Promise<void>;
  recallMessage(messageId: string): Promise<boolean>;
  searchMessages(q: string, conversationId?: string): Promise<SearchHit[]>;
  setDraft(conversationId: string, draftText: string): Promise<void>;
  listDrafts(): Promise<ConversationDraft[]>;
  updateConversationPrefs(
    conversationId: string,
    prefs: { is_pinned?: boolean; muted_until_ms?: number | null; marked_unread?: boolean },
  ): Promise<void>;
  clearConversationMessages(conversationId: string): Promise<number>;
  deleteConversation(conversationId: string): Promise<boolean>;
  switchTlsProfile(target: TlsProfile): Promise<TlsSwitchResult>;
  setServerUrl(url: string): Promise<SystemStatus>;
  getSecurityPanelStatus(): Promise<SecurityPanelStatus>;
  probeTlsEndpoint(target: TlsProfile, endpoint?: string): Promise<TlsProbeResult>;
  benchmarkTlsHandshakes(
    rounds?: number,
    standardUrl?: string,
    experimentalUrl?: string,
  ): Promise<TlsHandshakeBenchmarkResult>;
  computeQuantumFingerprint(
    peerUserId: string,
    peerDeviceId: string,
  ): Promise<QuantumFingerprintView>;
  clearMediaCache(): Promise<number>;
  registerAccount(
    username: string,
    password: string,
    displayName: string,
    email?: string,
  ): Promise<unknown>;
  loginAccount(username: string, password: string): Promise<SystemStatus>;
  logoutAccount(): Promise<void>;
  listDriveFiles(): Promise<DriveFilesPayload>;
  vaultLocalKey(): Promise<VaultLocalKeyState>;
  vaultPublishKey(): Promise<VaultPublishKeyResult>;
  vaultRefreshPeerKeys(userId: string, acceptKeyChange?: boolean): Promise<VaultRefreshPeerKeysResult>;
  vaultListPeerKeys(): Promise<VaultPeerKeysPayload>;
  vaultVerifyPeerKey(
    userId: string,
    deviceId: string,
    expectedKemFingerprint: string,
    expectedSignerFingerprint?: string,
  ): Promise<VaultPeerKeyRecord>;
  vaultUploadFile(path: string, name?: string): Promise<VaultUploadResult>;
  vaultDownloadFile(fileId: string, outputPath: string): Promise<VaultDownloadResult>;
  vaultShareFile(
    fileId: string,
    recipientUserId: string,
    recipientDeviceId?: string,
    allowUnverified?: boolean,
    ttlSeconds?: number,
  ): Promise<VaultShareResult>;
  vaultListShares(direction?: VaultShareDirection): Promise<VaultShareList>;
  vaultRevokeShare(grantId: string): Promise<VaultRevokeShareResult>;
  vaultDownloadSharedFile(grantId: string, outputPath: string): Promise<VaultSharedDownloadResult>;
  aiChat(messages: AiChatMessage[]): Promise<AiChatResult>;
  adminSystemHealth(): Promise<AdminHealth>;
  adminAiConfig(): Promise<AdminAiConfig>;
  adminListUsers(limit?: number): Promise<AdminUsersPayload>;
  adminAuditLogs(limit?: number): Promise<AdminAuditPayload>;
  sandboxStatus(groupId: string): Promise<SandboxStatus>;
  sandboxPreflight(groupId: string): Promise<SandboxPreflight>;
  sandboxEnable(groupId: string): Promise<SandboxStatus>;
  sandboxStop(groupId: string): Promise<SandboxStatus>;
  sandboxExec(groupId: string, command: string): Promise<SandboxExecResult>;
  sandboxListFiles(groupId: string, path?: string): Promise<SandboxFileList>;
  openSandboxTerminal(groupId: string, mode?: string, session?: string): Promise<void>;
  adminListSandboxes(): Promise<SandboxListPayload>;
  adminSetSandboxEgress(
    groupId: string,
    policy: "public" | "blocked",
    reason?: string,
  ): Promise<SandboxStatus>;
  adminForceStopSandbox(groupId: string): Promise<SandboxStatus>;
  syncNow(): Promise<number>;
  takePendingDeepLink(): Promise<string | null>;
  onDeepLink(handler: (rawUrl: string) => void): Promise<() => void>;
}

function detectTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

const VAULT_DESKTOP_ONLY_MESSAGE =
  "量子保险箱真实流程仅在桌面 Tauri 客户端可用；浏览器预览模式不提供本机密钥、加解密与分享操作。";

const STICKER_MIME_TYPES: ReadonlySet<string> = new Set([
  "image/png",
  "image/jpeg",
  "image/gif",
  "image/webp",
  "image/bmp",
]);
const PREVIEW_STICKER_MAX_BYTES = 8 * 1024 * 1024;

function inferPreviewAttachmentMime(fileName: string, declaredMime: string): string {
  const normalized = declaredMime.trim().toLowerCase();
  if (normalized && normalized !== "application/octet-stream") return normalized;
  const lower = fileName.toLowerCase();
  if (lower.endsWith(".gif")) return "image/gif";
  if (lower.endsWith(".png")) return "image/png";
  if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) return "image/jpeg";
  if (lower.endsWith(".webp")) return "image/webp";
  if (lower.endsWith(".bmp")) return "image/bmp";
  if (lower.endsWith(".mp4")) return "video/mp4";
  if (lower.endsWith(".webm")) return "video/webm";
  if (lower.endsWith(".mov")) return "video/quicktime";
  return "application/octet-stream";
}

/** 把任意消息压缩成合并转发卡片中可读的文本摘要（附件不复制媒体字节）。 */
function summarizeMessageForForward(message: LocalMessage): string {
  if (message.msg_type === "forward_bundle" && message.content_plain) {
    try {
      const bundle = JSON.parse(message.content_plain) as ForwardBundle;
      return `[聊天记录] ${bundle.title}（${bundle.records.length} 条）`;
    } catch {
      return "[聊天记录]";
    }
  }
  const text = (message.content_plain ?? "").trim() || "[消息]";
  const chars = Array.from(text);
  return chars.length > 2000 ? `${chars.slice(0, 2000).join("")}…` : text;
}

/** 会话列表使用的消息摘要预览（与 Rust Core message_preview_text 保持一致）。 */
function previewTextForMessage(message: LocalMessage): string {
  if (message.msg_type === "forward_bundle" && message.content_plain) {
    try {
      const bundle = JSON.parse(message.content_plain) as ForwardBundle;
      return `[聊天记录] ${Array.from(bundle.title).slice(0, 40).join("")}`;
    } catch {
      return "[聊天记录]";
    }
  }
  return Array.from(message.content_plain ?? "[消息]").slice(0, 64).join("");
}

class TauriCoreBridge implements CoreBridge {
  public readonly isTauriRuntime = true;
  private readonly mediaUrlCache = new Map<string, string>();
  private readonly stickerObjectUrlCache = new Map<string, string>();

  public getSystemStatus(): Promise<SystemStatus> {
    return invoke<SystemStatus>("get_system_status");
  }

  public getUserProfile(): Promise<UserProfile> {
    return invoke<UserProfile>("get_user_profile");
  }

  public saveUserProfile(profile: UserProfile): Promise<UserProfile> {
    return invoke<UserProfile>("save_user_profile", { profile });
  }

  public getClientPreferences(): Promise<ClientPreferences> {
    return invoke<ClientPreferences>("get_client_preferences");
  }

  public saveClientPreferences(preferences: ClientPreferences): Promise<ClientPreferences> {
    return invoke<ClientPreferences>("save_client_preferences", { preferences });
  }

  public listConversations(): Promise<LocalConversation[]> {
    return invoke<LocalConversation[]>("list_conversations");
  }

  public listFriends(): Promise<FriendListPayload> {
    return invoke<FriendListPayload>("list_friends");
  }

  public sendFriendRequest(targetUserId: string, note?: string): Promise<IncomingFriendRequest> {
    return invoke<IncomingFriendRequest>("send_friend_request", {
      targetUserId,
      note: note ?? null,
    });
  }

  public respondFriendRequest(
    requestId: string,
    action: "accept" | "reject",
  ): Promise<IncomingFriendRequest> {
    return invoke<IncomingFriendRequest>("respond_friend_request", { requestId, action });
  }

  public createDirectConversation(
    targetUserId: string,
    e2eeEnabled = false,
    displayTitle?: string,
  ): Promise<LocalConversation> {
    return invoke<LocalConversation>("create_direct_conversation", {
      targetUserId,
      e2eeEnabled,
      displayTitle: displayTitle ?? null,
    });
  }

  public createGroupConversation(
    title: string,
    memberIds: string[],
    e2eeEnabled = false,
  ): Promise<LocalConversation> {
    return invoke<LocalConversation>("create_group_conversation", {
      title,
      memberIds,
      e2eeEnabled,
    });
  }

  public listMessages(conversationId: string, limit = 100): Promise<LocalMessage[]> {
    return invoke<LocalMessage[]>("list_messages", {
      conversationId,
      limit,
    });
  }

  public sendMessage(
    conversationId: string,
    content: string,
    options: SendMessageOptions = {},
  ): Promise<LocalMessage> {
    return invoke<LocalMessage>("send_message", {
      conversationId,
      content,
      mentionsJson: options.mentionsJson ?? null,
      // Tauri 将 Rust 参数 reply_to_msg_id 映射为 camelCase 的 replyToMsgId。
      replyToMsgId: options.replyToMessageId ?? null,
    });
  }

  public toggleMessageReaction(messageId: string, emoji: string): Promise<MessageReaction[]> {
    return invoke<MessageReaction[]>("toggle_message_reaction", { messageId, emoji });
  }

  public async sendAttachment(conversationId: string, file: File): Promise<LocalMessage> {
    const buffer = await file.arrayBuffer();
    const bytes = Array.from(new Uint8Array(buffer));
    const mimeType = file.type || "application/octet-stream";
    const msg = await invoke<LocalMessage>("send_attachment", {
      conversationId,
      fileName: file.name,
      mimeType,
      bytes,
    });
    if (msg.attachment_json) {
      try {
        const meta = JSON.parse(msg.attachment_json) as AttachmentMeta;
        if (!this.mediaUrlCache.has(meta.object_id)) {
          // WHY: 文件选择器可能不填 MIME（如 .gif）；使用 Rust 魔数 / 扩展名回退后的 MIME 建 Blob，保证 GIF 动画正常解码。
          const normalized = new Blob([buffer], {
            type: meta.mime_type || file.type || "application/octet-stream",
          });
          this.mediaUrlCache.set(meta.object_id, URL.createObjectURL(normalized));
        }
      } catch {
        // 忽略解析异常，稍后按需从 Rust LRU 读取
      }
    }
    return msg;
  }

  public async getMediaObjectUrl(objectId: string, mimeType: string): Promise<string | null> {
    const cached = this.mediaUrlCache.get(objectId);
    if (cached) return cached;
    const raw = await invoke<number[] | null>("read_cached_media", { objectId });
    if (!raw) return null;
    const blob = new Blob([new Uint8Array(raw)], {
      type: mimeType || "application/octet-stream",
    });
    const url = URL.createObjectURL(blob);
    this.mediaUrlCache.set(objectId, url);
    return url;
  }

  public listStickers(): Promise<LocalSticker[]> {
    return invoke<LocalSticker[]>("list_stickers");
  }

  public addStickerFromMedia(objectId: string, fileName: string): Promise<LocalSticker> {
    return invoke<LocalSticker>("add_sticker_from_media", { objectId, fileName });
  }

  public async getStickerObjectUrl(stickerId: string, mimeType: string): Promise<string | null> {
    const cached = this.stickerObjectUrlCache.get(stickerId);
    if (cached) return cached;
    const raw = await invoke<number[] | null>("read_sticker_bytes", { stickerId });
    if (!raw) return null;
    const blob = new Blob([new Uint8Array(raw)], {
      type: mimeType || "application/octet-stream",
    });
    const url = URL.createObjectURL(blob);
    this.stickerObjectUrlCache.set(stickerId, url);
    return url;
  }

  public removeSticker(stickerId: string): Promise<boolean> {
    return invoke<boolean>("remove_sticker", { stickerId });
  }

  public sendStickerMessage(
    conversationId: string,
    stickerId: string,
    options: SendStickerOptions = {},
  ): Promise<LocalMessage> {
    return invoke<LocalMessage>("send_sticker", {
      conversationId,
      stickerId,
      replyToMessageId: options.replyToMessageId ?? null,
    });
  }

  public deleteMessages(conversationId: string, messageIds: string[]): Promise<number> {
    return invoke<number>("delete_messages", { conversationId, messageIds });
  }

  public addFavorite(messageId: string): Promise<LocalFavorite> {
    return invoke<LocalFavorite>("add_favorite", { messageId });
  }

  public listFavorites(): Promise<LocalFavorite[]> {
    return invoke<LocalFavorite[]>("list_favorites");
  }

  public removeFavorite(favoriteId: string): Promise<boolean> {
    return invoke<boolean>("remove_favorite", { favoriteId });
  }

  public forwardMessages(
    sourceConversationId: string,
    messageIds: string[],
    targetConversationIds: string[],
  ): Promise<LocalMessage[]> {
    return invoke<LocalMessage[]>("forward_messages", {
      sourceConversationId,
      messageIds,
      targetConversationIds,
    });
  }

  public async markConversationRead(conversationId: string): Promise<void> {
    await invoke<number | null>("mark_conversation_read", { conversationId });
  }

  public recallMessage(messageId: string): Promise<boolean> {
    return invoke<boolean>("recall_message", { messageId });
  }

  public searchMessages(q: string, conversationId?: string): Promise<SearchHit[]> {
    return invoke<SearchHit[]>("search_messages", {
      query: { q, conversation_id: conversationId ?? null, limit: 50 },
    });
  }

  public setDraft(conversationId: string, draftText: string): Promise<void> {
    return invoke<void>("set_draft", { conversationId, draftText });
  }

  public listDrafts(): Promise<ConversationDraft[]> {
    return invoke<ConversationDraft[]>("list_drafts");
  }

  public updateConversationPrefs(
    conversationId: string,
    prefs: { is_pinned?: boolean; muted_until_ms?: number | null; marked_unread?: boolean },
  ): Promise<void> {
    const input: {
      conversation_id: string;
      is_pinned: boolean | null;
      muted_until_ms?: number;
      clear_muted?: boolean;
      marked_unread: boolean | null;
    } = {
      conversation_id: conversationId,
      is_pinned: prefs.is_pinned ?? null,
      marked_unread: prefs.marked_unread ?? null,
    };
    if (prefs.muted_until_ms === null) {
      input.clear_muted = true;
    } else if (prefs.muted_until_ms !== undefined) {
      input.muted_until_ms = prefs.muted_until_ms;
    }
    return invoke<void>("update_conversation_prefs", {
      input,
    });
  }

  public clearConversationMessages(conversationId: string): Promise<number> {
    return invoke<number>("clear_conversation_messages", { conversationId });
  }

  public deleteConversation(conversationId: string): Promise<boolean> {
    return invoke<boolean>("delete_conversation", { conversationId });
  }

  public switchTlsProfile(target: TlsProfile): Promise<TlsSwitchResult> {
    return invoke<TlsSwitchResult>("switch_tls_profile", { target });
  }

  public setServerUrl(url: string): Promise<SystemStatus> {
    return invoke<SystemStatus>("set_server_url", { url });
  }

  public getSecurityPanelStatus(): Promise<SecurityPanelStatus> {
    return invoke<SecurityPanelStatus>("get_security_panel_status");
  }

  public probeTlsEndpoint(target: TlsProfile, endpoint?: string): Promise<TlsProbeResult> {
    return invoke<TlsProbeResult>("probe_tls_endpoint", {
      target,
      endpoint: endpoint ?? null,
    });
  }

  public benchmarkTlsHandshakes(
    rounds = 5,
    standardUrl?: string,
    experimentalUrl?: string,
  ): Promise<TlsHandshakeBenchmarkResult> {
    return invoke<TlsHandshakeBenchmarkResult>("benchmark_tls_handshakes", {
      rounds,
      standardUrl: standardUrl ?? null,
      experimentalUrl: experimentalUrl ?? null,
    });
  }

  public computeQuantumFingerprint(
    peerUserId: string,
    peerDeviceId: string,
  ): Promise<QuantumFingerprintView> {
    return invoke<QuantumFingerprintView>("compute_quantum_fingerprint", {
      peerUserId,
      peerDeviceId,
    });
  }

  public clearMediaCache(): Promise<number> {
    return invoke<number>("clear_media_cache");
  }

  public registerAccount(
    username: string,
    password: string,
    displayName: string,
    email?: string,
  ): Promise<unknown> {
    return invoke<unknown>("register_account", {
      username,
      password,
      displayName,
      email: email ?? null,
    });
  }

  public loginAccount(username: string, password: string): Promise<SystemStatus> {
    return invoke<SystemStatus>("login_account", { username, password });
  }

  public logoutAccount(): Promise<void> {
    return invoke<void>("logout_account");
  }

  public listDriveFiles(): Promise<DriveFilesPayload> {
    return invoke<DriveFilesPayload>("list_drive_files");
  }

  public vaultLocalKey(): Promise<VaultLocalKeyState> {
    return invoke<VaultLocalKeyState>("vault_local_key");
  }

  public vaultPublishKey(): Promise<VaultPublishKeyResult> {
    return invoke<VaultPublishKeyResult>("vault_publish_key");
  }

  public vaultRefreshPeerKeys(
    userId: string,
    acceptKeyChange = false,
  ): Promise<VaultRefreshPeerKeysResult> {
    return invoke<VaultRefreshPeerKeysResult>("vault_refresh_peer_keys", {
      userId,
      acceptKeyChange,
    });
  }

  public vaultListPeerKeys(): Promise<VaultPeerKeysPayload> {
    return invoke<VaultPeerKeysPayload>("vault_list_peer_keys");
  }

  public vaultVerifyPeerKey(
    userId: string,
    deviceId: string,
    expectedKemFingerprint: string,
    expectedSignerFingerprint?: string,
  ): Promise<VaultPeerKeyRecord> {
    return invoke<VaultPeerKeyRecord>("vault_verify_peer_key", {
      userId,
      deviceId,
      expectedKemFingerprintSha256: expectedKemFingerprint,
      expectedSignerFingerprintSha256: expectedSignerFingerprint ?? null,
    });
  }

  public vaultUploadFile(path: string, name?: string): Promise<VaultUploadResult> {
    return invoke<VaultUploadResult>("vault_upload_file", {
      path,
      name: name ?? null,
    });
  }

  public vaultDownloadFile(fileId: string, outputPath: string): Promise<VaultDownloadResult> {
    return invoke<VaultDownloadResult>("vault_download_file", {
      fileId,
      outputPath,
    });
  }

  public vaultShareFile(
    fileId: string,
    recipientUserId: string,
    recipientDeviceId?: string,
    allowUnverified = false,
    ttlSeconds?: number,
  ): Promise<VaultShareResult> {
    return invoke<VaultShareResult>("vault_share_file", {
      fileId,
      recipientUserId,
      recipientDeviceId: recipientDeviceId ?? null,
      allowUnverifiedRecipientKey: allowUnverified,
      ttlSeconds: ttlSeconds ?? null,
    });
  }

  public vaultListShares(direction?: VaultShareDirection): Promise<VaultShareList> {
    return invoke<VaultShareList>("vault_list_shares", {
      direction: direction ?? null,
    });
  }

  public vaultRevokeShare(grantId: string): Promise<VaultRevokeShareResult> {
    return invoke<VaultRevokeShareResult>("vault_revoke_share", { grantId });
  }

  public vaultDownloadSharedFile(
    grantId: string,
    outputPath: string,
  ): Promise<VaultSharedDownloadResult> {
    return invoke<VaultSharedDownloadResult>("vault_download_shared_file", {
      grantId,
      outputPath,
    });
  }

  public aiChat(messages: AiChatMessage[]): Promise<AiChatResult> {
    return invoke<AiChatResult>("ai_chat", { messages });
  }

  public adminSystemHealth(): Promise<AdminHealth> {
    return invoke<AdminHealth>("admin_system_health");
  }

  public adminAiConfig(): Promise<AdminAiConfig> {
    return invoke<AdminAiConfig>("admin_ai_config");
  }

  public adminListUsers(limit = 50): Promise<AdminUsersPayload> {
    return invoke<AdminUsersPayload>("admin_list_users", { limit });
  }

  public adminAuditLogs(limit = 30): Promise<AdminAuditPayload> {
    return invoke<AdminAuditPayload>("admin_audit_logs", { limit });
  }

  public sandboxStatus(groupId: string): Promise<SandboxStatus> {
    return invoke<SandboxStatus>("sandbox_status", { groupId });
  }

  public sandboxPreflight(groupId: string): Promise<SandboxPreflight> {
    return invoke<SandboxPreflight>("sandbox_preflight", { groupId });
  }

  public sandboxEnable(groupId: string): Promise<SandboxStatus> {
    return invoke<SandboxStatus>("sandbox_enable", { groupId });
  }

  public sandboxStop(groupId: string): Promise<SandboxStatus> {
    return invoke<SandboxStatus>("sandbox_stop", { groupId });
  }

  public sandboxExec(groupId: string, command: string): Promise<SandboxExecResult> {
    return invoke<SandboxExecResult>("sandbox_exec", { groupId, command });
  }

  public sandboxListFiles(groupId: string, path = "/"): Promise<SandboxFileList> {
    return invoke<SandboxFileList>("sandbox_list_files", { groupId, path });
  }

  public openSandboxTerminal(groupId: string, mode = "shell", session = "main"): Promise<void> {
    return invoke<void>("open_sandbox_terminal", { groupId, mode, session });
  }

  public adminListSandboxes(): Promise<SandboxListPayload> {
    return invoke<SandboxListPayload>("admin_list_sandboxes");
  }

  public adminSetSandboxEgress(
    groupId: string,
    policy: "public" | "blocked",
    reason?: string,
  ): Promise<SandboxStatus> {
    return invoke<SandboxStatus>("admin_set_sandbox_egress", {
      groupId,
      policy,
      reason: reason ?? null,
    });
  }

  public adminForceStopSandbox(groupId: string): Promise<SandboxStatus> {
    return invoke<SandboxStatus>("admin_force_stop_sandbox", { groupId });
  }

  public syncNow(): Promise<number> {
    return invoke<number>("sync_now");
  }

  public takePendingDeepLink(): Promise<string | null> {
    return invoke<string | null>("take_pending_deep_link");
  }

  public async onDeepLink(handler: (rawUrl: string) => void): Promise<() => void> {
    const unlisten = await listen<string>("yusuo://deep-link", (event) => {
      handler(event.payload);
    });
    return () => {
      unlisten();
    };
  }
}

/**
 * 浏览器独立预览模式的等价状态实现（与 Rust Core 契约 100% 一致，方便 Vite 预览与桌面/移动端响应式回归）。
 */
class BrowserPreviewCoreBridge implements CoreBridge {
  public readonly isTauriRuntime = false;
  private tlsProfile: TlsProfile = "x25519mlkem768";
  private loggedIn = true;
  private currentUsername = "alice";
  private displayName = "语梭用户";
  // SECURITY: 默认以普通用户身份预览，仅 super_admin 角色才可见超级管理员控制面板
  private currentRole: "user" | "super_admin" = "user";
  private accounts = new Map<string, { password: string; displayName: string }>([
    ["alice", { password: "yusuo-demo-pass", displayName: "语梭用户" }],
    ["admin", { password: "admin-demo-pass", displayName: "超级管理员" }],
  ]);
  private profile: UserProfile = {
    display_name: "语梭用户",
    signature: "本地优先，安全沟通。",
    region: "广东 深圳",
    avatar_data_url: null,
  };
  private preferences: ClientPreferences = {
    enter_to_send: true,
    show_message_preview: true,
    auto_mark_read_on_open: true,
    show_unread_badge: true,
  };
  private cacheBytes = 148 * 1024 * 1024;
  private cacheItems = 34;
  private drafts = new Map<string, ConversationDraft>();
  private mediaUrls = new Map<string, string>();
  private stickers: LocalSticker[] = [];
  private hiddenStickerIds = new Set<string>();
  private stickerUrls = new Map<string, string>();
  private favorites: LocalFavorite[] = [];
  private conversations: LocalConversation[];
  private messages: LocalMessage[];
  private sandboxStatuses = new Map<string, SandboxStatus>([
    [
      "grp-yusuo-core",
      {
        group_id: "grp-yusuo-core",
        enabled: true,
        status: "sleeping",
        image_tag: "yusuo-sandbox:base",
        quota_bytes: 5 * 1024 ** 3,
        used_bytes: 2_684_928,
        reserved_bytes: 0,
        egress_policy: "public",
        container_id: null,
        snapshot_key: "sandboxes/grp-yusuo-core/snapshot.tar.zst",
        last_active_at: new Date(Date.now() - 18 * 60_000).toISOString(),
        created_at: new Date(Date.now() - 86_400_000).toISOString(),
        updated_at: new Date(Date.now() - 18 * 60_000).toISOString(),
        runner_available: true,
      },
    ],
  ]);
  private sandboxWorkspaces = new Map<string, SandboxFileEntry[]>([
    [
      "grp-yusuo-core",
      [
        { name: "reports", path: "/workspace/reports", is_dir: true, size_bytes: 0 },
        {
          name: "README.md",
          path: "/workspace/README.md",
          is_dir: false,
          size_bytes: 1840,
        },
        {
          name: "stage8-plan.md",
          path: "/workspace/stage8-plan.md",
          is_dir: false,
          size_bytes: 8620,
        },
      ],
    ],
  ]);

  constructor() {
    const now = Date.now();
    this.conversations = [
      {
        id: "self-memo",
        type: "self",
        title: "文件传输助手",
        is_pinned: true,
        muted_until_ms: null,
        marked_unread: false,
        unread_count: 0,
        has_mention: false,
        last_seq: 2,
        last_read_seq: 2,
        last_message_preview: "跨桌面端与移动端同步代码片段、截图与 5 GB 云盘文件",
        last_message_at_ms: now - 15_000,
        e2ee_enabled: false,
      },
      {
        id: "grp-yusuo-core",
        type: "group",
        title: "语梭抗量子架构群",
        is_pinned: true,
        muted_until_ms: null,
        marked_unread: false,
        unread_count: 2,
        has_mention: true,
        last_seq: 3,
        last_read_seq: 1,
        last_message_preview: "@你 私有读写 COS server_proxy 代理与 FTS5 检索已就绪",
        last_message_at_ms: now - 45_000,
        e2ee_enabled: false,
      },
      {
        id: "dm-ops-peer",
        type: "direct",
        title: "运维值守节点",
        is_pinned: false,
        muted_until_ms: now + 3_600_000,
        marked_unread: false,
        unread_count: 0,
        has_mention: false,
        last_seq: 1,
        last_read_seq: 1,
        last_message_preview: "凌晨 03:00 pg_dump zstd 内网备份完成（耗时 1.4s）",
        last_message_at_ms: now - 3_600_000,
        e2ee_enabled: true,
      },
    ];

    this.messages = [
      {
        id: "preview-m-1",
        conversation_id: "self-memo",
        seq: 1,
        client_msg_id: "cm-1",
        sender_id: "self",
        sender_name: "我",
        msg_type: "text",
        delivery_origin: "server",
        hlc_ts: `${now - 60_000}:1`,
        local_status: "sent",
        content_plain:
          "### 语梭 Yusuo · Tauri v2 四端统一客户端\n\n桌面端内置 `127.0.0.1` 本地 HTTP API 与 **MCP Server**；移动端静态链接 `yusuo-core`（零子进程、零监听端口、1 GB 媒体 LRU）。\n```powershell\nyusuo status --json\nyusuo search \"部署脚本\" --json\n```",
        mentions_json: null,
        reactions_json: JSON.stringify([{ emoji: "⚡", count: 2 }]),
        recalled_at_ms: null,
        created_at_ms: now - 60_000,
      },
      {
        id: "preview-m-2",
        conversation_id: "grp-yusuo-core",
        seq: 1,
        client_msg_id: "cm-2",
        sender_id: "peer-1",
        sender_name: "安全审计",
        msg_type: "text",
        delivery_origin: "server",
        hlc_ts: `${now - 120_000}:1`,
        local_status: "sent",
        content_plain:
          "云端 Stage 0–5 已全部通过门禁：私有 COS 桶走广州同地域免费内网 `server_proxy` 流式读写，客户端零暴露桶地址。",
        mentions_json: null,
        reactions_json: JSON.stringify([{ emoji: "🛡️", count: 3 }]),
        recalled_at_ms: null,
        created_at_ms: now - 120_000,
      },
      {
        id: "preview-m-3",
        conversation_id: "grp-yusuo-core",
        seq: 2,
        client_msg_id: "cm-3",
        sender_id: "peer-2",
        sender_name: "部署脚本助手",
        msg_type: "text",
        delivery_origin: "p2p_lan",
        hlc_ts: `${now - 45_000}:1`,
        local_status: "sent",
        content_plain:
          "@你 已通过局域网 QUIC 同步最新**部署脚本**与 `X25519MLKEM768` 探针日志，支持 60 秒内严格撤回。",
        mentions_json: JSON.stringify({ mention_all: false, user_ids: ["self"] }),
        reactions_json: null,
        recalled_at_ms: null,
        created_at_ms: now - 45_000,
      },
      {
        id: "preview-m-4",
        conversation_id: "dm-ops-peer",
        seq: 1,
        client_msg_id: "cm-4",
        sender_id: "peer-ops",
        sender_name: "运维值守节点",
        msg_type: "text",
        delivery_origin: "server",
        hlc_ts: `${now - 3_600_000}:1`,
        local_status: "sent",
        content_plain:
          "凌晨 03:00 `pg_dump | zstd` 备份已上传私有桶 `backups/postgres/`，100 GB 桶当前水位 **18.4%（正常）**。",
        mentions_json: null,
        reactions_json: null,
        recalled_at_ms: null,
        created_at_ms: now - 3_600_000,
      },
    ];
  }

  public async getUserProfile(): Promise<UserProfile> {
    return { ...this.profile };
  }

  public async saveUserProfile(profile: UserProfile): Promise<UserProfile> {
    const displayName = profile.display_name.trim();
    if (!displayName) throw new Error("昵称不能为空");
    if ([...displayName].length > 32) throw new Error("昵称最多 32 个字符");
    const signature = profile.signature.trim();
    if ([...signature].length > 80) throw new Error("个性签名最多 80 个字符");
    const region = profile.region.trim();
    if ([...region].length > 32) throw new Error("地区最多 32 个字符");
    const avatar = profile.avatar_data_url?.trim() || null;
    if (avatar && !/^data:image\/(png|jpeg|webp|gif);base64,/.test(avatar)) {
      throw new Error("头像仅支持 png、jpeg、webp 或 gif 图片");
    }
    if (avatar && avatar.length > 720_000) {
      throw new Error("头像图片过大，请选择 512 KiB 以内的图片");
    }
    this.profile = {
      display_name: displayName,
      signature,
      region,
      avatar_data_url: avatar,
    };
    return { ...this.profile };
  }

  public async getClientPreferences(): Promise<ClientPreferences> {
    return { ...this.preferences };
  }

  public async saveClientPreferences(
    preferences: ClientPreferences,
  ): Promise<ClientPreferences> {
    this.preferences = { ...preferences };
    return { ...this.preferences };
  }

  public async getSystemStatus(): Promise<SystemStatus> {
    const isNarrow = typeof window !== "undefined" && window.innerWidth <= 768;
    return {
      version: "1.1.7",
      platform: isNarrow ? "mobile" : "desktop",
      server_url: "https://yusuo.online",
      logged_in: this.loggedIn,
      current_username: this.loggedIn ? this.currentUsername : null,
      current_role: this.loggedIn ? this.currentRole : null,
      local_sync_cursor: 10482,
      tls_profile: this.tlsProfile,
      negotiated_tls_group: this.tlsProfile,
      local_api_address: isNarrow ? null : "http://127.0.0.1:54321",
      display_name: this.loggedIn ? this.displayName : null,
      must_change_password: false,
      token_expires_at_ms: this.loggedIn ? Date.now() + 900_000 : null,
      media_cache: {
        cap_bytes: isNarrow ? 1024 ** 3 : 5 * 1024 ** 3,
        used_bytes: this.cacheBytes,
        item_count: this.cacheItems,
      },
    };
  }

  public async listConversations(): Promise<LocalConversation[]> {
    return [...this.conversations].sort((a, b) => {
      if (a.is_pinned !== b.is_pinned) return a.is_pinned ? -1 : 1;
      return (b.last_message_at_ms ?? 0) - (a.last_message_at_ms ?? 0);
    });
  }

  public async listFriends(): Promise<FriendListPayload> {
    return {
      friends: [
        {
          friendship_id: "mock-fs-1",
          friend_user_id: "01900000-0000-7000-8000-000000002001",
          username: "alice",
          display_name: "Alice（示例）",
          presence: "online",
          created_at: new Date().toISOString(),
        },
        {
          friendship_id: "mock-fs-2",
          friend_user_id: "01900000-0000-7000-8000-000000002002",
          username: "bob",
          display_name: "Bob（示例）",
          presence: "offline",
          created_at: new Date().toISOString(),
        },
      ],
      incoming_requests: [],
    };
  }

  public async sendFriendRequest(
    targetUserId: string,
    note?: string,
  ): Promise<IncomingFriendRequest> {
    const now = new Date().toISOString();
    return {
      id: "mock-req-1",
      requester_id: "mock-me",
      addressee_id: targetUserId,
      status: "pending",
      note: note ?? null,
      created_at: now,
      updated_at: now,
    };
  }

  public async respondFriendRequest(
    requestId: string,
    action: "accept" | "reject",
  ): Promise<IncomingFriendRequest> {
    const now = new Date().toISOString();
    return {
      id: requestId,
      requester_id: "mock-other",
      addressee_id: "mock-me",
      status: action === "accept" ? "accepted" : "rejected",
      note: null,
      created_at: now,
      updated_at: now,
    };
  }

  public async createDirectConversation(
    targetUserId: string,
    e2eeEnabled = false,
    displayTitle?: string,
  ): Promise<LocalConversation> {
    const conv: LocalConversation = {
      id: `mock-dm-${targetUserId}`,
      type: "direct",
      title: displayTitle ?? "单聊会话",
      is_pinned: false,
      muted_until_ms: null,
      marked_unread: false,
      unread_count: 0,
      has_mention: false,
      last_seq: 0,
      last_read_seq: 0,
      last_message_preview: "会话已创建，开始聊天吧",
      last_message_at_ms: Date.now(),
      e2ee_enabled: e2eeEnabled,
    };
    this.conversations.unshift(conv);
    return conv;
  }

  public async createGroupConversation(
    title: string,
    _memberIds: string[],
    e2eeEnabled = false,
  ): Promise<LocalConversation> {
    const conv: LocalConversation = {
      id: `mock-grp-${Date.now()}`,
      type: "group",
      title,
      is_pinned: false,
      muted_until_ms: null,
      marked_unread: false,
      unread_count: 0,
      has_mention: false,
      last_seq: 0,
      last_read_seq: 0,
      last_message_preview: "群聊已创建，开始协作吧",
      last_message_at_ms: Date.now(),
      e2ee_enabled: e2eeEnabled,
    };
    this.conversations.unshift(conv);
    return conv;
  }

  public async listMessages(conversationId: string): Promise<LocalMessage[]> {
    return this.messages
      .filter((m) => m.conversation_id === conversationId)
      .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0));
  }

  public async sendMessage(
    conversationId: string,
    content: string,
    options: SendMessageOptions = {},
  ): Promise<LocalMessage> {
    const now = Date.now();
    const conv = this.conversations.find((c) => c.id === conversationId);
    const nextSeq = (conv?.last_seq ?? 0) + 1;
    const replyToMessageId = options.replyToMessageId ?? null;
    if (replyToMessageId) {
      const quoted = this.messages.find((m) => m.id === replyToMessageId);
      if (!quoted || quoted.conversation_id !== conversationId) {
        throw new Error("引用的原消息不存在");
      }
      if (quoted.recalled_at_ms !== null) {
        throw new Error("已撤回的消息不能被引用");
      }
    }
    let msgType = "text";
    let contentPlain = content;
    let previewText = content.slice(0, 64);
    const terminalMatch =
      conv?.type === "group"
        ? /^\/(?:terminal|term)(?:\s+([\s\S]+))?$/.exec(content.trim())
        : null;
    if (terminalMatch) {
      const command = (terminalMatch[1] ?? "").trim();
      if (!command) throw new Error("用法：/terminal <命令>；查看状态请发送 /terminal status。");
      const result = await this.sandboxExec(conversationId, command);
      msgType = "terminal_exec";
      contentPlain = JSON.stringify({
        command,
        status: result.status,
        stdout: result.stdout,
        stderr: result.stderr,
        exit_code: result.exit_code,
        duration_ms: result.duration_ms,
        truncated: result.truncated,
        log_id: result.log_id,
      });
      previewText = `⌨️ /terminal ${command}`.slice(0, 64);
    }
    const msg: LocalMessage = {
      id: `local-${now}`,
      conversation_id: conversationId,
      seq: nextSeq,
      client_msg_id: `cm-${now}`,
      sender_id: "self",
      sender_name: "我",
      msg_type: msgType,
      delivery_origin: "server",
      hlc_ts: `${now}:0`,
      local_status: "sent",
      content_plain: contentPlain,
      mentions_json: options.mentionsJson ?? null,
      reactions_json: null,
      recalled_at_ms: null,
      created_at_ms: now,
      reply_to_msg_id: replyToMessageId,
    };
    this.messages.push(msg);
    this.drafts.delete(conversationId);
    if (conv) {
      conv.last_seq = nextSeq;
      conv.last_read_seq = nextSeq;
      conv.unread_count = 0;
      conv.last_message_preview = replyToMessageId ? `回复：${previewText.slice(0, 58)}` : previewText;
      conv.last_message_at_ms = now;
    }
    return msg;
  }

  public async sendAttachment(conversationId: string, file: File): Promise<LocalMessage> {
    const maxBytes = 100 * 1024 * 1024;
    if (file.size > maxBytes) {
      throw new Error("单个聊天附件不能超过 100 MiB");
    }
    const now = Date.now();
    const conv = this.conversations.find((c) => c.id === conversationId);
    const nextSeq = (conv?.last_seq ?? 0) + 1;
    const mime = inferPreviewAttachmentMime(file.name, file.type);
    const kind = mime.startsWith("image/") ? "image" : mime.startsWith("video/") ? "video" : "file";
    const previewTag = kind === "image" ? "[图片]" : kind === "video" ? "[视频]" : "[文件]";
    const objectId = `att_preview_${now}_${Math.random().toString(36).slice(2, 8)}`;
    // 统一用回退后的 MIME 建 Blob URL，避免空 MIME 的 .gif 被浏览器当成不可动画的二进制。
    const blobUrl = URL.createObjectURL(new Blob([await file.arrayBuffer()], { type: mime }));
    this.mediaUrls.set(objectId, blobUrl);
    this.cacheBytes += file.size;
    this.cacheItems += 1;

    const meta: AttachmentMeta = {
      kind,
      file_name: file.name,
      mime_type: mime,
      size_bytes: file.size,
      sha256: objectId,
      object_id: objectId,
    };

    const msg: LocalMessage = {
      id: `local-att-${now}-${Math.random().toString(36).slice(2, 6)}`,
      conversation_id: conversationId,
      seq: nextSeq,
      client_msg_id: `cm-att-${now}`,
      sender_id: "self",
      sender_name: "我",
      msg_type: kind === "image" ? "image" : "file",
      delivery_origin: "server",
      hlc_ts: `${now}:0`,
      local_status: "sent",
      content_plain: `${previewTag} ${file.name}`,
      mentions_json: null,
      reactions_json: null,
      recalled_at_ms: null,
      created_at_ms: now,
      attachment_json: JSON.stringify(meta),
      reply_to_msg_id: null,
    };
    this.messages.push(msg);
    if (conv) {
      conv.last_seq = nextSeq;
      conv.last_read_seq = nextSeq;
      conv.unread_count = 0;
      conv.has_mention = false;
      conv.marked_unread = false;
      conv.last_message_preview = `${previewTag} ${file.name}`;
      conv.last_message_at_ms = now;
    }
    return msg;
  }

  public async getMediaObjectUrl(objectId: string): Promise<string | null> {
    return this.mediaUrls.get(objectId) ?? null;
  }

  public async listStickers(): Promise<LocalSticker[]> {
    return this.stickers
      .filter((sticker) => !this.hiddenStickerIds.has(sticker.id))
      .sort(
        (a, b) =>
          (b.last_used_at_ms ?? 0) - (a.last_used_at_ms ?? 0) ||
          b.created_at_ms - a.created_at_ms,
      )
      .map((sticker) => ({ ...sticker }));
  }

  public async addStickerFromMedia(objectId: string, fileName: string): Promise<LocalSticker> {
    let sourceMeta: AttachmentMeta | null = null;
    for (const message of this.messages) {
      if (!message.attachment_json) continue;
      try {
        const meta = JSON.parse(message.attachment_json) as AttachmentMeta;
        if (meta.object_id === objectId) {
          sourceMeta = meta;
          break;
        }
      } catch {
        // 忽略无效旧附件元数据
      }
    }
    const sha256 = sourceMeta?.sha256 ?? objectId;
    const existing = this.stickers.find((sticker) => sticker.sha256 === sha256);
    if (existing) {
      this.hiddenStickerIds.delete(existing.id);
      return { ...existing };
    }
    const sourceUrl = this.mediaUrls.get(objectId);
    if (!sourceUrl) throw new Error("原图片缓存已失效，无法添加为表情包");
    const blob = await (await fetch(sourceUrl)).blob();
    const mime = (sourceMeta?.mime_type || blob.type || "").toLowerCase();
    if (!STICKER_MIME_TYPES.has(mime)) {
      throw new Error("表情包仅支持 PNG、JPEG、GIF、WebP 或 BMP 图片");
    }
    if (blob.size > PREVIEW_STICKER_MAX_BYTES) {
      throw new Error("表情包图片不能超过 8 MiB");
    }
    const now = Date.now();
    const sticker: LocalSticker = {
      id: `sticker-preview-${now}-${Math.random().toString(36).slice(2, 8)}`,
      file_name: fileName.trim() || sourceMeta?.file_name || "表情包",
      mime_type: mime,
      size_bytes: blob.size,
      sha256,
      created_at_ms: now,
      last_used_at_ms: null,
    };
    this.stickers.push(sticker);
    this.stickerUrls.set(sticker.id, URL.createObjectURL(blob));
    return { ...sticker };
  }

  public async getStickerObjectUrl(stickerId: string): Promise<string | null> {
    return this.stickerUrls.get(stickerId) ?? null;
  }

  public async removeSticker(stickerId: string): Promise<boolean> {
    if (!this.stickers.some((sticker) => sticker.id === stickerId)) return false;
    if (this.hiddenStickerIds.has(stickerId)) return false;
    this.hiddenStickerIds.add(stickerId);
    return true;
  }

  public async sendStickerMessage(
    conversationId: string,
    stickerId: string,
    options: SendStickerOptions = {},
  ): Promise<LocalMessage> {
    const sticker = this.stickers.find(
      (item) => item.id === stickerId && !this.hiddenStickerIds.has(item.id),
    );
    if (!sticker) throw new Error("表情包不存在或已从表情包中移除");
    const replyToMessageId = options.replyToMessageId ?? null;
    if (replyToMessageId) {
      const quoted = this.messages.find((m) => m.id === replyToMessageId);
      if (!quoted || quoted.conversation_id !== conversationId) {
        throw new Error("引用的原消息不存在");
      }
      if (quoted.recalled_at_ms !== null) {
        throw new Error("已撤回的消息不能被引用");
      }
    }
    const now = Date.now();
    const conv = this.conversations.find((c) => c.id === conversationId);
    const nextSeq = (conv?.last_seq ?? 0) + 1;
    const meta: AttachmentMeta = {
      kind: "sticker",
      file_name: sticker.file_name,
      mime_type: sticker.mime_type,
      size_bytes: sticker.size_bytes,
      sha256: sticker.sha256,
      object_id: `sticker_${sticker.sha256}`,
      sticker_id: sticker.id,
    };
    const msg: LocalMessage = {
      id: `local-sticker-${now}-${Math.random().toString(36).slice(2, 6)}`,
      conversation_id: conversationId,
      seq: nextSeq,
      client_msg_id: `cm-sticker-${now}`,
      sender_id: "self",
      sender_name: "我",
      msg_type: "sticker",
      delivery_origin: "server",
      hlc_ts: `${now}:0`,
      local_status: "sent",
      content_plain: "[表情包]",
      mentions_json: null,
      reactions_json: null,
      recalled_at_ms: null,
      created_at_ms: now,
      attachment_json: JSON.stringify(meta),
      reply_to_msg_id: replyToMessageId,
    };
    this.messages.push(msg);
    sticker.last_used_at_ms = now;
    if (conv) {
      conv.last_seq = nextSeq;
      conv.last_read_seq = nextSeq;
      conv.unread_count = 0;
      conv.has_mention = false;
      conv.marked_unread = false;
      conv.last_message_preview = replyToMessageId ? "回复：[表情包]" : "[表情包]";
      conv.last_message_at_ms = now;
    }
    return msg;
  }

  public async deleteMessages(conversationId: string, messageIds: string[]): Promise<number> {
    const conv = this.conversations.find((c) => c.id === conversationId);
    if (!conv) throw new Error("会话不存在或已被删除");
    const ids = new Set(messageIds);
    if (ids.size === 0) throw new Error("请选择要删除的消息");
    const before = this.messages.length;
    this.messages = this.messages.filter(
      (m) => !(m.conversation_id === conversationId && ids.has(m.id)),
    );
    const deleted = before - this.messages.length;
    if (deleted > 0) {
      const remaining = this.messages
        .filter((m) => m.conversation_id === conversationId)
        .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0));
      const latest = remaining[remaining.length - 1];
      if (latest) {
        conv.last_message_preview = previewTextForMessage(latest);
        conv.last_message_at_ms = latest.created_at_ms;
      } else {
        conv.last_message_preview = null;
        conv.last_message_at_ms = null;
        conv.unread_count = 0;
        conv.has_mention = false;
        conv.marked_unread = false;
      }
    }
    return deleted;
  }

  public async addFavorite(messageId: string): Promise<LocalFavorite> {
    const existing = this.favorites.find((item) => item.source_message_id === messageId);
    if (existing) return { ...existing };
    const message = this.messages.find((m) => m.id === messageId);
    if (!message) throw new Error("消息不存在或已被删除");
    if (message.recalled_at_ms !== null) throw new Error("已撤回的消息不能收藏");
    const favorite: LocalFavorite = {
      id: `fav-preview-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      source_conversation_id: message.conversation_id,
      source_message_id: message.id,
      source_sender_name: message.sender_name,
      source_created_at_ms: message.created_at_ms,
      msg_type: message.msg_type,
      content_snapshot: message.content_plain,
      attachment_json: message.attachment_json ?? null,
      created_at_ms: Date.now(),
    };
    this.favorites.push(favorite);
    return { ...favorite };
  }

  public async listFavorites(): Promise<LocalFavorite[]> {
    return [...this.favorites]
      .sort((a, b) => b.created_at_ms - a.created_at_ms)
      .map((item) => ({ ...item }));
  }

  public async removeFavorite(favoriteId: string): Promise<boolean> {
    const index = this.favorites.findIndex((item) => item.id === favoriteId);
    if (index < 0) return false;
    this.favorites.splice(index, 1);
    return true;
  }

  public async forwardMessages(
    sourceConversationId: string,
    messageIds: string[],
    targetConversationIds: string[],
  ): Promise<LocalMessage[]> {
    const targets = [...new Set(targetConversationIds.filter((id) => id.trim()))];
    if (targets.length === 0) throw new Error("请选择至少一个转发目标会话");
    const source = this.conversations.find((c) => c.id === sourceConversationId);
    if (!source) throw new Error("原会话不存在或已被删除");
    const ids = new Set(messageIds);
    if (ids.size === 0) throw new Error("请选择要转发的消息");
    const selected = this.messages
      .filter(
        (m) =>
          m.conversation_id === sourceConversationId &&
          ids.has(m.id) &&
          m.recalled_at_ms === null,
      )
      .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0));
    if (selected.length === 0) throw new Error("所选消息已撤回或不在当前会话中，无法转发");
    const bundle: ForwardBundle = {
      title: `${source.title}的聊天记录`,
      records: selected.map((message) => ({
        sender_name: message.sender_name || message.sender_id,
        msg_type: message.msg_type,
        content: summarizeMessageForForward(message),
        created_at_ms: message.created_at_ms,
      })),
    };
    const content = JSON.stringify(bundle);
    const created: LocalMessage[] = [];
    targets.forEach((targetId, index) => {
      const target = this.conversations.find((c) => c.id === targetId);
      if (!target) throw new Error("转发目标会话不存在或已被删除");
      const now = Date.now() + index;
      const nextSeq = (target.last_seq ?? 0) + 1;
      target.last_seq = nextSeq;
      const message: LocalMessage = {
        id: `local-forward-${now}-${Math.random().toString(36).slice(2, 6)}`,
        conversation_id: targetId,
        seq: nextSeq,
        client_msg_id: `cm-forward-${now}`,
        sender_id: "self",
        sender_name: "我",
        msg_type: "forward_bundle",
        delivery_origin: "server",
        hlc_ts: `${now}:0`,
        local_status: "sent",
        content_plain: content,
        mentions_json: null,
        reactions_json: null,
        recalled_at_ms: null,
        created_at_ms: now,
        attachment_json: null,
        reply_to_msg_id: null,
      };
      this.messages.push(message);
      target.last_message_preview = previewTextForMessage(message);
      target.last_message_at_ms = now;
      created.push(message);
    });
    return created;
  }

  public async markConversationRead(conversationId: string): Promise<void> {
    const conv = this.conversations.find((c) => c.id === conversationId);
    if (!conv) return;
    conv.unread_count = 0;
    conv.has_mention = false;
    conv.marked_unread = false;
    conv.last_read_seq = Math.max(conv.last_read_seq, conv.last_seq);
  }

  public async recallMessage(messageId: string): Promise<boolean> {
    const target = this.messages.find((m) => m.id === messageId);
    if (!target) return false;
    if (target.attachment_json) {
      try {
        const meta = JSON.parse(target.attachment_json) as AttachmentMeta;
        const url = this.mediaUrls.get(meta.object_id);
        if (url) {
          URL.revokeObjectURL(url);
          this.mediaUrls.delete(meta.object_id);
        }
      } catch {
        // ignore
      }
      target.attachment_json = null;
    }
    target.content_plain = null;
    target.mentions_json = null;
    target.reactions_json = null;
    target.reply_to_msg_id = null;
    target.recalled_at_ms = Date.now();
    return true;
  }

  public async toggleMessageReaction(
    messageId: string,
    emoji: string,
  ): Promise<MessageReaction[]> {
    const message = this.messages.find((m) => m.id === messageId);
    if (!message) throw new Error("消息不存在或已被删除");
    if (message.recalled_at_ms !== null) throw new Error("已撤回的消息不能添加表情评价");
    const clean = emoji.trim();
    if (!clean) throw new Error("表情评价不能为空");
    let reactions: MessageReaction[] = [];
    if (message.reactions_json) {
      try {
        const parsed = JSON.parse(message.reactions_json) as unknown;
        if (Array.isArray(parsed)) {
          reactions = parsed as MessageReaction[];
        }
      } catch {
        reactions = [];
      }
    }
    const existing = reactions.find((item) => item.emoji === clean);
    if (existing) {
      if (existing.reacted_by_me) {
        existing.count -= 1;
        existing.reacted_by_me = false;
      } else {
        if (reactions.filter((item) => item.reacted_by_me).length >= 6) {
          throw new Error("单条消息最多添加 6 个表情评价");
        }
        existing.count += 1;
        existing.reacted_by_me = true;
      }
    } else {
      if (reactions.filter((item) => item.reacted_by_me).length >= 6) {
        throw new Error("单条消息最多添加 6 个表情评价");
      }
      reactions.push({ emoji: clean, count: 1, reacted_by_me: true });
    }
    reactions = reactions.filter((item) => item.count > 0);
    message.reactions_json = reactions.length > 0 ? JSON.stringify(reactions) : null;
    return reactions;
  }

  public async searchMessages(q: string, conversationId?: string): Promise<SearchHit[]> {
    const needle = q.trim().toLowerCase();
    if (!needle) return [];
    return this.messages
      .filter(
        (m) =>
          m.recalled_at_ms === null &&
          m.content_plain !== null &&
          (!conversationId || m.conversation_id === conversationId) &&
          m.content_plain.toLowerCase().includes(needle),
      )
      .map((message) => ({
        message,
        snippet: (message.content_plain ?? "").slice(0, 96),
      }));
  }

  public async setDraft(conversationId: string, draftText: string): Promise<void> {
    if (!draftText) {
      this.drafts.delete(conversationId);
    } else {
      this.drafts.set(conversationId, {
        conversation_id: conversationId,
        draft_text: draftText,
        updated_at_ms: Date.now(),
      });
    }
  }

  public async listDrafts(): Promise<ConversationDraft[]> {
    return [...this.drafts.values()];
  }

  public async updateConversationPrefs(
    conversationId: string,
    prefs: { is_pinned?: boolean; muted_until_ms?: number | null; marked_unread?: boolean },
  ): Promise<void> {
    const conv = this.conversations.find((c) => c.id === conversationId);
    if (!conv) return;
    if (prefs.is_pinned !== undefined) conv.is_pinned = prefs.is_pinned;
    if (prefs.muted_until_ms !== undefined) conv.muted_until_ms = prefs.muted_until_ms;
    if (prefs.marked_unread !== undefined) conv.marked_unread = prefs.marked_unread;
  }

  public async clearConversationMessages(conversationId: string): Promise<number> {
    const conv = this.conversations.find((c) => c.id === conversationId);
    if (!conv) throw new Error("会话不存在或已被删除");
    const before = this.messages.length;
    this.messages = this.messages.filter((m) => m.conversation_id !== conversationId);
    this.drafts.delete(conversationId);
    conv.unread_count = 0;
    conv.has_mention = false;
    conv.marked_unread = false;
    conv.last_seq = 0;
    conv.last_read_seq = 0;
    conv.last_message_preview = null;
    conv.last_message_at_ms = null;
    return before - this.messages.length;
  }

  public async deleteConversation(conversationId: string): Promise<boolean> {
    const index = this.conversations.findIndex((c) => c.id === conversationId);
    if (index < 0) return false;
    this.conversations.splice(index, 1);
    this.messages = this.messages.filter((m) => m.conversation_id !== conversationId);
    this.drafts.delete(conversationId);
    return true;
  }

  public async switchTlsProfile(target: TlsProfile): Promise<TlsSwitchResult> {
    this.tlsProfile = target;
    this.loggedIn = false;
    return {
      tls_profile: target,
      relogin_required: true,
      local_data_preserved: true,
    };
  }

  public async setServerUrl(url: string): Promise<SystemStatus> {
    const clean = url.trim().replace(/\/+$/, "");
    if (!/^https?:\/\/\S+/.test(clean)) {
      throw new Error("服务端入口必须以 https:// 或 http:// 开头");
    }
    const current = await this.getSystemStatus();
    return { ...current, server_url: clean };
  }

  public async getSecurityPanelStatus(): Promise<SecurityPanelStatus> {
    return {
      transport_path: this.loggedIn ? "server_relay" : "offline",
      tls_profile: this.tlsProfile,
      negotiated_tls_group: this.tlsProfile === "x25519-polarlac" ? "x25519-polarlac" : "x25519mlkem768",
      tls_group_verified: true,
      device_id: "01900000-0000-7000-8000-000000000001",
      ed25519_fingerprint: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      mldsa65_fingerprint: "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
      key_protection: "windows-tpm2-cng",
      vault_kem_fingerprint: "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b",
      verified_peer_count: 1,
      total_peer_count: 1,
      server_url: "https://api.yusuo.online",
    };
  }

  public async probeTlsEndpoint(target: TlsProfile, endpoint?: string): Promise<TlsProbeResult> {
    const resolved =
      endpoint?.trim() ||
      (target === "x25519-polarlac" ? "https://pqc.yusuo.online:8443" : "https://api.yusuo.online");
    return {
      endpoint: resolved,
      expected_profile: target,
      ok: target === "x25519mlkem768",
      negotiated_tls_group: target === "x25519mlkem768" ? "x25519mlkem768" : "unknown",
      latency_ms: target === "x25519mlkem768" ? 18.4 : 3000,
      key_exchange_overhead_bytes: target === "x25519mlkem768" ? 1216 : 0,
      error_code: target === "x25519mlkem768" ? null : "TLS_PORT_BLOCKED",
      message:
        target === "x25519mlkem768"
          ? "连通性与抗量子协商组校验通过"
          : "当前网络可能拦截实验端口 8443 或实验网关未部署，建议一键切回标准模式",
    };
  }

  public async benchmarkTlsHandshakes(
    rounds = 5,
    standardUrl?: string,
    experimentalUrl?: string,
  ): Promise<TlsHandshakeBenchmarkResult> {
    return {
      measured_at: new Date().toISOString(),
      standard: {
        profile: "x25519mlkem768",
        endpoint: standardUrl?.trim() || "https://api.yusuo.online",
        rounds,
        succeeded: rounds,
        avg_ms: 19.2,
        min_ms: 16.5,
        max_ms: 23.1,
        negotiated_tls_group: "x25519mlkem768",
        key_exchange_overhead_bytes: 1216,
        error_code: null,
        samples_ms: Array.from({ length: rounds }, () => 19.2),
      },
      experimental: {
        profile: "x25519-polarlac",
        endpoint: experimentalUrl?.trim() || "https://pqc.yusuo.online:8443",
        rounds,
        succeeded: 0,
        avg_ms: null,
        min_ms: null,
        max_ms: null,
        negotiated_tls_group: "unknown",
        key_exchange_overhead_bytes: 0,
        error_code: "TLS_PORT_BLOCKED",
        samples_ms: [],
      },
    };
  }

  public async computeQuantumFingerprint(
    peerUserId: string,
    peerDeviceId: string,
  ): Promise<QuantumFingerprintView> {
    return {
      peer_user_id: peerUserId,
      peer_device_id: peerDeviceId,
      digest_hex: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      numeric_groups: ["58210", "31415", "92653", "58979", "32384", "62643"],
      lattice_seed: [39, 174, 65, 228, 100, 155, 147, 76],
      physically_verified: false,
      key_changed_conflict: false,
    };
  }

  public async clearMediaCache(): Promise<number> {
    const cleared = this.cacheItems;
    this.cacheBytes = 0;
    this.cacheItems = 0;
    return cleared;
  }

  public async registerAccount(
    username: string,
    password: string,
    displayName: string,
  ): Promise<unknown> {
    const clean = username.trim();
    if (!/^[a-zA-Z0-9_.-]{3,64}$/.test(clean)) {
      throw new Error("用户名需为 3–64 位字母、数字或 _ . -");
    }
    if (password.length < 10 || password.length > 128) {
      throw new Error("口令长度需为 10–128 位");
    }
    if (!displayName.trim()) throw new Error("昵称不能为空");
    if (this.accounts.has(clean)) throw new Error("用户名、邮箱或手机号已被注册");
    this.accounts.set(clean, { password, displayName: displayName.trim() });
    return { id: `preview-user-${clean}`, username: clean, display_name: displayName.trim(), role: "user" };
  }

  public async loginAccount(username: string, password: string): Promise<SystemStatus> {
    const clean = username.trim();
    if (!clean || !password) throw new Error("请输入账号与口令");
    const account = this.accounts.get(clean);
    if (!account || account.password !== password) throw new Error("用户名或密码错误。");
    this.loggedIn = true;
    this.currentUsername = clean;
    this.displayName = account.displayName;
    this.currentRole = clean === "admin" ? "super_admin" : "user";
    return this.getSystemStatus();
  }

  public async logoutAccount(): Promise<void> {
    this.loggedIn = false;
  }

  public async listDriveFiles(): Promise<DriveFilesPayload> {
    if (!this.loggedIn) throw new Error("尚未登录云端账号，请先登录后再试。");
    const now = new Date().toISOString();
    return {
      items: [
        {
          id: "preview-folder-1",
          parent_id: null,
          name: "抗量子架构资料",
          is_folder: true,
          is_vault: false,
          status: "active",
          sha256: null,
          mime_type: null,
          size_bytes: 0,
          content_endpoint: null,
          trashed_at: null,
          created_at: now,
          updated_at: now,
        },
        {
          id: "preview-file-1",
          parent_id: null,
          name: "Stage6-验收报告.md",
          is_folder: false,
          is_vault: false,
          status: "active",
          sha256: "a".repeat(64),
          mime_type: "text/markdown",
          size_bytes: 18_432,
          content_endpoint: "/v1/files/preview-file-1/content",
          trashed_at: null,
          created_at: now,
          updated_at: now,
        },
        {
          id: "preview-file-2",
          parent_id: null,
          name: "网关压测日志.zip",
          is_folder: false,
          is_vault: false,
          status: "active",
          sha256: "b".repeat(64),
          mime_type: "application/zip",
          size_bytes: 3_145_728,
          content_endpoint: "/v1/files/preview-file-2/content",
          trashed_at: null,
          created_at: now,
          updated_at: now,
        },
      ],
      quota: {
        quota_bytes: 5 * 1024 ** 3,
        used_bytes: 3_164_160,
        reserved_bytes: 0,
        available_bytes: 5 * 1024 ** 3 - 3_164_160,
        access_mode: "server_proxy",
      },
    };
  }

  // SECURITY: 保险箱私钥、信封与密文只允许经桌面 Tauri Core 处理；浏览器预览不模拟任何真实密钥或分享状态。
  public vaultLocalKey(): Promise<VaultLocalKeyState> {
    return Promise.reject(new Error(VAULT_DESKTOP_ONLY_MESSAGE));
  }

  public vaultPublishKey(): Promise<VaultPublishKeyResult> {
    return Promise.reject(new Error(VAULT_DESKTOP_ONLY_MESSAGE));
  }

  public vaultRefreshPeerKeys(
    _userId: string,
    _acceptKeyChange = false,
  ): Promise<VaultRefreshPeerKeysResult> {
    return Promise.reject(new Error(VAULT_DESKTOP_ONLY_MESSAGE));
  }

  public vaultListPeerKeys(): Promise<VaultPeerKeysPayload> {
    return Promise.reject(new Error(VAULT_DESKTOP_ONLY_MESSAGE));
  }

  public vaultVerifyPeerKey(
    _userId: string,
    _deviceId: string,
    _expectedKemFingerprint: string,
    _expectedSignerFingerprint?: string,
  ): Promise<VaultPeerKeyRecord> {
    return Promise.reject(new Error(VAULT_DESKTOP_ONLY_MESSAGE));
  }

  public vaultUploadFile(_path: string, _name?: string): Promise<VaultUploadResult> {
    return Promise.reject(new Error(VAULT_DESKTOP_ONLY_MESSAGE));
  }

  public vaultDownloadFile(_fileId: string, _outputPath: string): Promise<VaultDownloadResult> {
    return Promise.reject(new Error(VAULT_DESKTOP_ONLY_MESSAGE));
  }

  public vaultShareFile(
    _fileId: string,
    _recipientUserId: string,
    _recipientDeviceId?: string,
    _allowUnverified = false,
    _ttlSeconds?: number,
  ): Promise<VaultShareResult> {
    return Promise.reject(new Error(VAULT_DESKTOP_ONLY_MESSAGE));
  }

  public vaultListShares(_direction?: VaultShareDirection): Promise<VaultShareList> {
    return Promise.reject(new Error(VAULT_DESKTOP_ONLY_MESSAGE));
  }

  public vaultRevokeShare(_grantId: string): Promise<VaultRevokeShareResult> {
    return Promise.reject(new Error(VAULT_DESKTOP_ONLY_MESSAGE));
  }

  public vaultDownloadSharedFile(
    _grantId: string,
    _outputPath: string,
  ): Promise<VaultSharedDownloadResult> {
    return Promise.reject(new Error(VAULT_DESKTOP_ONLY_MESSAGE));
  }

  public async aiChat(messages: AiChatMessage[]): Promise<AiChatResult> {
    if (!this.loggedIn) throw new Error("尚未登录云端账号，请先登录后再试。");
    const last = [...messages].reverse().find((m) => m.role === "user")?.content ?? "";
    return {
      content: `（浏览器预览模式）已收到你的问题：**${last.slice(0, 80)}**\n\n真实桌面端会通过 \`POST /v1/ai/chat\` 经唯一云端 OpenAI 网关返回模型回答。`,
      model: "preview-demo",
      total_tokens: 0,
      tls_group: this.tlsProfile,
    };
  }

  public async adminSystemHealth(): Promise<AdminHealth> {
    if (!this.loggedIn) throw new Error("尚未登录云端账号，请先登录后再试。");
    if (this.currentRole !== "super_admin") throw new Error("仅超级管理员可访问该管理接口。");
    return {
      database_ready: true,
      storage_ready: true,
      storage_backend: "cos",
      storage_access_mode: "server_proxy",
      storage_bucket_used_bytes: 19_327_352_832,
      storage_bucket_capacity_bytes: 100 * 1024 ** 3,
      storage_bucket_usage_ratio: 0.18,
      storage_watermark_level: "normal",
      scheduler_running: true,
      ai_enabled: false,
      ai_default_model: "deepseek-chat",
      total_users: 12,
      active_users: 11,
      active_super_admins: 1,
      active_devices: 19,
      audit_log_count: 128,
      host_disk_total_gb: 60,
      host_disk_free_gb: 41.2,
    };
  }

  public async adminAiConfig(): Promise<AdminAiConfig> {
    await this.adminSystemHealth();
    return {
      enabled: false,
      provider_preset: "deepseek",
      base_url: "https://api.deepseek.com/v1",
      default_model: "deepseek-chat",
      temperature: 0.7,
      max_tokens: 4096,
      daily_user_request_limit: 200,
      daily_user_token_limit: 200000,
      content_moderation_enabled: true,
      has_api_key: false,
      api_key_masked: null,
      updated_at: null,
    };
  }

  public async adminListUsers(limit = 50): Promise<AdminUsersPayload> {
    await this.adminSystemHealth();
    const items: AdminUserSummary[] = [
      {
        id: "preview-admin",
        username: "admin",
        display_name: "超级管理员",
        role: "super_admin",
        status: "active",
        must_change_password: false,
        drive_quota_bytes: 5 * 1024 ** 3,
        drive_used_bytes: 0,
      },
      {
        id: "preview-alice",
        username: "alice",
        display_name: "语梭用户",
        role: "user",
        status: "active",
        must_change_password: false,
        drive_quota_bytes: 5 * 1024 ** 3,
        drive_used_bytes: 3_164_160,
      },
    ];
    return { items: items.slice(0, limit), total: items.length, has_more: false };
  }

  public async adminAuditLogs(limit = 30): Promise<AdminAuditPayload> {
    await this.adminSystemHealth();
    const items: AdminAuditLog[] = [
      {
        id: "preview-audit-1",
        actor_user_id: "preview-admin",
        action: "password_login",
        target_type: "device",
        target_id: "preview-device",
        has_hybrid_signature: false,
        tls_group: "x25519mlkem768",
        created_at: new Date().toISOString(),
      },
    ];
    return { items: items.slice(0, limit), has_more: false };
  }

  private previewSandbox(groupId: string): SandboxStatus {
    const record = this.sandboxStatuses.get(groupId);
    if (!record) {
      return {
        group_id: groupId,
        enabled: false,
        status: "disabled",
        image_tag: "yusuo-sandbox:base",
        quota_bytes: 5 * 1024 ** 3,
        used_bytes: 0,
        reserved_bytes: 0,
        egress_policy: "public",
        container_id: null,
        snapshot_key: null,
        last_active_at: null,
        created_at: null,
        updated_at: null,
        runner_available: true,
      };
    }
    return { ...record };
  }

  public async sandboxStatus(groupId: string): Promise<SandboxStatus> {
    if (!this.loggedIn) throw new Error("尚未登录云端账号，请先登录后再访问群组沙箱。");
    return this.previewSandbox(groupId);
  }

  public async sandboxPreflight(groupId: string): Promise<SandboxPreflight> {
    await this.sandboxStatus(groupId);
    return {
      allowed: true,
      level: "ok",
      reason_code: "OK",
      message: "浏览器预览模式：三维容量评估通过（2C4G 活跃槽位 1/3，对象存储水位正常）。",
      metrics: {
        group_quota_gb: 5,
        bucket_total_gb: 100,
        bucket_used_gb: 18.4,
        bucket_usage_pct: 18.4,
        host_disk_free_gb: 41.2,
        active_sandboxes: 1,
        max_active_sandboxes: 3,
        available_memory_mb: 2048,
      },
    };
  }

  public async sandboxEnable(groupId: string): Promise<SandboxStatus> {
    if (!this.loggedIn) throw new Error("尚未登录云端账号，请先登录后再试。");
    const existing = this.previewSandbox(groupId);
    if (!existing.enabled) {
      const now = new Date().toISOString();
      this.sandboxStatuses.set(groupId, {
        ...existing,
        enabled: true,
        status: "sleeping",
        created_at: now,
        updated_at: now,
      });
      if (!this.sandboxWorkspaces.has(groupId)) this.sandboxWorkspaces.set(groupId, []);
    }
    return this.previewSandbox(groupId);
  }

  public async sandboxStop(groupId: string): Promise<SandboxStatus> {
    if (!this.loggedIn) throw new Error("尚未登录云端账号，请先登录后再试。");
    const record = this.sandboxStatuses.get(groupId);
    if (!record || !record.enabled || record.status === "suspended") {
      throw new Error("该群沙箱尚未开启或已被管理员暂停。");
    }
    record.status = "sleeping";
    record.container_id = null;
    record.updated_at = new Date().toISOString();
    record.snapshot_key = `sandboxes/${groupId}/snapshot.tar.zst`;
    return { ...record };
  }

  public async sandboxExec(groupId: string, command: string): Promise<SandboxExecResult> {
    if (!this.loggedIn) throw new Error("尚未登录云端账号，请先登录后再执行 /terminal。");
    const cleaned = command.trim();
    if (!cleaned) throw new Error("沙箱命令不能为空。");
    const record = this.sandboxStatuses.get(groupId);
    if (!record || !record.enabled) throw new Error("该群尚未开启远程沙箱。");
    if (record.status === "suspended") throw new Error("该群沙箱已被管理员暂停，请联系超级管理员。");
    if (/^(vim|vi|nano|emacs|htop|top|less|more|man|tmux|screen)(\s|$)/.test(cleaned)) {
      throw new Error("检测到交互式命令，请使用本地终端 `yusuo sandbox shell <group_id>`。");
    }
    let stdout = "";
    let stderr = "";
    let exitCode = 0;
    if (cleaned.startsWith("echo ")) {
      stdout = `${cleaned.slice(5)}\n`;
    } else if (cleaned === "pwd") {
      stdout = "/workspace\n";
    } else if (cleaned === "ls" || cleaned === "ls -la") {
      stdout = "README.md\nreports\nstage8-plan.md\n";
    } else if (cleaned === "status") {
      stdout = `status=${record.status} used=${record.used_bytes}/${record.quota_bytes} bytes egress=${record.egress_policy}\n`;
    } else if (cleaned === "stop") {
      await this.sandboxStop(groupId);
      stdout = "sandbox sleeping; snapshot saved\n";
    } else if (cleaned === "reset") {
      throw new Error("重置沙箱必须由群主在确认后通过 Ed25519 + ML-DSA-65 二次签名调用 /sandbox/reset。");
    } else {
      stdout = `[browser preview] ${cleaned}\n`;
    }
    if (record.status !== "running") {
      record.status = "running";
      record.container_id = `preview-container-${groupId}`;
    }
    record.last_active_at = new Date().toISOString();
    record.updated_at = record.last_active_at;
    if (record.egress_policy === "blocked" && /curl|wget|git\s+clone|https?:\/\//.test(cleaned)) {
      stdout = "";
      stderr = "egress blocked by super-admin policy\n";
      exitCode = 1;
    }
    return {
      log_id: `preview-log-${Date.now()}`,
      group_id: groupId,
      command: cleaned,
      exit_code: exitCode,
      duration_ms: 7,
      stdout,
      stderr,
      truncated: false,
      status: exitCode === 0 ? "completed" : "failed",
    };
  }

  public async sandboxListFiles(groupId: string, path = "/workspace"): Promise<SandboxFileList> {
    await this.sandboxStatus(groupId);
    const root = path === "/" ? "/workspace" : path;
    const prefix = `${root.replace(/\/$/, "")}/`;
    const entries = (this.sandboxWorkspaces.get(groupId) ?? []).filter((item) =>
      item.path.startsWith(prefix),
    );
    const direct = new Map<string, SandboxFileEntry>();
    for (const item of entries) {
      const rest = item.path.slice(prefix.length);
      if (!rest) continue;
      const name = rest.split("/")[0];
      if (!name) continue;
      const childPath = `${prefix}${name}`;
      if (!direct.has(childPath)) {
        direct.set(childPath, {
          name,
          path: childPath,
          is_dir: rest.includes("/") || item.is_dir,
          size_bytes: rest.includes("/") ? 0 : item.size_bytes,
        });
      }
    }
    const items = [...direct.values()].sort((a, b) =>
      a.is_dir === b.is_dir ? a.name.localeCompare(b.name) : a.is_dir ? -1 : 1,
    );
    return { path: root, items };
  }

  public async openSandboxTerminal(): Promise<void> {
    throw new Error("浏览器预览模式无法启动本机终端；请在桌面端点击「本地终端」或运行 `yusuo sandbox shell`。");
  }

  public async adminListSandboxes(): Promise<SandboxListPayload> {
    if (this.currentRole !== "super_admin") throw new Error("仅超级管理员可访问该管理接口。");
    return { items: [...this.sandboxStatuses.values()].map((item) => ({ ...item })) };
  }

  public async adminSetSandboxEgress(
    groupId: string,
    policy: "public" | "blocked",
  ): Promise<SandboxStatus> {
    if (this.currentRole !== "super_admin") throw new Error("仅超级管理员可访问该管理接口。");
    const record = this.sandboxStatuses.get(groupId);
    if (!record) throw new Error("目标群组尚未开启沙箱。");
    record.egress_policy = policy;
    record.updated_at = new Date().toISOString();
    return { ...record };
  }

  public async adminForceStopSandbox(groupId: string): Promise<SandboxStatus> {
    if (this.currentRole !== "super_admin") throw new Error("仅超级管理员可访问该管理接口。");
    const record = this.sandboxStatuses.get(groupId);
    if (!record) throw new Error("目标群组尚未开启沙箱。");
    record.status = "suspended";
    record.container_id = null;
    record.updated_at = new Date().toISOString();
    return { ...record };
  }

  public async syncNow(): Promise<number> {
    return 10482;
  }

  public async takePendingDeepLink(): Promise<string | null> {
    return null;
  }

  public async onDeepLink(_handler: (rawUrl: string) => void): Promise<() => void> {
    return () => {};
  }
}

export function createCoreBridge(): CoreBridge {
  return detectTauriRuntime() ? new TauriCoreBridge() : new BrowserPreviewCoreBridge();
}
