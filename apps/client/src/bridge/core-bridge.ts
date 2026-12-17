/**
 * 模块职责: 封装桌面/移动端统一的 Tauri v2 IPC 桥接层（直连静态链接的 crates/yusuo-core），
 *          并在非 Tauri 浏览器预览模式下提供等价的内存演示核心便于界面联调与回归。
 * 关键依赖: @tauri-apps/api/core。
 * 安全不变量: 前端 UI 层绝不直连 SQLite 或对象存储；所有核心数据、FTS5 检索与抗量子 TLS 切换统一经本桥接交由 Rust Core 执行。
 */

import { invoke } from "@tauri-apps/api/core";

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
  current_username: string | null;
  current_role: string | null;
  local_sync_cursor: number;
  tls_profile: TlsProfile;
  negotiated_tls_group: string;
  local_api_address: string | null;
  media_cache: LruCacheStats;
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

export interface AttachmentMeta {
  kind: "image" | "video" | "file" | string;
  file_name: string;
  mime_type: string;
  size_bytes: number;
  sha256: string;
  object_id: string;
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

export interface CoreBridge {
  readonly isTauriRuntime: boolean;
  getSystemStatus(): Promise<SystemStatus>;
  getUserProfile(): Promise<UserProfile>;
  saveUserProfile(profile: UserProfile): Promise<UserProfile>;
  getClientPreferences(): Promise<ClientPreferences>;
  saveClientPreferences(preferences: ClientPreferences): Promise<ClientPreferences>;
  listConversations(): Promise<LocalConversation[]>;
  listMessages(conversationId: string, limit?: number): Promise<LocalMessage[]>;
  sendMessage(
    conversationId: string,
    content: string,
    options?: SendMessageOptions,
  ): Promise<LocalMessage>;
  toggleMessageReaction(messageId: string, emoji: string): Promise<MessageReaction[]>;
  sendAttachment(conversationId: string, file: File): Promise<LocalMessage>;
  getMediaObjectUrl(objectId: string, mimeType: string): Promise<string | null>;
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
  clearMediaCache(): Promise<number>;
}

function detectTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

class TauriCoreBridge implements CoreBridge {
  public readonly isTauriRuntime = true;
  private readonly mediaUrlCache = new Map<string, string>();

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
          this.mediaUrlCache.set(meta.object_id, URL.createObjectURL(file));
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

  public clearMediaCache(): Promise<number> {
    return invoke<number>("clear_media_cache");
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
  // SECURITY: 默认以普通用户身份预览，仅 super_admin 角色才可见超级管理员控制面板
  private currentRole: "user" | "super_admin" = "user";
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
  private conversations: LocalConversation[];
  private messages: LocalMessage[];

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
      version: "0.1.0",
      platform: isNarrow ? "mobile" : "desktop",
      server_url: "https://yusuo.online",
      logged_in: this.loggedIn,
      current_username: this.loggedIn ? this.currentUsername : null,
      current_role: this.loggedIn ? this.currentRole : null,
      local_sync_cursor: 10482,
      tls_profile: this.tlsProfile,
      negotiated_tls_group: this.tlsProfile,
      local_api_address: isNarrow ? null : "http://127.0.0.1:54321",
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
    const msg: LocalMessage = {
      id: `local-${now}`,
      conversation_id: conversationId,
      seq: nextSeq,
      client_msg_id: `cm-${now}`,
      sender_id: "self",
      sender_name: "我",
      msg_type: "text",
      delivery_origin: "server",
      hlc_ts: `${now}:0`,
      local_status: "sent",
      content_plain: content,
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
      conv.last_message_preview = replyToMessageId
        ? `回复：${content.slice(0, 58)}`
        : content.slice(0, 64);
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
    const mime = (file.type || "application/octet-stream").toLowerCase();
    const kind = mime.startsWith("image/") ? "image" : mime.startsWith("video/") ? "video" : "file";
    const previewTag = kind === "image" ? "[图片]" : kind === "video" ? "[视频]" : "[文件]";
    const objectId = `att_preview_${now}_${Math.random().toString(36).slice(2, 8)}`;
    const blobUrl = URL.createObjectURL(file);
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

  public async clearMediaCache(): Promise<number> {
    const cleared = this.cacheItems;
    this.cacheBytes = 0;
    this.cacheItems = 0;
    return cleared;
  }
}

export function createCoreBridge(): CoreBridge {
  return detectTauriRuntime() ? new TauriCoreBridge() : new BrowserPreviewCoreBridge();
}
