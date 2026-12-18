/**
 * 模块职责: 语梭 Yusuo 桌面端与移动端一体化响应式工作台壳层（登录/TLS切换、聊天+FTS5检索、5GB云盘、云端AI、超管控制台、设置与安全）。
 * 关键依赖: CoreBridge, renderSafeMarkdown, escapeHtml。
 * 安全不变量: 所有用户文本与代码片段均经 escapeHtml / renderSafeMarkdown 净化；切换抗量子 TLS 强制经原生 <dialog> 确认并退回登录页。
 */

import type {
  AdminAiConfig,
  AdminAuditLog,
  AdminHealth,
  AdminUserSummary,
  AiChatMessage,
  AttachmentMeta,
  ClientPreferences,
  ConversationDraft,
  CoreBridge,
  DriveFileItem,
  ForwardBundle,
  FriendListItem,
  IncomingFriendRequest,
  LocalConversation,
  LocalFavorite,
  LocalMessage,
  LocalSticker,
  MessageReaction,
  QuantumFingerprintView,
  SandboxFileEntry,
  SandboxStatus,
  SearchHit,
  SecurityPanelStatus,
  StorageQuota,
  SystemStatus,
  TlsHandshakeBenchmarkResult,
  TlsProbeResult,
  TlsProfile,
  UserProfile,
  VaultLocalKeyState,
  VaultPeerKeyRecord,
  VaultShareDirection,
  VaultShareItem,
} from "../bridge/core-bridge";
import { escapeHtml, renderSafeMarkdown } from "../utils/markdown";
import { EMOJI_CATEGORIES, quickReactionEmojis } from "../utils/emojis";

type ActiveTab = "chat" | "contacts" | "drive" | "ai" | "admin" | "me" | "settings" | "favorites";
type ThemeChoice = "system" | "light" | "dark";
type SettingsSection =
  | "account"
  | "messages"
  | "notifications"
  | "general"
  | "storage"
  | "about";
type ConversationAction = "pin" | "mute" | "unread" | "clear" | "delete";
type MessageActionPresentation = "popover" | "sheet";

interface TerminalCardData {
  command: string;
  status: string;
  stdout: string;
  stderr: string;
  exit_code: number | null;
  duration_ms: number | null;
  truncated: boolean;
  log_id: string | null;
  hint: string | null;
}

function parseTerminalCard(raw: string | null | undefined): TerminalCardData {
  try {
    const parsed = JSON.parse(raw ?? "") as Record<string, unknown>;
    return {
      command: typeof parsed.command === "string" ? parsed.command : "",
      status: typeof parsed.status === "string" ? parsed.status : "completed",
      stdout: typeof parsed.stdout === "string" ? parsed.stdout : "",
      stderr: typeof parsed.stderr === "string" ? parsed.stderr : "",
      exit_code: typeof parsed.exit_code === "number" ? parsed.exit_code : null,
      duration_ms: typeof parsed.duration_ms === "number" ? parsed.duration_ms : null,
      truncated: parsed.truncated === true,
      log_id: typeof parsed.log_id === "string" ? parsed.log_id : null,
      hint: typeof parsed.hint === "string" ? parsed.hint : null,
    };
  } catch {
    return {
      command: raw?.slice(0, 300) ?? "",
      status: "failed",
      stdout: "",
      stderr: "终端卡片元数据无法解析",
      exit_code: null,
      duration_ms: null,
      truncated: false,
      log_id: null,
      hint: null,
    };
  }
}

function sandboxStatusLabel(status: string): string {
  switch (status) {
    case "running":
      return "运行中";
    case "sleeping":
      return "已休眠";
    case "starting":
      return "启动中";
    case "suspended":
      return "已暂停";
    case "disabled":
      return "未开启";
    default:
      return status;
  }
}

function renderTerminalCard(raw: string | null): string {
  const card = parseTerminalCard(raw);
  const exitLabel = card.exit_code === null ? "—" : String(card.exit_code);
  const durationLabel = card.duration_ms === null ? "—" : `${card.duration_ms} ms`;
  const running = card.status === "running";
  return `
    <div class="terminal-card" data-terminal-status="${escapeHtml(card.status)}">
      <div class="terminal-card-head">
        <span class="terminal-card-title">⌨️ 远程终端</span>
        <span class="terminal-badge terminal-badge-${escapeHtml(card.status)}">${running ? "执行中…" : escapeHtml(card.status)}</span>
        <span class="terminal-card-meta">退出码 ${escapeHtml(exitLabel)} · 耗时 ${escapeHtml(durationLabel)}${card.truncated ? " · 输出已截断" : ""}</span>
      </div>
      <div class="terminal-card-command">$ ${escapeHtml(card.command || "（空命令）")}</div>
      <pre class="terminal-card-output">${escapeHtml(card.stdout || (running ? "正在等待输出…" : "（无标准输出）"))}</pre>
      ${
        card.stderr
          ? `<pre class="terminal-card-error">${escapeHtml(card.stderr)}</pre>`
          : ""
      }
      ${
        card.hint
          ? `<div class="terminal-card-hint">${escapeHtml(card.hint)}</div>`
          : ""
      }
      <div class="terminal-card-foot">交互式全屏程序请使用群工具栏「本地终端」或 <code>yusuo sandbox shell</code>。</div>
    </div>
  `;
}

const DEFAULT_PROFILE: UserProfile = {
  display_name: "语梭用户",
  signature: "",
  region: "",
  avatar_data_url: null,
};

const DEFAULT_PREFERENCES: ClientPreferences = {
  enter_to_send: true,
  show_message_preview: true,
  auto_mark_read_on_open: true,
  show_unread_badge: true,
};

const SETTINGS_MENU: ReadonlyArray<{ id: SettingsSection; icon: string; label: string }> = [
  { id: "account", icon: "🔐", label: "账号与安全" },
  { id: "messages", icon: "💬", label: "消息管理" },
  { id: "notifications", icon: "🔔", label: "消息通知" },
  { id: "general", icon: "⚙️", label: "通用设置" },
  { id: "storage", icon: "🧹", label: "存储空间" },
  { id: "about", icon: "ℹ️", label: "关于语梭" },
];

const COMPOSER_HEIGHT_KEY = "yusuo-composer-height";
const COMPOSER_MIN_HEIGHT = 48;
const COMPOSER_MAX_HEIGHT = 340;
const MENTION_CANDIDATES: ReadonlyArray<{ id: string; label: string; groupOnly?: boolean }> = [
  { id: "all", label: "所有人", groupOnly: true },
  { id: "peer-1", label: "安全审计" },
  { id: "peer-2", label: "部署脚本助手" },
  { id: "peer-ops", label: "运维值守节点" },
];
const RECENT_REACTIONS_KEY = "yusuo-recent-reactions";

function readSavedComposerHeight(): number {
  try {
    const raw = Number(localStorage.getItem(COMPOSER_HEIGHT_KEY));
    if (Number.isFinite(raw) && raw >= COMPOSER_MIN_HEIGHT && raw <= COMPOSER_MAX_HEIGHT) {
      return Math.round(raw);
    }
  } catch {
    // 忽略受限存储
  }
  return 64;
}

function saveComposerHeight(px: number): void {
  try {
    localStorage.setItem(COMPOSER_HEIGHT_KEY, String(Math.round(px)));
  } catch {
    // 忽略受限存储
  }
}

function parseAttachmentMeta(raw: string | null | undefined): AttachmentMeta | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as AttachmentMeta;
  } catch {
    return null;
  }
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
  return `${(bytes / 1024 ** 3).toFixed(2)} GiB`;
}

function formatClock(tsMs: number): string {
  const d = new Date(tsMs);
  return d.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit" });
}

function formatDateTime(tsMs: number): string {
  const d = new Date(tsMs);
  return d.toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function formatVaultTimestamp(value: string | null | undefined): string {
  if (!value) return "—";
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? formatDateTime(ms) : value;
}

function vaultKeyProtectionLabel(mode: string): string {
  switch (mode) {
    case "windows-dpapi-current-user":
      return "Windows DPAPI（当前用户）";
    case "unix-file-mode-0600":
      return "Unix 0600 密钥文件";
    default:
      return mode || "未知保护方式";
  }
}

function readStoredTheme(): ThemeChoice {
  try {
    const val = localStorage.getItem("color-scheme");
    if (val === "light" || val === "dark") return val;
  } catch {
    // 忽略受限存储上下文
  }
  return "system";
}

function applyThemeChoice(choice: ThemeChoice): void {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  const content = choice === "system" ? "light dark" : choice;
  if (meta) {
    meta.content = content;
  }
  try {
    if (choice === "system") {
      localStorage.removeItem("color-scheme");
    } else {
      localStorage.setItem("color-scheme", choice);
    }
  } catch {
    // 忽略持久化受限
  }
}

function readRecentReactions(): string[] {
  try {
    const parsed: unknown = JSON.parse(localStorage.getItem(RECENT_REACTIONS_KEY) ?? "[]");
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((value): value is string => typeof value === "string").slice(0, 24);
  } catch {
    return [];
  }
}

function saveRecentReactions(emojis: readonly string[]): void {
  try {
    localStorage.setItem(RECENT_REACTIONS_KEY, JSON.stringify(emojis));
  } catch {
    // 忽略受限存储上下文
  }
}

function profileInitial(displayName: string): string {
  return Array.from(displayName.trim())[0] ?? "语";
}

function conversationTypeLabel(type: string): string {
  if (type === "self") return "文件传输助手";
  if (type === "group") return "群聊";
  if (type === "direct") return "单聊";
  return "聊天";
}

function parseReactionList(raw: string | null | undefined): MessageReaction[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const merged = new Map<string, MessageReaction>();
    for (const entry of parsed) {
      if (typeof entry !== "object" || entry === null) continue;
      const record = entry as Record<string, unknown>;
      const emoji = typeof record.emoji === "string" ? record.emoji.trim() : "";
      const count = Math.max(0, Math.trunc(Number(record.count) || 0));
      if (!emoji || count <= 0) continue;
      const reactedByMe = record.reacted_by_me === true;
      const existing = merged.get(emoji);
      if (existing) {
        existing.count += count;
        existing.reacted_by_me = existing.reacted_by_me === true || reactedByMe;
      } else {
        merged.set(emoji, { emoji, count, reacted_by_me: reactedByMe });
      }
    }
    return [...merged.values()];
  } catch {
    return [];
  }
}

function isSelfMessage(
  message: LocalMessage,
  currentUserId?: string | null,
  currentUsername?: string | null,
): boolean {
  if (message.sender_id === "self" || message.sender_id === "local-self") {
    return true;
  }
  if (currentUserId && message.sender_id === currentUserId) {
    return true;
  }
  if (currentUsername && (message.sender_id === currentUsername || message.sender_name === currentUsername)) {
    return true;
  }
  return false;
}

/** 解析合并转发卡片/收藏快照中的 ForwardBundle JSON，结构非法时返回 null（界面降级为纯文本）。 */
function parseForwardBundle(raw: string | null | undefined): ForwardBundle | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (typeof parsed !== "object" || parsed === null) return null;
    const record = parsed as Record<string, unknown>;
    if (typeof record.title !== "string" || !Array.isArray(record.records)) return null;
    const records = record.records
      .filter((item): item is Record<string, unknown> => typeof item === "object" && item !== null)
      .map((item) => ({
        sender_name: typeof item.sender_name === "string" ? item.sender_name : "成员",
        msg_type: typeof item.msg_type === "string" ? item.msg_type : "text",
        content: typeof item.content === "string" ? item.content : "",
        created_at_ms: Number(item.created_at_ms) || 0,
      }));
    return { title: record.title, records };
  } catch {
    return null;
  }
}

type DeepLinkRoute =
  | { kind: "open_conversation"; conversationId: string }
  | { kind: "join_group"; inviteCode: string }
  | { kind: "open_sandbox"; groupId: string };

function isSafeDeepLinkSegment(segment: string): boolean {
  return segment.length > 0 && segment.length <= 128 && /^[A-Za-z0-9._-]+$/.test(segment);
}

/** 与 Rust 侧 `parse_yusuo_deep_link` 保持一致的移动端深度链接解析（严格白名单字符）。 */
function parseLocalDeepLink(rawUrl: string): DeepLinkRoute | null {
  const trimmed = rawUrl.trim();
  if (!trimmed.startsWith("yusuo://")) return null;
  const rest = trimmed.slice("yusuo://".length);
  const pathOnly = (rest.split("?")[0] ?? rest).replace(/^\/+|\/+$/g, "");
  const parts = pathOnly.split("/");
  if (parts.length === 2 && parts[0] === "chat" && isSafeDeepLinkSegment(parts[1])) {
    return { kind: "open_conversation", conversationId: parts[1] };
  }
  if (
    parts.length === 3 &&
    parts[0] === "group" &&
    parts[1] === "join" &&
    isSafeDeepLinkSegment(parts[2])
  ) {
    return { kind: "join_group", inviteCode: parts[2] };
  }
  if (parts.length === 2 && parts[0] === "sandbox" && isSafeDeepLinkSegment(parts[1])) {
    return { kind: "open_sandbox", groupId: parts[1] };
  }
  return null;
}

function summarizeMessageForQuote(message: LocalMessage | undefined): string {
  if (!message) return "原消息不可用";
  if (message.recalled_at_ms !== null) return "原消息已撤回";
  const attachment = parseAttachmentMeta(message.attachment_json);
  if (attachment) {
    const isGif = attachment.mime_type.toLowerCase() === "image/gif";
    if (attachment.kind === "sticker") return isGif ? "[GIF 表情包]" : "[表情包]";
    const label = attachment.kind === "image"
      ? isGif
        ? "[GIF]"
        : "[图片]"
      : attachment.kind === "video"
        ? "[视频]"
        : "[文件]";
    return `${label} ${attachment.file_name}`;
  }
  const text = (message.content_plain ?? "").replace(/\s+/g, " ").trim();
  if (!text) return "[空消息]";
  const chars = Array.from(text);
  return chars.length > 96 ? `${chars.slice(0, 96).join("")}…` : text;
}

function installDialogOutsideFallback(dialog: HTMLDialogElement): void {
  if ("closedBy" in HTMLDialogElement.prototype) {
    return;
  }
  const outside = (e: PointerEvent): boolean => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  let pressedOutside = false;
  dialog.addEventListener("pointerdown", (e) => {
    pressedOutside = outside(e);
  });
  dialog.addEventListener("pointerup", (e) => {
    if (pressedOutside && outside(e)) {
      dialog.close();
    }
  });
}

export class YusuoAppShell {
  private readonly root: HTMLElement;
  private readonly bridge: CoreBridge;

  private status: SystemStatus | null = null;
  private activeTab: ActiveTab = "chat";
  private settingsSection: SettingsSection = "account";
  private profile: UserProfile = { ...DEFAULT_PROFILE };
  private preferences: ClientPreferences = { ...DEFAULT_PREFERENCES };
  private managedConvId: string | null = null;
  private pendingConversationAction: {
    action: "clear" | "delete";
    conversationId: string;
  } | null = null;
  private pendingAvatarDataUrl: string | null | undefined = undefined;
  private showLoginScreen = false;
  private mobileInThread = false;
  private conversations: LocalConversation[] = [];
  private activeConvId: string | null = null;
  private messages: LocalMessage[] = [];
  private messageActionId: string | null = null;
  private messageActionPresentation: MessageActionPresentation = "popover";
  private messageActionAnchor = { x: 0, y: 0 };
  private replyTargetId: string | null = null;
  private recentReactionEmojis: string[] = readRecentReactions();
  private emojiPickerExpanded = false;
  private drafts = new Map<string, ConversationDraft>();
  private searchQuery = "";
  private searchHits: SearchHit[] = [];
  private aiPrompt = "";
  private aiTranscript: Array<{ role: "user" | "assistant"; text: string }> = [
    {
      role: "assistant",
      text: "已接入云端唯一 OpenAI 兼容网关（AES-256-GCM 加密托管 Key，支持超管零重启热切换提供商与模型）。",
    },
  ];
  private pendingTlsTarget: TlsProfile | null = null;
  private composerHeightPx = readSavedComposerHeight();
  private showAttachMenu = false;
  private showMentionStrip = false;
  private mediaObjectUrls = new Map<string, string>();
  private stickers: LocalSticker[] = [];
  private stickerObjectUrls = new Map<string, string>();
  private showStickerPanel = false;
  private previewMedia: { kind: "image" | "video"; url: string; fileName: string } | null = null;
  private dragDepth = 0;
  private toastTimer: number | null = null;
  private toastText = "";
  private selectionMode = false;
  private selectedMessageIds = new Set<string>();
  private favorites: LocalFavorite[] = [];
  private forwardSourceIds: string[] | null = null;
  private forwardTargetIds = new Set<string>();
  private pendingDeleteIds: string[] | null = null;
  private openBundle: ForwardBundle | null = null;
  private authMode: "login" | "register" = "login";
  private authUsername = "";
  private authPassword = "";
  private authDisplayName = "";
  private authConfirm = "";
  private authError = "";
  private authBusy = false;
  private driveFiles: DriveFileItem[] = [];
  private driveQuota: StorageQuota | null = null;
  private driveLoading = false;
  private driveError = "";
  private driveLoaded = false;
  // Stage 9 量子保险箱：仅桌面 Tauri 真实流程；输入值保存在状态中，重渲染后不丢失。
  private vaultLocalKey: VaultLocalKeyState | null = null;
  private vaultLoading = false;
  private vaultLoaded = false;
  private vaultError = "";
  private vaultKeyChange: { userId: string; message: string } | null = null;
  private vaultPublishedFingerprint: string | null = null;
  private vaultPublishedAtMs: number | null = null;
  private vaultPeers: VaultPeerKeyRecord[] = [];
  private vaultSharesReceived: VaultShareItem[] = [];
  private vaultSharesSent: VaultShareItem[] = [];
  private vaultShareTab: VaultShareDirection = "received";
  private vaultUploadPath = "";
  private vaultUploadName = "";
  private vaultOutputPath = "";
  private vaultRecipientUserId = "";
  private vaultRecipientDeviceId = "";
  private vaultPeerUserId = "";
  private readonly vaultShareOutputPaths = new Map<string, string>();
  private readonly vaultBusyKeys = new Set<string>();
  private aiBusy = false;
  private aiError = "";
  private adminHealth: AdminHealth | null = null;
  private adminConfig: AdminAiConfig | null = null;
  private adminUsers: AdminUserSummary[] = [];
  private adminAudit: AdminAuditLog[] = [];
  private adminLoading = false;
  private adminError = "";
  private adminLoaded = false;
  private adminSandboxes: SandboxStatus[] = [];
  private adminSandboxBusyId: string | null = null;
  private sandboxOpen = false;
  private sandboxStatus: SandboxStatus | null = null;
  private sandboxFiles: SandboxFileEntry[] = [];
  private sandboxFilesPath = "/workspace";
  private sandboxLoading = false;
  private sandboxFilesLoading = false;
  private sandboxBusy = false;
  private sandboxError = "";
  private securityPanel: SecurityPanelStatus | null = null;
  private tlsProbeResult: TlsProbeResult | null = null;
  private tlsProbeBusy = false;
  private tlsBenchmarkResult: TlsHandshakeBenchmarkResult | null = null;
  private tlsBenchmarkBusy = false;
  private quantumFingerprint: QuantumFingerprintView | null = null;
  private quantumFpPeerUserId = "";
  private quantumFpPeerDeviceId = "";
  private quantumFpError = "";
  private loginServerUrl = "";
  private friends: FriendListItem[] = [];
  private incomingFriendRequests: IncomingFriendRequest[] = [];
  private contactsLoading = false;
  private contactsError = "";
  private contactsLoaded = false;
  private addFriendUserId = "";
  private addFriendNote = "";
  private showNewChatDialog = false;
  private newChatMode: "direct" | "group" = "direct";
  private newDirectUserId = "";
  private newDirectE2ee = false;
  private newGroupTitle = "";
  private newGroupMemberIds = new Set<string>();
  private newGroupE2ee = false;
  private newChatError = "";
  private newChatBusy = false;

  constructor(root: HTMLElement, bridge: CoreBridge) {
    this.root = root;
    this.bridge = bridge;
  }

  private isSuperAdmin(): boolean {
    return this.status?.current_role === "super_admin";
  }

  private totalUnreadCount(): number {
    return this.conversations.reduce((total, conv) => {
      if (conv.unread_count > 0) return total + conv.unread_count;
      return total + (conv.marked_unread ? 1 : 0);
    }, 0);
  }

  private hasUnread(conv: LocalConversation): boolean {
    return conv.unread_count > 0 || conv.marked_unread || conv.has_mention;
  }

  private renderAvatar(extraClass = "", id = ""): string {
    const className = ["avatar", extraClass].filter(Boolean).join(" ");
    const idAttr = id ? ` id="${escapeHtml(id)}"` : "";
    if (this.profile.avatar_data_url) {
      return `<span class="${className}"${idAttr}><img src="${escapeHtml(this.profile.avatar_data_url)}" alt="个人头像" /></span>`;
    }
    return `<span class="${className}"${idAttr} aria-hidden="true">${escapeHtml(profileInitial(this.profile.display_name))}</span>`;
  }

  public async mount(): Promise<void> {
    window.addEventListener("storage", (event) => {
      if (event.key === "color-scheme") {
        applyThemeChoice(readStoredTheme());
        this.render();
      }
    });
    // WHY: 桌面端消息菜单是轻量非模态浮层，需要自己处理点击外部与 Esc 关闭。
    document.addEventListener(
      "pointerdown",
      (event) => {
        if (!this.messageActionId || this.messageActionPresentation !== "popover") return;
        if (event.button === 2) return;
        const overlay = this.root.querySelector<HTMLElement>("#message-action-dialog");
        const target = event.target;
        if (overlay && target instanceof Node && overlay.contains(target)) return;
        this.closeMessageActions();
      },
      true,
    );
    document.addEventListener("keydown", (event) => {
      if (
        event.key !== "Escape" ||
        !this.messageActionId ||
        this.messageActionPresentation !== "popover"
      ) {
        return;
      }
      this.closeMessageActions();
    });
    window.addEventListener("resize", () => {
      if (this.messageActionId && this.messageActionPresentation === "popover") {
        this.syncMessageActionOverlay();
      }
    });
    await this.refreshAll(true);
    if (this.status && !this.status.logged_in) {
      this.showLoginScreen = true;
      this.render();
    }
    // 移动端系统返回键钩子：优先逐级关闭浮层/返回上一级页面，仅在顶层返回 false 退至后台。
    (window as unknown as { __yusuoHandleBack?: () => boolean }).__yusuoHandleBack = () =>
      this.handleMobileBack();
    // 移动端：消费冷启动缓存的 yusuo:// 深度链接，并订阅热启动原生事件。
    if (this.bridge.isTauriRuntime) {
      try {
        const pending = await this.bridge.takePendingDeepLink();
        if (pending) this.handleDeepLink(pending);
        await this.bridge.onDeepLink((rawUrl) => this.handleDeepLink(rawUrl));
      } catch {
        // 原生深度链接订阅失败不影响工作台其余能力
      }
      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState === "visible") void this.syncFromForeground();
      });
    }
  }

  private handleMobileBack(): boolean {
    // 1) 关闭最顶层已打开的原生 <dialog>
    const openDialogs = Array.from(this.root.querySelectorAll<HTMLDialogElement>("dialog[open]"));
    if (openDialogs.length > 0) {
      const top = openDialogs[openDialogs.length - 1];
      top?.close("cancel");
      return true;
    }
    // 2) 关闭消息操作菜单 / 转发 / 删除 / 面板浮层
    if (this.messageActionId) {
      this.closeMessageActions();
      return true;
    }
    if (this.pendingConversationAction) {
      this.pendingConversationAction = null;
      this.render();
      return true;
    }
    if (this.managedConvId) {
      this.managedConvId = null;
      this.render();
      return true;
    }
    if (this.forwardSourceIds) {
      this.forwardSourceIds = null;
      this.forwardTargetIds.clear();
      this.render();
      return true;
    }
    if (this.pendingDeleteIds) {
      this.pendingDeleteIds = null;
      this.render();
      return true;
    }
    if (this.openBundle) {
      this.openBundle = null;
      this.render();
      return true;
    }
    if (this.showAttachMenu || this.showStickerPanel || this.showMentionStrip) {
      this.showAttachMenu = false;
      this.showStickerPanel = false;
      this.showMentionStrip = false;
      this.render();
      return true;
    }
    if (this.selectionMode) {
      this.selectionMode = false;
      this.selectedMessageIds.clear();
      this.render();
      return true;
    }
    if (this.showNewChatDialog) {
      this.showNewChatDialog = false;
      this.newChatError = "";
      this.render();
      return true;
    }
    if (this.sandboxOpen) {
      this.sandboxOpen = false;
      this.render();
      return true;
    }
    // 3) 会话详情页 → 返回会话列表
    if (this.mobileInThread) {
      this.mobileInThread = false;
      this.render();
      return true;
    }
    // 4) 设置页 → 返回「我的」页；其他二级 Tab → 返回「消息」首页
    if (this.activeTab === "settings") {
      this.activeTab = "me";
      this.render();
      return true;
    }
    if (this.activeTab === "favorites") {
      this.activeTab = "me";
      this.render();
      return true;
    }
    if (this.activeTab !== "chat") {
      this.activeTab = "chat";
      this.render();
      return true;
    }
    // 5) 已在顶层首页：交由原生退至后台
    return false;
  }

  private showToast(text: string): void {
    this.toastText = text;
    if (this.toastTimer !== null) {
      window.clearTimeout(this.toastTimer);
    }
    this.toastTimer = window.setTimeout(() => {
      this.toastText = "";
      this.toastTimer = null;
      this.render();
    }, 3200);
    this.render();
  }

  private async hydrateMessageMediaUrls(msgs: LocalMessage[]): Promise<void> {
    const tasks: Promise<void>[] = [];
    for (const m of msgs) {
      if (m.recalled_at_ms !== null) continue;
      const meta = parseAttachmentMeta(m.attachment_json);
      if (!meta) continue;
      if (meta.kind === "sticker") {
        const stickerId = meta.sticker_id;
        if (!stickerId || this.stickerObjectUrls.has(stickerId)) continue;
        tasks.push(
          this.bridge.getStickerObjectUrl(stickerId, meta.mime_type).then((url) => {
            if (url) {
              this.stickerObjectUrls.set(stickerId, url);
            }
          }),
        );
        continue;
      }
      if (this.mediaObjectUrls.has(meta.object_id)) continue;
      tasks.push(
        this.bridge.getMediaObjectUrl(meta.object_id, meta.mime_type).then((url) => {
          if (url) {
            this.mediaObjectUrls.set(meta.object_id, url);
          }
        }),
      );
    }
    if (tasks.length > 0) {
      await Promise.all(tasks);
    }
  }

  private async hydrateStickerObjectUrls(stickers: LocalSticker[]): Promise<void> {
    const tasks: Promise<void>[] = [];
    for (const sticker of stickers) {
      if (this.stickerObjectUrls.has(sticker.id)) continue;
      tasks.push(
        this.bridge.getStickerObjectUrl(sticker.id, sticker.mime_type).then((url) => {
          if (url) {
            this.stickerObjectUrls.set(sticker.id, url);
          }
        }),
      );
    }
    if (tasks.length > 0) {
      await Promise.all(tasks);
    }
  }

  private async refreshAll(markInitialActiveRead = false): Promise<void> {
    const [status, convs, draftsList, profile, preferences, stickers, favorites] = await Promise.all([
      this.bridge.getSystemStatus(),
      this.bridge.listConversations(),
      this.bridge.listDrafts(),
      this.bridge.getUserProfile(),
      this.bridge.getClientPreferences(),
      this.bridge.listStickers(),
      this.bridge.listFavorites(),
    ]);
    this.status = status;
    this.profile = profile;
    this.preferences = preferences;
    // SECURITY: 普通用户严禁停留在超管控制面板
    if (!this.isSuperAdmin() && this.activeTab === "admin") {
      this.activeTab = "chat";
    }
    this.conversations = convs;
    this.drafts = new Map(draftsList.map((d) => [d.conversation_id, d]));
    this.stickers = stickers;
    this.favorites = favorites;

    if (this.activeConvId && !convs.some((c) => c.id === this.activeConvId)) {
      this.activeConvId = convs[0]?.id ?? null;
    }
    if (!this.activeConvId && convs.length > 0) {
      this.activeConvId = convs[0].id;
    }
    if (
      markInitialActiveRead &&
      this.preferences.auto_mark_read_on_open &&
      this.activeConvId &&
      window.innerWidth > 860
    ) {
      await this.bridge.markConversationRead(this.activeConvId);
      this.conversations = await this.bridge.listConversations();
    }
    if (this.activeConvId) {
      this.messages = await this.bridge.listMessages(this.activeConvId, 100);
      await this.hydrateMessageMediaUrls(this.messages);
    } else {
      this.messages = [];
    }
    await this.hydrateStickerObjectUrls(this.stickers);
    if (this.messageActionId && !this.messages.some((m) => m.id === this.messageActionId)) {
      this.messageActionId = null;
    }
    if (
      this.replyTargetId &&
      !this.messages.some((m) => m.id === this.replyTargetId && m.recalled_at_ms === null)
    ) {
      this.replyTargetId = null;
    }
    if (this.selectionMode) {
      // 已撤回或被删除的消息自动从多选集合中剔除，避免对不可操作的消息执行批量动作。
      const selectable = new Set(
        this.messages.filter((m) => m.recalled_at_ms === null).map((m) => m.id),
      );
      this.selectedMessageIds = new Set(
        [...this.selectedMessageIds].filter((id) => selectable.has(id)),
      );
      if (this.selectedMessageIds.size === 0 && this.messages.length === 0) {
        this.selectionMode = false;
      }
    }
    this.render();
  }

  private async selectConversation(convId: string): Promise<void> {
    this.activeConvId = convId;
    this.mobileInThread = true;
    this.showAttachMenu = false;
    this.showMentionStrip = false;
    this.showStickerPanel = false;
    this.messageActionId = null;
    this.replyTargetId = null;
    this.selectionMode = false;
    this.selectedMessageIds.clear();
    this.forwardSourceIds = null;
    this.forwardTargetIds.clear();
    this.pendingDeleteIds = null;
    this.openBundle = null;
    this.resetSandboxPanel();
    // 已读即立刻消除未读气泡与 @我 提醒
    if (this.preferences.auto_mark_read_on_open) {
      await this.bridge.markConversationRead(convId);
    }
    const [convs, msgs] = await Promise.all([
      this.bridge.listConversations(),
      this.bridge.listMessages(convId, 100),
    ]);
    this.conversations = convs;
    this.messages = msgs;
    await this.hydrateMessageMediaUrls(this.messages);
    this.render();
    this.scrollLatestIntoViewFallback();
  }

  private openConversationManager(conversationId: string): void {
    if (!this.conversations.some((conv) => conv.id === conversationId)) return;
    this.managedConvId = conversationId;
    this.render();
    const dialog = this.root.querySelector<HTMLDialogElement>("#conv-manage-dialog");
    if (dialog && !dialog.open) {
      dialog.showModal();
    }
  }

  private openConversationConfirm(action: "clear" | "delete", conversationId: string): void {
    this.managedConvId = null;
    this.pendingConversationAction = { action, conversationId };
    this.render();
    const dialog = this.root.querySelector<HTMLDialogElement>("#conv-confirm-dialog");
    if (dialog && !dialog.open) {
      dialog.showModal();
    }
  }

  private async updatePreferences(patch: Partial<ClientPreferences>): Promise<void> {
    try {
      this.preferences = await this.bridge.saveClientPreferences({
        ...this.preferences,
        ...patch,
      });
      this.render();
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.showToast(`保存设置失败：${reason}`);
    }
  }

  private async markAllConversationsRead(): Promise<void> {
    const unread = this.conversations.filter((conv) => this.hasUnread(conv));
    if (unread.length === 0) {
      this.showToast("当前没有未读会话");
      return;
    }
    for (const conv of unread) {
      await this.bridge.markConversationRead(conv.id);
    }
    await this.refreshAll();
    this.showToast(`已将 ${unread.length} 个会话标为已读`);
  }

  private async runConversationAction(
    action: ConversationAction,
    conversationId: string,
  ): Promise<void> {
    const conv = this.conversations.find((item) => item.id === conversationId);
    if (!conv) return;
    if (action === "clear" || action === "delete") {
      this.openConversationConfirm(action, conversationId);
      return;
    }
    this.managedConvId = null;
    let message = "";
    try {
      if (action === "pin") {
        await this.bridge.updateConversationPrefs(conversationId, { is_pinned: !conv.is_pinned });
        message = conv.is_pinned ? "已取消置顶" : "已置顶会话";
      } else if (action === "mute") {
        const nextMute = conv.muted_until_ms ? null : Date.now() + 24 * 3_600_000;
        await this.bridge.updateConversationPrefs(conversationId, { muted_until_ms: nextMute });
        message = nextMute ? "已开启消息免打扰（24 小时）" : "已恢复消息提醒";
      } else if (action === "unread") {
        if (this.hasUnread(conv)) {
          await this.bridge.markConversationRead(conversationId);
          message = "已标为已读";
        } else {
          await this.bridge.updateConversationPrefs(conversationId, { marked_unread: true });
          message = "已标为未读";
        }
      }
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.showToast(`操作失败：${reason}`);
      return;
    }
    await this.refreshAll();
    this.showToast(message);
  }

  private async executePendingConversationAction(): Promise<void> {
    const pending = this.pendingConversationAction;
    this.pendingConversationAction = null;
    if (!pending) return;
    try {
      if (pending.action === "clear") {
        const removed = await this.bridge.clearConversationMessages(pending.conversationId);
        await this.refreshAll();
        this.showToast(removed > 0 ? `已清空 ${removed} 条本地聊天记录` : "聊天记录已清空");
      } else {
        await this.bridge.deleteConversation(pending.conversationId);
        if (this.activeConvId === pending.conversationId) {
          this.activeConvId = null;
        }
        await this.refreshAll();
        this.showToast("聊天已删除");
      }
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.showToast(`操作失败：${reason}`);
    }
  }

  private setProfileDialogAvatarPreview(dataUrl: string | null, displayName: string): void {
    const preview = this.root.querySelector<HTMLElement>("#profile-avatar-preview");
    if (!preview) return;
    if (dataUrl) {
      const img = document.createElement("img");
      img.src = dataUrl;
      img.alt = "个人头像预览";
      preview.replaceChildren(img);
    } else {
      preview.textContent = profileInitial(displayName || this.profile.display_name);
    }
  }

  private openProfileEditor(): void {
    this.pendingAvatarDataUrl = undefined;
    const dialog = this.root.querySelector<HTMLDialogElement>("#profile-edit-dialog");
    if (!dialog) return;
    const nameInput = dialog.querySelector<HTMLInputElement>("#profile-name-input");
    const signatureInput = dialog.querySelector<HTMLInputElement>("#profile-signature-input");
    const regionInput = dialog.querySelector<HTMLInputElement>("#profile-region-input");
    const avatarInput = dialog.querySelector<HTMLInputElement>("#profile-avatar-input");
    const error = dialog.querySelector<HTMLElement>("#profile-form-error");
    if (nameInput) nameInput.value = this.profile.display_name;
    if (signatureInput) signatureInput.value = this.profile.signature;
    if (regionInput) regionInput.value = this.profile.region;
    if (avatarInput) avatarInput.value = "";
    if (error) error.textContent = "";
    this.setProfileDialogAvatarPreview(
      this.profile.avatar_data_url,
      this.profile.display_name,
    );
    if (!dialog.open) dialog.showModal();
    nameInput?.focus();
  }

  private closeMessageActions(): void {
    if (!this.messageActionId) return;
    this.messageActionId = null;
    this.emojiPickerExpanded = false;
    this.render();
  }

  private syncMessageActionOverlay(): void {
    const overlay = this.root.querySelector<HTMLElement>("#message-action-dialog");
    if (!overlay) return;
    if (this.messageActionPresentation === "sheet") {
      if (overlay instanceof HTMLDialogElement && !overlay.open) {
        overlay.showModal();
      }
      return;
    }
    // 右键浮层锚定在点击位置附近，并自动夹紧到视口内，不创建全屏遮罩或模态状态。
    const margin = 12;
    const rect = overlay.getBoundingClientRect();
    const left = Math.min(
      Math.max(margin, this.messageActionAnchor.x),
      Math.max(margin, window.innerWidth - rect.width - margin),
    );
    const top = Math.min(
      Math.max(margin, this.messageActionAnchor.y),
      Math.max(margin, window.innerHeight - rect.height - margin),
    );
    overlay.style.left = `${Math.round(left)}px`;
    overlay.style.top = `${Math.round(top)}px`;
  }

  private openMessageActions(
    messageId: string,
    presentation: MessageActionPresentation = "popover",
    anchorX?: number,
    anchorY?: number,
  ): void {
    const message = this.messages.find((item) => item.id === messageId);
    if (!message || message.recalled_at_ms !== null) return;
    if (this.messageActionId === messageId && this.messageActionPresentation === presentation) {
      const existing = this.root.querySelector<HTMLElement>("#message-action-dialog");
      if (existing) return;
    }
    this.messageActionId = messageId;
    this.messageActionPresentation = presentation;
    this.emojiPickerExpanded = false;
    if (presentation === "popover") {
      let x = anchorX ?? 0;
      let y = anchorY ?? 0;
      if (x > 0 || y > 0) {
        this.messageActionAnchor = { x, y };
      } else {
        const row = this.root.querySelector<HTMLElement>(
          `.msg-row[data-message-id="${CSS.escape(messageId)}"]`,
        );
        const rect = row?.getBoundingClientRect();
        this.messageActionAnchor = rect
          ? { x: rect.left + Math.min(rect.width * 0.6, 220), y: rect.top + 32 }
          : { x: window.innerWidth / 2 - 190, y: window.innerHeight / 3 };
      }
    }
    this.render();
    this.syncMessageActionOverlay();
  }

  private startReplyTo(messageId: string): void {
    const message = this.messages.find((item) => item.id === messageId);
    if (!message || message.recalled_at_ms !== null) {
      this.showToast("已撤回的消息不能被引用");
      return;
    }
    this.replyTargetId = messageId;
    this.messageActionId = null;
    this.render();
    const input = this.root.querySelector<HTMLTextAreaElement>("#composer-input");
    if (input) {
      input.focus();
      const end = input.value.length;
      input.setSelectionRange(end, end);
    }
  }

  private async toggleMessageReaction(messageId: string, emoji: string): Promise<void> {
    const message = this.messages.find((item) => item.id === messageId);
    if (!message || message.recalled_at_ms !== null) return;
    const existing = parseReactionList(message.reactions_json).find((item) => item.emoji === emoji);
    const wasMine = existing?.reacted_by_me === true;
    this.messageActionId = null;
    try {
      await this.bridge.toggleMessageReaction(messageId, emoji);
      if (!wasMine) {
        const nextRecent = [emoji, ...this.recentReactionEmojis.filter((item) => item !== emoji)].slice(
          0,
          24,
        );
        this.recentReactionEmojis = nextRecent;
        saveRecentReactions(nextRecent);
      }
      await this.refreshAll();
      this.showToast(wasMine ? `已取消 ${emoji} 表情评价` : `已添加 ${emoji} 表情评价`);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.showToast(`表情评价失败：${reason}`);
    }
  }

  private async copyMessageText(messageId: string): Promise<void> {
    const message = this.messages.find((item) => item.id === messageId);
    if (!message || message.recalled_at_ms !== null) return;
    const selection = window.getSelection()?.toString().trim() ?? "";
    const content = message.content_plain ?? "";
    const payload = selection && content.includes(selection) ? selection : content;
    this.messageActionId = null;
    this.render();
    if (!payload) {
      this.showToast("这条消息没有可复制的文字");
      return;
    }
    try {
      await navigator.clipboard.writeText(payload);
      this.showToast("消息文字已复制");
    } catch {
      this.showToast("当前上下文未授权剪贴板访问");
    }
  }

  private async recallMessageFromMenu(messageId: string): Promise<void> {
    const message = this.messages.find((item) => item.id === messageId);
    if (!message || !isSelfMessage(message) || message.recalled_at_ms !== null) return;
    this.messageActionId = null;
    try {
      await this.bridge.recallMessage(messageId);
      await this.refreshAll();
      this.showToast("消息已撤回并同步抹除本地 FTS5 索引");
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.showToast(`撤回失败：${reason}`);
    }
  }

  private async addMessageImageToSticker(messageId: string): Promise<void> {
    const message = this.messages.find((item) => item.id === messageId);
    const meta = message ? parseAttachmentMeta(message.attachment_json) : null;
    if (!message || message.recalled_at_ms !== null || !meta || meta.kind !== "image") return;
    const alreadySaved = this.stickers.some((sticker) => sticker.sha256 === meta.sha256);
    this.messageActionId = null;
    this.emojiPickerExpanded = false;
    try {
      await this.bridge.addStickerFromMedia(meta.object_id, meta.file_name);
      this.showAttachMenu = false;
      this.showMentionStrip = false;
      this.showStickerPanel = true;
      await this.refreshAll();
      this.showToast(alreadySaved ? "这张图片已经在表情包里了" : "已添加到表情包");
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.showToast(`添加表情包失败：${reason}`);
    }
  }

  private async sendStickerToActiveConversation(stickerId: string): Promise<void> {
    if (!this.activeConvId) return;
    const replyToMessageId = this.replyTargetId;
    try {
      await this.bridge.sendStickerMessage(this.activeConvId, stickerId, {
        replyToMessageId,
      });
      this.replyTargetId = null;
      this.messageActionId = null;
      await this.refreshAll();
      this.scrollLatestIntoViewFallback();
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.showToast(`发送表情包失败：${reason}`);
    }
  }

  private async removeStickerFromPack(stickerId: string): Promise<void> {
    try {
      await this.bridge.removeSticker(stickerId);
      await this.refreshAll();
      this.showToast("已从表情包中移除，历史消息仍可显示");
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.showToast(`移除表情包失败：${reason}`);
    }
  }

  // -------------------- 多选消息管理：合并转发、收藏快照与单方批量删除 --------------------

  private renderPreservingStreamScroll(): void {
    // WHY: 多选点击会触发整页重渲染；先记住消息流滚动位置再恢复，避免长会话中勾选时跳回顶部。
    const stream = this.root.querySelector<HTMLElement>("#message-stream");
    const scrollTop = stream ? stream.scrollTop : null;
    this.render();
    if (scrollTop !== null) {
      const refreshed = this.root.querySelector<HTMLElement>("#message-stream");
      if (refreshed) refreshed.scrollTop = scrollTop;
    }
  }

  private enterSelectionMode(initialMessageId?: string): void {
    this.selectionMode = true;
    this.selectedMessageIds = new Set();
    if (initialMessageId) {
      const message = this.messages.find((m) => m.id === initialMessageId);
      if (message && message.recalled_at_ms === null) {
        this.selectedMessageIds.add(initialMessageId);
      }
    }
    this.messageActionId = null;
    this.emojiPickerExpanded = false;
    this.replyTargetId = null;
    this.showStickerPanel = false;
    this.showAttachMenu = false;
    this.showMentionStrip = false;
    this.renderPreservingStreamScroll();
  }

  private exitSelectionMode(): void {
    this.selectionMode = false;
    this.selectedMessageIds.clear();
    this.forwardSourceIds = null;
    this.forwardTargetIds.clear();
    this.pendingDeleteIds = null;
    this.renderPreservingStreamScroll();
  }

  private toggleMessageSelection(messageId: string): void {
    const message = this.messages.find((item) => item.id === messageId);
    if (!message || message.recalled_at_ms !== null) return;
    if (this.selectedMessageIds.has(messageId)) {
      this.selectedMessageIds.delete(messageId);
    } else {
      this.selectedMessageIds.add(messageId);
    }
    this.renderPreservingStreamScroll();
  }

  private toggleSelectAllMessages(): void {
    const selectable = this.messages
      .filter((m) => m.recalled_at_ms === null)
      .map((m) => m.id);
    const allSelected =
      selectable.length > 0 && selectable.every((id) => this.selectedMessageIds.has(id));
    this.selectedMessageIds = new Set(allSelected ? [] : selectable);
    this.renderPreservingStreamScroll();
  }

  private async favoriteSingleMessage(messageId: string): Promise<void> {
    const message = this.messages.find((m) => m.id === messageId);
    if (!message || message.recalled_at_ms !== null) return;
    const existing = this.favorites.find((fav) => fav.source_message_id === messageId);
    this.messageActionId = null;
    try {
      if (existing) {
        await this.bridge.removeFavorite(existing.id);
        await this.refreshAll();
        this.showToast("已取消收藏");
      } else {
        await this.bridge.addFavorite(messageId);
        await this.refreshAll();
        this.showToast("已收藏，可在「我 → 我的收藏」查看");
      }
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.showToast(`收藏操作失败：${reason}`);
    }
  }

  private async favoriteSelectedMessages(): Promise<void> {
    const ids = [...this.selectedMessageIds].filter((id) => {
      const message = this.messages.find((item) => item.id === id);
      return message && message.recalled_at_ms === null;
    });
    if (ids.length === 0) {
      this.showToast("请先选择要收藏的消息");
      return;
    }
    let added = 0;
    try {
      for (const id of ids) {
        const already = this.favorites.some((fav) => fav.source_message_id === id);
        await this.bridge.addFavorite(id);
        if (!already) added += 1;
      }
      this.selectionMode = false;
      this.selectedMessageIds.clear();
      await this.refreshAll();
      this.showToast(
        added > 0
          ? `已收藏 ${added} 条消息${ids.length - added > 0 ? `（${ids.length - added} 条此前已收藏）` : ""}`
          : "所选消息此前均已收藏",
      );
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.showToast(`收藏失败：${reason}`);
    }
  }

  private openForwardDialog(): void {
    if (!this.activeConvId) return;
    const ids = [...this.selectedMessageIds].filter((id) => {
      const message = this.messages.find((item) => item.id === id);
      return message && message.recalled_at_ms === null;
    });
    if (ids.length === 0) {
      this.showToast("请先选择要转发的消息");
      return;
    }
    this.forwardSourceIds = ids;
    this.forwardTargetIds = new Set();
    this.render();
    const dialog = this.root.querySelector<HTMLDialogElement>("#forward-dialog");
    if (dialog && !dialog.open) dialog.showModal();
  }

  private async confirmForward(): Promise<void> {
    const ids = this.forwardSourceIds;
    if (!ids || !this.activeConvId || this.forwardTargetIds.size === 0) return;
    try {
      const targets = [...this.forwardTargetIds];
      const created = await this.bridge.forwardMessages(this.activeConvId, ids, targets);
      this.forwardSourceIds = null;
      this.forwardTargetIds.clear();
      this.selectionMode = false;
      this.selectedMessageIds.clear();
      await this.refreshAll();
      this.showToast(
        `已合并转发 ${ids.length} 条消息至 ${created.length} 个会话，原会话内容不受影响`,
      );
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.showToast(`合并转发失败：${reason}`);
    }
  }

  private requestDeleteMessages(messageIds: string[]): void {
    const valid = messageIds.filter((id) => this.messages.some((m) => m.id === id));
    if (valid.length === 0) return;
    this.messageActionId = null;
    this.emojiPickerExpanded = false;
    this.pendingDeleteIds = valid;
    this.render();
    const dialog = this.root.querySelector<HTMLDialogElement>("#delete-messages-dialog");
    if (dialog && !dialog.open) dialog.showModal();
  }

  private async confirmDeleteMessages(): Promise<void> {
    const ids = this.pendingDeleteIds;
    if (!ids || !this.activeConvId) return;
    try {
      const deleted = await this.bridge.deleteMessages(this.activeConvId, ids);
      this.pendingDeleteIds = null;
      this.selectionMode = false;
      this.selectedMessageIds.clear();
      this.messageActionId = null;
      await this.refreshAll();
      this.showToast(`已删除 ${deleted} 条消息（仅本机，FTS5 索引同步抹除）`);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.showToast(`删除失败：${reason}`);
    }
  }

  private openBundleForMessage(messageId: string): void {
    const message = this.messages.find((item) => item.id === messageId);
    const bundle = message ? parseForwardBundle(message.content_plain) : null;
    if (!bundle) {
      this.showToast("无法解析这条合并转发消息");
      return;
    }
    this.openBundle = bundle;
    this.render();
    const dialog = this.root.querySelector<HTMLDialogElement>("#forward-bundle-dialog");
    if (dialog && !dialog.open) dialog.showModal();
  }

  private openBundleForFavorite(favoriteId: string): void {
    const favorite = this.favorites.find((item) => item.id === favoriteId);
    const bundle = favorite ? parseForwardBundle(favorite.content_snapshot) : null;
    if (!bundle) {
      this.showToast("无法解析这条收藏的聊天记录");
      return;
    }
    this.openBundle = bundle;
    this.render();
    const dialog = this.root.querySelector<HTMLDialogElement>("#forward-bundle-dialog");
    if (dialog && !dialog.open) dialog.showModal();
  }

  private async removeFavoriteById(favoriteId: string): Promise<void> {
    try {
      await this.bridge.removeFavorite(favoriteId);
      await this.refreshAll();
      this.showToast("已取消收藏");
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.showToast(`取消收藏失败：${reason}`);
    }
  }

  private async openFavoriteSource(favoriteId: string): Promise<void> {
    const favorite = this.favorites.find((item) => item.id === favoriteId);
    if (!favorite) return;
    if (!this.conversations.some((conv) => conv.id === favorite.source_conversation_id)) {
      this.showToast("原会话已不存在，收藏快照仍会保留");
      return;
    }
    this.activeTab = "chat";
    this.mobileInThread = true;
    await this.selectConversation(favorite.source_conversation_id);
    const row = this.root.querySelector<HTMLElement>(
      `.msg-row[data-message-id="${CSS.escape(favorite.source_message_id)}"]`,
    );
    if (!row) {
      this.showToast("原消息已不在本地（收藏快照仍保留）");
      return;
    }
    row.scrollIntoView({ behavior: "smooth", block: "center" });
    row.classList.add("is-quote-highlight");
    window.setTimeout(() => row.classList.remove("is-quote-highlight"), 1800);
  }

  // -------------------- 注册 / 登录 / 登出与云端数据（云盘 / AI / 超管） --------------------

  private formatAuthError(err: unknown): string {
    if (err instanceof Error) return err.message;
    if (typeof err === "string") return err.replace(/^\[[A-Z0-9_]+\]\s*/, "");
    return String(err);
  }

  private handleDeepLink(rawUrl: string): void {
    const route = parseLocalDeepLink(rawUrl);
    if (!route) {
      this.showToast("无法识别的语梭深度链接");
      return;
    }
    if (route.kind === "open_conversation") {
      if (!this.conversations.some((conv) => conv.id === route.conversationId)) {
        this.showToast("深度链接指向的会话不在本地镜像中");
        return;
      }
      this.activeTab = "chat";
      this.mobileInThread = true;
      this.showLoginScreen = false;
      void this.selectConversation(route.conversationId).then(() => {
        this.showToast("已通过深度链接定位到会话");
      });
      return;
    }
    if (route.kind === "join_group") {
      this.showToast(`收到群邀请码 ${route.inviteCode}，入群流程将在群管理迭代中接入`);
      return;
    }
    this.showToast(`将打开群组 ${route.groupId} 的远程沙箱（Stage 8 开放）`);
  }

  private async syncFromForeground(): Promise<void> {
    if (!this.status?.logged_in) return;
    try {
      await this.bridge.syncNow();
      await this.refreshAll();
    } catch {
      // OPS: 前台恢复同步失败时保留本地镜像可用，等待下次切前台/重连重试
    }
  }

  private async submitAuthForm(): Promise<void> {
    if (this.authBusy) return;
    const username = this.authUsername.trim();
    const password = this.authPassword;
    this.authError = "";
    if (!username || !password) {
      this.authError = "请输入账号与口令";
      this.render();
      return;
    }
    if (this.authMode === "register") {
      if (!/^[a-zA-Z0-9_.-]{3,64}$/.test(username)) {
        this.authError = "用户名需为 3–64 位字母、数字或 _ . -";
        this.render();
        return;
      }
      if (password.length < 10) {
        this.authError = "口令至少 10 位";
        this.render();
        return;
      }
      if (password !== this.authConfirm) {
        this.authError = "两次输入的口令不一致";
        this.render();
        return;
      }
      if (!this.authDisplayName.trim()) {
        this.authError = "请输入昵称";
        this.render();
        return;
      }
    }
    this.authBusy = true;
    this.render();
    try {
      const editedUrl = this.loginServerUrl.trim().replace(/\/+$/, "");
      if (editedUrl && editedUrl !== (this.status?.server_url ?? "")) {
        this.status = await this.bridge.setServerUrl(editedUrl);
        this.loginServerUrl = this.status.server_url;
      }
      if (this.authMode === "register") {
        await this.bridge.registerAccount(username, password, this.authDisplayName.trim());
      }
      const status = await this.bridge.loginAccount(username, password);
      this.status = status;
      this.authBusy = false;
      this.authPassword = "";
      this.authConfirm = "";
      this.authError = "";
      this.showLoginScreen = false;
      this.selectionMode = false;
      this.selectedMessageIds.clear();
      this.resetVaultState();
      await this.refreshAll(true);
      this.showToast(
        status.must_change_password
          ? "登录成功（服务端标记需尽快修改初始口令）"
          : "登录成功，欢迎回来",
      );
    } catch (err) {
      this.authBusy = false;
      this.authError = this.formatAuthError(err);
      this.render();
    }
  }

  private async logoutToLogin(): Promise<void> {
    try {
      await this.bridge.logoutAccount();
    } catch (err) {
      this.showToast(`退出登录时云端返回异常：${this.formatAuthError(err)}`);
    }
    this.status = await this.bridge.getSystemStatus();
    this.showLoginScreen = true;
    this.authMode = "login";
    this.authPassword = "";
    this.authConfirm = "";
    this.authError = "";
    this.activeTab = "chat";
    this.selectionMode = false;
    this.selectedMessageIds.clear();
    this.messageActionId = null;
    this.driveLoaded = false;
    this.driveFiles = [];
    this.driveQuota = null;
    this.driveError = "";
    this.resetVaultState();
    this.adminLoaded = false;
    this.adminHealth = null;
    this.adminConfig = null;
    this.adminUsers = [];
    this.adminAudit = [];
    this.adminError = "";
    this.aiError = "";
    this.render();
  }

  private async loadDrive(): Promise<void> {
    if (this.driveLoading) return;
    this.driveLoading = true;
    this.driveError = "";
    this.render();
    // WHY: 保险箱状态与云盘列表并行加载；保险箱失败只进入独立错误区，不阻塞或击穿云盘视图。
    const vaultTask = this.loadVaultData();
    try {
      const payload = await this.bridge.listDriveFiles();
      this.driveFiles = Array.isArray(payload?.items) ? payload.items : [];
      this.driveQuota = payload?.quota ?? null;
      this.driveLoaded = true;
    } catch (err) {
      this.driveError = this.formatAuthError(err);
    } finally {
      this.driveLoading = false;
      this.render();
    }
    await vaultTask;
  }

  // -------------------- Stage 9 量子保险箱（真实流程只经桌面 Tauri Core） --------------------

  private resetVaultState(): void {
    this.vaultLocalKey = null;
    this.vaultLoading = false;
    this.vaultLoaded = false;
    this.vaultError = "";
    this.vaultKeyChange = null;
    this.vaultPublishedFingerprint = null;
    this.vaultPublishedAtMs = null;
    this.vaultPeers = [];
    this.vaultSharesReceived = [];
    this.vaultSharesSent = [];
    this.vaultShareTab = "received";
    this.vaultUploadPath = "";
    this.vaultUploadName = "";
    this.vaultOutputPath = "";
    this.vaultRecipientUserId = "";
    this.vaultRecipientDeviceId = "";
    this.vaultPeerUserId = "";
    this.vaultShareOutputPaths.clear();
    this.vaultBusyKeys.clear();
  }

  private formatVaultError(err: unknown): string {
    // 保留 Core 的 [ERROR_CODE] 前缀，便于定位密文/公钥/授权类错误。
    if (err instanceof Error) return err.message;
    if (typeof err === "string") {
      const trimmed = err.trim();
      return trimmed || "未知错误";
    }
    try {
      return JSON.stringify(err);
    } catch {
      return String(err);
    }
  }

  private isVaultKeyChangeError(err: unknown): boolean {
    const message = this.formatVaultError(err);
    return message.includes("对端密钥已变更") || message.includes("必须重新验证");
  }

  private async loadVaultData(): Promise<void> {
    if (this.vaultLoading || !this.status?.logged_in) return;
    // 浏览器预览不调用任何保险箱 Tauri 命令，只展示静态说明，避免打开云盘时产生异常。
    if (!this.bridge.isTauriRuntime) {
      this.vaultLoaded = true;
      return;
    }
    this.vaultLoading = true;
    this.vaultError = "";
    this.render();
    try {
      const [keyResult, peersResult, receivedResult, sentResult] = await Promise.allSettled([
        this.bridge.vaultLocalKey(),
        this.bridge.vaultListPeerKeys(),
        this.bridge.vaultListShares("received"),
        this.bridge.vaultListShares("sent"),
      ]);
      // 若等待期间已退出登录，丢弃这次结果，避免旧账号的密钥/授权状态回填到登录页或下一账号。
      if (!this.status?.logged_in) return;
      const errors: string[] = [];
      if (keyResult.status === "fulfilled") {
        this.vaultLocalKey = keyResult.value;
      } else {
        errors.push(`本机密钥状态：${this.formatVaultError(keyResult.reason)}`);
      }
      if (peersResult.status === "fulfilled") {
        this.vaultPeers = Array.isArray(peersResult.value?.items) ? peersResult.value.items : [];
      } else {
        errors.push(`对端公钥缓存：${this.formatVaultError(peersResult.reason)}`);
      }
      if (receivedResult.status === "fulfilled") {
        this.vaultSharesReceived = Array.isArray(receivedResult.value?.items)
          ? receivedResult.value.items
          : [];
      } else {
        errors.push(`收到的分享：${this.formatVaultError(receivedResult.reason)}`);
      }
      if (sentResult.status === "fulfilled") {
        this.vaultSharesSent = Array.isArray(sentResult.value?.items) ? sentResult.value.items : [];
      } else {
        errors.push(`发出的分享：${this.formatVaultError(sentResult.reason)}`);
      }
      this.vaultError = errors.join("；");
      this.vaultLoaded = true;
    } catch (err) {
      // Promise.allSettled 不会 reject；兜底避免任何意外异常让整个云盘视图崩溃。
      this.vaultError = `读取保险箱状态失败：${this.formatVaultError(err)}`;
      this.vaultLoaded = true;
    } finally {
      this.vaultLoading = false;
      this.render();
    }
  }

  private async refreshVaultShares(): Promise<void> {
    try {
      const [received, sent] = await Promise.all([
        this.bridge.vaultListShares("received"),
        this.bridge.vaultListShares("sent"),
      ]);
      if (!this.status?.logged_in) return;
      this.vaultSharesReceived = Array.isArray(received?.items) ? received.items : [];
      this.vaultSharesSent = Array.isArray(sent?.items) ? sent.items : [];
      this.vaultLoaded = true;
    } catch (err) {
      this.vaultError = `刷新保险箱分享授权失败：${this.formatVaultError(err)}`;
    } finally {
      this.render();
    }
  }

  private async publishVaultKey(): Promise<void> {
    const busyKey = "publish";
    if (this.vaultBusyKeys.has(busyKey)) return;
    this.vaultBusyKeys.add(busyKey);
    this.vaultError = "";
    this.render();
    try {
      const result = await this.bridge.vaultPublishKey();
      if (!this.status?.logged_in) return;
      if (!result?.published) {
        throw new Error("Core 未确认公钥包已发布，请稍后重试。");
      }
      const signedFingerprint = result.signed_bundle?.bundle?.fingerprint_sha256 ?? "";
      this.vaultPublishedFingerprint = signedFingerprint || null;
      this.vaultPublishedAtMs = Date.now();
      try {
        const localKey = await this.bridge.vaultLocalKey();
        this.vaultLocalKey = localKey;
        if (!signedFingerprint || localKey.fingerprint_sha256 !== signedFingerprint) {
          this.vaultPublishedFingerprint = null;
          this.vaultError = "公钥包已发布，但本机当前公钥指纹与刚发布的签名包不一致，请刷新保险箱后核对。";
        }
      } catch (refreshErr) {
        this.vaultError = `公钥包已发布，但刷新本机密钥状态失败：${this.formatVaultError(refreshErr)}`;
      }
      this.showToast("抗量子签名公钥包已发布，好友端可刷新并核验你的公钥");
    } catch (err) {
      if (this.status?.logged_in) {
        this.vaultError = `发布抗量子公钥失败：${this.formatVaultError(err)}`;
      }
    } finally {
      this.vaultBusyKeys.delete(busyKey);
      this.render();
    }
  }

  private async uploadVaultFile(): Promise<void> {
    const busyKey = "upload";
    if (this.vaultBusyKeys.has(busyKey)) return;
    const path = this.vaultUploadPath.trim();
    if (!path) {
      this.vaultError = "请先填写本机待加密文件的完整路径。";
      this.render();
      return;
    }
    const displayName = this.vaultUploadName.trim();
    this.vaultBusyKeys.add(busyKey);
    this.vaultError = "";
    this.render();
    try {
      const result = await this.bridge.vaultUploadFile(path, displayName || undefined);
      if (!this.status?.logged_in) return;
      this.vaultUploadPath = "";
      this.vaultUploadName = "";
      this.vaultBusyKeys.delete(busyKey);
      await this.loadDrive();
      if (!this.status?.logged_in) return;
      this.showToast(
        `已加密上传「${result.name}」 · vault_id ${result.vault_id} · 密文 ${formatBytes(result.ciphertext_size)}`,
      );
    } catch (err) {
      if (this.status?.logged_in) {
        this.vaultError = `加密上传失败：${this.formatVaultError(err)}`;
      }
    } finally {
      this.vaultBusyKeys.delete(busyKey);
      this.render();
    }
  }

  private async downloadVaultFile(fileId: string): Promise<void> {
    const busyKey = `download-file:${fileId}`;
    if (this.vaultBusyKeys.has(busyKey)) return;
    const file = this.driveFiles.find((item) => item.id === fileId);
    if (!file || !file.is_vault || file.status !== "active") {
      this.vaultError = "未找到可解密的有效保险箱文件，请刷新云盘后重试。";
      this.render();
      return;
    }
    const outputPath = this.vaultOutputPath.trim();
    if (!outputPath) {
      this.vaultError = "请先在「解密输出路径」中填写本机完整文件路径，再执行解密下载。";
      this.render();
      return;
    }
    this.vaultBusyKeys.add(busyKey);
    this.vaultError = "";
    this.render();
    try {
      const result = await this.bridge.vaultDownloadFile(fileId, outputPath);
      if (!this.status?.logged_in) return;
      const verified = result.report?.integrity_verified === true;
      this.showToast(
        `已解密下载「${file.name}」到 ${result.output}${verified ? " · 完整性校验通过" : " · 完整性校验未通过"}`,
      );
    } catch (err) {
      if (this.status?.logged_in) {
        this.vaultError = `解密下载失败：${this.formatVaultError(err)}`;
      }
    } finally {
      this.vaultBusyKeys.delete(busyKey);
      this.render();
    }
  }

  private async shareVaultFile(fileId: string): Promise<void> {
    const busyKey = `share-file:${fileId}`;
    if (this.vaultBusyKeys.has(busyKey)) return;
    const file = this.driveFiles.find((item) => item.id === fileId);
    if (!file || !file.is_vault || file.status !== "active") {
      this.vaultError = "未找到可分享的有效保险箱文件，请刷新云盘后重试。";
      this.render();
      return;
    }
    const recipientUserId = this.vaultRecipientUserId.trim();
    const recipientDeviceId = this.vaultRecipientDeviceId.trim();
    if (!recipientUserId) {
      this.vaultError =
        "分享前请先填写接收方用户 ID（UUID）；并确保已刷新该好友的签名公钥且完成指纹核验。";
      this.render();
      return;
    }
    this.vaultBusyKeys.add(busyKey);
    this.vaultError = "";
    this.render();
    try {
      // 默认 TTL 与“允许未核验接收方公钥=false”沿用 Core 默认值，未核验/未缓存接收方会被拒绝。
      const result = await this.bridge.vaultShareFile(
        fileId,
        recipientUserId,
        recipientDeviceId || undefined,
      );
      if (!this.status?.logged_in) return;
      await this.refreshVaultShares();
      if (!this.status?.logged_in) return;
      const ttlHours = Math.max(1, Math.round(result.ttl_seconds / 3600));
      this.showToast(
        `已分享「${file.name}」给 ${result.recipient_user_id} · 有效期 ${ttlHours} 小时 · 已出现在「发出的」列表`,
      );
    } catch (err) {
      if (this.status?.logged_in) {
        this.vaultError = `分享保险箱文件失败：${this.formatVaultError(err)}`;
      }
    } finally {
      this.vaultBusyKeys.delete(busyKey);
      this.render();
    }
  }

  private async refreshVaultPeerKeys(acceptKeyChange: boolean): Promise<void> {
    const busyKey = acceptKeyChange ? "accept-key-change" : "refresh-peers";
    if (this.vaultBusyKeys.has(busyKey)) return;
    if (acceptKeyChange && !this.vaultKeyChange) {
      // SECURITY: 只有 Core 明确报告“对端密钥已变更”并经过用户确认后，才允许 acceptKeyChange=true。
      this.vaultError = "未检测到待确认的对端密钥变更，请先刷新签名公钥。";
      this.render();
      return;
    }
    const targetUserId = (
      (acceptKeyChange ? this.vaultKeyChange?.userId : this.vaultPeerUserId.trim()) ??
      this.vaultPeerUserId.trim()
    ).trim();
    if (!targetUserId) {
      this.vaultError = "请输入好友用户 ID（UUID）后再刷新签名公钥。";
      this.render();
      return;
    }
    this.vaultBusyKeys.add(busyKey);
    this.vaultError = "";
    this.render();
    try {
      const result = await this.bridge.vaultRefreshPeerKeys(targetUserId, acceptKeyChange);
      if (!this.status?.logged_in) return;
      // Core 返回该用户刷新后的全部缓存记录（含被服务端撤销/移除后标记为 revoked 的记录）。
      // 必须整组替换该用户的旧行，不能只合并非吊销行，否则已被撤销的设备会一直显示为可用。
      const otherPeers = this.vaultPeers.filter(
        (record) => record.peer_user_id !== targetUserId,
      );
      const refreshedPeers = (result.items ?? []).filter(
        (record) => record.peer_user_id === targetUserId,
      );
      this.vaultPeers = [...otherPeers, ...refreshedPeers].sort(
        (a, b) =>
          a.peer_user_id.localeCompare(b.peer_user_id) ||
          a.peer_device_id.localeCompare(b.peer_device_id),
      );
      this.vaultLoaded = true;
      if (this.vaultKeyChange?.userId === targetUserId) {
        this.vaultKeyChange = null;
      }
      if (!acceptKeyChange) {
        this.vaultPeerUserId = "";
      }
      if (result.key_changed) {
        this.showToast("已接受公钥变更：旧物理核验状态已清除，请重新核对新指纹并标记核验");
      } else {
        this.showToast(
          `已拉取并验签 ${result.items?.length ?? 0} 条公钥记录；请核对指纹后点击「我已完成指纹核验」`,
        );
      }
    } catch (err) {
      if (this.status?.logged_in) {
        if (this.isVaultKeyChangeError(err)) {
          this.vaultKeyChange = { userId: targetUserId, message: this.formatVaultError(err) };
          this.vaultError = "";
        } else {
          this.vaultError = `${acceptKeyChange ? "接受公钥变更" : "刷新对端签名公钥"}失败：${this.formatVaultError(err)}`;
        }
      }
    } finally {
      this.vaultBusyKeys.delete(busyKey);
      this.render();
    }
  }

  private async verifyVaultPeerKey(userId: string, deviceId: string): Promise<void> {
    const busyKey = `verify-peer:${userId}:${deviceId}`;
    if (this.vaultBusyKeys.has(busyKey)) return;
    const record = this.vaultPeers.find(
      (peer) => peer.peer_user_id === userId && peer.peer_device_id === deviceId,
    );
    if (!record) {
      this.vaultError = "本地缓存中未找到该对端公钥记录，请先刷新签名公钥。";
      this.render();
      return;
    }
    this.vaultBusyKeys.add(busyKey);
    this.vaultError = "";
    this.render();
    try {
      // 严格使用界面当前展示的 KEM 与签名者指纹提交核验；缓存若已变化，Core 会拒绝。
      const verified = await this.bridge.vaultVerifyPeerKey(
        record.peer_user_id,
        record.peer_device_id,
        record.kem_fingerprint_sha256,
        record.signer_fingerprint_sha256,
      );
      if (!this.status?.logged_in) return;
      this.vaultPeers = this.vaultPeers.map((peer) =>
        peer.peer_user_id === userId && peer.peer_device_id === deviceId ? verified : peer,
      );
      this.showToast("已标记为物理核验通过，现在可以向该好友分享保险箱文件");
    } catch (err) {
      if (this.status?.logged_in) {
        this.vaultError = `标记指纹核验失败：${this.formatVaultError(err)}`;
      }
    } finally {
      this.vaultBusyKeys.delete(busyKey);
      this.render();
    }
  }

  private async downloadSharedVaultFile(grantId: string): Promise<void> {
    const busyKey = `download-grant:${grantId}`;
    if (this.vaultBusyKeys.has(busyKey)) return;
    const grant = this.vaultSharesReceived.find((item) => item.id === grantId);
    if (!grant) {
      this.vaultError = "未在收到的分享中找到该授权，可能已撤销或过期；请刷新保险箱。";
      this.render();
      return;
    }
    const outputPath = (this.vaultShareOutputPaths.get(grantId) ?? "").trim();
    if (!outputPath) {
      this.vaultError = `请先填写「${grant.file_name}」的解密输出路径（完整文件路径）。`;
      this.render();
      return;
    }
    this.vaultBusyKeys.add(busyKey);
    this.vaultError = "";
    this.render();
    try {
      const result = await this.bridge.vaultDownloadSharedFile(grantId, outputPath);
      if (!this.status?.logged_in) return;
      await this.refreshVaultShares();
      if (!this.status?.logged_in) return;
      const verified = result.report?.integrity_verified === true;
      this.showToast(
        `已解密好友分享「${result.file_name ?? grant.file_name}」到 ${result.output}${verified ? " · 完整性校验通过" : " · 完整性校验未通过"}`,
      );
    } catch (err) {
      if (this.status?.logged_in) {
        this.vaultError = `下载并解密好友分享失败：${this.formatVaultError(err)}`;
      }
    } finally {
      this.vaultBusyKeys.delete(busyKey);
      this.render();
    }
  }

  private async revokeVaultShare(grantId: string): Promise<void> {
    const busyKey = `revoke-grant:${grantId}`;
    if (this.vaultBusyKeys.has(busyKey)) return;
    this.vaultBusyKeys.add(busyKey);
    this.vaultError = "";
    this.render();
    try {
      await this.bridge.vaultRevokeShare(grantId);
      if (!this.status?.logged_in) return;
      await this.refreshVaultShares();
      if (!this.status?.logged_in) return;
      this.showToast("分享授权已撤销，接收方将无法继续下载解密");
    } catch (err) {
      if (this.status?.logged_in) {
        this.vaultError = `撤销分享授权失败：${this.formatVaultError(err)}`;
      }
    } finally {
      this.vaultBusyKeys.delete(busyKey);
      this.render();
    }
  }

  private async submitAiPrompt(): Promise<void> {
    if (this.aiBusy) return;
    const input = this.root.querySelector<HTMLInputElement>("#ai-input");
    const q = input?.value.trim() ?? "";
    if (!q) return;
    if (!this.status?.logged_in) {
      this.aiError = "请先登录云端账号后再使用云端 AI。";
      this.render();
      return;
    }
    this.aiTranscript.push({ role: "user", text: q });
    this.aiPrompt = "";
    this.aiBusy = true;
    this.aiError = "";
    this.render();
    try {
      const history: AiChatMessage[] = this.aiTranscript
        .slice(-20)
        .map((m) => ({ role: m.role, content: m.text }));
      const res = await this.bridge.aiChat(history);
      const content =
        typeof res?.content === "string" && res.content.trim()
          ? res.content
          : "模型返回了空回答，请稍后重试。";
      this.aiTranscript.push({ role: "assistant", text: content });
    } catch (err) {
      this.aiError = this.formatAuthError(err);
    } finally {
      this.aiBusy = false;
      this.render();
      const stream = this.root.querySelector<HTMLElement>("#ai-stream");
      if (stream) stream.scrollTop = stream.scrollHeight;
    }
  }

  private async loadAdmin(): Promise<void> {
    if (this.adminLoading || !this.isSuperAdmin()) return;
    this.adminLoading = true;
    this.adminError = "";
    this.render();
    try {
      const [health, config, users, audit, sandboxes] = await Promise.all([
        this.bridge.adminSystemHealth(),
        this.bridge.adminAiConfig(),
        this.bridge.adminListUsers(50),
        this.bridge.adminAuditLogs(30),
        this.bridge.adminListSandboxes(),
      ]);
      this.adminHealth = health;
      this.adminConfig = config;
      this.adminUsers = Array.isArray(users?.items) ? users.items : [];
      this.adminAudit = Array.isArray(audit?.items) ? audit.items : [];
      this.adminSandboxes = Array.isArray(sandboxes?.items) ? sandboxes.items : [];
      this.adminLoaded = true;
    } catch (err) {
      this.adminError = this.formatAuthError(err);
    } finally {
      this.adminLoading = false;
      this.render();
    }
  }

  private resetSandboxPanel(): void {
    this.sandboxOpen = false;
    this.sandboxStatus = null;
    this.sandboxFiles = [];
    this.sandboxFilesPath = "/workspace";
    this.sandboxError = "";
    this.sandboxLoading = false;
    this.sandboxFilesLoading = false;
    this.sandboxBusy = false;
  }

  private async loadSandboxStatus(): Promise<void> {
    if (!this.activeConvId) return;
    this.sandboxLoading = true;
    this.sandboxError = "";
    this.render();
    try {
      const status = await this.bridge.sandboxStatus(this.activeConvId);
      this.sandboxStatus = status;
      if (status.enabled) {
        await this.loadSandboxFiles(this.sandboxFilesPath);
      } else {
        this.sandboxFiles = [];
      }
    } catch (err) {
      this.sandboxError = this.formatAuthError(err);
    } finally {
      this.sandboxLoading = false;
      this.render();
    }
  }

  private async loadSandboxFiles(path = this.sandboxFilesPath): Promise<void> {
    if (!this.activeConvId) return;
    this.sandboxFilesLoading = true;
    this.sandboxError = "";
    this.render();
    try {
      const listing = await this.bridge.sandboxListFiles(this.activeConvId, path);
      this.sandboxFilesPath = listing.path;
      this.sandboxFiles = Array.isArray(listing.items) ? listing.items : [];
    } catch (err) {
      this.sandboxError = this.formatAuthError(err);
    } finally {
      this.sandboxFilesLoading = false;
      this.render();
    }
  }

  private async enableSandboxForActiveGroup(): Promise<void> {
    if (!this.activeConvId || this.sandboxBusy) return;
    this.sandboxBusy = true;
    this.sandboxError = "";
    this.render();
    try {
      await this.bridge.sandboxEnable(this.activeConvId);
      this.showToast("已开启 5 GB 群组远程办公沙箱");
      await this.loadSandboxStatus();
    } catch (err) {
      this.sandboxError = this.formatAuthError(err);
    } finally {
      this.sandboxBusy = false;
      this.render();
    }
  }

  private async stopSandboxForActiveGroup(): Promise<void> {
    if (!this.activeConvId || this.sandboxBusy) return;
    this.sandboxBusy = true;
    this.sandboxError = "";
    this.render();
    try {
      const status = await this.bridge.sandboxStop(this.activeConvId);
      this.sandboxStatus = status;
      this.showToast("沙箱已保存 COS 快照并休眠");
    } catch (err) {
      this.sandboxError = this.formatAuthError(err);
    } finally {
      this.sandboxBusy = false;
      this.render();
    }
  }

  private async openLocalSandboxTerminal(mode = "shell", session = "main"): Promise<void> {
    if (!this.activeConvId) return;
    try {
      await this.bridge.openSandboxTerminal(this.activeConvId, mode, session);
    } catch (err) {
      this.showToast(this.formatAuthError(err));
    }
  }

  private async submitSandboxQuickCommand(): Promise<void> {
    if (!this.activeConvId) return;
    const input = this.root.querySelector<HTMLInputElement>("#sandbox-command-input");
    const command = input?.value.trim() ?? "";
    if (!command) return;
    try {
      const content = command.startsWith("/terminal") || command.startsWith("/term ")
        ? command
        : `/terminal ${command}`;
      await this.bridge.sendMessage(this.activeConvId, content, {});
      input!.value = "";
      await this.refreshAll();
      if (this.sandboxOpen) await this.loadSandboxStatus();
      this.scrollLatestIntoViewFallback();
    } catch (err) {
      this.sandboxError = this.formatAuthError(err);
      this.render();
    }
  }

  private async adminToggleSandboxEgress(
    groupId: string,
    policy: "public" | "blocked",
  ): Promise<void> {
    if (this.adminSandboxBusyId) return;
    this.adminSandboxBusyId = groupId;
    this.adminError = "";
    this.render();
    try {
      await this.bridge.adminSetSandboxEgress(
        groupId,
        policy,
        policy === "blocked" ? "super_admin_console_blocked" : "super_admin_console_restore",
      );
      await this.refreshAdminSandboxes();
    } catch (err) {
      this.adminError = this.formatAuthError(err);
    } finally {
      this.adminSandboxBusyId = null;
      this.render();
    }
  }

  private async adminForceStopSandbox(groupId: string): Promise<void> {
    if (this.adminSandboxBusyId) return;
    this.adminSandboxBusyId = groupId;
    this.adminError = "";
    this.render();
    try {
      await this.bridge.adminForceStopSandbox(groupId);
      await this.refreshAdminSandboxes();
    } catch (err) {
      this.adminError = this.formatAuthError(err);
    } finally {
      this.adminSandboxBusyId = null;
      this.render();
    }
  }

  private async refreshAdminSandboxes(): Promise<void> {
    const payload = await this.bridge.adminListSandboxes();
    this.adminSandboxes = Array.isArray(payload?.items) ? payload.items : [];
  }

  private buildMentionsJson(text: string, conversationType: string): string | null {
    const matched = MENTION_CANDIDATES.filter(
      (candidate) =>
        (!candidate.groupOnly || conversationType === "group") &&
        text.includes(`@${candidate.label}`),
    );
    if (matched.length === 0) return null;
    return JSON.stringify({
      user_ids: matched.filter((candidate) => candidate.id !== "all").map((candidate) => candidate.id),
      mention_all: matched.some((candidate) => candidate.id === "all"),
      labels: matched.map((candidate) => candidate.label),
    });
  }

  private async handleSendFiles(files: FileList | File[]): Promise<void> {
    if (!this.activeConvId) return;
    const list = Array.from(files);
    if (list.length === 0) return;

    let sentCount = 0;
    for (const file of list) {
      try {
        await this.bridge.sendAttachment(this.activeConvId, file);
        sentCount += 1;
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err);
        this.showToast(`发送 ${file.name} 失败：${reason}`);
      }
    }
    this.showAttachMenu = false;
    if (sentCount > 0) {
      await this.refreshAll();
      this.scrollLatestIntoViewFallback();
      this.showToast(
        sentCount === 1
          ? `已发送 ${list[0].name}`
          : `已自动发送 ${sentCount} 个文件/媒体`,
      );
    }
  }

  private scrollLatestIntoViewFallback(): void {
    if (typeof CSS !== "undefined" && CSS.supports("scroll-initial-target", "nearest")) {
      return;
    }
    const latest = this.root.querySelector<HTMLElement>(".msg-row.is-latest");
    if (latest) {
      latest.scrollIntoView({ behavior: "instant", block: "end" });
    }
  }

  private renderLoginView(): string {
    const st = this.status;
    const currentTls = st?.tls_profile ?? "x25519mlkem768";
    const serverUrl = this.loginServerUrl || st?.server_url || "https://yusuo.online";
    const activeSavedUrl = st?.server_url ?? "https://yusuo.online";
    const isDomainUrl = serverUrl.toLowerCase().includes("yusuo.online");
    const isRegister = this.authMode === "register";
    const busy = this.authBusy;
    return `
      <main class="login-stage">
        <section class="login-card" aria-labelledby="login-heading">
          <div style="display:flex;align-items:center;gap:0.75rem;">
            <div class="brand-mark" aria-hidden="true">语</div>
            <div>
              <h1 id="login-heading" style="font-size:1.2rem;">语梭 Yusuo</h1>
              <p style="margin:0.15rem 0 0;font-size:0.82rem;color:var(--text-secondary);">
                登录并校验抗量子 TLS 传输栈 · 本地 SQLite 数据已完整保留
              </p>
            </div>
          </div>

          <div class="auth-tabs" role="tablist" aria-label="登录或注册账号">
            <button type="button" role="tab" class="auth-tab" data-auth-mode="login" aria-selected="${!isRegister}">登录</button>
            <button type="button" role="tab" class="auth-tab" data-auth-mode="register" aria-selected="${isRegister}">注册新账号</button>
          </div>

          <div class="field-row">
            <label class="field-label" for="login-server">服务端入口（支持域名与 IP 双协议，保存后持久化到本机）</label>
            <div style="display:flex;gap:0.45rem;align-items:center;">
              <input id="login-server" class="field-control" type="url" value="${escapeHtml(serverUrl)}" placeholder="https://1.12.238.52 或 https://yusuo.online" ${busy ? "disabled" : ""} />
              <button type="button" class="btn-secondary" id="btn-save-server-url" ${busy ? "disabled" : ""}>保存入口</button>
            </div>
            <div class="segmented-row" role="group" aria-label="快捷服务端入口切换" style="margin-top:0.4rem;">
              <button type="button" class="seg-btn" data-server-preset="https://1.12.238.52" aria-pressed="${activeSavedUrl === "https://1.12.238.52"}" ${busy ? "disabled" : ""}>
                IP 直连 (1.12.238.52)
              </button>
              <button type="button" class="seg-btn" data-server-preset="https://yusuo.online" aria-pressed="${activeSavedUrl === "https://yusuo.online"}" ${busy ? "disabled" : ""}>
                域名入口 (yusuo.online)
              </button>
            </div>
          </div>

          <div class="field-row">
            <span class="field-label">传输层抗量子 TLS 算法选择</span>
            <div class="segmented-row" role="group" aria-label="抗量子 TLS 传输栈">
              <button type="button" class="seg-btn" data-login-tls="x25519mlkem768" aria-pressed="${currentTls === "x25519mlkem768"}" ${busy ? "disabled" : ""}>
                X25519MLKEM768 (:443 推荐)
              </button>
              <button type="button" class="seg-btn" data-login-tls="x25519-polarlac" aria-pressed="${currentTls === "x25519-polarlac"}" ${busy ? "disabled" : ""}>
                X25519 + Polar-LAC (:8443 实验)
              </button>
            </div>
            <div style="display:flex;align-items:center;gap:0.5rem;margin-top:0.45rem;flex-wrap:wrap;">
              <button type="button" class="btn-secondary" id="btn-login-tls-probe" ${this.tlsProbeBusy || busy ? "disabled" : ""}>
                ${this.tlsProbeBusy ? "正在探测（3s）…" : "连通性探测"}
              </button>
              ${
                this.tlsProbeResult
                  ? `<span style="font-size:0.78rem;color:${this.tlsProbeResult.ok ? "var(--brand)" : "var(--danger)"};">
                      ${escapeHtml(this.tlsProbeResult.ok ? `✓ ${this.tlsProbeResult.negotiated_tls_group} · ${this.tlsProbeResult.latency_ms}ms` : `[${this.tlsProbeResult.error_code ?? "ERR"}] ${this.tlsProbeResult.message}`)}
                    </span>`
                  : ""
              }
              ${
                this.tlsProbeResult && !this.tlsProbeResult.ok && currentTls === "x25519-polarlac"
                  ? `<button type="button" class="btn-secondary" data-login-tls="x25519mlkem768">一键切回标准模式</button>`
                  : ""
              }
              ${
                this.tlsProbeResult && !this.tlsProbeResult.ok && isDomainUrl
                  ? `<button type="button" class="btn-secondary" data-server-preset="https://1.12.238.52">切换到 IP 直连入口 (1.12.238.52)</button>`
                  : ""
              }
            </div>
          </div>

          <form id="auth-form" class="auth-form" novalidate>
            <div class="field-row">
              <label class="field-label" for="login-user">账号 / 用户名</label>
              <input id="login-user" class="field-control" type="text" value="${escapeHtml(this.authUsername)}" placeholder="3–64 位字母、数字或 _ . -" autocomplete="username" maxlength="64" />
            </div>
            ${
              isRegister
                ? `<div class="field-row">
                     <label class="field-label" for="login-display-name">昵称</label>
                     <input id="login-display-name" class="field-control" type="text" value="${escapeHtml(this.authDisplayName)}" placeholder="显示给好友的昵称" autocomplete="nickname" maxlength="64" />
                   </div>`
                : ""
            }
            <div class="field-row">
              <label class="field-label" for="login-pass">口令</label>
              <input id="login-pass" class="field-control" type="password" value="${escapeHtml(this.authPassword)}" placeholder="${isRegister ? "至少 10 位口令" : "输入账号口令"}" autocomplete="${isRegister ? "new-password" : "current-password"}" maxlength="128" />
            </div>
            ${
              isRegister
                ? `<div class="field-row">
                     <label class="field-label" for="login-confirm">确认口令</label>
                     <input id="login-confirm" class="field-control" type="password" value="${escapeHtml(this.authConfirm)}" placeholder="再次输入口令" autocomplete="new-password" maxlength="128" />
                   </div>`
                : ""
            }
            ${
              this.authError
                ? `<div class="auth-error" role="alert" style="display:grid;gap:0.45rem;">
                     <span>${escapeHtml(this.authError)}</span>
                     ${
                       isDomainUrl
                         ? `<div><button type="button" class="btn-secondary" data-server-preset="https://1.12.238.52">域名握手失败？一键切换到 IP 直连 (https://1.12.238.52)</button></div>`
                         : ""
                     }
                   </div>`
                : ""
            }
            <button type="submit" class="btn-primary auth-submit" id="btn-auth-submit" ${busy ? "disabled" : ""}>
              ${busy ? "正在连接云端…" : isRegister ? "注册并登录" : "登录并进入工作台"}
            </button>
          </form>
          <div class="auth-foot">
            <button type="button" class="link-btn" id="btn-auth-switch" ${busy ? "disabled" : ""}>${isRegister ? "已有账号？去登录" : "没有账号？立即注册"}</button>
            <button type="button" class="link-btn" id="btn-enter-offline" ${busy ? "disabled" : ""}>暂不登录，继续本地离线体验</button>
          </div>
          <p class="settings-hint" style="margin:0;">登录令牌仅保存在本机内存（15 分钟短效），口令不会落盘；本地 SQLite 聊天记录与草稿保持不变。</p>
        </section>
      </main>
    `;
  }

  private renderSidebar(): string {
    const hitsHtml = this.searchQuery.trim()
      ? this.searchHits.length === 0
        ? `<p style="padding:0.75rem;font-size:0.82rem;color:var(--text-muted);">未命中本地 FTS5 索引记录</p>`
        : this.searchHits
            .map(
              (h) => `
              <button type="button" class="conv-item" data-jump-conv="${escapeHtml(h.message.conversation_id)}">
                <div class="conv-item-row">
                  <span class="conv-name">${escapeHtml(h.message.sender_name || "成员")}</span>
                  <span class="conv-meta">${formatClock(h.message.created_at_ms)}</span>
                </div>
                <span class="conv-preview">${escapeHtml(h.snippet)}</span>
              </button>
            `,
            )
            .join("")
      : this.conversations
          .map((c) => {
            const draft = this.drafts.get(c.id);
            const selected = c.id === this.activeConvId;
            const tags: string[] = [];
            if (c.has_mention) tags.push(`<span class="tag-pill tag-mention">@我</span>`);
            if (draft) tags.push(`<span class="tag-pill tag-draft">草稿</span>`);
            if (c.e2ee_enabled) tags.push(`<span class="tag-pill tag-e2ee">E2EE</span>`);
            const previewText = draft
              ? draft.draft_text
              : !this.preferences.show_message_preview && this.hasUnread(c)
                ? "有新消息"
                : (c.last_message_preview ?? "暂无消息");

            return `
              <div class="conv-item-wrap">
                <button type="button" class="conv-item" data-conv-id="${escapeHtml(c.id)}" aria-selected="${selected}">
                  <div class="conv-item-row">
                    <span class="conv-name">${c.is_pinned ? "📌 " : ""}${escapeHtml(c.title)}</span>
                    <span class="conv-meta">
                      ${c.muted_until_ms ? "🔕" : ""}
                      ${c.last_message_at_ms ? formatClock(c.last_message_at_ms) : ""}
                      ${c.unread_count > 0 || c.marked_unread ? `<span class="badge-unread">${Math.max(c.unread_count, 1)}</span>` : ""}
                    </span>
                  </div>
                  <div class="conv-item-row">
                    <span class="conv-preview">${escapeHtml(previewText)}</span>
                    <span class="conv-tags">${tags.join("")}</span>
                  </div>
                </button>
                <button
                  type="button"
                  class="conv-more-btn"
                  data-conv-menu="${escapeHtml(c.id)}"
                  aria-label="管理会话 ${escapeHtml(c.title)}"
                  aria-haspopup="dialog"
                  title="管理会话（置顶 / 免打扰 / 清空 / 删除）"
                >⋯</button>
              </div>
            `;
          })
          .join("");

    return `
      <aside class="conv-sidebar" aria-label="会话列表与离线搜索">
        <div class="sidebar-header">
          <div class="sidebar-top-row">
            <h2 class="sidebar-title">消息</h2>
            <span class="sidebar-top-actions">
              <button type="button" class="link-btn" id="btn-open-new-chat" title="发起单聊或创建群聊">＋ 新建</button>
              <button type="button" class="link-btn" id="btn-mark-all-read" ${this.totalUnreadCount() === 0 ? "disabled" : ""}>全部已读</button>
              <span class="conv-meta" title="本地统一增量同步游标 · 右键会话可管理">sync #${this.status?.local_sync_cursor ?? 0}</span>
            </span>
          </div>
          <input
            id="fts-search-input"
            class="search-input"
            type="search"
            placeholder="本地 SQLite FTS5 秒搜中文与代码..."
            aria-label="搜索本地消息"
            value="${escapeHtml(this.searchQuery)}"
          />
        </div>
        <div class="conv-list" role="listbox" aria-label="会话清单">
          ${hitsHtml}
        </div>
      </aside>
    `;
  }

  private renderStickerPanel(): string {
    const tiles = this.stickers
      .map((sticker) => {
        const url = this.stickerObjectUrls.get(sticker.id) ?? "";
        const isGif = sticker.mime_type.toLowerCase() === "image/gif";
        const label = escapeHtml(sticker.file_name || "表情包");
        return `
          <div class="sticker-tile">
            ${
              url
                ? `<button type="button" class="sticker-send-btn" data-send-sticker="${escapeHtml(sticker.id)}" aria-label="发送表情包 ${label}" title="${label}">
                     <img class="sticker-thumb" src="${url}" alt="表情包 ${label}" draggable="false" loading="lazy" />
                     ${isGif ? `<span class="gif-badge sticker-gif-badge" aria-hidden="true">GIF</span>` : ""}
                   </button>`
                : `<span class="sticker-missing" aria-hidden="true">🖼️</span>`
            }
            <button type="button" class="sticker-remove-btn" data-remove-sticker="${escapeHtml(sticker.id)}" aria-label="从表情包中移除 ${label}" title="从表情包中移除">×</button>
          </div>
        `;
      })
      .join("");
    return `
      <section class="sticker-panel" id="sticker-panel" aria-label="自定义表情包">
        <div class="sticker-panel-head">
          <div class="sticker-panel-heading">
            <strong class="sticker-panel-title">我的表情包</strong>
            <span class="sticker-panel-hint">${
              this.stickers.length > 0
                ? `${this.stickers.length} 个 · 最近使用优先 · 点击直接发送`
                : "收藏聊天里的图片或 GIF，随时发送"
            }</span>
          </div>
          <button type="button" class="sticker-panel-close" id="btn-close-sticker-panel" aria-label="收起表情包">收起 ▴</button>
        </div>
        ${
          this.stickers.length > 0
            ? `<div class="sticker-grid">${tiles}</div>`
            : `<div class="sticker-empty">
                 <span class="sticker-empty-icon" aria-hidden="true">🖼️</span>
                 <div>
                   <strong>还没有自定义表情包</strong>
                   <p>桌面端右键、移动端长按聊天中的图片或 GIF，选择“添加为表情包”。</p>
                 </div>
               </div>`
        }
      </section>
    `;
  }

  private renderForwardCard(bundle: ForwardBundle, messageId: string): string {
    const previewLines = bundle.records
      .slice(0, 3)
      .map(
        (record) =>
          `<span class="forward-card-line" role="listitem"><span class="forward-card-sender">${escapeHtml(record.sender_name)}：</span>${escapeHtml(
            Array.from(record.content.replace(/\s+/g, " ").trim()).slice(0, 56).join(""),
          )}</span>`,
      )
      .join("");
    return `
      <button type="button" class="forward-card" data-open-bundle="${escapeHtml(messageId)}" aria-label="查看${escapeHtml(bundle.title)}">
        <span class="forward-card-title">💬 ${escapeHtml(bundle.title)}</span>
        ${previewLines ? `<span class="forward-card-lines" role="list">${previewLines}</span>` : ""}
        <span class="forward-card-foot">共 ${bundle.records.length} 条 · 点击查看全部聊天记录</span>
      </button>
    `;
  }

  private renderSandboxPanel(): string {
    const conv = this.conversations.find((c) => c.id === this.activeConvId);
    if (!conv || conv.type !== "group") return "";
    const status = this.sandboxStatus;
    const quota = status?.quota_bytes ?? 5 * 1024 ** 3;
    const used = status?.used_bytes ?? 0;
    const reserved = status?.reserved_bytes ?? 0;
    const usedPct = quota > 0 ? Math.min(100, (used / quota) * 100) : 0;
    const busy = this.sandboxLoading || this.sandboxBusy;
    const canManage =
      conv.type === "group" &&
      Boolean(this.status?.logged_in || !this.status);
    const filesHtml = this.sandboxFilesLoading
      ? `<p class="settings-hint">正在读取工作区目录…</p>`
      : this.sandboxFiles.length === 0
        ? `<p class="settings-hint">工作区当前为空，发送 <code>/terminal ls -la</code> 或上传文件开始协作。</p>`
        : `<div class="sandbox-file-list">${this.sandboxFiles
            .map((entry) => {
              const icon = entry.is_dir ? "📁" : "📄";
              const label = entry.is_dir
                ? `<button type="button" class="sandbox-file-name sandbox-file-link" data-sandbox-dir="${escapeHtml(entry.path)}">${icon} ${escapeHtml(entry.name)}/</button>`
                : `<span class="sandbox-file-name">${icon} ${escapeHtml(entry.name)}</span>`;
              return `<div class="sandbox-file-row">${label}<span class="settings-hint">${entry.is_dir ? "目录" : formatBytes(entry.size_bytes)}</span></div>`;
            })
            .join("")}</div>`;
    const body = !status && this.sandboxLoading
      ? `<p class="settings-hint">正在读取群组沙箱状态与容量预检…</p>`
      : !status || !status.enabled
        ? `<div class="sandbox-intro">
             <div>
               <strong>5 GB 隔离远程办公沙箱</strong>
               <p class="settings-hint">群主自助开启后，成员可发送 <code>/terminal &lt;命令&gt;</code> 生成实时流式终端卡片；工作区文件共享、15 分钟空闲自动快照休眠，公网可出网但严格隔离宿主与内网。</p>
             </div>
             <button type="button" class="btn-primary" id="btn-sandbox-enable" ${busy ? "disabled" : ""}>${this.sandboxBusy ? "正在开启…" : "启用 5 GB 沙箱"}</button>
           </div>`
        : `<div class="sandbox-meter-row">
             <span class="sandbox-state-chip sandbox-state-${escapeHtml(status.status)}">${escapeHtml(sandboxStatusLabel(status.status))}</span>
             <span class="settings-hint">工作区 ${formatBytes(used)} / ${formatBytes(quota)}${reserved > 0 ? ` · 上传预占 ${formatBytes(reserved)}` : ""}</span>
             <span class="settings-hint">出网：${status.egress_policy === "blocked" ? "⛔ 已阻断" : "🌐 公网"}</span>
             <span class="settings-hint">${status.runner_available ? "Runner 就绪" : "Runner 不可用"}</span>
           </div>
           <div class="meter-track"><div class="meter-fill" style="inline-size:${usedPct.toFixed(1)}%;"></div></div>
           <div class="sandbox-panel-actions">
             <button type="button" class="btn-secondary" id="btn-sandbox-refresh" ${busy ? "disabled" : ""}>刷新状态</button>
             <button type="button" class="btn-secondary" id="btn-sandbox-stop" ${busy || status.status !== "running" ? "disabled" : ""}>快照并休眠</button>
             <button type="button" class="btn-secondary" id="btn-sandbox-local-terminal">🖥️ 本地终端</button>
             <button type="button" class="btn-secondary" id="btn-sandbox-pair-terminal">👥 tmux 结对</button>
             <button type="button" class="btn-secondary" id="btn-sandbox-watch-terminal">👀 只读围观</button>
           </div>
           <div class="sandbox-files-head">
             <strong>工作区 <code>${escapeHtml(this.sandboxFilesPath)}</code></strong>
             <button type="button" class="link-btn" id="btn-sandbox-files-root">返回根目录</button>
           </div>
           ${filesHtml}
           <form class="sandbox-quick-form" id="sandbox-command-form">
             <input id="sandbox-command-input" type="text" maxlength="4096" placeholder="快速执行 /terminal 命令，例如 echo hello 或 python3 app.py" aria-label="快速执行沙箱命令" />
             <button type="submit" class="btn-primary">执行并生成终端卡片</button>
           </form>
           <p class="settings-hint">vim / htop / tmux 等交互式程序请使用本地终端或 tmux 结对入口；所有命令写入 <code>sandbox_exec_logs</code> 审计。</p>`;
    return `
      <section class="sandbox-panel" aria-label="群组远程沙箱面板">
        <div class="sandbox-panel-title-row">
          <div>
            <strong class="sandbox-panel-title">🖥️ 群组 5 GB 远程办公沙箱</strong>
            <span class="settings-hint"> ${this.status?.logged_in ? "云端实时状态" : "本地离线模式不访问云端沙箱"}</span>
          </div>
          <button type="button" class="btn-secondary" id="btn-sandbox-close" aria-label="收起沙箱面板">收起</button>
        </div>
        ${this.sandboxError ? `<div class="cloud-error-banner" role="alert"><strong>沙箱操作失败：</strong>${escapeHtml(this.sandboxError)}</div>` : ""}
        ${body}
        ${canManage ? "" : `<p class="settings-hint">登录云端账号后可使用群组沙箱。</p>`}
      </section>
    `;
  }

  private renderChatMain(): string {
    const conv = this.conversations.find((c) => c.id === this.activeConvId);
    if (!conv) {
      return `<section class="main-pane"><div class="page-scroll"><p>请选择左侧会话开始沟通。</p></div></section>`;
    }
    const draftText = this.drafts.get(conv.id)?.draft_text ?? "";
    const mentionLabels = MENTION_CANDIDATES.filter(
      (candidate) => !candidate.groupOnly || conv.type === "group",
    ).map((candidate) => candidate.label);
    const selectableMessages = this.messages.filter((m) => m.recalled_at_ms === null);
    const allSelectableSelected =
      selectableMessages.length > 0 &&
      selectableMessages.every((m) => this.selectedMessageIds.has(m.id));
    const msgHtml = this.messages
      .map((m, idx) => {
        const isSelf = isSelfMessage(
          m,
          this.status?.current_user_id,
          this.status?.current_username,
        );
        const isLatest = idx === this.messages.length - 1;
        const recalled = m.recalled_at_ms !== null;
        const selected = this.selectedMessageIds.has(m.id);
        const reactionsHtml = recalled
          ? ""
          : parseReactionList(m.reactions_json)
              .map(
                (reaction) => `
                  <button
                    type="button"
                    class="reaction-chip ${reaction.reacted_by_me ? "is-mine" : ""}"
                    data-toggle-reaction="${escapeHtml(reaction.emoji)}"
                    data-reaction-message="${escapeHtml(m.id)}"
                    aria-pressed="${reaction.reacted_by_me === true}"
                    title="${reaction.reacted_by_me ? "点击取消" : "点击添加"} ${escapeHtml(reaction.emoji)} 表情评价"
                  >${escapeHtml(reaction.emoji)} <span>${reaction.count}</span></button>
                `,
              )
              .join("");
        const quotedMessage = m.reply_to_msg_id
          ? this.messages.find((item) => item.id === m.reply_to_msg_id)
          : undefined;
        const quotedSender = quotedMessage
          ? isSelfMessage(quotedMessage)
            ? "我"
            : quotedMessage.sender_name || "成员"
          : "原消息";
        const quoteHtml =
          m.reply_to_msg_id && !recalled
            ? `<button type="button" class="msg-quote" data-quote-jump="${escapeHtml(m.reply_to_msg_id)}" title="点击定位原消息">
                 <span class="msg-quote-sender">${escapeHtml(quotedSender)}</span>
                 <span class="msg-quote-text">${escapeHtml(summarizeMessageForQuote(quotedMessage))}</span>
               </button>`
            : "";
        const originLabel =
          m.delivery_origin === "p2p_lan"
            ? "LAN QUIC"
            : m.delivery_origin === "p2p_wan"
              ? "P2P 直连"
              : "抗量子云端";

        const attMeta = recalled ? null : parseAttachmentMeta(m.attachment_json);
        let bubbleInnerHtml = "";
        if (recalled) {
          bubbleInnerHtml = `<span class="msg-recalled">该消息已在 60 秒内撤回（本地 FTS5 索引与媒体缓存同步抹除）</span>`;
        } else if (attMeta) {
          const mediaUrl = this.mediaObjectUrls.get(attMeta.object_id) ?? "";
          const sizeLabel = formatBytes(attMeta.size_bytes);
          const isGif = attMeta.mime_type.toLowerCase() === "image/gif";
          if (attMeta.kind === "image") {
            bubbleInnerHtml = `
              <div class="att-media-card">
                ${
                  mediaUrl
                    ? `<button type="button" class="att-image-btn" data-preview-kind="image" data-preview-oid="${escapeHtml(attMeta.object_id)}" data-preview-name="${escapeHtml(attMeta.file_name)}" aria-label="点击在线放大预览图片 ${escapeHtml(attMeta.file_name)}">
                         <img class="att-image-thumb" src="${mediaUrl}" alt="${escapeHtml(attMeta.file_name)}" loading="lazy" />
                         ${isGif ? `<span class="gif-badge" aria-hidden="true">GIF</span>` : ""}
                       </button>`
                    : `<div class="att-file-card"><span class="att-file-name">🖼️ ${escapeHtml(attMeta.file_name)}</span><span class="att-file-size">${sizeLabel}</span></div>`
                }
                <div class="att-caption-row">
                  <span>${escapeHtml(attMeta.file_name)} · ${sizeLabel}</span>
                  ${
                    mediaUrl
                      ? `<a class="msg-action-link" href="${mediaUrl}" download="${escapeHtml(attMeta.file_name)}">下载</a>`
                      : ""
                  }
                </div>
              </div>
            `;
          } else if (attMeta.kind === "sticker") {
            const stickerId = attMeta.sticker_id ?? "";
            const stickerUrl = this.stickerObjectUrls.get(stickerId) ?? "";
            bubbleInnerHtml = stickerUrl
              ? `<button type="button" class="msg-sticker-btn" data-preview-sticker="${escapeHtml(stickerId)}" data-preview-name="${escapeHtml(attMeta.file_name)}" aria-label="查看表情包 ${escapeHtml(attMeta.file_name)}">
                   <img class="msg-sticker-img" src="${stickerUrl}" alt="表情包：${escapeHtml(attMeta.file_name)}" loading="lazy" draggable="false" />
                   ${isGif ? `<span class="gif-badge sticker-gif-badge" aria-hidden="true">GIF</span>` : ""}
                 </button>`
              : `<span class="msg-sticker-loading">🖼️ 表情包加载中…</span>`;
          } else if (attMeta.kind === "video") {
            bubbleInnerHtml = `
              <div class="att-media-card">
                ${
                  mediaUrl
                    ? `<video class="att-video-player" src="${mediaUrl}" controls playsinline preload="metadata"></video>`
                    : `<div class="att-file-card"><span class="att-file-name">🎬 ${escapeHtml(attMeta.file_name)}</span><span class="att-file-size">${sizeLabel}</span></div>`
                }
                <div class="att-caption-row">
                  <span>${escapeHtml(attMeta.file_name)} · ${sizeLabel}</span>
                  <span style="display:inline-flex;gap:0.4rem;">
                    ${
                      mediaUrl
                        ? `<button type="button" class="msg-action-link" data-preview-kind="video" data-preview-oid="${escapeHtml(attMeta.object_id)}" data-preview-name="${escapeHtml(attMeta.file_name)}">全屏预览</button>
                           <a class="msg-action-link" href="${mediaUrl}" download="${escapeHtml(attMeta.file_name)}">下载</a>`
                        : ""
                    }
                  </span>
                </div>
              </div>
            `;
          } else {
            bubbleInnerHtml = `
              <div class="att-file-card">
                <div class="att-file-info">
                  <span class="att-file-name">📎 ${escapeHtml(attMeta.file_name)}</span>
                  <span class="att-file-size">${sizeLabel} · ${escapeHtml(attMeta.mime_type)}</span>
                </div>
                ${
                  mediaUrl
                    ? `<a class="btn-secondary" href="${mediaUrl}" download="${escapeHtml(attMeta.file_name)}">下载</a>`
                    : ""
                }
              </div>
            `;
          }
        } else if (m.msg_type === "terminal_exec") {
          bubbleInnerHtml = renderTerminalCard(m.content_plain);
        } else if (m.msg_type === "forward_bundle") {
          const bundle = parseForwardBundle(m.content_plain);
          bubbleInnerHtml = bundle
            ? this.renderForwardCard(bundle, m.id)
            : renderSafeMarkdown(m.content_plain ?? "", mentionLabels);
        } else {
          bubbleInnerHtml = renderSafeMarkdown(m.content_plain ?? "", mentionLabels);
        }

        const selectionToggle =
          this.selectionMode && !recalled
            ? `<button type="button" class="msg-select-toggle" data-select-message="${escapeHtml(m.id)}" role="checkbox" aria-checked="${selected}" aria-label="${selected ? "取消选择" : "选择"}这条消息">${selected ? "✓" : ""}</button>`
            : "";
        return `
          <article class="msg-row ${isSelf ? "is-self" : ""} ${isLatest ? "is-latest" : ""} ${attMeta?.kind === "sticker" ? "is-sticker" : ""} ${this.selectionMode ? "is-selection-mode" : ""} ${selected ? "is-selected" : ""}" data-message-id="${escapeHtml(m.id)}" ${isLatest ? 'tabindex="-1"' : ""}>
            ${selectionToggle}
            <div class="msg-row-main">
              <div class="msg-head">
                <span>${escapeHtml(m.sender_name || m.sender_id)}</span>
                <span>${formatClock(m.created_at_ms)}</span>
                <span>${originLabel}</span>
              </div>
              <div class="msg-bubble">
                ${quoteHtml}
                ${bubbleInnerHtml}
              </div>
              <div class="msg-foot">
                ${reactionsHtml}
                ${
                  !recalled && isSelf
                    ? `<button type="button" class="msg-action-link" data-recall-id="${escapeHtml(m.id)}">撤回</button>`
                    : ""
                }
              </div>
            </div>
          </article>
        `;
      })
      .join("");

    const mentionItems = MENTION_CANDIDATES.filter((c) => !c.groupOnly || conv.type === "group");
    const mentionStripHtml = this.showMentionStrip
      ? `
        <div class="mention-strip" role="toolbar" aria-label="横版 @提及快捷栏">
          <span class="mention-strip-label">@提及：</span>
          ${mentionItems
            .map(
              (c) =>
                `<button type="button" class="mention-chip" data-insert-mention="${escapeHtml(c.label)}">@${escapeHtml(c.label)}</button>`,
            )
            .join("")}
        </div>
      `
      : "";

    const stickerPanelHtml = this.showStickerPanel ? this.renderStickerPanel() : "";

    const attachMenuHtml = this.showAttachMenu
      ? `
        <div class="attach-menu" role="menu" aria-label="选择发送附件类型">
          <button type="button" class="attach-menu-item" id="btn-pick-media" role="menuitem">🖼️ 发送图片 / 视频</button>
          <button type="button" class="attach-menu-item" id="btn-pick-file" role="menuitem">📎 发送文件（≤100 MiB）</button>
        </div>
      `
      : "";
    const replyTarget = this.replyTargetId
      ? this.messages.find((item) => item.id === this.replyTargetId)
      : undefined;
    const replyPreviewHtml = replyTarget
      ? `
        <div class="reply-preview-bar" role="status" aria-label="正在引用一条消息">
          <div class="reply-preview-body">
            <span class="reply-preview-label">引用 ${escapeHtml(isSelfMessage(replyTarget) ? "我" : replyTarget.sender_name || "成员")}</span>
            <span class="reply-preview-text">${escapeHtml(summarizeMessageForQuote(replyTarget))}</span>
          </div>
          <button type="button" class="reply-preview-cancel" id="btn-cancel-reply" aria-label="取消引用">×</button>
        </div>
      `
      : "";

    const selectionToolbarHtml = this.selectionMode
      ? `
        <div class="selection-toolbar" role="toolbar" aria-label="多选消息操作">
          <div class="selection-toolbar-info">
            <strong>已选择 ${this.selectedMessageIds.size} 条</strong>
            <button type="button" class="link-btn" id="btn-select-all-messages">${allSelectableSelected ? "取消全选" : "全选"}</button>
            <span class="selection-tip">点击消息或圆形复选框进行勾选</span>
          </div>
          <div class="selection-toolbar-actions">
            <button type="button" class="btn-secondary" id="btn-selection-forward" ${this.selectedMessageIds.size === 0 ? "disabled" : ""}>合并转发</button>
            <button type="button" class="btn-secondary" id="btn-selection-favorite" ${this.selectedMessageIds.size === 0 ? "disabled" : ""}>收藏</button>
            <button type="button" class="btn-danger" id="btn-selection-delete" ${this.selectedMessageIds.size === 0 ? "disabled" : ""}>删除</button>
            <button type="button" class="btn-secondary" id="btn-selection-cancel">取消多选</button>
          </div>
        </div>
      `
      : "";

    return `
      <section class="main-pane" id="chat-drop-zone" aria-label="对话详情">
        <div class="drop-overlay" aria-hidden="true">
          <div class="drop-overlay-card">
            <span style="font-size:1.8rem;">📥</span>
            <span class="drop-overlay-title">松开鼠标自动发送图片、视频或文件</span>
          <span class="drop-overlay-sub">图片、GIF 与视频支持在线预览 · 单文件上限 100 MiB</span>
          </div>
        </div>

        <header class="pane-header">
          <div class="pane-header-left">
            <button type="button" class="mobile-back-btn" id="btn-mobile-back" aria-label="返回会话列表">← 返回</button>
            <div>
              <h1 class="pane-title">${escapeHtml(conv.title)}</h1>
              <div class="pane-subtitle">${this.status?.tls_profile ?? "x25519mlkem768"} · seq ${conv.last_seq}</div>
            </div>
          </div>
          <div class="pane-actions">
            ${
              conv.type === "group"
                ? `<button type="button" class="btn-secondary" id="btn-toggle-sandbox" aria-expanded="${this.sandboxOpen}" title="打开 5 GB 群组远程沙箱与工作区">🖥️ 沙箱</button>`
                : ""
            }
            <button type="button" class="btn-secondary" id="btn-toggle-pin">
              ${conv.is_pinned ? "取消置顶" : "置顶会话"}
            </button>
            <button type="button" class="btn-secondary" id="btn-toggle-mute">
              ${conv.muted_until_ms ? "恢复提醒" : "免打扰"}
            </button>
          </div>
        </header>

        ${conv.type === "group" && this.sandboxOpen ? this.renderSandboxPanel() : ""}
        ${selectionToolbarHtml}

        <div class="message-stream" id="message-stream" role="log" aria-live="polite">
          ${msgHtml}
        </div>

        <div class="composer-shell">
          <div class="composer-resizer" id="composer-resizer" role="separator" aria-orientation="horizontal" aria-label="上下拖拽调整消息输入栏高度" title="上下拖拽调整输入栏高度"></div>
          ${replyPreviewHtml}
          ${mentionStripHtml}
          ${stickerPanelHtml}
          <div class="composer-toolbar">
            <button type="button" class="btn-attach-plus" id="btn-attach-plus" aria-label="添加图片、视频或文件" aria-expanded="${this.showAttachMenu}" title="发送图片、视频或文件">＋</button>
            <button type="button" class="btn-secondary" id="btn-toggle-mention" aria-pressed="${this.showMentionStrip}" title="展开横版 @提及栏">@ 提及</button>
            <button type="button" class="btn-secondary" id="btn-toggle-sticker" aria-pressed="${this.showStickerPanel}" title="展开自定义表情包" aria-controls="sticker-panel">😀 表情包${this.stickers.length > 0 ? ` <span class="sticker-count">${this.stickers.length}</span>` : ""}</button>
            <button type="button" class="btn-secondary" id="btn-enter-selection" aria-pressed="${this.selectionMode}" title="多选消息：合并转发、收藏或单方删除">☑ 多选</button>
            <span class="composer-toolbar-hint">右键消息可引用、评价、收藏、多选 · 右键图片可添加表情包</span>
            ${attachMenuHtml}
            <input type="file" id="input-pick-media" accept="image/*,video/*" multiple hidden />
            <input type="file" id="input-pick-file" multiple hidden />
          </div>
          <form class="composer-bar" id="composer-form">
            <textarea
              id="composer-input"
              class="composer-input"
              style="block-size:${this.composerHeightPx}px;"
              placeholder="输入消息（支持 Markdown、@提及，或拖入图片/视频/文件自动发送）..."
              aria-label="消息输入框"
            >${escapeHtml(draftText)}</textarea>
            <button type="submit" class="btn-primary">发送</button>
          </form>
        </div>
      </section>
    `;
  }

  private renderDriveView(): string {
    if (!this.status?.logged_in) {
      return `
        <section class="main-pane" aria-label="5 GB 个人云盘">
          <header class="pane-header">
            <div>
              <h1 class="pane-title">个人 5 GB 永久云盘</h1>
              <div class="pane-subtitle">访问模式：server_proxy（私有读写桶，仅服务端内网代理，客户端零直连暴露）</div>
            </div>
          </header>
          <div class="page-scroll">
            <div class="favorites-empty">
              <span class="favorites-empty-icon" aria-hidden="true">☁️</span>
              <strong>登录后查看云端个人云盘</strong>
              <p>登录云端账号后，客户端将通过 /v1/files 服务端代理读取你的 5 GB 个人云盘配额与文件列表。</p>
              <button type="button" class="btn-primary" data-goto-login>去登录</button>
            </div>
          </div>
        </section>
      `;
    }
    const quota = this.driveQuota;
    const quotaBytes = quota?.quota_bytes ?? 0;
    const usedBytes = quota?.used_bytes ?? 0;
    const reservedBytes = quota?.reserved_bytes ?? 0;
    const availableBytes = quota?.available_bytes ?? 0;
    const usedPct = quotaBytes > 0 ? Math.min(100, (usedBytes / quotaBytes) * 100) : 0;
    const fileRows = this.driveFiles
      .map((file) => {
        const updatedMs = new Date(file.updated_at).getTime();
        const icon = file.is_folder
          ? "📁"
          : file.is_vault
            ? "🔐"
            : file.status !== "active"
              ? "🗑️"
              : "📄";
        const sub = file.is_folder
          ? "文件夹"
          : `${file.mime_type ?? "application/octet-stream"} · ${formatBytes(file.size_bytes)} · ${file.status}`;
        return `
          <div class="drive-file-row">
            <span class="drive-file-icon" aria-hidden="true">${icon}</span>
            <div class="drive-file-main">
              <span class="drive-file-name">${escapeHtml(file.name)}</span>
              <span class="drive-file-sub">${escapeHtml(sub)}</span>
            </div>
            <span class="drive-file-meta">${Number.isFinite(updatedMs) ? formatDateTime(updatedMs) : ""}</span>
          </div>
        `;
      })
      .join("");
    const driveBody = this.driveError
      ? `<div class="cloud-error-banner" role="alert"><strong>云盘加载失败：</strong>${escapeHtml(this.driveError)} <button type="button" class="btn-secondary" id="btn-drive-retry">重试</button></div>`
      : !this.driveLoaded
        ? `<p class="settings-empty">正在通过服务端代理读取 5 GB 个人云盘…</p>`
        : `
          <div class="panel-section">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:0.75rem;flex-wrap:wrap;">
              <strong>配额使用概览（服务端 FOR UPDATE 强一致行锁）</strong>
              <span style="font-family:var(--font-mono);font-size:0.84rem;">${formatBytes(usedBytes)} / ${formatBytes(quotaBytes)}</span>
            </div>
            <div class="meter-track"><div class="meter-fill" style="inline-size:${usedPct.toFixed(1)}%;"></div></div>
            <div class="panel-grid">
              <div class="stat-tile"><span class="stat-label">已用配额（含回收站）</span><span class="stat-value">${formatBytes(usedBytes)}</span></div>
              <div class="stat-tile"><span class="stat-label">上传预占</span><span class="stat-value">${formatBytes(reservedBytes)}</span></div>
              <div class="stat-tile"><span class="stat-label">可用剩余</span><span class="stat-value">${formatBytes(availableBytes)}</span></div>
              <div class="stat-tile"><span class="stat-label">存储访问模式</span><span class="stat-value">${escapeHtml(quota?.access_mode ?? "server_proxy")}</span></div>
            </div>
          </div>
          <div class="panel-section">
            <h2 class="panel-heading">云盘文件（${this.driveFiles.length}）</h2>
            ${
              this.driveFiles.length > 0
                ? `<div class="drive-file-list">${fileRows}</div>`
                : `<p class="settings-empty">云盘里还没有文件。可在服务端通过 /v1/files/uploads/init 上传文件后刷新查看。</p>`
            }
          </div>
        `;
    const body = `${driveBody}${this.renderVaultPanel()}`;
    return `
      <section class="main-pane" aria-label="5 GB 个人云盘">
        <header class="pane-header">
          <div>
            <h1 class="pane-title">个人 5 GB 永久云盘</h1>
            <div class="pane-subtitle">访问模式：server_proxy（私有读写桶，仅服务端内网代理，客户端零直连暴露）</div>
          </div>
          <button type="button" class="btn-primary" id="btn-drive-refresh" ${this.driveLoading ? "disabled" : ""}>${this.driveLoading ? "加载中…" : "刷新云盘"}</button>
        </header>
        <div class="page-scroll drive-scroll">${body}</div>
      </section>
    `;
  }

  private renderVaultPanel(): string {
    if (!this.bridge.isTauriRuntime) {
      // 浏览器预览：只做无副作用的静态展示，不调用任何保险箱命令，也不渲染可触发真实密钥流程的按钮。
      return `
        <section class="vault-panel" aria-labelledby="vault-panel-title">
          <header class="vault-panel-head">
            <div class="vault-title-group">
              <span class="vault-mark" aria-hidden="true">🛡️</span>
              <div>
                <h2 class="panel-heading" id="vault-panel-title">量子保险箱 <span class="vault-stage-badge">Stage 9</span></h2>
                <p class="vault-lead">X25519 + ML-KEM-768 信封 · Ed25519 + ML-DSA-65 混合签名 · 4 MiB 分块 AES-256-GCM</p>
              </div>
            </div>
          </header>
          <div class="panel-section vault-preview-note">
            <strong>量子保险箱真实流程仅在桌面 Tauri 客户端可用</strong>
            <p class="vault-caption">当前为浏览器预览模式：不会读取本机密钥、不会执行加解密，也不会创建分享授权。请在桌面客户端登录后进入云盘使用完整流程。</p>
            <div class="vault-badge-row" aria-hidden="true">
              <span class="vault-badge vault-badge-brand">本机密钥安全区</span>
              <span class="vault-badge vault-badge-brand">4 MiB 分块 AES-256-GCM</span>
              <span class="vault-badge vault-badge-brand">混合签名公钥目录</span>
              <span class="vault-badge vault-badge-brand">免口令重封装分享</span>
            </div>
          </div>
        </section>
      `;
    }
    return `
      <section class="vault-panel" aria-labelledby="vault-panel-title">
        <header class="vault-panel-head">
          <div class="vault-title-group">
            <span class="vault-mark" aria-hidden="true">🛡️</span>
            <div>
              <h2 class="panel-heading" id="vault-panel-title">量子保险箱 <span class="vault-stage-badge">Stage 9</span></h2>
              <p class="vault-lead">X25519 + ML-KEM-768 信封 · Ed25519 + ML-DSA-65 混合签名 · 4 MiB 分块 AES-256-GCM · 密文直传服务端代理</p>
            </div>
          </div>
          <button type="button" class="btn-secondary" id="btn-vault-refresh" ${this.vaultLoading ? "disabled" : ""}>${this.vaultLoading ? "刷新中…" : "刷新保险箱"}</button>
        </header>
        ${
          this.vaultError
            ? `<div class="vault-error-banner" role="alert"><div><strong>保险箱操作未完成：</strong>${escapeHtml(this.vaultError)}</div><button type="button" class="btn-secondary" data-vault-dismiss-error>关闭提示</button></div>`
            : ""
        }
        ${this.renderVaultKeyCard()}
        ${this.renderVaultUploadCard()}
        ${this.renderVaultFilesCard()}
        ${this.renderVaultPeersCard()}
        ${this.renderVaultSharesCard()}
      </section>
    `;
  }

  private renderVaultKeyCard(): string {
    const key = this.vaultLocalKey;
    const publishing = this.vaultBusyKeys.has("publish");
    const published =
      key !== null && this.vaultPublishedFingerprint === key.fingerprint_sha256;
    const statusHtml = key
      ? `
        <div class="vault-key-status ${published ? "is-published" : "is-unpublished"}">
          <span class="vault-badge ${published ? "vault-badge-ok" : "vault-badge-warn"}">${published ? "已发布 · 本次会话" : "未确认发布"}</span>
          <span class="vault-caption">${
            published
              ? `签名 KEM 公钥包已上传至云端目录${this.vaultPublishedAtMs ? `（${escapeHtml(formatDateTime(this.vaultPublishedAtMs))}）` : ""}；好友端可刷新并核验你的公钥。`
              : "本地公钥已就绪；本次会话尚未发布，点击右侧按钮生成并上传签名公钥包。发布状态仅在本次会话内跟踪，重复发布幂等安全。"
          }</span>
        </div>`
      : `<p class="vault-caption">${
          this.vaultLoading
            ? "正在读取本机安全区密钥状态…"
            : "暂未读取到本机密钥状态，请点击右上角「刷新保险箱」重试。"
        }</p>`;
    const keyStoreRow =
      key && key.key_store
        ? `<div class="vault-kv-row"><dt>密钥安全区目录</dt><dd><code class="vault-fingerprint">${escapeHtml(key.key_store)}</code></dd></div>`
        : "";
    const detailHtml = key
      ? `
        <dl class="vault-kv">
          <div class="vault-kv-row"><dt>本机公钥指纹（SHA-256）</dt><dd><code class="vault-fingerprint">${escapeHtml(key.fingerprint_sha256)}</code></dd></div>
          <div class="vault-kv-row"><dt>密钥保护</dt><dd><span class="vault-badge vault-badge-brand">${escapeHtml(vaultKeyProtectionLabel(key.key_protection))}</span><span class="vault-kv-raw">${escapeHtml(key.key_protection)}</span></dd></div>
          <div class="vault-kv-row"><dt>私钥导出</dt><dd>${
            key.private_key_exported
              ? `<span class="vault-badge vault-badge-danger">已导出（异常）</span>`
              : `<span class="vault-badge vault-badge-ok">否 · 仅留存本机安全区</span>`
          }</dd></div>
          ${keyStoreRow}
        </dl>`
      : "";
    return `
      <div class="panel-section vault-key-card">
        <div class="vault-section-head">
          <div>
            <h3 class="vault-subtitle">本机 Vault 密钥状态</h3>
            <p class="vault-caption">私钥始终留在系统安全区（Windows DPAPI / Unix 0600），不会经网络或页面导出；公钥包使用设备 Ed25519 + ML-DSA-65 混合签名。</p>
          </div>
          <button type="button" class="btn-primary" data-vault-publish ${publishing || this.vaultLoading ? "disabled" : ""}>${publishing ? "正在签名并发布…" : "生成/发布抗量子公钥"}</button>
        </div>
        ${statusHtml}
        ${detailHtml}
      </div>
    `;
  }

  private renderVaultUploadCard(): string {
    const uploading = this.vaultBusyKeys.has("upload");
    return `
      <div class="panel-section vault-upload-card">
        <div class="vault-section-head">
          <div>
            <h3 class="vault-subtitle">加密上传新文件</h3>
            <p class="vault-caption">读取本机文件 → 4 MiB 分块 AES-256-GCM 加密 → 仅密文经服务端代理上传；明文与数据密钥不离开本机。</p>
          </div>
        </div>
        <form id="vault-upload-form" class="vault-upload-form" autocomplete="off">
          <div class="vault-form-grid">
            <label class="field-row vault-field-wide">
              <span class="field-label">本机文件完整路径</span>
              <input id="vault-upload-path" class="field-control" type="text" spellcheck="false" autocomplete="off" placeholder="例如 C:\\Users\\你\\Documents\\合同.pdf" value="${escapeHtml(this.vaultUploadPath)}" ${uploading ? "disabled" : ""} />
            </label>
            <label class="field-row">
              <span class="field-label">展示名称（可选）</span>
              <input id="vault-upload-name" class="field-control" type="text" autocomplete="off" placeholder="默认使用原文件名" value="${escapeHtml(this.vaultUploadName)}" ${uploading ? "disabled" : ""} />
            </label>
          </div>
          <div class="vault-actions">
            <button type="submit" class="btn-primary" ${uploading ? "disabled" : ""}>${uploading ? "正在加密并上传…" : "加密上传到保险箱"}</button>
            <span class="vault-caption">上传成功后自动刷新云盘列表；大文件由 Core 自动切换分片上传。</span>
          </div>
        </form>
      </div>
    `;
  }

  private renderVaultFilesCard(): string {
    const vaultFiles = this.driveFiles.filter((file) => file.is_vault && file.status === "active");
    let listHtml: string;
    if (this.driveError) {
      listHtml = `<p class="vault-empty">云盘文件列表加载失败，暂时无法选择保险箱文件；请先重试云盘加载。</p>`;
    } else if (!this.driveLoaded) {
      listHtml = `<p class="vault-empty">${this.driveLoading ? "正在加载云盘文件列表…" : "正在准备云盘文件列表…"}</p>`;
    } else if (vaultFiles.length === 0) {
      listHtml = `<p class="vault-empty">云盘中暂无有效的保险箱文件（is_vault 且 status=active）。可先在上方加密上传，再回来执行解密下载或分享。</p>`;
    } else {
      listHtml = vaultFiles
        .map((file) => {
          const updatedMs = Date.parse(file.updated_at);
          const downloading = this.vaultBusyKeys.has(`download-file:${file.id}`);
          const sharing = this.vaultBusyKeys.has(`share-file:${file.id}`);
          return `
            <div class="vault-file-row">
              <span class="vault-file-icon" aria-hidden="true">🔐</span>
              <div class="vault-file-main">
                <span class="vault-file-name">${escapeHtml(file.name)}</span>
                <span class="vault-file-sub">密文 ${formatBytes(file.size_bytes)} · 状态 ${escapeHtml(file.status)}${Number.isFinite(updatedMs) ? ` · 更新于 ${escapeHtml(formatDateTime(updatedMs))}` : ""}</span>
              </div>
              <div class="vault-file-actions">
                <button type="button" class="btn-primary" data-vault-download-file="${escapeHtml(file.id)}" ${downloading ? "disabled" : ""}>${downloading ? "解密中…" : "解密下载"}</button>
                <button type="button" class="btn-secondary" data-vault-share-file="${escapeHtml(file.id)}" ${sharing ? "disabled" : ""}>${sharing ? "分享中…" : "分享给已核验好友"}</button>
              </div>
            </div>
          `;
        })
        .join("");
    }
    const showOperations = !this.driveError && vaultFiles.length > 0;
    return `
      <div class="panel-section vault-files-card">
        <div class="vault-section-head">
          <div>
            <h3 class="vault-subtitle">我的保险箱文件（${vaultFiles.length}）</h3>
            <p class="vault-caption">仅列出云盘中 <code class="vault-inline-code">is_vault</code> 且状态为 <code class="vault-inline-code">active</code> 的文件；下方参数为每个文件操作的共用输入。</p>
          </div>
        </div>
        ${
          showOperations
            ? `
          <div class="vault-operation-params">
            <label class="field-row vault-field-wide">
              <span class="field-label">解密输出路径（本机完整文件路径）</span>
              <input id="vault-output-path" class="field-control" type="text" spellcheck="false" autocomplete="off" placeholder="例如 D:\\YusuoVault\\恢复后的文件.pdf" value="${escapeHtml(this.vaultOutputPath)}" />
        <span class="vault-caption">输出路径必须是尚不存在的新文件；Core 拒绝覆盖已有文件，连续下载不同文件时请修改文件名。</span>
            </label>
            <div class="vault-form-grid">
              <label class="field-row">
                <span class="field-label">分享接收方用户 ID（UUID）</span>
                <input id="vault-recipient-user-id" class="field-control" type="text" spellcheck="false" autocomplete="off" placeholder="已核验好友的 user_id" value="${escapeHtml(this.vaultRecipientUserId)}" />
              </label>
              <label class="field-row">
                <span class="field-label">接收方设备 ID（可选，留空自动选择）</span>
                <input id="vault-recipient-device-id" class="field-control" type="text" spellcheck="false" autocomplete="off" placeholder="仅当好友有多台已核验设备时填写" value="${escapeHtml(this.vaultRecipientDeviceId)}" />
              </label>
            </div>
          </div>`
            : ""
        }
        <div class="vault-file-list">${listHtml}</div>
        <p class="vault-caption">分享前请先在下方「对端公钥信任」刷新并核验好友指纹；未缓存或未核验的接收方会被 Core 拒绝。分享创建后接收方可在有效期内免口令解密。</p>
      </div>
    `;
  }

  private renderVaultPeersCard(): string {
    const refreshing = this.vaultBusyKeys.has("refresh-peers");
    const accepting = this.vaultBusyKeys.has("accept-key-change");
    const keyChange = this.vaultKeyChange;
    const keyChangeHtml = keyChange
      ? `
        <div class="vault-key-change" role="alert">
          <strong>检测到对端密钥变更，Core 已阻止覆盖旧信任</strong>
          <p class="vault-key-change-msg">目标用户 <code class="vault-inline-code">${escapeHtml(keyChange.userId)}</code>：${escapeHtml(keyChange.message)}</p>
          <p class="vault-caption">只有当你已通过可信渠道重新核对好友的新指纹后，才应接受变更。接受后旧物理核验状态会被清除，必须重新标记核验；未接受前旧缓存保持不变。</p>
          <div class="vault-actions">
            <button type="button" class="btn-danger" data-vault-accept-key-change ${accepting || refreshing ? "disabled" : ""}>${accepting ? "正在接受公钥变更…" : "接受公钥变更并重新核验"}</button>
            <button type="button" class="btn-secondary" data-vault-dismiss-key-change ${accepting ? "disabled" : ""}>暂不接受</button>
          </div>
        </div>`
      : "";
    const peerHtml =
      this.vaultPeers.length === 0
        ? `<p class="vault-empty">${
            this.vaultLoaded
              ? "本地 peer_cache 暂无对端公钥记录。在上方输入好友用户 ID 并刷新签名公钥，验签通过后会缓存到这里。"
              : "正在读取本地对端公钥缓存…"
          }</p>`
        : this.vaultPeers
            .map((record) => {
              const verifying = this.vaultBusyKeys.has(
                `verify-peer:${record.peer_user_id}:${record.peer_device_id}`,
              );
              const refreshedMs =
                record.trust_refreshed_at > 0 ? record.trust_refreshed_at * 1000 : NaN;
              const statusBadge = record.revoked
                ? `<span class="vault-badge vault-badge-danger">已吊销</span>`
                : record.physically_verified
                  ? `<span class="vault-badge vault-badge-ok">已物理核验</span>`
                  : `<span class="vault-badge vault-badge-warn">待物理核验</span>`;
              let footHtml: string;
              if (record.revoked) {
                footHtml = `<span class="vault-caption">该设备公钥已吊销，不参与分享选择，也不能再标记核验。</span>`;
              } else if (record.physically_verified) {
                footHtml = `<span class="vault-caption">已通过可信渠道完成指纹核验，可向该设备分享保险箱文件。</span>`;
              } else {
                footHtml = `<span class="vault-caption">请通过可信渠道与好友逐字核对以上两个指纹，一致后再标记核验。</span>
                  <button type="button" class="btn-secondary" data-vault-verify-user="${escapeHtml(record.peer_user_id)}" data-vault-verify-device="${escapeHtml(record.peer_device_id)}" ${verifying ? "disabled" : ""}>${verifying ? "正在标记核验…" : "我已完成指纹核验"}</button>`;
              }
              return `
                <div class="vault-peer-card ${record.revoked ? "is-revoked" : ""}">
                  <div class="vault-peer-head">
                    <div class="vault-badge-row">${statusBadge}</div>
                    <span class="vault-caption">${Number.isFinite(refreshedMs) ? `缓存刷新于 ${escapeHtml(formatDateTime(refreshedMs))}` : ""}</span>
                  </div>
                  <dl class="vault-kv">
                    <div class="vault-kv-row"><dt>用户 ID</dt><dd><code class="vault-fingerprint">${escapeHtml(record.peer_user_id)}</code></dd></div>
                    <div class="vault-kv-row"><dt>设备 ID</dt><dd><code class="vault-fingerprint">${escapeHtml(record.peer_device_id)}</code></dd></div>
                    <div class="vault-kv-row"><dt>KEM 指纹（X25519 + ML-KEM-768）</dt><dd><code class="vault-fingerprint">${escapeHtml(record.kem_fingerprint_sha256)}</code></dd></div>
                    <div class="vault-kv-row"><dt>签名者指纹（Ed25519 + ML-DSA-65）</dt><dd><code class="vault-fingerprint">${escapeHtml(record.signer_fingerprint_sha256)}</code></dd></div>
                  </dl>
                  <div class="vault-peer-foot">${footHtml}</div>
                </div>
              `;
            })
            .join("");
    return `
      <div class="panel-section vault-peers-card">
        <div class="vault-section-head">
          <div>
            <h3 class="vault-subtitle">对端公钥信任（peer_cache）</h3>
            <p class="vault-caption">从云端目录拉取好友的已签名 KEM 公钥包，Core 先完成 Ed25519 + ML-DSA-65 双重验签再写入本地缓存；指纹变化默认拒绝覆盖旧信任。</p>
          </div>
        </div>
        <form id="vault-peer-form" class="vault-form-row" autocomplete="off">
          <label class="field-row vault-grow">
            <span class="field-label">好友用户 ID（UUID）</span>
            <input id="vault-peer-user-id" class="field-control" type="text" spellcheck="false" autocomplete="off" placeholder="好友的 user_id（例如 3f2c…）" value="${escapeHtml(this.vaultPeerUserId)}" ${refreshing || accepting ? "disabled" : ""} />
          </label>
          <button type="submit" class="btn-primary" ${refreshing || accepting ? "disabled" : ""}>${refreshing ? "正在拉取并验签…" : "刷新签名公钥"}</button>
        </form>
        ${keyChangeHtml}
        <div class="vault-peer-list">${peerHtml}</div>
        <p class="vault-caption">流程：① 输入好友 user_id 并刷新签名公钥 → ② 线下核对两个指纹并点击「我已完成指纹核验」 → ③ 在「我的保险箱文件」填写接收方 user_id 后分享。</p>
      </div>
    `;
  }

  private renderVaultSharesCard(): string {
    const isReceived = this.vaultShareTab === "received";
    const items = isReceived ? this.vaultSharesReceived : this.vaultSharesSent;
    const tabs = `
      <div class="vault-tabs" role="tablist" aria-label="保险箱分享授权方向">
        <button type="button" role="tab" class="vault-tab" aria-selected="${isReceived}" data-vault-shares-tab="received">收到的（${this.vaultSharesReceived.length}）</button>
        <button type="button" role="tab" class="vault-tab" aria-selected="${!isReceived}" data-vault-shares-tab="sent">发出的（${this.vaultSharesSent.length}）</button>
      </div>`;
    let listHtml: string;
    if (items.length === 0) {
      listHtml = `<p class="vault-empty">${
        this.vaultLoaded
          ? isReceived
            ? "暂无收到的好友分享授权；好友分享后会在有效期内显示在这里。"
            : "暂无已发出的分享授权。在「我的保险箱文件」中填写已核验的接收方后即可分享。"
          : "正在读取保险箱分享授权…"
      }</p>`;
    } else if (isReceived) {
      listHtml = this.vaultSharesReceived
        .map((item) => {
          const busy = this.vaultBusyKeys.has(`download-grant:${item.id}`);
          const output = this.vaultShareOutputPaths.get(item.id) ?? "";
          return `
            <div class="vault-share-card">
              <div class="vault-share-head">
                <span class="vault-file-icon" aria-hidden="true">📥</span>
                <div class="vault-file-main">
                  <span class="vault-file-name">${escapeHtml(item.file_name)}</span>
                  <span class="vault-file-sub">授权 ID <code class="vault-inline-code">${escapeHtml(item.id)}</code> · 授予方 ${escapeHtml(item.grantor_id)}</span>
                  <span class="vault-file-sub">${formatBytes(item.file_size_bytes)} · 有效期至 ${escapeHtml(formatVaultTimestamp(item.expires_at))} · 信封 ${escapeHtml(item.envelope_version)}</span>
                </div>
              </div>
              <form class="vault-form-row vault-share-download-form" data-vault-share-download-form="${escapeHtml(item.id)}" autocomplete="off">
                <label class="field-row vault-grow">
                  <span class="field-label">解密输出路径（本机完整文件路径）</span>
                  <input class="field-control" type="text" spellcheck="false" autocomplete="off" data-vault-share-output="${escapeHtml(item.id)}" placeholder="例如 D:\\YusuoVault\\${escapeHtml(item.file_name)}" value="${escapeHtml(output)}" ${busy ? "disabled" : ""} />
                </label>
                <button type="submit" class="btn-primary" ${busy ? "disabled" : ""}>${busy ? "正在下载并解密…" : "下载并解密"}</button>
              </form>
            </div>
          `;
        })
        .join("");
    } else {
      listHtml = this.vaultSharesSent
        .map((item) => {
          const busy = this.vaultBusyKeys.has(`revoke-grant:${item.id}`);
          return `
            <div class="vault-share-card">
              <div class="vault-share-head">
                <span class="vault-file-icon" aria-hidden="true">📤</span>
                <div class="vault-file-main">
                  <span class="vault-file-name">${escapeHtml(item.file_name)}</span>
                  <span class="vault-file-sub">授权 ID <code class="vault-inline-code">${escapeHtml(item.id)}</code> · 接收方 ${escapeHtml(item.recipient_id)}</span>
                  <span class="vault-file-sub">${formatBytes(item.file_size_bytes)} · 有效期至 ${escapeHtml(formatVaultTimestamp(item.expires_at))} · 创建于 ${escapeHtml(formatVaultTimestamp(item.created_at))}</span>
                </div>
                <button type="button" class="btn-danger" data-vault-revoke-grant="${escapeHtml(item.id)}" ${busy ? "disabled" : ""}>${busy ? "撤销中…" : "撤销"}</button>
              </div>
            </div>
          `;
        })
        .join("");
    }
    return `
      <div class="panel-section vault-shares-card">
        <div class="vault-section-head">
          <div>
            <h3 class="vault-subtitle">分享授权（免口令 · 限时）</h3>
            <p class="vault-caption">收到的授权在有效期内可用本机私钥解封专属信封并解密同一份密文；发出的授权可随时撤销，撤销后接收方立即失效。</p>
          </div>
          ${tabs}
        </div>
        <div class="vault-share-list">${listHtml}</div>
      </div>
    `;
  }

  private renderAiView(): string {
    const items = this.aiTranscript
      .map(
        (m) => `
        <article class="msg-row ${m.role === "user" ? "is-self" : ""}">
          <div class="msg-head"><span>${m.role === "user" ? "我" : "语梭云端 AI"}</span></div>
          <div class="msg-bubble">${renderSafeMarkdown(m.text)}</div>
        </article>
      `,
      )
      .join("");
    return `
      <section class="main-pane" aria-label="云端唯一 OpenAI 兼容网关">
        <header class="pane-header">
          <div>
            <h1 class="pane-title">云端 AI 助手</h1>
            <div class="pane-subtitle">经 POST /v1/ai/chat SSE 流式转发 · 唯一托管 OpenAI 兼容 Key</div>
          </div>
          <span class="role-chip">${this.status?.logged_in ? `已登录 · ${escapeHtml(this.status.current_username ?? "")}` : "未登录"}</span>
        </header>
        <div class="message-stream" id="ai-stream">
          ${items || `<p class="settings-empty">向云端 AI 提问（代码评审、运维排障、总结）。回答经唯一云端 OpenAI 兼容网关返回，并计入你的每日额度。</p>`}
          ${this.aiBusy ? `<article class="msg-row"><div class="msg-head"><span>语梭云端 AI</span></div><div class="msg-bubble">正在思考中…</div></article>` : ""}
        </div>
        ${this.aiError ? `<p class="auth-error" role="alert" style="margin:0 1.25rem;">${escapeHtml(this.aiError)}</p>` : ""}
        <form class="composer-bar" id="ai-form">
          <input id="ai-input" class="field-control" style="flex:1;" type="text" placeholder="${this.status?.logged_in ? "向云端 AI 提问（代码评审、运维排障、总结）..." : "请先登录云端账号后使用 AI 助手"}" value="${escapeHtml(this.aiPrompt)}" ${this.aiBusy ? "disabled" : ""} />
          <button type="submit" class="btn-primary" ${this.aiBusy || !this.status?.logged_in ? "disabled" : ""}>${this.aiBusy ? "生成中…" : "发送"}</button>
        </form>
      </section>
    `;
  }

  private renderAdminView(): string {
    const header = `
        <header class="pane-header">
          <div>
            <h1 class="pane-title">超级管理员控制台</h1>
            <div class="pane-subtitle">云端真实数据 · 写操作需 Ed25519 + ML-DSA-65 二次签名（Stage 9 能力）</div>
          </div>
          <button type="button" class="btn-primary" id="btn-admin-refresh" ${this.adminLoading ? "disabled" : ""}>${this.adminLoading ? "加载中…" : "刷新数据"}</button>
        </header>
    `;
    const health = this.adminHealth;
    const config = this.adminConfig;
    if (!this.adminLoaded || !health || !config) {
      const body = this.adminError
        ? `<div class="cloud-error-banner" role="alert"><strong>加载超管数据失败：</strong>${escapeHtml(this.adminError)} <button type="button" class="btn-secondary" id="btn-admin-retry">重试</button></div>`
        : `<p class="settings-empty">正在读取超管系统健康、AI 配置、用户清单与审计日志…</p>`;
      return `<section class="main-pane" aria-label="超级管理员控制台">${header}<div class="page-scroll">${body}</div></section>`;
    }
    const ratioPercent = Math.min(100, health.storage_bucket_usage_ratio * 100);
    const userRows = this.adminUsers
      .map(
        (user) => `
          <div class="manage-conv-row">
            <div class="manage-conv-info">
              <div class="manage-conv-title">${escapeHtml(user.display_name)} <span class="settings-hint">@${escapeHtml(user.username)}</span></div>
              <div class="manage-conv-sub">${escapeHtml(user.role)} · ${escapeHtml(user.status)} · 云盘 ${formatBytes(user.drive_used_bytes)} / ${formatBytes(user.drive_quota_bytes)}${user.must_change_password ? " · 待首次改密" : ""}</div>
            </div>
          </div>
        `,
      )
      .join("");
    const auditRows = this.adminAudit
      .map(
        (log) => `
          <div class="manage-conv-row">
            <div class="manage-conv-info">
              <div class="manage-conv-title">${escapeHtml(log.action)}</div>
              <div class="manage-conv-sub">${escapeHtml(log.target_type)}:${escapeHtml(log.target_id)}${log.tls_group ? ` · ${escapeHtml(log.tls_group)}` : ""}${log.has_hybrid_signature ? " · 混合签名" : ""}</div>
            </div>
            <span class="settings-hint">${formatDateTime(new Date(log.created_at).getTime() || Date.now())}</span>
          </div>
        `,
      )
      .join("");
    const sandboxRows = this.adminSandboxes
      .map((sandbox) => {
        const busy = this.adminSandboxBusyId === sandbox.group_id;
        const blocked = sandbox.egress_policy === "blocked";
        return `
          <div class="manage-conv-row sandbox-admin-row">
            <div class="manage-conv-info">
              <div class="manage-conv-title">${escapeHtml(sandbox.group_id)} <span class="sandbox-state-chip sandbox-state-${escapeHtml(sandbox.status)}">${escapeHtml(sandboxStatusLabel(sandbox.status))}</span></div>
              <div class="manage-conv-sub">工作区 ${formatBytes(sandbox.used_bytes)} / ${formatBytes(sandbox.quota_bytes)} · 预占 ${formatBytes(sandbox.reserved_bytes)} · 出网 ${blocked ? "⛔ 已禁止" : "🌐 公网"} · ${sandbox.runner_available ? "Runner 就绪" : "Runner 不可用"}</div>
            </div>
            <div class="sandbox-admin-actions">
              <button type="button" class="btn-secondary" data-admin-sandbox-egress="${escapeHtml(sandbox.group_id)}" data-admin-sandbox-policy="${blocked ? "public" : "blocked"}" ${busy ? "disabled" : ""}>${blocked ? "恢复公网出网" : "⛔ 一键禁止出网"}</button>
              <button type="button" class="btn-danger" data-admin-sandbox-force-stop="${escapeHtml(sandbox.group_id)}" ${busy || sandbox.status === "suspended" ? "disabled" : ""}>${busy ? "处理中…" : "强制停止并暂停"}</button>
            </div>
          </div>
        `;
      })
      .join("");
    return `
      <section class="main-pane" aria-label="超级管理员控制台">
        ${header}
        <div class="page-scroll">
          <div class="panel-section">
            <h2 style="font-size:0.96rem;">100 GB 私有对象存储水位与服务健康</h2>
            <div class="meter-track"><div class="meter-fill" style="inline-size:${ratioPercent.toFixed(1)}%;"></div></div>
            <div class="panel-grid">
              <div class="stat-tile"><span class="stat-label">数据库 / 存储</span><span class="stat-value">${health.database_ready ? "就绪" : "异常"} / ${health.storage_ready ? "就绪" : "异常"}</span></div>
              <div class="stat-tile"><span class="stat-label">对象存储后端 / 模式</span><span class="stat-value">${escapeHtml(health.storage_backend)} · ${escapeHtml(health.storage_access_mode)}</span></div>
              <div class="stat-tile"><span class="stat-label">总桶水位（${escapeHtml(health.storage_watermark_level)}）</span><span class="stat-value">${formatBytes(health.storage_bucket_used_bytes)} / ${formatBytes(health.storage_bucket_capacity_bytes)} · ${ratioPercent.toFixed(1)}%</span></div>
              <div class="stat-tile"><span class="stat-label">APScheduler 清理引擎</span><span class="stat-value">${health.scheduler_running ? "运行中" : "已停止"}</span></div>
              <div class="stat-tile"><span class="stat-label">用户（活跃 / 超管）</span><span class="stat-value">${health.total_users} / ${health.active_users} / ${health.active_super_admins}</span></div>
              <div class="stat-tile"><span class="stat-label">活跃设备 / 审计日志</span><span class="stat-value">${health.active_devices} / ${health.audit_log_count}</span></div>
              <div class="stat-tile"><span class="stat-label">AI 网关</span><span class="stat-value">${health.ai_enabled ? "已启用" : "未启用"} · ${escapeHtml(health.ai_default_model)}</span></div>
              <div class="stat-tile"><span class="stat-label">宿主机磁盘</span><span class="stat-value">${typeof health.host_disk_free_gb === "number" ? `剩余 ${health.host_disk_free_gb.toFixed(1)} GiB` : "—"}</span></div>
            </div>
          </div>
          <div class="panel-section">
            <h2 style="font-size:0.96rem;">唯一云端 OpenAI 兼容提供商配置（只读 · 脱敏）</h2>
            <div class="panel-grid">
              <div class="stat-tile"><span class="stat-label">启用状态</span><span class="stat-value">${config.enabled ? "已启用" : "未启用"}</span></div>
              <div class="stat-tile"><span class="stat-label">供应商预设</span><span class="stat-value">${escapeHtml(config.provider_preset)}</span></div>
              <div class="stat-tile"><span class="stat-label">默认模型</span><span class="stat-value">${escapeHtml(config.default_model)}</span></div>
              <div class="stat-tile"><span class="stat-label">API Key</span><span class="stat-value">${config.has_api_key ? escapeHtml(config.api_key_masked ?? "已配置（脱敏）") : "未配置"}</span></div>
              <div class="stat-tile"><span class="stat-label">Base URL</span><span class="stat-value stat-value-wrap">${escapeHtml(config.base_url)}</span></div>
              <div class="stat-tile"><span class="stat-label">每日用户限额</span><span class="stat-value">${config.daily_user_request_limit ?? "—"} 次 / ${config.daily_user_token_limit ?? "—"} tokens</span></div>
            </div>
            <p class="settings-hint">热更新配置、立即清理与用户管理写入均需设备 Ed25519 + ML-DSA-65 混合二次签名；客户端签名能力将在 Stage 9 接入，当前控制台为云端实时只读视图。</p>
          </div>
          <div class="panel-section">
            <h2 class="panel-heading">全站用户（${this.adminUsers.length}）</h2>
            <div class="manage-conv-list">${userRows || `<p class="settings-empty">暂无用户</p>`}</div>
          </div>
          <div class="panel-section">
            <h2 class="panel-heading">群组沙箱治理（${this.adminSandboxes.length}）</h2>
            <p class="settings-hint">超管可逐群止损：一键切换出网策略立即生效；强制停止会终止容器并进入 suspended，阻止普通成员再次唤醒。</p>
            <div class="manage-conv-list">${sandboxRows || `<p class="settings-empty">暂无已开启的群组沙箱</p>`}</div>
          </div>
          <div class="panel-section">
            <h2 class="panel-heading">安全审计日志（最近 ${this.adminAudit.length} 条）</h2>
            <div class="manage-conv-list">${auditRows || `<p class="settings-empty">暂无审计日志</p>`}</div>
          </div>
        </div>
      </section>
    `;
  }

  private renderMeView(): string {
    const st = this.status;
    const theme = readStoredTheme();
    const themeLabel = theme === "light" ? "浅色模式" : theme === "dark" ? "深色模式" : "跟随系统";
    const roleLabel =
      st?.current_role === "super_admin"
        ? "超级管理员"
        : st?.current_role === "admin"
          ? "管理员"
          : st?.current_role === "user"
            ? "普通用户"
            : "本地体验";
    const usernameLabel = st?.current_username ? `@${st.current_username}` : "本地账号";
    const unreadConversations = this.conversations.filter((conv) => this.hasUnread(conv)).length;
    const signature = this.profile.signature || "尚未填写个性签名";
    const region = this.profile.region || "未设置地区";

    return `
      <section class="main-pane" aria-label="个人中心">
        <header class="pane-header">
          <div>
            <h1 class="pane-title">我</h1>
            <div class="pane-subtitle">个人资料、消息与客户端偏好</div>
          </div>
          <div style="display:flex;gap:0.5rem;flex-wrap:wrap;">
            <button type="button" class="btn-secondary" data-open-settings="general">打开设置</button>
            ${
              st?.logged_in
                ? `<button type="button" class="btn-secondary" data-logout-account>退出登录</button>`
                : `<button type="button" class="btn-primary" data-goto-login>去登录</button>`
            }
          </div>
        </header>
        <div class="me-layout">
          <div class="me-content">
            <section class="me-profile-card" aria-label="个人资料">
              ${this.renderAvatar("avatar-xl")}
              <div class="me-profile-info">
                <div class="me-profile-name-row">
                  <h2 class="me-profile-name">${escapeHtml(this.profile.display_name)}</h2>
                  <span class="role-chip">${escapeHtml(roleLabel)}</span>
                </div>
                <p class="me-profile-id">语梭号：${escapeHtml(usernameLabel)}</p>
                <p class="me-profile-signature">${escapeHtml(signature)}</p>
                <p class="me-profile-region">${escapeHtml(region)} · ${escapeHtml(st?.logged_in ? "云端会话在线" : "本地离线模式")}</p>
              </div>
              <button type="button" class="btn-primary" data-edit-profile>编辑资料</button>
            </section>

            <div class="me-section-label">个人与消息</div>
            <section class="me-menu" aria-label="个人与消息管理">
              <button type="button" class="me-menu-item" data-edit-profile>
                <span class="me-menu-icon" aria-hidden="true">👤</span>
                <span class="me-menu-main"><span class="me-menu-title">个人资料</span><span class="me-menu-desc">头像、昵称、个性签名与所在地区</span></span>
                <span class="me-menu-arrow" aria-hidden="true">›</span>
              </button>
              <button type="button" class="me-menu-item" data-open-settings="messages">
                <span class="me-menu-icon" aria-hidden="true">💬</span>
                <span class="me-menu-main"><span class="me-menu-title">消息管理</span><span class="me-menu-desc">置顶、免打扰、清空聊天记录与删除会话</span></span>
                <span class="me-menu-meta">${unreadConversations > 0 ? `${unreadConversations} 个未读会话` : "暂无未读"}</span>
              </button>
              <button type="button" class="me-menu-item" data-open-favorites>
                <span class="me-menu-icon" aria-hidden="true">⭐</span>
                <span class="me-menu-main"><span class="me-menu-title">我的收藏</span><span class="me-menu-desc">跨会话保存的消息与合并聊天记录快照</span></span>
                <span class="me-menu-meta">${this.favorites.length} 条</span>
              </button>
              <button type="button" class="me-menu-item" data-open-settings="notifications">
                <span class="me-menu-icon" aria-hidden="true">🔔</span>
                <span class="me-menu-main"><span class="me-menu-title">消息通知</span><span class="me-menu-desc">未读角标与消息内容预览</span></span>
                <span class="me-menu-meta">${this.preferences.show_message_preview ? "显示预览" : "仅提示有新消息"}</span>
              </button>
              <button type="button" class="me-menu-item" data-open-settings="storage">
                <span class="me-menu-icon" aria-hidden="true">🧹</span>
                <span class="me-menu-main"><span class="me-menu-title">存储空间</span><span class="me-menu-desc">本地媒体缓存与聊天记录占用</span></span>
                <span class="me-menu-meta">${formatBytes(st?.media_cache.used_bytes ?? 0)}</span>
              </button>
            </section>

            <div class="me-section-label">客户端</div>
            <section class="me-menu" aria-label="客户端设置">
              <button type="button" class="me-menu-item" data-open-settings="general">
                <span class="me-menu-icon" aria-hidden="true">⚙️</span>
                <span class="me-menu-main"><span class="me-menu-title">通用设置</span><span class="me-menu-desc">外观主题、回车发送与自动已读</span></span>
                <span class="me-menu-meta">${themeLabel} · ${this.preferences.enter_to_send ? "回车发送" : "Ctrl+Enter 发送"}</span>
              </button>
              <button type="button" class="me-menu-item" data-open-settings="account">
                <span class="me-menu-icon" aria-hidden="true">🔐</span>
                <span class="me-menu-main"><span class="me-menu-title">账号与安全</span><span class="me-menu-desc">账号信息与抗量子 TLS 传输栈</span></span>
                <span class="me-menu-arrow" aria-hidden="true">›</span>
              </button>
              <button type="button" class="me-menu-item" data-open-settings="about">
                <span class="me-menu-icon" aria-hidden="true">ℹ️</span>
                <span class="me-menu-main"><span class="me-menu-title">关于语梭</span><span class="me-menu-desc">版本、本地 API 与运行状态</span></span>
                <span class="me-menu-meta">v${escapeHtml(st?.version ?? "1.1.7")}</span>
              </button>
            </section>
            <p class="me-footnote">个人资料与偏好仅保存在本机 Yusuo 本地核心中；聊天记录的清理与删除只影响此设备。</p>
          </div>
        </div>
      </section>
    `;
  }

  private renderFavoriteBody(favorite: LocalFavorite): string {
    if (favorite.msg_type === "forward_bundle") {
      const bundle = parseForwardBundle(favorite.content_snapshot);
      if (bundle) {
        return `
          <button type="button" class="forward-card" data-open-favorite-bundle="${escapeHtml(favorite.id)}" aria-label="查看收藏的${escapeHtml(bundle.title)}">
            <span class="forward-card-title">💬 ${escapeHtml(bundle.title)}</span>
            <span class="forward-card-foot">共 ${bundle.records.length} 条 · 点击查看聊天记录</span>
          </button>
        `;
      }
    }
    return `<div class="favorite-body">${renderSafeMarkdown(favorite.content_snapshot ?? "[消息]", [])}</div>`;
  }

  private renderFavoritesView(): string {
    const cards = this.favorites
      .map((favorite) => {
        const sourceConversation = this.conversations.find(
          (conv) => conv.id === favorite.source_conversation_id,
        );
        return `
          <article class="favorite-card" data-favorite-id="${escapeHtml(favorite.id)}">
            <header class="favorite-card-head">
              <div class="favorite-card-meta">
                <strong>${escapeHtml(favorite.source_sender_name || "成员")}</strong>
                <span>来自「${escapeHtml(sourceConversation?.title ?? "已删除的会话")}」</span>
              </div>
              <time class="favorite-card-time">${formatDateTime(favorite.source_created_at_ms)}</time>
            </header>
            ${this.renderFavoriteBody(favorite)}
            <footer class="favorite-card-foot">
              <span class="settings-hint">收藏于 ${formatDateTime(favorite.created_at_ms)} · 本机快照</span>
              <span class="favorite-card-actions">
                <button type="button" class="link-btn" data-jump-favorite="${escapeHtml(favorite.id)}">查看原消息</button>
                <button type="button" class="link-btn favorite-remove-btn" data-remove-favorite="${escapeHtml(favorite.id)}">取消收藏</button>
              </span>
            </footer>
          </article>
        `;
      })
      .join("");
    return `
      <section class="main-pane" aria-label="我的收藏">
        <header class="pane-header">
          <div class="pane-header-left">
            <button type="button" class="btn-secondary" id="btn-favorites-back">← 我</button>
            <div>
              <h1 class="pane-title">我的收藏</h1>
              <div class="pane-subtitle">跨会话保存的消息快照 · 共 ${this.favorites.length} 条 · 仅存储在本机</div>
            </div>
          </div>
        </header>
        <div class="page-scroll favorites-scroll">
          ${
            this.favorites.length > 0
              ? `<div class="favorites-grid">${cards}</div>`
              : `<div class="favorites-empty">
                   <span class="favorites-empty-icon" aria-hidden="true">⭐</span>
                   <strong>还没有收藏的消息</strong>
                   <p>在聊天中右键任意消息选择「收藏」，或点击输入栏的「☑ 多选」批量收藏与合并转发。</p>
                   <button type="button" class="btn-primary" id="btn-favorites-go-chat">回到消息</button>
                 </div>`
          }
        </div>
      </section>
    `;
  }

  private renderSettingToggle(
    title: string,
    description: string,
    key: keyof ClientPreferences,
  ): string {
    return `
      <label class="setting-row">
        <span class="setting-row-info">
          <span class="setting-row-title">${escapeHtml(title)}</span>
          <span class="setting-row-desc">${escapeHtml(description)}</span>
        </span>
        <input
          class="switch"
          type="checkbox"
          role="switch"
          data-pref-toggle="${key}"
          ${this.preferences[key] ? "checked" : ""}
        />
      </label>
    `;
  }

  private renderMessageManagement(): string {
    const total = this.conversations.length;
    const unread = this.conversations.filter((conv) => this.hasUnread(conv)).length;
    const muted = this.conversations.filter((conv) => conv.muted_until_ms).length;
    const rows =
      total === 0
        ? `<p class="settings-empty">暂无会话。删除后可在消息页恢复新的会话。</p>`
        : this.conversations
            .map((conv) => {
              const draft = this.drafts.get(conv.id);
              const status = this.hasUnread(conv)
                ? `${conv.unread_count > 0 ? `${conv.unread_count} 条未读` : "标为未读"}${conv.has_mention ? " · @我" : ""}`
                : "已读";
              return `
                <div class="manage-conv-row">
                  <div class="manage-conv-info">
                    <div class="manage-conv-title">${conv.is_pinned ? "📌 " : ""}${escapeHtml(conv.title)}</div>
                    <div class="manage-conv-sub">${escapeHtml(conversationTypeLabel(conv.type))} · ${escapeHtml(status)}${conv.muted_until_ms ? " · 🔕 免打扰" : ""}${draft ? " · 有草稿" : ""}</div>
                  </div>
                  <button type="button" class="btn-secondary" data-conv-menu="${escapeHtml(conv.id)}" aria-haspopup="dialog">管理</button>
                </div>
              `;
            })
            .join("");

    return `
      <div class="settings-heading">
        <h2>消息管理</h2>
        <p>像微信一样集中管理会话：置顶、消息免打扰、标为未读、清空聊天记录或删除聊天。</p>
      </div>
      <div class="panel-grid">
        <div class="stat-tile"><span class="stat-label">会话总数</span><span class="stat-value">${total}</span></div>
        <div class="stat-tile"><span class="stat-label">未读会话</span><span class="stat-value">${unread}</span></div>
        <div class="stat-tile"><span class="stat-label">免打扰</span><span class="stat-value">${muted}</span></div>
        <div class="stat-tile"><span class="stat-label">草稿</span><span class="stat-value">${this.drafts.size}</span></div>
      </div>
      <div class="settings-action-row">
        <button type="button" class="btn-primary" id="btn-settings-mark-all-read" ${unread === 0 ? "disabled" : ""}>全部标为已读</button>
        <span class="settings-hint">在消息页右键会话，或点击会话右上角「⋯」也可以打开同一套管理操作。</span>
      </div>
      <section class="panel-section">
        <h2 class="panel-heading">会话清单</h2>
        <div class="manage-conv-list">${rows}</div>
      </section>
    `;
  }

  private renderSettingsDetail(): string {
    const st = this.status;
    const theme = readStoredTheme();
    const isDesktop = st?.platform !== "mobile";
    const cacheUsed = st?.media_cache.used_bytes ?? 0;
    const cacheCap = st?.media_cache.cap_bytes ?? 0;
    const cachePercent = cacheCap > 0 ? Math.min(100, (cacheUsed / cacheCap) * 100) : 0;
    const roleLabel =
      st?.current_role === "super_admin"
        ? "超级管理员"
        : st?.current_role === "admin"
          ? "管理员"
          : st?.current_role === "user"
            ? "普通用户"
            : "本地体验";
    const usernameLabel = st?.current_username ? `@${st.current_username}` : "本地账号";

    switch (this.settingsSection) {
      case "account":
        return `
          <div class="settings-heading">
            <h2>账号与安全</h2>
            <p>管理个人资料、当前账号信息与抗量子传输栈。</p>
          </div>
          <section class="panel-section">
            <h2 class="panel-heading">个人资料</h2>
            <div class="settings-profile-line">
              ${this.renderAvatar("avatar-lg")}
              <div class="settings-profile-text">
                <strong>${escapeHtml(this.profile.display_name)}</strong>
                <span>${escapeHtml(usernameLabel)} · ${escapeHtml(roleLabel)}</span>
                <span>${escapeHtml(this.profile.signature || "尚未填写个性签名")}</span>
              </div>
              <button type="button" class="btn-secondary" data-edit-profile>编辑资料</button>
            </div>
            <p class="settings-hint">账号：${escapeHtml(st?.current_username ?? "未登录云端（本地离线模式）")} · 登录状态：${st?.logged_in ? "在线" : "离线"}。资料仅保存在此设备的本地核心。</p>
          </section>
          <section class="panel-section">
            <h2 class="panel-heading">抗量子 TLS 1.3 传输栈</h2>
            <p class="settings-hint">当前激活：<code class="md-inline-code">${escapeHtml(st?.tls_profile ?? "x25519mlkem768")}</code>。切换算法会断开当前会话并退回登录页；本地聊天记录与草稿完整保留。</p>
            <div class="segmented-row">
              <button type="button" class="seg-btn" data-request-tls="x25519mlkem768" aria-pressed="${st?.tls_profile === "x25519mlkem768"}">X25519MLKEM768 (:443)</button>
              <button type="button" class="seg-btn" data-request-tls="x25519-polarlac" aria-pressed="${st?.tls_profile === "x25519-polarlac"}">X25519 + Polar-LAC (:8443)</button>
            </div>
          </section>
          ${this.renderSecurityPanelSection()}
        `;
      case "messages":
        return this.renderMessageManagement();
      case "notifications":
        return `
          <div class="settings-heading">
            <h2>消息通知</h2>
            <p>决定消息在会话列表与主导航中如何提醒；所有开关即时生效并持久化到本机。</p>
          </div>
          <section class="settings-group">
            ${this.renderSettingToggle("显示消息内容预览", "关闭后，有未读消息的会话只显示「有新消息」，不在列表中露出聊天内容。", "show_message_preview")}
            ${this.renderSettingToggle("主导航显示未读数字", "在左侧「消息」入口上汇总显示未读会话数量，关闭后仍保留会话内未读标识。", "show_unread_badge")}
          </section>
          <p class="settings-hint">消息免打扰只针对单个会话：可在消息页右键会话，或在「消息管理」里开启。</p>
        `;
      case "general":
        return `
          <div class="settings-heading">
            <h2>通用设置</h2>
            <p>外观和输入习惯会实时保存到本机，下次打开客户端继续生效。</p>
          </div>
          <section class="panel-section">
            <h2 class="panel-heading">界面外观</h2>
            <div class="segmented-row" role="group" aria-label="界面主题选择">
              <button type="button" class="seg-btn" data-theme="system" aria-pressed="${theme === "system"}">跟随系统</button>
              <button type="button" class="seg-btn" data-theme="light" aria-pressed="${theme === "light"}">浅色模式</button>
              <button type="button" class="seg-btn" data-theme="dark" aria-pressed="${theme === "dark"}">深色模式</button>
            </div>
          </section>
          <section class="settings-group">
            ${this.renderSettingToggle("回车发送消息", "开启后按 Enter 发送、Shift+Enter 换行；关闭后使用 Ctrl/Cmd+Enter 发送，Enter 用于换行。", "enter_to_send")}
            ${this.renderSettingToggle("打开会话时自动标为已读", "关闭后，打开会话不会清除未读气泡；可在「消息管理」中手动标为已读。", "auto_mark_read_on_open")}
          </section>
        `;
      case "storage":
        return `
          <div class="settings-heading">
            <h2>存储空间</h2>
            <p>查看本地媒体缓存占用，并快速清理不再需要的本地缓存。</p>
          </div>
          <section class="panel-section">
            <h2 class="panel-heading">本地媒体 LRU 缓存</h2>
            <div class="settings-usage-row"><strong>${formatBytes(cacheUsed)}</strong><span>${formatBytes(cacheUsed)} / ${formatBytes(cacheCap)}</span></div>
            <div class="meter-track"><div class="meter-fill" style="inline-size:${cachePercent.toFixed(1)}%;"></div></div>
            <div class="panel-grid">
              <div class="stat-tile"><span class="stat-label">已用缓存</span><span class="stat-value">${formatBytes(cacheUsed)}</span></div>
              <div class="stat-tile"><span class="stat-label">缓存条目</span><span class="stat-value">${st?.media_cache.item_count ?? 0}</span></div>
              <div class="stat-tile"><span class="stat-label">缓存上限</span><span class="stat-value">${formatBytes(cacheCap)}</span></div>
            </div>
            <div>
              <button type="button" class="btn-danger" id="btn-clear-cache">一键清空本地媒体缓存</button>
            </div>
          </section>
          <section class="panel-section">
            <h2 class="panel-heading">聊天记录管理</h2>
            <p class="settings-hint">清空单个会话的聊天记录，或删除整个会话及本地 FTS5 索引。删除操作不可撤销，媒体缓存可在上方单独清理。</p>
            <div><button type="button" class="btn-secondary" data-settings-section="messages">前往消息管理</button></div>
          </section>
        `;
      case "about":
        return `
          <div class="settings-heading">
            <h2>关于语梭</h2>
            <p>本地优先的跨端沟通工作台 · 当前页面运行在 ${isDesktop ? "桌面端 (Tauri v2 Desktop)" : "移动端 (Tauri v2 Mobile 静态链接)"}。</p>
          </div>
          <section class="panel-section">
            <div class="about-brand-row">
              <span class="brand-mark" aria-hidden="true">语</span>
                <div><strong>语梭 Yusuo</strong><div class="settings-hint">版本 ${escapeHtml(st?.version ?? "1.1.7")} · ${escapeHtml(st?.tls_profile ?? "x25519mlkem768")}</div></div>
            </div>
            <div class="panel-grid">
              <div class="stat-tile"><span class="stat-label">云端入口</span><span class="stat-value stat-value-wrap">${escapeHtml(st?.server_url ?? "https://yusuo.online")}</span></div>
              <div class="stat-tile"><span class="stat-label">本地同步游标</span><span class="stat-value">#${st?.local_sync_cursor ?? 0}</span></div>
            </div>
          </section>
          <section class="panel-section">
            <h2 class="panel-heading">${isDesktop ? "桌面本地 API 与内置 MCP" : "移动端静态链接与隐私护栏"}</h2>
            <div class="panel-grid">
              <div class="stat-tile"><span class="stat-label">${isDesktop ? "本地监听地址（仅 127.0.0.1）" : "本地监听端口"}</span><span class="stat-value stat-value-wrap">${escapeHtml(st?.local_api_address ?? "已禁用（零端口合规）")}</span></div>
              <div class="stat-tile"><span class="stat-label">当前主密钥身份</span><span class="stat-value">${escapeHtml(st?.negotiated_tls_group ?? "unknown")}</span></div>
            </div>
            <p class="settings-hint">头像、昵称与偏好保存在本地 SQLite；聊天记录经由本地核心读写，本页面不会上传个人资料。</p>
          </section>
        `;
    }
  }

  private renderSettingsView(): string {
    const active =
      SETTINGS_MENU.find((item) => item.id === this.settingsSection) ?? SETTINGS_MENU[0];
    return `
      <section class="main-pane" aria-label="设置中心">
        <header class="pane-header">
          <div class="pane-header-left">
            <button type="button" class="btn-secondary" id="btn-settings-back">← 我</button>
            <div>
              <h1 class="pane-title">设置</h1>
              <div class="pane-subtitle">${escapeHtml(active.label)} · 更改会自动保存在本机</div>
            </div>
          </div>
        </header>
        <div class="settings-layout">
          <nav class="settings-menu" aria-label="设置分类">
            <div class="settings-menu-title">设置</div>
            ${SETTINGS_MENU.map(
              (item) => `
                <button type="button" class="settings-menu-item" data-settings-section="${item.id}" aria-current="${item.id === this.settingsSection ? "page" : "false"}">
                  <span aria-hidden="true">${item.icon}</span><span>${item.label}</span>
                </button>
              `,
            ).join("")}
          </nav>
          <div class="page-scroll settings-content">${this.renderSettingsDetail()}</div>
        </div>
      </section>
    `;
  }

  private renderConversationManagerDialog(): string {
    const conv = this.conversations.find((item) => item.id === this.managedConvId);
    if (!conv) return "";
    const unread = this.hasUnread(conv);
    return `
      <dialog id="conv-manage-dialog" closedby="any" aria-labelledby="conv-manage-title">
        <div class="manage-dialog-head">
          <span class="avatar avatar-sm" aria-hidden="true">${escapeHtml(conv.title.slice(0, 1))}</span>
          <div>
            <h1 id="conv-manage-title" class="manage-dialog-title">${escapeHtml(conv.title)}</h1>
            <p class="settings-hint">${escapeHtml(conversationTypeLabel(conv.type))} · 本地会话管理</p>
          </div>
        </div>
        <div class="manage-dialog-options">
          <button type="button" class="manage-option" data-manage-action="pin" data-manage-conv="${escapeHtml(conv.id)}">${conv.is_pinned ? "取消置顶" : "置顶会话"}</button>
          <button type="button" class="manage-option" data-manage-action="mute" data-manage-conv="${escapeHtml(conv.id)}">${conv.muted_until_ms ? "恢复消息提醒" : "消息免打扰（24 小时）"}</button>
          <button type="button" class="manage-option" data-manage-action="unread" data-manage-conv="${escapeHtml(conv.id)}">${unread ? "标为已读" : "标为未读"}</button>
          <button type="button" class="manage-option manage-option-danger" data-manage-action="clear" data-manage-conv="${escapeHtml(conv.id)}">清空聊天记录</button>
          <button type="button" class="manage-option manage-option-danger" data-manage-action="delete" data-manage-conv="${escapeHtml(conv.id)}">删除聊天</button>
        </div>
        <div class="dialog-actions">
          <button type="button" class="btn-secondary" data-close-conv-manage>完成</button>
        </div>
      </dialog>
    `;
  }

  private renderConversationConfirmDialog(): string {
    const pending = this.pendingConversationAction;
    if (!pending) return "";
    const conv = this.conversations.find((item) => item.id === pending.conversationId);
    const title = pending.action === "clear" ? "清空聊天记录" : "删除聊天";
    const description =
      pending.action === "clear"
        ? `将清空与「${conv?.title ?? "该会话"}」的全部本地聊天记录和草稿，保留会话入口。此操作不可撤销，本地 FTS5 索引同步清除。`
        : `将删除与「${conv?.title ?? "该会话"}」的会话、全部本地消息与草稿。此操作不可撤销，本地 FTS5 索引同步清除。`;
    return `
      <dialog id="conv-confirm-dialog" aria-labelledby="conv-confirm-title">
        <h1 id="conv-confirm-title" class="manage-dialog-title">${title}</h1>
        <p class="settings-hint">${escapeHtml(description)}</p>
        <div class="dialog-actions">
          <button type="button" class="btn-secondary" id="btn-conv-confirm-cancel">取消</button>
          <button type="button" class="btn-danger" id="btn-conv-confirm-ok">确认${title}</button>
        </div>
      </dialog>
    `;
  }

  private renderForwardDialog(): string {
    const ids = this.forwardSourceIds;
    if (!ids || !this.activeConvId) return "";
    const source = this.conversations.find((conv) => conv.id === this.activeConvId);
    const targets = this.conversations.filter((conv) => conv.id !== this.activeConvId);
    const targetRows = targets
      .map((conv) => {
        const checked = this.forwardTargetIds.has(conv.id);
        return `
          <label class="forward-target-row ${checked ? "is-checked" : ""}">
            <input type="checkbox" class="forward-target-check" data-forward-target="${escapeHtml(conv.id)}" ${checked ? "checked" : ""} />
            <span class="avatar avatar-sm" aria-hidden="true">${escapeHtml(Array.from(conv.title)[0] ?? "语")}</span>
            <span class="forward-target-main">
              <strong class="forward-target-title">${escapeHtml(conv.title)}</strong>
              <span class="forward-target-sub">${escapeHtml(conversationTypeLabel(conv.type))} · seq ${conv.last_seq}</span>
            </span>
          </label>
        `;
      })
      .join("");
    return `
      <dialog id="forward-dialog" aria-labelledby="forward-dialog-title">
        <h1 id="forward-dialog-title" class="manage-dialog-title">合并转发</h1>
        <p class="settings-hint">将「${escapeHtml(source?.title ?? "当前会话")}」中选中的 ${ids.length} 条消息打包为一张「聊天记录」卡片，发送到以下会话（可多选）：</p>
        ${
          targets.length > 0
            ? `<div class="forward-target-list" role="group" aria-label="选择转发目标会话">${targetRows}</div>`
            : `<p class="settings-empty">没有其他会话可作为转发目标。</p>`
        }
        <div class="dialog-actions">
          <button type="button" class="btn-secondary" id="btn-forward-cancel">取消</button>
          <button type="button" class="btn-primary" id="btn-forward-confirm" ${this.forwardTargetIds.size === 0 ? "disabled" : ""}>确认转发${this.forwardTargetIds.size > 0 ? `（${this.forwardTargetIds.size}）` : ""}</button>
        </div>
      </dialog>
    `;
  }

  private renderDeleteMessagesDialog(): string {
    const ids = this.pendingDeleteIds;
    if (!ids) return "";
    return `
      <dialog id="delete-messages-dialog" aria-labelledby="delete-messages-title">
        <h1 id="delete-messages-title" class="manage-dialog-title">删除 ${ids.length} 条消息？</h1>
        <p class="settings-hint">删除仅影响此设备上的聊天记录，其他成员不受影响；本地 FTS5 索引与会话预览同步更新。已保存的收藏快照会保留。</p>
        <div class="dialog-actions">
          <button type="button" class="btn-secondary" id="btn-delete-messages-cancel">取消</button>
          <button type="button" class="btn-danger" id="btn-delete-messages-confirm">确认删除（仅本机）</button>
        </div>
      </dialog>
    `;
  }

  private renderForwardBundleDialog(): string {
    const bundle = this.openBundle;
    if (!bundle) return "";
    const records = bundle.records
      .map(
        (record) => `
          <article class="bundle-record">
            <header class="bundle-record-head">
              <strong>${escapeHtml(record.sender_name)}</strong>
              <time>${formatDateTime(record.created_at_ms)}</time>
            </header>
            <div class="bundle-record-body">${renderSafeMarkdown(record.content)}</div>
          </article>
        `,
      )
      .join("");
    return `
      <dialog id="forward-bundle-dialog" class="bundle-dialog" closedby="any" aria-labelledby="bundle-dialog-title">
        <div class="bundle-dialog-head">
          <h1 id="bundle-dialog-title">${escapeHtml(bundle.title)}</h1>
          <span class="settings-hint">共 ${bundle.records.length} 条 · 合并转发快照</span>
        </div>
        <div class="bundle-record-list">${records}</div>
        <form method="dialog" class="dialog-actions">
          <button value="close" class="btn-secondary" autofocus>关闭</button>
        </form>
      </dialog>
    `;
  }

  private renderMessageActionDialog(): string {
    const message = this.messageActionId
      ? this.messages.find((item) => item.id === this.messageActionId)
      : undefined;
    if (!message || message.recalled_at_ms !== null) return "";
    const mine = new Set(
      parseReactionList(message.reactions_json)
        .filter((reaction) => reaction.reacted_by_me === true)
        .map((reaction) => reaction.emoji),
    );
    const sender = isSelfMessage(message) ? "我" : message.sender_name || "成员";
    const attachment = parseAttachmentMeta(message.attachment_json);
    const canAddSticker = attachment?.kind === "image";
    const quickEmojis = quickReactionEmojis(this.recentReactionEmojis);
    const renderEmojiButton = (emoji: string): string => `
      <button
        type="button"
        class="msg-action-emoji ${mine.has(emoji) ? "is-mine" : ""}"
        data-react-emoji="${escapeHtml(emoji)}"
        aria-label="${mine.has(emoji) ? "取消" : "添加"} ${escapeHtml(emoji)} 表情评价"
        aria-pressed="${mine.has(emoji)}"
      >${escapeHtml(emoji)}</button>
    `;
    const recentSection =
      this.recentReactionEmojis.length > 0
        ? `
          <div class="emoji-picker-section">
            <div class="emoji-picker-label">最近使用</div>
            <div class="emoji-picker-grid">${this.recentReactionEmojis.map(renderEmojiButton).join("")}</div>
          </div>
        `
        : "";
    const fullEmojiPicker = this.emojiPickerExpanded
      ? `
        <div class="emoji-picker-full" aria-label="完整表情列表">
          ${recentSection}
          ${EMOJI_CATEGORIES.map(
            (category) => `
              <div class="emoji-picker-section">
                <div class="emoji-picker-label">${escapeHtml(category.label)}</div>
                <div class="emoji-picker-grid">${category.emojis.map(renderEmojiButton).join("")}</div>
              </div>
            `,
          ).join("")}
        </div>
      `
      : "";
    const recallInMenu = isSelfMessage(message)
      ? `<button type="button" class="manage-option manage-option-danger" data-menu-recall="${escapeHtml(message.id)}">↩ 撤回这条消息</button>`
      : "";
    const isFavorited = this.favorites.some((fav) => fav.source_message_id === message.id);
    const body = `
      <div class="msg-action-head">
        <h1 id="message-action-title" class="manage-dialog-title">消息操作</h1>
        <span class="settings-hint">${escapeHtml(sender)} · ${formatClock(message.created_at_ms)}</span>
      </div>
      <div class="msg-action-preview">${escapeHtml(summarizeMessageForQuote(message))}</div>
      <div class="msg-action-subtitle">添加表情评价${this.recentReactionEmojis.length > 0 ? " · 最近使用优先" : ""}</div>
      <div class="msg-action-emoji-row" role="group" aria-label="表情评价">
        ${quickEmojis.map(renderEmojiButton).join("")}
      </div>
      <button type="button" class="emoji-picker-toggle" data-toggle-emoji-picker aria-expanded="${this.emojiPickerExpanded}">
        ${this.emojiPickerExpanded ? "收起完整表情列表 ▴" : "展开全部表情 ▾"}
      </button>
      ${fullEmojiPicker}
      <div class="msg-action-buttons">
        <button type="button" class="manage-option" data-quote-message="${escapeHtml(message.id)}">↩ 引用这条消息</button>
        ${canAddSticker ? `<button type="button" class="manage-option" data-add-sticker="${escapeHtml(message.id)}">😀 添加为表情包</button>` : ""}
        <button type="button" class="manage-option" data-copy-message="${escapeHtml(message.id)}">⧉ 复制消息文字</button>
        <button type="button" class="manage-option" data-favorite-message="${escapeHtml(message.id)}">${isFavorited ? "⭐ 已收藏（点击取消）" : "⭐ 收藏这条消息"}</button>
        <button type="button" class="manage-option" data-multi-select-message="${escapeHtml(message.id)}">☑ 多选消息</button>
        ${recallInMenu}
        <button type="button" class="manage-option manage-option-danger" data-delete-message="${escapeHtml(message.id)}">🗑 删除这条消息（仅本机）</button>
      </div>
      <div class="dialog-actions">
        <button type="button" class="btn-secondary" data-close-msg-action>取消</button>
      </div>
    `;
    if (this.messageActionPresentation === "sheet") {
      return `
        <dialog id="message-action-dialog" class="message-action-dialog" closedby="any" aria-labelledby="message-action-title">
          ${body}
        </dialog>
      `;
    }
    return `
      <div id="message-action-dialog" class="message-action-dialog message-action-popover" role="dialog" aria-labelledby="message-action-title" style="left:${Math.round(this.messageActionAnchor.x)}px; top:${Math.round(this.messageActionAnchor.y)}px;">
        ${body}
      </div>
    `;
  }

  private renderProfileEditDialog(): string {
    return `
      <dialog id="profile-edit-dialog" aria-labelledby="profile-edit-title">
        <h1 id="profile-edit-title" class="manage-dialog-title">编辑个人资料</h1>
        <form id="profile-form" novalidate>
          <div class="profile-edit-avatar-row">
            ${this.renderAvatar("avatar-xl avatar-xl-edit", "profile-avatar-preview")}
            <div>
              <label class="btn-secondary profile-avatar-picker" for="profile-avatar-input">选择图片</label>
              <input id="profile-avatar-input" type="file" accept="image/png,image/jpeg,image/webp,image/gif" hidden />
              <button type="button" class="link-btn" id="btn-profile-avatar-reset">恢复默认头像</button>
              <p class="settings-hint">支持 PNG / JPG / WebP / GIF，建议 512 KiB 以内。</p>
            </div>
          </div>
          <div class="field-row">
            <label class="field-label" for="profile-name-input">昵称</label>
            <input id="profile-name-input" class="field-control" type="text" maxlength="32" placeholder="请输入昵称" required />
          </div>
          <div class="field-row">
            <label class="field-label" for="profile-region-input">地区</label>
            <input id="profile-region-input" class="field-control" type="text" maxlength="32" placeholder="例如：广东 深圳" />
          </div>
          <div class="field-row">
            <label class="field-label" for="profile-signature-input">个性签名</label>
            <input id="profile-signature-input" class="field-control" type="text" maxlength="80" placeholder="写一句想说的话" />
          </div>
          <p id="profile-form-error" class="form-error" role="alert"></p>
          <div class="dialog-actions">
            <button type="button" class="btn-secondary" id="btn-profile-cancel">取消</button>
            <button type="submit" class="btn-primary">保存资料</button>
          </div>
        </form>
      </dialog>
    `;
  }

  private renderMainContent(): string {
    switch (this.activeTab) {
      case "chat":
        return this.renderChatMain();
      case "contacts":
        return this.renderContactsView();
      case "drive":
        return this.renderDriveView();
      case "ai":
        return this.renderAiView();
      case "admin":
        return this.isSuperAdmin() ? this.renderAdminView() : this.renderChatMain();
      case "me":
        return this.renderMeView();
      case "settings":
        return this.renderSettingsView();
      case "favorites":
        return this.renderFavoritesView();
    }
  }

  public render(): void {
    if (this.showLoginScreen) {
      this.root.innerHTML = this.renderLoginView();
      this.bindLoginEvents();
      return;
    }

    const tlsShort =
      this.status?.tls_profile === "x25519-polarlac" ? "P-LAC" : "MLKEM";
    const unreadTotal = this.totalUnreadCount();

    this.root.innerHTML = `
      <div class="yusuo-shell" data-view="${this.activeTab}" data-mobile-thread="${this.mobileInThread}">
        <nav class="nav-rail" aria-label="主导航">
          <div class="brand-mark" aria-hidden="true">语</div>
          <div class="nav-group">
            <button type="button" class="nav-btn" data-nav="chat" aria-current="${this.activeTab === "chat" ? "page" : "false"}">
              <span aria-hidden="true">💬</span><span>消息</span>
              ${this.preferences.show_unread_badge && unreadTotal > 0 ? `<span class="nav-badge" aria-label="${unreadTotal} 条未读">${unreadTotal > 99 ? "99+" : unreadTotal}</span>` : ""}
            </button>
            <button type="button" class="nav-btn" data-nav="contacts" aria-current="${this.activeTab === "contacts" ? "page" : "false"}">
              <span aria-hidden="true">👥</span><span>联系人</span>
            </button>
            <button type="button" class="nav-btn" data-nav="drive" aria-current="${this.activeTab === "drive" ? "page" : "false"}">
              <span aria-hidden="true">☁️</span><span>云盘</span>
            </button>
            <button type="button" class="nav-btn" data-nav="ai" aria-current="${this.activeTab === "ai" ? "page" : "false"}">
              <span aria-hidden="true">✨</span><span>AI</span>
            </button>
            ${
              this.isSuperAdmin()
                ? `<button type="button" class="nav-btn" data-nav="admin" aria-current="${this.activeTab === "admin" ? "page" : "false"}">
                     <span aria-hidden="true">🛡️</span><span>超管</span>
                   </button>`
                : ""
            }
            <button type="button" class="nav-btn" data-nav="me" aria-current="${this.activeTab === "me" ? "page" : "false"}">
              <span aria-hidden="true">👤</span><span>我</span>
            </button>
            <button type="button" class="nav-btn" data-nav="settings" aria-current="${this.activeTab === "settings" ? "page" : "false"}">
              <span aria-hidden="true">⚙️</span><span>设置</span>
            </button>
          </div>
          <button type="button" class="tls-rail-pill" id="btn-rail-tls" title="当前抗量子 TLS 传输栈，点击切换">
            ${tlsShort}
          </button>
        </nav>

        ${this.activeTab === "chat" ? this.renderSidebar() : ""}
        ${this.renderMainContent()}
      </div>

      <dialog id="tls-confirm-dialog" closedby="any" aria-labelledby="tls-dialog-title">
        <h1 id="tls-dialog-title" style="font-size:1.05rem;">确认切换抗量子 TLS 传输栈？</h1>
        <p style="font-size:0.86rem;color:var(--text-secondary);line-height:1.55;">
          切换至 <code class="md-inline-code" id="tls-dialog-target"></code> 后，客户端将断开当前会话并自动退回登录界面重连；你的本地 SQLite 消息、草稿与缓存将完整保留。
        </p>
        <form method="dialog" class="dialog-actions">
          <button value="cancel" class="btn-secondary" autofocus>取消</button>
          <button value="confirm" class="btn-primary">确认切换并重登</button>
        </form>
      </dialog>

      <dialog id="media-preview-dialog" closedby="any" aria-labelledby="media-preview-title">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;">
          <h1 id="media-preview-title" style="font-size:0.98rem;overflow-wrap:anywhere;">
            ${escapeHtml(this.previewMedia?.fileName ?? "媒体在线预览")}
          </h1>
          <form method="dialog" style="display:inline-flex;gap:0.45rem;">
            ${
              this.previewMedia
                ? `<a class="btn-secondary" href="${this.previewMedia.url}" download="${escapeHtml(this.previewMedia.fileName)}">下载原件</a>`
                : ""
            }
            <button value="close" class="btn-secondary" autofocus>关闭</button>
          </form>
        </div>
        <div class="media-lightbox-stage">
          ${
            this.previewMedia?.kind === "image"
              ? `<img src="${this.previewMedia.url}" alt="${escapeHtml(this.previewMedia.fileName)}" />`
              : this.previewMedia?.kind === "video"
                ? `<video src="${this.previewMedia.url}" controls autoplay playsinline></video>`
                : ""
          }
        </div>
      </dialog>

      ${this.renderProfileEditDialog()}
      ${this.managedConvId ? this.renderConversationManagerDialog() : ""}
      ${this.pendingConversationAction ? this.renderConversationConfirmDialog() : ""}
      ${this.messageActionId ? this.renderMessageActionDialog() : ""}
      ${this.forwardSourceIds ? this.renderForwardDialog() : ""}
      ${this.pendingDeleteIds ? this.renderDeleteMessagesDialog() : ""}
      ${this.openBundle ? this.renderForwardBundleDialog() : ""}
      ${this.showNewChatDialog ? this.renderNewChatDialog() : ""}

      ${this.toastText ? `<div class="toast-banner" role="status">${escapeHtml(this.toastText)}</div>` : ""}
    `;

    this.bindWorkspaceEvents();
  }

  private bindLoginEvents(): void {
    this.root.querySelectorAll<HTMLButtonElement>("[data-login-tls]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const target = btn.dataset.loginTls as TlsProfile;
        this.tlsProbeResult = null;
        await this.bridge.switchTlsProfile(target);
        this.status = await this.bridge.getSystemStatus();
        this.render();
      });
    });

    this.root.querySelector<HTMLButtonElement>("#btn-login-tls-probe")?.addEventListener("click", async () => {
      if (this.tlsProbeBusy) return;
      this.tlsProbeBusy = true;
      this.render();
      try {
        const editedUrl = this.loginServerUrl.trim().replace(/\/+$/, "");
        if (editedUrl && editedUrl !== (this.status?.server_url ?? "")) {
          this.status = await this.bridge.setServerUrl(editedUrl);
          this.loginServerUrl = this.status.server_url;
        }
        const target = this.status?.tls_profile ?? "x25519mlkem768";
        this.tlsProbeResult = await this.bridge.probeTlsEndpoint(target);
      } catch (err) {
        this.tlsProbeResult = {
          endpoint: this.status?.server_url ?? "https://yusuo.online",
          expected_profile: this.status?.tls_profile ?? "x25519mlkem768",
          ok: false,
          negotiated_tls_group: "unknown",
          latency_ms: 0,
          key_exchange_overhead_bytes: 0,
          error_code: "TLS_PORT_BLOCKED",
          message: err instanceof Error ? err.message : String(err),
        };
      } finally {
        this.tlsProbeBusy = false;
        this.render();
      }
    });

    const applyServerUrl = async (url: string): Promise<void> => {
      try {
        this.status = await this.bridge.setServerUrl(url);
        this.loginServerUrl = this.status.server_url;
        this.authError = "";
        this.tlsProbeResult = null;
        this.render();
        this.showToast(`服务端入口已切换并保存：${this.status.server_url}`);
      } catch (err) {
        this.authError = err instanceof Error ? err.message : String(err);
        this.render();
      }
    };

    this.root.querySelectorAll<HTMLButtonElement>("[data-server-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const preset = btn.dataset.serverPreset;
        if (preset) void applyServerUrl(preset);
      });
    });

    this.root.querySelector<HTMLButtonElement>("#btn-save-server-url")?.addEventListener("click", () => {
      const raw = this.loginServerUrl.trim() || this.status?.server_url || "";
      if (raw) void applyServerUrl(raw);
    });

    this.root.querySelectorAll<HTMLButtonElement>("[data-auth-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const mode = btn.dataset.authMode === "register" ? "register" : "login";
        if (this.authMode === mode) return;
        this.authMode = mode;
        this.authError = "";
        this.render();
      });
    });
    this.root.querySelector<HTMLButtonElement>("#btn-auth-switch")?.addEventListener("click", () => {
      this.authMode = this.authMode === "login" ? "register" : "login";
      this.authError = "";
      this.render();
    });
    this.root.querySelector<HTMLButtonElement>("#btn-enter-offline")?.addEventListener("click", () => {
      this.showLoginScreen = false;
      this.render();
      this.showToast("已进入本地离线体验模式，未登录云端账号");
    });
    const bindValue = (selector: string, apply: (value: string) => void): void => {
      const el = this.root.querySelector<HTMLInputElement>(selector);
      el?.addEventListener("input", () => apply(el.value));
    };
    bindValue("#login-server", (value) => {
      this.loginServerUrl = value;
    });
    bindValue("#login-user", (value) => {
      this.authUsername = value;
    });
    bindValue("#login-pass", (value) => {
      this.authPassword = value;
    });
    bindValue("#login-display-name", (value) => {
      this.authDisplayName = value;
    });
    bindValue("#login-confirm", (value) => {
      this.authConfirm = value;
    });
    this.root.querySelector<HTMLFormElement>("#auth-form")?.addEventListener("submit", (event) => {
      event.preventDefault();
      void this.submitAuthForm();
    });
    this.root.querySelector<HTMLInputElement>("#login-user")?.focus();
  }

  private bindProfileDialogEvents(): void {
    const dialog = this.root.querySelector<HTMLDialogElement>("#profile-edit-dialog");
    if (!dialog) return;
    const form = dialog.querySelector<HTMLFormElement>("#profile-form");
    const error = dialog.querySelector<HTMLElement>("#profile-form-error");
    const nameInput = dialog.querySelector<HTMLInputElement>("#profile-name-input");
    const signatureInput = dialog.querySelector<HTMLInputElement>("#profile-signature-input");
    const regionInput = dialog.querySelector<HTMLInputElement>("#profile-region-input");
    const avatarInput = dialog.querySelector<HTMLInputElement>("#profile-avatar-input");

    dialog.addEventListener("close", () => {
      this.pendingAvatarDataUrl = undefined;
      if (error) error.textContent = "";
    });

    dialog
      .querySelector<HTMLButtonElement>("#btn-profile-cancel")
      ?.addEventListener("click", () => {
        dialog.close();
      });

    dialog
      .querySelector<HTMLButtonElement>("#btn-profile-avatar-reset")
      ?.addEventListener("click", () => {
        this.pendingAvatarDataUrl = null;
        if (avatarInput) avatarInput.value = "";
        this.setProfileDialogAvatarPreview(
          null,
          nameInput?.value || this.profile.display_name,
        );
      });

    avatarInput?.addEventListener("change", () => {
      const file = avatarInput.files?.[0];
      if (!file) return;
      const allowedTypes = new Set(["image/png", "image/jpeg", "image/webp", "image/gif"]);
      if (!allowedTypes.has(file.type)) {
        if (error) error.textContent = "头像仅支持 PNG、JPG、WebP 或 GIF 图片。";
        avatarInput.value = "";
        return;
      }
      if (file.size > 512 * 1024) {
        if (error) error.textContent = "头像图片请控制在 512 KiB 以内。";
        avatarInput.value = "";
        return;
      }
      const reader = new FileReader();
      reader.onload = () => {
        if (typeof reader.result !== "string") {
          if (error) error.textContent = "读取头像失败，请重试。";
          return;
        }
        this.pendingAvatarDataUrl = reader.result;
        if (error) error.textContent = "";
        this.setProfileDialogAvatarPreview(
          reader.result,
          nameInput?.value || this.profile.display_name,
        );
      };
      reader.onerror = () => {
        if (error) error.textContent = "读取头像失败，请重试。";
      };
      reader.readAsDataURL(file);
    });

    nameInput?.addEventListener("input", () => {
      const hasPreviewImage = dialog.querySelector("#profile-avatar-preview img") !== null;
      if (!hasPreviewImage) {
        this.setProfileDialogAvatarPreview(null, nameInput.value || this.profile.display_name);
      }
    });

    form?.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!nameInput) return;
      const displayName = nameInput.value.trim();
      if (!displayName) {
        if (error) error.textContent = "昵称不能为空。";
        nameInput.focus();
        return;
      }
      if (error) error.textContent = "";
      try {
        this.profile = await this.bridge.saveUserProfile({
          display_name: displayName,
          signature: signatureInput?.value.trim() ?? "",
          region: regionInput?.value.trim() ?? "",
          avatar_data_url:
            this.pendingAvatarDataUrl === undefined
              ? this.profile.avatar_data_url
              : this.pendingAvatarDataUrl,
        });
        this.pendingAvatarDataUrl = undefined;
        dialog.close();
        await this.refreshAll();
        this.showToast("个人资料已保存");
      } catch (err) {
        if (error) {
          error.textContent = err instanceof Error ? err.message : String(err);
        }
      }
    });
  }

  private bindMessageEvents(): void {
    this.root.querySelectorAll<HTMLElement>(".msg-row[data-message-id]").forEach((row) => {
      const messageId = row.dataset.messageId;
      if (!messageId) return;
      let suppressContextMenu = false;
      let pressTimer: number | null = null;
      let pressX = 0;
      let pressY = 0;
      const cancelPress = (): void => {
        if (pressTimer !== null) {
          window.clearTimeout(pressTimer);
          pressTimer = null;
        }
      };
      row.addEventListener("contextmenu", (event) => {
        if (suppressContextMenu) {
          suppressContextMenu = false;
          event.preventDefault();
          return;
        }
        if ((event.target as HTMLElement).closest("a")) return;
        event.preventDefault();
        if (this.selectionMode) {
          this.toggleMessageSelection(messageId);
          return;
        }
        this.openMessageActions(messageId, "popover", event.clientX, event.clientY);
      });
      row.addEventListener("click", (event) => {
        if (!this.selectionMode) return;
        const target = event.target as HTMLElement | null;
        if (target?.closest("button, a, input, video, audio")) return;
        this.toggleMessageSelection(messageId);
      });
      row.addEventListener("pointerdown", (event) => {
        if (event.pointerType === "mouse") return;
        const target = event.target as HTMLElement | null;
        const interactive = target?.closest("button, a, input, video, audio");
        // 图片按钮允许长按收藏表情包；其它按钮仍只响应点击，避免放大预览与长按冲突。
        if (interactive && !interactive.matches(".att-image-btn")) return;
        cancelPress();
        pressX = event.clientX;
        pressY = event.clientY;
        pressTimer = window.setTimeout(() => {
          pressTimer = null;
          suppressContextMenu = true;
          window.getSelection()?.removeAllRanges();
          this.openMessageActions(messageId, "sheet");
        }, 520);
      });
      row.addEventListener("pointermove", (event) => {
        if (
          pressTimer !== null &&
          (Math.abs(event.clientX - pressX) > 10 || Math.abs(event.clientY - pressY) > 10)
        ) {
          cancelPress();
        }
      });
      row.addEventListener("pointerup", cancelPress);
      row.addEventListener("pointercancel", cancelPress);
      row.addEventListener("pointerleave", cancelPress);
    });

    this.root.querySelectorAll<HTMLButtonElement>("[data-select-message]").forEach((btn) => {
      btn.addEventListener("click", (event) => {
        event.stopPropagation();
        const messageId = btn.dataset.selectMessage;
        if (messageId) this.toggleMessageSelection(messageId);
      });
    });

    this.root.querySelectorAll<HTMLButtonElement>("[data-toggle-reaction]").forEach((btn) => {
      btn.addEventListener("click", (event) => {
        event.stopPropagation();
        const emoji = btn.dataset.toggleReaction;
        const messageId = btn.dataset.reactionMessage;
        if (emoji && messageId) {
          void this.toggleMessageReaction(messageId, emoji);
        }
      });
    });

    this.root.querySelectorAll<HTMLButtonElement>("[data-quote-jump]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const targetId = btn.dataset.quoteJump;
        if (!targetId) return;
        const target = this.root.querySelector<HTMLElement>(
          `.msg-row[data-message-id="${CSS.escape(targetId)}"]`,
        );
        if (!target) {
          this.showToast("原消息不在当前可见范围内");
          return;
        }
        target.scrollIntoView({ behavior: "smooth", block: "center" });
        target.classList.add("is-quote-highlight");
        window.setTimeout(() => target.classList.remove("is-quote-highlight"), 1800);
      });
    });

    this.root.querySelector<HTMLButtonElement>("#btn-cancel-reply")?.addEventListener("click", () => {
      this.replyTargetId = null;
      this.render();
      this.root.querySelector<HTMLTextAreaElement>("#composer-input")?.focus();
    });

    const messageOverlay = this.root.querySelector<HTMLElement>("#message-action-dialog");
    if (messageOverlay) {
      if (messageOverlay instanceof HTMLDialogElement) {
        installDialogOutsideFallback(messageOverlay);
        messageOverlay.addEventListener("close", () => {
          this.closeMessageActions();
        });
      }
      messageOverlay
        .querySelectorAll<HTMLButtonElement>("[data-react-emoji]")
        .forEach((btn) => {
          btn.addEventListener("click", () => {
            const emoji = btn.dataset.reactEmoji;
            const messageId = this.messageActionId;
            if (emoji && messageId) {
              void this.toggleMessageReaction(messageId, emoji);
            }
          });
        });
      messageOverlay
        .querySelector<HTMLButtonElement>("[data-quote-message]")
        ?.addEventListener("click", () => {
          const messageId = this.messageActionId;
          if (messageId) this.startReplyTo(messageId);
        });
      messageOverlay
        .querySelector<HTMLButtonElement>("[data-add-sticker]")
        ?.addEventListener("click", () => {
          const messageId = this.messageActionId;
          if (messageId) void this.addMessageImageToSticker(messageId);
        });
      messageOverlay
        .querySelector<HTMLButtonElement>("[data-copy-message]")
        ?.addEventListener("click", () => {
          const messageId = this.messageActionId;
          if (messageId) void this.copyMessageText(messageId);
        });
      messageOverlay
        .querySelector<HTMLButtonElement>("[data-menu-recall]")
        ?.addEventListener("click", () => {
          const messageId = this.messageActionId;
          if (messageId) void this.recallMessageFromMenu(messageId);
        });
      messageOverlay
        .querySelector<HTMLButtonElement>("[data-favorite-message]")
        ?.addEventListener("click", () => {
          const messageId = this.messageActionId;
          if (messageId) void this.favoriteSingleMessage(messageId);
        });
      messageOverlay
        .querySelector<HTMLButtonElement>("[data-multi-select-message]")
        ?.addEventListener("click", () => {
          const messageId = this.messageActionId;
          if (messageId) this.enterSelectionMode(messageId);
        });
      messageOverlay
        .querySelector<HTMLButtonElement>("[data-delete-message]")
        ?.addEventListener("click", () => {
          const messageId = this.messageActionId;
          if (messageId) this.requestDeleteMessages([messageId]);
        });
      messageOverlay
        .querySelector<HTMLButtonElement>("[data-toggle-emoji-picker]")
        ?.addEventListener("click", () => {
          this.emojiPickerExpanded = !this.emojiPickerExpanded;
          this.render();
          this.syncMessageActionOverlay();
        });
      messageOverlay
        .querySelector<HTMLButtonElement>("[data-close-msg-action]")
        ?.addEventListener("click", () => {
          this.closeMessageActions();
        });
    }
  }

  private bindWorkspaceEvents(): void {
    // 导航切换
    this.root.querySelectorAll<HTMLButtonElement>("[data-nav]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const nextTab = btn.dataset.nav as ActiveTab;
        if (nextTab === "settings" && this.activeTab !== "settings") {
          this.settingsSection = "general";
        }
        this.activeTab = nextTab;
        this.managedConvId = null;
        this.pendingConversationAction = null;
        this.messageActionId = null;
        if (nextTab === "contacts" && !this.contactsLoaded && !this.contactsLoading) {
          void this.refreshContacts();
        }
        if (nextTab !== "chat") {
          // 离开消息页时退出多选并收起只属于会话上下文的弹层状态。
          this.selectionMode = false;
          this.selectedMessageIds.clear();
          this.forwardSourceIds = null;
          this.forwardTargetIds.clear();
          this.pendingDeleteIds = null;
          this.openBundle = null;
          this.resetSandboxPanel();
        }
        if (this.activeTab === "chat") {
          this.mobileInThread = false;
        }
        this.render();
        if (nextTab === "drive" && this.status?.logged_in) void this.loadDrive();
        if (nextTab === "admin" && this.isSuperAdmin()) void this.loadAdmin();
      });
    });

    this.root.querySelectorAll<HTMLButtonElement>("[data-goto-login]").forEach((btn) => {
      btn.addEventListener("click", () => {
        this.showLoginScreen = true;
        this.authError = "";
        this.render();
      });
    });
    this.root.querySelectorAll<HTMLButtonElement>("[data-logout-account]").forEach((btn) => {
      btn.addEventListener("click", () => {
        void this.logoutToLogin();
      });
    });
    this.root.querySelector<HTMLButtonElement>("#btn-drive-refresh")?.addEventListener("click", () => {
      void this.loadDrive();
    });
    this.root.querySelector<HTMLButtonElement>("#btn-drive-retry")?.addEventListener("click", () => {
      void this.loadDrive();
    });
    this.bindVaultEvents();
    this.bindContactsAndNewChatEvents();
    this.root.querySelector<HTMLButtonElement>("#btn-admin-refresh")?.addEventListener("click", () => {
      void this.loadAdmin();
    });
    this.root.querySelector<HTMLButtonElement>("#btn-admin-retry")?.addEventListener("click", () => {
      void this.loadAdmin();
    });

    // 群聊沙箱面板：状态/工作区缓存/休眠与本地终端入口
    this.root.querySelector<HTMLButtonElement>("#btn-toggle-sandbox")?.addEventListener("click", () => {
      this.sandboxOpen = !this.sandboxOpen;
      if (this.showNewChatDialog) {
      this.showNewChatDialog = false;
      this.newChatError = "";
      this.render();
      return true;
    }
    if (this.sandboxOpen) {
        this.sandboxError = "";
        void this.loadSandboxStatus();
      } else {
        this.render();
      }
    });
    this.root.querySelector<HTMLButtonElement>("#btn-sandbox-close")?.addEventListener("click", () => {
      this.sandboxOpen = false;
      this.render();
    });
    this.root.querySelector<HTMLButtonElement>("#btn-sandbox-enable")?.addEventListener("click", () => {
      void this.enableSandboxForActiveGroup();
    });
    this.root.querySelector<HTMLButtonElement>("#btn-sandbox-refresh")?.addEventListener("click", () => {
      void this.loadSandboxStatus();
    });
    this.root.querySelector<HTMLButtonElement>("#btn-sandbox-stop")?.addEventListener("click", () => {
      void this.stopSandboxForActiveGroup();
    });
    this.root.querySelector<HTMLButtonElement>("#btn-sandbox-local-terminal")?.addEventListener("click", () => {
      void this.openLocalSandboxTerminal("shell", "main");
    });
    this.root.querySelector<HTMLButtonElement>("#btn-sandbox-pair-terminal")?.addEventListener("click", () => {
      void this.openLocalSandboxTerminal("pair", "main");
    });
    this.root.querySelector<HTMLButtonElement>("#btn-sandbox-watch-terminal")?.addEventListener("click", () => {
      void this.openLocalSandboxTerminal("watch", "main");
    });
    this.root.querySelector<HTMLButtonElement>("#btn-sandbox-files-root")?.addEventListener("click", () => {
      void this.loadSandboxFiles("/workspace");
    });
    this.root.querySelectorAll<HTMLButtonElement>("[data-sandbox-dir]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const dir = btn.dataset.sandboxDir;
        if (dir) void this.loadSandboxFiles(dir);
      });
    });
    this.root.querySelector<HTMLFormElement>("#sandbox-command-form")?.addEventListener("submit", (event) => {
      event.preventDefault();
      void this.submitSandboxQuickCommand();
    });
    this.root.querySelectorAll<HTMLButtonElement>("[data-admin-sandbox-egress]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const groupId = btn.dataset.adminSandboxEgress;
        const policy = btn.dataset.adminSandboxPolicy === "blocked" ? "blocked" : "public";
        if (groupId) void this.adminToggleSandboxEgress(groupId, policy);
      });
    });
    this.root.querySelectorAll<HTMLButtonElement>("[data-admin-sandbox-force-stop]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const groupId = btn.dataset.adminSandboxForceStop;
        if (groupId) void this.adminForceStopSandbox(groupId);
      });
    });

    this.root.querySelector<HTMLButtonElement>("#btn-rail-tls")?.addEventListener("click", () => {
      this.activeTab = "settings";
      this.settingsSection = "account";
      this.render();
    });

    // 「我」与设置中心：个人资料、消息管理、通知偏好
    this.root.querySelectorAll<HTMLButtonElement>("[data-open-settings]").forEach((btn) => {
      btn.addEventListener("click", () => {
        this.activeTab = "settings";
        this.settingsSection = (btn.dataset.openSettings as SettingsSection) ?? "general";
        this.managedConvId = null;
        this.render();
      });
    });

    this.root.querySelector<HTMLButtonElement>("#btn-settings-back")?.addEventListener("click", () => {
      this.activeTab = "me";
      this.render();
    });

    // 「我 → 我的收藏」：跨会话消息快照列表与跳转原消息。
    this.root.querySelectorAll<HTMLButtonElement>("[data-open-favorites]").forEach((btn) => {
      btn.addEventListener("click", () => {
        this.activeTab = "favorites";
        this.messageActionId = null;
        this.render();
      });
    });
    this.root
      .querySelector<HTMLButtonElement>("#btn-favorites-back")
      ?.addEventListener("click", () => {
        this.activeTab = "me";
        this.render();
      });
    this.root
      .querySelector<HTMLButtonElement>("#btn-favorites-go-chat")
      ?.addEventListener("click", () => {
        this.activeTab = "chat";
        this.render();
      });
    this.root.querySelectorAll<HTMLButtonElement>("[data-remove-favorite]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const favoriteId = btn.dataset.removeFavorite;
        if (favoriteId) void this.removeFavoriteById(favoriteId);
      });
    });
    this.root.querySelectorAll<HTMLButtonElement>("[data-jump-favorite]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const favoriteId = btn.dataset.jumpFavorite;
        if (favoriteId) void this.openFavoriteSource(favoriteId);
      });
    });
    this.root
      .querySelectorAll<HTMLButtonElement>("[data-open-favorite-bundle]")
      .forEach((btn) => {
        btn.addEventListener("click", () => {
          const favoriteId = btn.dataset.openFavoriteBundle;
          if (favoriteId) this.openBundleForFavorite(favoriteId);
        });
      });
    this.root.querySelectorAll<HTMLButtonElement>("[data-open-bundle]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const messageId = btn.dataset.openBundle;
        if (messageId) this.openBundleForMessage(messageId);
      });
    });

    this.root.querySelectorAll<HTMLButtonElement>("[data-settings-section]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const section = btn.dataset.settingsSection as SettingsSection | undefined;
        if (section) {
          this.settingsSection = section;
          this.render();
        }
      });
    });

    this.root.querySelectorAll<HTMLButtonElement>("[data-edit-profile]").forEach((btn) => {
      btn.addEventListener("click", () => {
        this.openProfileEditor();
      });
    });

    this.root.querySelector<HTMLButtonElement>("#btn-mark-all-read")?.addEventListener("click", () => {
      void this.markAllConversationsRead();
    });
    this.root
      .querySelector<HTMLButtonElement>("#btn-settings-mark-all-read")
      ?.addEventListener("click", () => {
        void this.markAllConversationsRead();
      });

    this.root.querySelectorAll<HTMLInputElement>("[data-pref-toggle]").forEach((input) => {
      input.addEventListener("change", () => {
        const key = input.dataset.prefToggle as keyof ClientPreferences | undefined;
        if (key) {
          void this.updatePreferences({ [key]: input.checked } as Partial<ClientPreferences>);
        }
      });
    });

    // 会话管理入口：消息列表 ⋯、右键菜单与设置中的会话清单
    this.root.querySelectorAll<HTMLButtonElement>("[data-conv-menu]").forEach((btn) => {
      btn.addEventListener("click", (event) => {
        event.stopPropagation();
        const cid = btn.dataset.convMenu;
        if (cid) this.openConversationManager(cid);
      });
    });

    const manageDialog = this.root.querySelector<HTMLDialogElement>("#conv-manage-dialog");
    if (manageDialog) {
      installDialogOutsideFallback(manageDialog);
      manageDialog.querySelectorAll<HTMLButtonElement>("[data-manage-action]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const action = btn.dataset.manageAction as ConversationAction | undefined;
          const cid = btn.dataset.manageConv;
          if (action && cid) void this.runConversationAction(action, cid);
        });
      });
      manageDialog.querySelector<HTMLButtonElement>("[data-close-conv-manage]")?.addEventListener(
        "click",
        () => {
          this.managedConvId = null;
          this.render();
        },
      );
      manageDialog.addEventListener("close", () => {
        if (this.managedConvId) {
          this.managedConvId = null;
          this.render();
        }
      });
    }

    const confirmDialog = this.root.querySelector<HTMLDialogElement>("#conv-confirm-dialog");
    if (confirmDialog) {
      confirmDialog
        .querySelector<HTMLButtonElement>("#btn-conv-confirm-cancel")
        ?.addEventListener("click", () => {
          this.pendingConversationAction = null;
          this.render();
        });
      confirmDialog
        .querySelector<HTMLButtonElement>("#btn-conv-confirm-ok")
        ?.addEventListener("click", () => {
          void this.executePendingConversationAction();
        });
      confirmDialog.addEventListener("close", () => {
        if (this.pendingConversationAction) {
          this.pendingConversationAction = null;
          this.render();
        }
      });
    }

    // 多选消息：工具栏、进入/退出与批量动作。
    this.root
      .querySelector<HTMLButtonElement>("#btn-enter-selection")
      ?.addEventListener("click", () => {
        if (this.selectionMode) this.exitSelectionMode();
        else this.enterSelectionMode();
      });
    this.root
      .querySelector<HTMLButtonElement>("#btn-selection-cancel")
      ?.addEventListener("click", () => {
        this.exitSelectionMode();
      });
    this.root
      .querySelector<HTMLButtonElement>("#btn-select-all-messages")
      ?.addEventListener("click", () => {
        this.toggleSelectAllMessages();
      });
    this.root
      .querySelector<HTMLButtonElement>("#btn-selection-forward")
      ?.addEventListener("click", () => {
        this.openForwardDialog();
      });
    this.root
      .querySelector<HTMLButtonElement>("#btn-selection-favorite")
      ?.addEventListener("click", () => {
        void this.favoriteSelectedMessages();
      });
    this.root
      .querySelector<HTMLButtonElement>("#btn-selection-delete")
      ?.addEventListener("click", () => {
        this.requestDeleteMessages([...this.selectedMessageIds]);
      });

    // 合并转发目标会话选择弹窗。
    const forwardDialog = this.root.querySelector<HTMLDialogElement>("#forward-dialog");
    if (forwardDialog) {
      installDialogOutsideFallback(forwardDialog);
      if (!forwardDialog.open) forwardDialog.showModal();
      forwardDialog
        .querySelectorAll<HTMLInputElement>("[data-forward-target]")
        .forEach((input) => {
          input.addEventListener("change", () => {
            const cid = input.dataset.forwardTarget;
            if (!cid) return;
            if (input.checked) this.forwardTargetIds.add(cid);
            else this.forwardTargetIds.delete(cid);
            // WHY: 勾选状态变化需要重渲染按钮计数；重渲染后手动重新打开弹窗并保留已选目标集合。
            this.render();
            const refreshed = this.root.querySelector<HTMLDialogElement>("#forward-dialog");
            if (refreshed && !refreshed.open) refreshed.showModal();
          });
        });
      forwardDialog
        .querySelector<HTMLButtonElement>("#btn-forward-cancel")
        ?.addEventListener("click", () => {
          this.forwardSourceIds = null;
          this.forwardTargetIds.clear();
          this.render();
        });
      forwardDialog
        .querySelector<HTMLButtonElement>("#btn-forward-confirm")
        ?.addEventListener("click", () => {
          void this.confirmForward();
        });
      forwardDialog.addEventListener("close", () => {
        if (!forwardDialog.isConnected) return;
        if (this.forwardSourceIds) {
          this.forwardSourceIds = null;
          this.forwardTargetIds.clear();
          this.render();
        }
      });
    }

    // 单方批量删除确认弹窗。
    const deleteMessagesDialog =
      this.root.querySelector<HTMLDialogElement>("#delete-messages-dialog");
    if (deleteMessagesDialog) {
      installDialogOutsideFallback(deleteMessagesDialog);
      if (!deleteMessagesDialog.open) deleteMessagesDialog.showModal();
      deleteMessagesDialog
        .querySelector<HTMLButtonElement>("#btn-delete-messages-cancel")
        ?.addEventListener("click", () => {
          this.pendingDeleteIds = null;
          this.render();
        });
      deleteMessagesDialog
        .querySelector<HTMLButtonElement>("#btn-delete-messages-confirm")
        ?.addEventListener("click", () => {
          void this.confirmDeleteMessages();
        });
      deleteMessagesDialog.addEventListener("close", () => {
        if (!deleteMessagesDialog.isConnected) return;
        if (this.pendingDeleteIds) {
          this.pendingDeleteIds = null;
          this.render();
        }
      });
    }

    // 合并转发「聊天记录」详情弹窗。
    const bundleDialog = this.root.querySelector<HTMLDialogElement>("#forward-bundle-dialog");
    if (bundleDialog) {
      installDialogOutsideFallback(bundleDialog);
      if (!bundleDialog.open) bundleDialog.showModal();
      bundleDialog.addEventListener("close", () => {
        if (!bundleDialog.isConnected) return;
        if (this.openBundle) {
          this.openBundle = null;
          this.render();
        }
      });
    }

    this.bindProfileDialogEvents();
    this.bindMessageEvents();

    // 移动端返回会话列表
    this.root.querySelector<HTMLButtonElement>("#btn-mobile-back")?.addEventListener("click", () => {
      this.mobileInThread = false;
      this.render();
    });

    // 会话选择
    this.root.querySelectorAll<HTMLButtonElement>(".conv-item[data-conv-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const cid = btn.dataset.convId;
        if (cid) {
          void this.selectConversation(cid);
        }
      });
      btn.addEventListener("contextmenu", (event) => {
        event.preventDefault();
        const cid = btn.dataset.convId;
        if (cid) this.openConversationManager(cid);
      });
    });

    // FTS5 搜索结果跳转
    this.root.querySelectorAll<HTMLButtonElement>("[data-jump-conv]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const cid = btn.dataset.jumpConv;
        if (cid) {
          this.searchQuery = "";
          this.searchHits = [];
          void this.selectConversation(cid);
        }
      });
    });

    // FTS5 本地搜索输入
    const searchInput = this.root.querySelector<HTMLInputElement>("#fts-search-input");
    if (searchInput) {
      searchInput.addEventListener("input", () => {
        const val = searchInput.value;
        this.searchQuery = val;
        void (async () => {
          this.searchHits = val.trim() ? await this.bridge.searchMessages(val) : [];
          this.render();
          const refreshed = this.root.querySelector<HTMLInputElement>("#fts-search-input");
          if (refreshed) {
            refreshed.focus();
            refreshed.setSelectionRange(val.length, val.length);
          }
        })();
      });
    }

    // 置顶 / 免打扰切换
    this.root.querySelector<HTMLButtonElement>("#btn-toggle-pin")?.addEventListener("click", async () => {
      const conv = this.conversations.find((c) => c.id === this.activeConvId);
      if (!conv) return;
      await this.bridge.updateConversationPrefs(conv.id, { is_pinned: !conv.is_pinned });
      await this.refreshAll();
    });

    this.root.querySelector<HTMLButtonElement>("#btn-toggle-mute")?.addEventListener("click", async () => {
      const conv = this.conversations.find((c) => c.id === this.activeConvId);
      if (!conv) return;
      const nextMute = conv.muted_until_ms ? null : Date.now() + 24 * 3_600_000;
      await this.bridge.updateConversationPrefs(conv.id, { muted_until_ms: nextMute });
      await this.refreshAll();
    });

    // 代码块一键复制
    this.root.querySelectorAll<HTMLButtonElement>("[data-copy-code]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const raw = decodeURIComponent(btn.dataset.copyCode ?? "");
        try {
          await navigator.clipboard.writeText(raw);
          this.showToast("代码已复制到剪贴板");
        } catch {
          this.showToast("当前上下文未授权剪贴板访问");
        }
      });
    });

    // 60 秒撤回
    this.root.querySelectorAll<HTMLButtonElement>("[data-recall-id]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const mid = btn.dataset.recallId;
        if (!mid) return;
        await this.bridge.recallMessage(mid);
        await this.refreshAll();
        this.showToast("消息已撤回并同步抹除本地 FTS5 索引");
      });
    });

    // 草稿持久化、输入 @ 自动弹出横版提及栏 & 发送消息
    const composer = this.root.querySelector<HTMLTextAreaElement>("#composer-input");
    if (composer && this.activeConvId) {
      const cid = this.activeConvId;
      composer.addEventListener("input", () => {
        void this.bridge.setDraft(cid, composer.value);
        // WHY: @提及自动弹出会触发 render；必须先同步内存草稿，避免输入框内容被旧快照覆盖。
        if (composer.value) {
          this.drafts.set(cid, {
            conversation_id: cid,
            draft_text: composer.value,
            updated_at_ms: Date.now(),
          });
        } else {
          this.drafts.delete(cid);
        }
        const cursor = composer.selectionStart ?? composer.value.length;
        const beforeCursor = composer.value.slice(0, cursor);
        if (/(^|\s)@[^\s@]*$/.test(beforeCursor) && !this.showMentionStrip) {
          this.showMentionStrip = true;
          this.render();
          const refreshed = this.root.querySelector<HTMLTextAreaElement>("#composer-input");
          if (refreshed) {
            refreshed.focus();
            refreshed.setSelectionRange(cursor, cursor);
          }
        }
      });
      composer.addEventListener("keydown", (event) => {
        if (event.key !== "Enter" || event.isComposing) return;
        const hasModifier = event.ctrlKey || event.metaKey;
        const shouldSend = this.preferences.enter_to_send
          ? !event.shiftKey && !event.altKey
          : hasModifier && !event.shiftKey;
        if (shouldSend) {
          event.preventDefault();
          this.root.querySelector<HTMLFormElement>("#composer-form")?.requestSubmit();
        }
      });
    }

    // 拖拽调整发送消息栏高度（持久化到 localStorage）
    const resizer = this.root.querySelector<HTMLElement>("#composer-resizer");
    if (resizer && composer) {
      let startY = 0;
      let startHeight = this.composerHeightPx;
      resizer.addEventListener("pointerdown", (e) => {
        startY = e.clientY;
        startHeight = composer.getBoundingClientRect().height;
        resizer.classList.add("is-dragging");
        resizer.setPointerCapture(e.pointerId);
      });
      resizer.addEventListener("pointermove", (e) => {
        if (!resizer.hasPointerCapture(e.pointerId)) return;
        const delta = startY - e.clientY;
        const nextHeight = Math.min(
          COMPOSER_MAX_HEIGHT,
          Math.max(COMPOSER_MIN_HEIGHT, Math.round(startHeight + delta)),
        );
        this.composerHeightPx = nextHeight;
        composer.style.blockSize = `${nextHeight}px`;
      });
      const finishDrag = (e: PointerEvent): void => {
        if (resizer.hasPointerCapture(e.pointerId)) {
          resizer.releasePointerCapture(e.pointerId);
        }
        resizer.classList.remove("is-dragging");
        saveComposerHeight(this.composerHeightPx);
      };
      resizer.addEventListener("pointerup", finishDrag);
      resizer.addEventListener("pointercancel", finishDrag);
    }

    // 横版 @提及 开关与点击插入
    this.root.querySelector<HTMLButtonElement>("#btn-toggle-mention")?.addEventListener("click", () => {
      this.showMentionStrip = !this.showMentionStrip;
      this.showAttachMenu = false;
      this.showStickerPanel = false;
      this.render();
      this.root.querySelector<HTMLTextAreaElement>("#composer-input")?.focus();
    });

    this.root.querySelectorAll<HTMLButtonElement>("[data-insert-mention]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const label = btn.dataset.insertMention;
        const input = this.root.querySelector<HTMLTextAreaElement>("#composer-input");
        if (!label || !input || !this.activeConvId) return;
        const cursor = input.selectionStart ?? input.value.length;
        const before = input.value.slice(0, cursor);
        const trigger = /@[^\s@]*$/.exec(before);
        const start = trigger ? cursor - trigger[0].length : cursor;
        const inserted = `@${label} `;
        const next = `${input.value.slice(0, start)}${inserted}${input.value.slice(cursor)}`;
        const nextCursor = start + inserted.length;
        input.value = next;
        void this.bridge.setDraft(this.activeConvId, next);
        this.drafts.set(this.activeConvId, {
          conversation_id: this.activeConvId,
          draft_text: next,
          updated_at_ms: Date.now(),
        });
        this.showMentionStrip = false;
        this.render();
        const refreshed = this.root.querySelector<HTMLTextAreaElement>("#composer-input");
        if (refreshed) {
          refreshed.focus();
          refreshed.setSelectionRange(nextCursor, nextCursor);
        }
      });
    });

    // 输入框上方表情包面板：展开 / 收起、发送与移除。
    this.root.querySelector<HTMLButtonElement>("#btn-toggle-sticker")?.addEventListener("click", () => {
      this.showStickerPanel = !this.showStickerPanel;
      this.showAttachMenu = false;
      this.showMentionStrip = false;
      this.render();
    });

    this.root.querySelector<HTMLButtonElement>("#btn-close-sticker-panel")?.addEventListener("click", () => {
      this.showStickerPanel = false;
      this.render();
      this.root.querySelector<HTMLTextAreaElement>("#composer-input")?.focus();
    });

    this.root.querySelectorAll<HTMLButtonElement>("[data-send-sticker]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const stickerId = btn.dataset.sendSticker;
        if (stickerId) void this.sendStickerToActiveConversation(stickerId);
      });
    });

    this.root.querySelectorAll<HTMLButtonElement>("[data-remove-sticker]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const stickerId = btn.dataset.removeSticker;
        if (stickerId) void this.removeStickerFromPack(stickerId);
      });
    });

    // + 号附件菜单与文件/图片视频选择
    this.root.querySelector<HTMLButtonElement>("#btn-attach-plus")?.addEventListener("click", () => {
      this.showAttachMenu = !this.showAttachMenu;
      this.showStickerPanel = false;
      this.render();
    });

    const mediaPicker = this.root.querySelector<HTMLInputElement>("#input-pick-media");
    const filePicker = this.root.querySelector<HTMLInputElement>("#input-pick-file");
    this.root.querySelector<HTMLButtonElement>("#btn-pick-media")?.addEventListener("click", () => {
      mediaPicker?.click();
    });
    this.root.querySelector<HTMLButtonElement>("#btn-pick-file")?.addEventListener("click", () => {
      filePicker?.click();
    });
    mediaPicker?.addEventListener("change", () => {
      if (mediaPicker.files && mediaPicker.files.length > 0) {
        void this.handleSendFiles(mediaPicker.files);
      }
    });
    filePicker?.addEventListener("change", () => {
      if (filePicker.files && filePicker.files.length > 0) {
        void this.handleSendFiles(filePicker.files);
      }
    });

    // 拖入图片、视频、文件自动发送
    const dropZone = this.root.querySelector<HTMLElement>("#chat-drop-zone");
    if (dropZone) {
      dropZone.addEventListener("dragenter", (e) => {
        if (!e.dataTransfer?.types.includes("Files")) return;
        e.preventDefault();
        this.dragDepth += 1;
        dropZone.classList.add("is-dragover");
      });
      dropZone.addEventListener("dragover", (e) => {
        if (!e.dataTransfer?.types.includes("Files")) return;
        e.preventDefault();
        e.dataTransfer.dropEffect = "copy";
      });
      dropZone.addEventListener("dragleave", () => {
        this.dragDepth = Math.max(0, this.dragDepth - 1);
        if (this.dragDepth === 0) {
          dropZone.classList.remove("is-dragover");
        }
      });
      dropZone.addEventListener("drop", (e) => {
        e.preventDefault();
        this.dragDepth = 0;
        dropZone.classList.remove("is-dragover");
        const droppedFiles = e.dataTransfer?.files;
        if (droppedFiles && droppedFiles.length > 0) {
          void this.handleSendFiles(droppedFiles);
        }
      });
    }

    // 图片与视频在线放大预览弹窗（原生 <dialog>）
    const mediaDialog = this.root.querySelector<HTMLDialogElement>("#media-preview-dialog");
    if (mediaDialog) {
      installDialogOutsideFallback(mediaDialog);
      if (this.previewMedia && !mediaDialog.open) {
        mediaDialog.showModal();
      }
      mediaDialog.addEventListener("close", () => {
        mediaDialog.returnValue = "";
        const video = mediaDialog.querySelector<HTMLVideoElement>("video");
        video?.pause();
        this.previewMedia = null;
      });
    }

    this.root.querySelectorAll<HTMLButtonElement>("[data-preview-oid]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const oid = btn.dataset.previewOid;
        const kind = btn.dataset.previewKind;
        const fileName = btn.dataset.previewName ?? "预览";
        if (!oid || (kind !== "image" && kind !== "video")) return;
        const url = this.mediaObjectUrls.get(oid);
        if (!url) return;
        this.previewMedia = { kind, url, fileName };
        this.render();
      });
    });

    this.root.querySelectorAll<HTMLButtonElement>("[data-preview-sticker]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const stickerId = btn.dataset.previewSticker;
        if (!stickerId) return;
        const url = this.stickerObjectUrls.get(stickerId);
        if (!url) return;
        this.previewMedia = {
          kind: "image",
          url,
          fileName: btn.dataset.previewName ?? "表情包",
        };
        this.render();
      });
    });

    this.root.querySelector<HTMLFormElement>("#composer-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = this.root.querySelector<HTMLTextAreaElement>("#composer-input");
      if (!input || !this.activeConvId || !input.value.trim()) return;
      const content = input.value.trim();
      const conversation = this.conversations.find((item) => item.id === this.activeConvId);
      const replyToMessageId = this.replyTargetId;
      const mentionsJson = this.buildMentionsJson(content, conversation?.type ?? "");
      try {
        await this.bridge.sendMessage(this.activeConvId, content, {
          mentionsJson,
          replyToMessageId,
        });
        this.replyTargetId = null;
        this.showMentionStrip = false;
        this.messageActionId = null;
        await this.refreshAll();
        this.scrollLatestIntoViewFallback();
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err);
        this.showToast(`发送失败：${reason}`);
      }
    });

    // AI 面板：经核心聚合调用云端唯一 OpenAI 网关（POST /v1/ai/chat）。
    this.root.querySelector<HTMLFormElement>("#ai-form")?.addEventListener("submit", (e) => {
      e.preventDefault();
      void this.submitAiPrompt();
    });

    // 设置：3 态主题切换（Modern Web Guidance）
    this.root.querySelectorAll<HTMLButtonElement>("[data-theme]").forEach((btn) => {
      btn.addEventListener("click", () => {
        applyThemeChoice(btn.dataset.theme as ThemeChoice);
        this.render();
      });
    });

    // 设置：原生 <dialog> 确认切换抗量子 TLS 传输栈
    const tlsDialog = this.root.querySelector<HTMLDialogElement>("#tls-confirm-dialog");
    if (tlsDialog) {
      installDialogOutsideFallback(tlsDialog);
      tlsDialog.addEventListener("close", async () => {
        const result = tlsDialog.returnValue;
        tlsDialog.returnValue = "";
        if (result === "confirm" && this.pendingTlsTarget) {
          const target = this.pendingTlsTarget;
          this.pendingTlsTarget = null;
          const sw = await this.bridge.switchTlsProfile(target);
          this.status = await this.bridge.getSystemStatus();
          if (sw.relogin_required) {
            this.showLoginScreen = true;
          }
          this.render();
        }
      });

      this.root.querySelectorAll<HTMLButtonElement>("[data-request-tls]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const target = btn.dataset.requestTls as TlsProfile;
          if (target === this.status?.tls_profile) return;
          this.pendingTlsTarget = target;
          const targetLabel = tlsDialog.querySelector("#tls-dialog-target");
          if (targetLabel) {
            targetLabel.textContent = target;
          }
          tlsDialog.showModal();
        });
      });
    }

    // 清空本地媒体 LRU 缓存
    this.root.querySelector<HTMLButtonElement>("#btn-clear-cache")?.addEventListener("click", async () => {
      const removed = await this.bridge.clearMediaCache();
      await this.refreshAll();
      this.showToast(`已清空 ${removed} 条本地媒体缓存`);
    });

    // #3 实时密码安全面板：刷新、抗量子握手测速与抗量子安全纹核验
    this.root.querySelector<HTMLButtonElement>("#btn-refresh-security-panel")?.addEventListener("click", async () => {
      try {
        this.securityPanel = await this.bridge.getSecurityPanelStatus();
        this.render();
        this.showToast("已刷新密码安全面板");
      } catch (err) {
        this.showToast(err instanceof Error ? err.message : String(err));
      }
    });

    this.root.querySelector<HTMLButtonElement>("#btn-run-tls-benchmark")?.addEventListener("click", async () => {
      if (this.tlsBenchmarkBusy) return;
      this.tlsBenchmarkBusy = true;
      this.render();
      try {
        this.tlsBenchmarkResult = await this.bridge.benchmarkTlsHandshakes(5);
      } catch (err) {
        this.showToast(err instanceof Error ? err.message : String(err));
      } finally {
        this.tlsBenchmarkBusy = false;
        this.render();
      }
    });

    this.root.querySelector<HTMLInputElement>("#quantum-fp-user")?.addEventListener("input", (event) => {
      this.quantumFpPeerUserId = (event.target as HTMLInputElement).value;
    });
    this.root.querySelector<HTMLInputElement>("#quantum-fp-device")?.addEventListener("input", (event) => {
      this.quantumFpPeerDeviceId = (event.target as HTMLInputElement).value;
    });
    this.root.querySelector<HTMLButtonElement>("#btn-compute-quantum-fp")?.addEventListener("click", async () => {
      const userId = this.quantumFpPeerUserId.trim();
      const deviceId = this.quantumFpPeerDeviceId.trim();
      if (!userId || !deviceId) {
        this.quantumFpError = "请填写对端用户 ID 与设备 ID（可从云盘对端公钥目录复制）";
        this.render();
        return;
      }
      this.quantumFpError = "";
      try {
        this.quantumFingerprint = await this.bridge.computeQuantumFingerprint(userId, deviceId);
      } catch (err) {
        this.quantumFingerprint = null;
        this.quantumFpError = err instanceof Error ? err.message : String(err);
      }
      this.render();
    });
  }

  private renderQuantumLatticeSvg(seed: number[]): string {
    const cells: string[] = [];
    const size = 5;
    for (let y = 0; y < size; y++) {
      for (let x = 0; x <= 2; x++) {
        const bitIndex = y * 3 + x;
        const byteVal = seed[bitIndex % Math.max(seed.length, 1)] ?? 0;
        const active = ((byteVal >> (bitIndex % 8)) & 1) === 1;
        if (!active) continue;
        const opacity = (0.45 + ((byteVal % 55) / 100)).toFixed(2);
        const cx1 = 14 + x * 16;
        const cx2 = 14 + (size - 1 - x) * 16;
        const cy = 14 + y * 16;
        cells.push(`<circle cx="${cx1}" cy="${cy}" r="5.5" fill="currentColor" opacity="${opacity}" />`);
        if (cx2 !== cx1) {
          cells.push(`<circle cx="${cx2}" cy="${cy}" r="5.5" fill="currentColor" opacity="${opacity}" />`);
        }
      }
    }
    return `<svg viewBox="0 0 92 92" width="92" height="92" aria-label="抗量子安全纹粒子晶格" style="color:var(--brand);background:var(--bg-subtle);border-radius:12px;border:1px solid var(--border-subtle);">${cells.join("")}</svg>`;
  }

  private renderSecurityPanelSection(): string {
    const sp = this.securityPanel;
    const bench = this.tlsBenchmarkResult;
    const fp = this.quantumFingerprint;
    const keyProtectionLabel = sp?.key_protection ?? "点击刷新获取";
    const isHardwareProtected =
      keyProtectionLabel === "windows-tpm2-cng" || keyProtectionLabel === "android-keystore-aes-gcm";
    return `
      <section class="panel-section">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;flex-wrap:wrap;">
          <h2 class="panel-heading" style="margin:0;">实时密码安全面板（#3）</h2>
          <button type="button" class="btn-secondary" id="btn-refresh-security-panel">刷新实时指标</button>
        </div>
        <div class="panel-grid" style="margin-top:0.65rem;">
          <div class="stat-tile">
            <span class="stat-label">当前通信通路</span>
            <span class="stat-value">${escapeHtml(sp?.transport_path ?? (this.status?.logged_in ? "server_relay" : "offline"))}</span>
          </div>
          <div class="stat-tile">
            <span class="stat-label">实测 TLS 协商组</span>
            <span class="stat-value">${escapeHtml(sp?.negotiated_tls_group ?? this.status?.negotiated_tls_group ?? "unknown")}</span>
          </div>
          <div class="stat-tile">
            <span class="stat-label">本机私钥硬件保护</span>
            <span class="stat-value" style="color:${isHardwareProtected ? "var(--brand)" : "inherit"};">${escapeHtml(keyProtectionLabel)}</span>
          </div>
          <div class="stat-tile">
            <span class="stat-label">已物理核验对端设备</span>
            <span class="stat-value">${sp ? `${sp.verified_peer_count} / ${sp.total_peer_count}` : "—"}</span>
          </div>
        </div>
        ${
          sp
            ? `<div style="margin-top:0.6rem;font-size:0.78rem;color:var(--text-secondary);display:grid;gap:0.25rem;">
                <div>设备 ID：<code class="md-inline-code">${escapeHtml(sp.device_id)}</code></div>
                <div>Ed25519 指纹：<code class="md-inline-code">${escapeHtml(sp.ed25519_fingerprint.slice(0, 24))}…</code></div>
                <div>ML-DSA-65 指纹：<code class="md-inline-code">${escapeHtml(sp.mldsa65_fingerprint.slice(0, 24))}…</code></div>
                <div>抗降级核验：<strong>${sp.tls_group_verified ? "已通过" : "协商组不匹配"}</strong></div>
              </div>`
            : `<p class="settings-hint">点击「刷新实时指标」读取当前设备 Ed25519 + ML-DSA-65 指纹、TPM/Keystore 硬件保护状态与协商组核验结果。</p>`
        }
      </section>

      <section class="panel-section">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;flex-wrap:wrap;">
          <h2 class="panel-heading" style="margin:0;">抗量子握手对比测速（:443 vs :8443）</h2>
          <button type="button" class="btn-secondary" id="btn-run-tls-benchmark" ${this.tlsBenchmarkBusy ? "disabled" : ""}>
            ${this.tlsBenchmarkBusy ? "正在执行 5 轮冷握手…" : "一键 5 轮冷握手测速"}
          </button>
        </div>
        <p class="settings-hint">并行向标准通道 (:443 X25519MLKEM768) 与实验通道 (:8443 X25519+Polar-LAC) 发起 5 次冷连接，对比 RTT 与密钥交换字节开销。</p>
        ${
          bench
            ? `<div class="panel-grid" style="margin-top:0.5rem;">
                <div class="stat-tile">
                  <span class="stat-label">标准 :443 (${escapeHtml(bench.standard.negotiated_tls_group)})</span>
                  <span class="stat-value">${bench.standard.avg_ms !== null ? `${bench.standard.avg_ms} ms` : escapeHtml(bench.standard.error_code ?? "失败")}</span>
                  <span class="settings-hint">成功 ${bench.standard.succeeded}/${bench.standard.rounds} · KEX ~${bench.standard.key_exchange_overhead_bytes}B</span>
                </div>
                <div class="stat-tile">
                  <span class="stat-label">实验 :8443 (${escapeHtml(bench.experimental.negotiated_tls_group)})</span>
                  <span class="stat-value">${bench.experimental.avg_ms !== null ? `${bench.experimental.avg_ms} ms` : escapeHtml(bench.experimental.error_code ?? "未就绪")}</span>
                  <span class="settings-hint">成功 ${bench.experimental.succeeded}/${bench.experimental.rounds} · KEX ~${bench.experimental.key_exchange_overhead_bytes}B</span>
                </div>
              </div>`
            : ""
        }
      </section>

      <section class="panel-section">
        <h2 class="panel-heading">抗量子安全纹（Quantum Fingerprint）</h2>
        <p class="settings-hint">基于双方 ML-DSA-65 + KEM 公钥确定性计算对称量子粒子晶格与 6 组 5 位语音校验码，线下核对一致后可确认零中间人。</p>
        <div style="display:grid;gap:0.45rem;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));margin-top:0.45rem;">
          <input id="quantum-fp-user" class="field-control" type="text" value="${escapeHtml(this.quantumFpPeerUserId)}" placeholder="对端用户 UUID" />
          <input id="quantum-fp-device" class="field-control" type="text" value="${escapeHtml(this.quantumFpPeerDeviceId)}" placeholder="对端设备 UUID" />
          <button type="button" class="btn-secondary" id="btn-compute-quantum-fp">生成抗量子安全纹</button>
        </div>
        ${this.quantumFpError ? `<p class="settings-hint" style="color:var(--danger);">${escapeHtml(this.quantumFpError)}</p>` : ""}
        ${
          fp
            ? `<div style="display:flex;align-items:center;gap:1rem;margin-top:0.75rem;flex-wrap:wrap;">
                ${this.renderQuantumLatticeSvg(fp.lattice_seed)}
                <div style="display:grid;gap:0.35rem;">
                  <div style="font-family:monospace;font-size:1rem;letter-spacing:0.08em;font-weight:600;">${escapeHtml(fp.numeric_groups.join("  "))}</div>
                  <div class="settings-hint">状态：<strong>${fp.physically_verified ? "✓ 已物理核验" : "未物理核验"}</strong>${fp.key_changed_conflict ? " · ⚠ 密钥已吊销/变更" : ""}</div>
                  <div class="settings-hint">SHA-256：<code class="md-inline-code">${escapeHtml(fp.digest_hex.slice(0, 32))}…</code></div>
                </div>
              </div>`
            : ""
        }
      </section>
    `;
  }

  private presenceMeta(presence: string): { label: string; color: string } {
    switch (presence) {
      case "online":
        return { label: "在线", color: "#16a34a" };
      case "busy":
        return { label: "忙碌", color: "#d97706" };
      case "invisible":
        return { label: "隐身", color: "#64748b" };
      default:
        return { label: "离线", color: "#94a3b8" };
    }
  }

  private renderPresenceBadge(presence: string): string {
    const meta = this.presenceMeta(presence);
    return `<span style="display:inline-flex;align-items:center;gap:0.35rem;font-size:0.78rem;color:${meta.color};font-weight:500;">
      <span style="inline-size:0.55rem;block-size:0.55rem;border-radius:999px;background:${meta.color};display:inline-block;"></span>
      ${escapeHtml(meta.label)}
    </span>`;
  }

  private async refreshContacts(): Promise<void> {
    if (!this.status?.logged_in) {
      this.contactsError = "当前为离线模式，登录后可查看联系人在线状态与添加好友。";
      this.contactsLoaded = true;
      this.render();
      return;
    }
    this.contactsLoading = true;
    this.contactsError = "";
    this.render();
    try {
      const payload = await this.bridge.listFriends();
      this.friends = payload.friends ?? [];
      this.incomingFriendRequests = payload.incoming_requests ?? [];
      this.contactsLoaded = true;
    } catch (err) {
      this.contactsError = err instanceof Error ? err.message : String(err);
    } finally {
      this.contactsLoading = false;
      this.render();
    }
  }

  private renderContactsView(): string {
    const loggedIn = Boolean(this.status?.logged_in);
    const myPresence = loggedIn ? "online" : "offline";
    const onlineCount = this.friends.filter((f) => f.presence === "online").length;

    const requestsHtml = this.incomingFriendRequests.length
      ? this.incomingFriendRequests
          .map(
            (req) => `
          <div style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;padding:0.65rem 0;border-bottom:1px solid var(--border-subtle);flex-wrap:wrap;">
            <div>
              <div><strong>好友申请</strong> · <code class="md-inline-code">${escapeHtml(req.requester_id)}</code></div>
              ${req.note ? `<div class="settings-hint" style="margin:0.2rem 0 0;">备注：${escapeHtml(req.note)}</div>` : ""}
            </div>
            <div style="display:flex;gap:0.45rem;">
              <button type="button" class="btn-primary" data-friend-respond="accept" data-friend-req-id="${escapeHtml(req.id)}">同意</button>
              <button type="button" class="btn-secondary" data-friend-respond="reject" data-friend-req-id="${escapeHtml(req.id)}">拒绝</button>
            </div>
          </div>`,
          )
          .join("")
      : `<p class="settings-hint">暂无待处理的好友申请</p>`;

    const friendsHtml = this.friends.length
      ? this.friends
          .map(
            (f) => `
          <div style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;padding:0.7rem 0;border-bottom:1px solid var(--border-subtle);flex-wrap:wrap;">
            <div style="display:flex;align-items:center;gap:0.75rem;min-width:0;">
              <span class="avatar">${escapeHtml(profileInitial(f.display_name || f.username))}</span>
              <div style="min-width:0;">
                <div style="display:flex;align-items:center;gap:0.5rem;flex-wrap:wrap;">
                  <strong>${escapeHtml(f.display_name || f.username)}</strong>
                  ${this.renderPresenceBadge(f.presence)}
                </div>
                <div class="settings-hint" style="margin:0.15rem 0 0;">@${escapeHtml(f.username)} · <code class="md-inline-code">${escapeHtml(f.friend_user_id.slice(0, 8))}…</code></div>
              </div>
            </div>
            <div style="display:flex;gap:0.45rem;flex-wrap:wrap;">
              <button type="button" class="btn-secondary" data-start-dm="${escapeHtml(f.friend_user_id)}" data-start-dm-name="${escapeHtml(f.display_name || f.username)}" data-start-dm-e2ee="false">发起单聊</button>
              <button type="button" class="btn-secondary" data-start-dm="${escapeHtml(f.friend_user_id)}" data-start-dm-name="${escapeHtml(f.display_name || f.username)}" data-start-dm-e2ee="true">🔐 私密单聊</button>
            </div>
          </div>`,
          )
          .join("")
      : `<p class="settings-hint">${this.contactsLoading ? "正在加载联系人…" : "暂无好友。可在上方输入对方用户 UUID 发送好友申请，或点击右上角「新建」直接发起聊天/群聊。"}</p>`;

    return `
      <main class="panel-stage" aria-label="联系人与在线状态">
        <div class="panel-header">
          <div>
            <h1>联系人</h1>
            <p class="settings-hint" style="margin:0.2rem 0 0;">查看自己与好友的实时在线状态，添加联系人并快速发起单聊或群聊。</p>
          </div>
          <div style="display:flex;gap:0.5rem;flex-wrap:wrap;">
            <button type="button" class="btn-primary" id="btn-contacts-new-chat">＋ 新建聊天 / 群聊</button>
            <button type="button" class="btn-secondary" id="btn-refresh-contacts" ${this.contactsLoading ? "disabled" : ""}>${this.contactsLoading ? "刷新中…" : "刷新状态"}</button>
          </div>
        </div>

        <section class="panel-section">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;flex-wrap:wrap;">
            <div style="display:flex;align-items:center;gap:0.75rem;">
              ${this.renderAvatar("avatar-lg")}
              <div>
                <div style="display:flex;align-items:center;gap:0.5rem;">
                  <strong>${escapeHtml(this.status?.display_name || this.profile.display_name)}</strong>
                  ${this.renderPresenceBadge(myPresence)}
                </div>
                <div class="settings-hint" style="margin:0.2rem 0 0;">
                  账号：${escapeHtml(this.status?.current_username ?? "未登录")} · 入口：${escapeHtml(this.status?.server_url ?? "本地离线")}
                </div>
              </div>
            </div>
            <div class="stat-tile" style="min-width:120px;">
              <span class="stat-label">好友在线</span>
              <span class="stat-value">${onlineCount} / ${this.friends.length}</span>
            </div>
          </div>
        </section>

        ${this.contactsError ? `<p class="auth-error" role="alert">${escapeHtml(this.contactsError)}</p>` : ""}

        <section class="panel-section">
          <h2 class="panel-heading">添加联系人</h2>
          <div style="display:grid;gap:0.5rem;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));">
            <input id="add-friend-user-id" class="field-control" type="text" value="${escapeHtml(this.addFriendUserId)}" placeholder="对方用户 UUID" />
            <input id="add-friend-note" class="field-control" type="text" value="${escapeHtml(this.addFriendNote)}" placeholder="验证备注（可选）" />
            <button type="button" class="btn-primary" id="btn-send-friend-req" ${!loggedIn ? "disabled" : ""}>发送好友申请</button>
          </div>
        </section>

        <section class="panel-section">
          <h2 class="panel-heading">待处理好友申请（${this.incomingFriendRequests.length}）</h2>
          ${requestsHtml}
        </section>

        <section class="panel-section">
          <h2 class="panel-heading">我的好友（${this.friends.length}）</h2>
          ${friendsHtml}
        </section>
      </main>
    `;
  }

  private renderNewChatDialog(): string {
    const isGroup = this.newChatMode === "group";
    const friendCheckboxes = this.friends.length
      ? this.friends
          .map((f) => {
            const checked = this.newGroupMemberIds.has(f.friend_user_id);
            return `
              <label style="display:flex;align-items:center;justify-content:space-between;gap:0.5rem;padding:0.45rem 0.6rem;border:1px solid var(--border-subtle);border-radius:8px;cursor:pointer;">
                <span style="display:inline-flex;align-items:center;gap:0.5rem;">
                  <input type="checkbox" data-group-member="${escapeHtml(f.friend_user_id)}" ${checked ? "checked" : ""} />
                  <span>${escapeHtml(f.display_name || f.username)}</span>
                </span>
                ${this.renderPresenceBadge(f.presence)}
              </label>`;
          })
          .join("")
      : `<p class="settings-hint">暂无可选好友（仍可先创建空群后再邀请成员）。</p>`;

    return `
      <div id="new-chat-backdrop" style="position:fixed;inset:0;background:rgba(15,23,42,0.42);backdrop-filter:blur(4px);z-index:99;display:flex;align-items:center;justify-content:center;padding:1rem;">
      <dialog id="new-chat-dialog" class="modal-dialog" open aria-labelledby="new-chat-title">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:0.75rem;margin-bottom:0.75rem;">
          <h2 id="new-chat-title" style="margin:0;font-size:1.05rem;">新建会话</h2>
          <button type="button" class="btn-secondary" id="btn-close-new-chat">关闭</button>
        </div>
        <div class="segmented-row" role="tablist" style="margin-bottom:0.85rem;">
          <button type="button" class="seg-btn" data-new-chat-mode="direct" aria-pressed="${!isGroup}">发起单聊</button>
          <button type="button" class="seg-btn" data-new-chat-mode="group" aria-pressed="${isGroup}">创建群聊</button>
        </div>
        ${
          !isGroup
            ? `<div style="display:grid;gap:0.65rem;">
                 <div class="field-row">
                   <label class="field-label" for="new-dm-user-id">对方用户 UUID</label>
                   <input id="new-dm-user-id" class="field-control" type="text" value="${escapeHtml(this.newDirectUserId)}" placeholder="输入对方 UUID（或在联系人列表中一键发起）" />
                 </div>
                 <label style="display:inline-flex;align-items:center;gap:0.45rem;font-size:0.85rem;cursor:pointer;">
                   <input id="new-dm-e2ee" type="checkbox" ${this.newDirectE2ee ? "checked" : ""} />
                   <span>开启端到端加密（E2EE · X25519 + ML-KEM-768）</span>
                 </label>
                 ${this.newChatError ? `<p class="auth-error" role="alert">${escapeHtml(this.newChatError)}</p>` : ""}
                 <button type="button" class="btn-primary" id="btn-submit-new-dm" ${this.newChatBusy ? "disabled" : ""}>${this.newChatBusy ? "正在创建…" : "开始单聊"}</button>
               </div>`
            : `<div style="display:grid;gap:0.65rem;">
                 <div class="field-row">
                   <label class="field-label" for="new-group-title">群聊名称</label>
                   <input id="new-group-title" class="field-control" type="text" value="${escapeHtml(this.newGroupTitle)}" placeholder="例如：核心研发讨论群" maxlength="128" />
                 </div>
                 <div class="field-row">
                   <span class="field-label">选择初始成员（已选 ${this.newGroupMemberIds.size} 人）</span>
                   <div style="display:grid;gap:0.4rem;max-height:180px;overflow:auto;">${friendCheckboxes}</div>
                 </div>
                 <label style="display:inline-flex;align-items:center;gap:0.45rem;font-size:0.85rem;cursor:pointer;">
                   <input id="new-group-e2ee" type="checkbox" ${this.newGroupE2ee ? "checked" : ""} />
                   <span>开启群组端到端加密（E2EE · SenderKeys，开启后与远程沙箱互斥）</span>
                 </label>
                 ${this.newChatError ? `<p class="auth-error" role="alert">${escapeHtml(this.newChatError)}</p>` : ""}
                 <button type="button" class="btn-primary" id="btn-submit-new-group" ${this.newChatBusy ? "disabled" : ""}>${this.newChatBusy ? "正在创建…" : "创建群聊"}</button>
               </div>`
        }
      </dialog>
      </div>
    `;
  }

  private bindContactsAndNewChatEvents(): void {
    const openNewChat = (): void => {
      this.showNewChatDialog = true;
      this.newChatError = "";
      this.render();
      if (!this.contactsLoaded && !this.contactsLoading && this.status?.logged_in) {
        void this.refreshContacts();
      }
    };
    this.root.querySelector<HTMLButtonElement>("#btn-open-new-chat")?.addEventListener("click", openNewChat);
    this.root.querySelector<HTMLButtonElement>("#btn-contacts-new-chat")?.addEventListener("click", openNewChat);
    this.root.querySelector<HTMLButtonElement>("#btn-refresh-contacts")?.addEventListener("click", () => {
      void this.refreshContacts();
    });
    this.root.querySelector<HTMLInputElement>("#add-friend-user-id")?.addEventListener("input", (e) => {
      this.addFriendUserId = (e.target as HTMLInputElement).value;
    });
    this.root.querySelector<HTMLInputElement>("#add-friend-note")?.addEventListener("input", (e) => {
      this.addFriendNote = (e.target as HTMLInputElement).value;
    });
    this.root.querySelector<HTMLButtonElement>("#btn-send-friend-req")?.addEventListener("click", async () => {
      try {
        await this.bridge.sendFriendRequest(this.addFriendUserId, this.addFriendNote);
        this.addFriendUserId = "";
        this.addFriendNote = "";
        this.showToast("已发送好友申请");
        await this.refreshContacts();
      } catch (err) {
        this.contactsError = err instanceof Error ? err.message : String(err);
        this.render();
      }
    });
    this.root.querySelectorAll<HTMLButtonElement>("[data-friend-respond]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const reqId = btn.dataset.friendReqId;
        const action = btn.dataset.friendRespond === "accept" ? "accept" : "reject";
        if (!reqId) return;
        try {
          await this.bridge.respondFriendRequest(reqId, action);
          this.showToast(action === "accept" ? "已同意好友申请" : "已拒绝好友申请");
          await this.refreshContacts();
        } catch (err) {
          this.contactsError = err instanceof Error ? err.message : String(err);
          this.render();
        }
      });
    });
    this.root.querySelectorAll<HTMLButtonElement>("[data-start-dm]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const uid = btn.dataset.startDm;
        const name = btn.dataset.startDmName;
        const e2ee = btn.dataset.startDmE2ee === "true";
        if (!uid) return;
        try {
          const conv = await this.bridge.createDirectConversation(uid, e2ee, name);
          await this.refreshAll();
          this.activeTab = "chat";
          this.activeConvId = conv.id;
          this.mobileInThread = true;
          this.messages = await this.bridge.listMessages(conv.id);
          this.render();
        } catch (err) {
          this.contactsError = err instanceof Error ? err.message : String(err);
          this.render();
        }
      });
    });

    // 新建会话 / 群聊弹窗事件
    this.root.querySelector<HTMLElement>("#new-chat-backdrop")?.addEventListener("click", (e) => {
      if (e.target === e.currentTarget) {
        this.showNewChatDialog = false;
        this.newChatError = "";
        this.render();
      }
    });
    this.root.querySelector<HTMLButtonElement>("#btn-close-new-chat")?.addEventListener("click", () => {
      this.showNewChatDialog = false;
      this.newChatError = "";
      this.render();
    });
    this.root.querySelectorAll<HTMLButtonElement>("[data-new-chat-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        this.newChatMode = btn.dataset.newChatMode === "group" ? "group" : "direct";
        this.newChatError = "";
        this.render();
      });
    });
    this.root.querySelector<HTMLInputElement>("#new-dm-user-id")?.addEventListener("input", (e) => {
      this.newDirectUserId = (e.target as HTMLInputElement).value;
    });
    this.root.querySelector<HTMLInputElement>("#new-dm-e2ee")?.addEventListener("change", (e) => {
      this.newDirectE2ee = (e.target as HTMLInputElement).checked;
    });
    this.root.querySelector<HTMLInputElement>("#new-group-title")?.addEventListener("input", (e) => {
      this.newGroupTitle = (e.target as HTMLInputElement).value;
    });
    this.root.querySelector<HTMLInputElement>("#new-group-e2ee")?.addEventListener("change", (e) => {
      this.newGroupE2ee = (e.target as HTMLInputElement).checked;
    });
    this.root.querySelectorAll<HTMLInputElement>("[data-group-member]").forEach((cb) => {
      cb.addEventListener("change", () => {
        const uid = cb.dataset.groupMember;
        if (!uid) return;
        if (cb.checked) this.newGroupMemberIds.add(uid);
        else this.newGroupMemberIds.delete(uid);
      });
    });
    this.root.querySelector<HTMLButtonElement>("#btn-submit-new-dm")?.addEventListener("click", async () => {
      if (this.newChatBusy) return;
      const uid = this.newDirectUserId.trim();
      if (!uid) {
        this.newChatError = "请输入对方用户 UUID";
        this.render();
        return;
      }
      this.newChatBusy = true;
      this.newChatError = "";
      this.render();
      try {
        const conv = await this.bridge.createDirectConversation(uid, this.newDirectE2ee);
        this.showNewChatDialog = false;
        this.newDirectUserId = "";
        await this.refreshAll();
        this.activeTab = "chat";
        this.activeConvId = conv.id;
        this.mobileInThread = true;
        this.messages = await this.bridge.listMessages(conv.id);
        this.showToast("已打开单聊会话");
      } catch (err) {
        this.newChatError = err instanceof Error ? err.message : String(err);
      } finally {
        this.newChatBusy = false;
        this.render();
      }
    });
    this.root.querySelector<HTMLButtonElement>("#btn-submit-new-group")?.addEventListener("click", async () => {
      if (this.newChatBusy) return;
      const title = this.newGroupTitle.trim();
      if (!title) {
        this.newChatError = "请输入群聊名称";
        this.render();
        return;
      }
      this.newChatBusy = true;
      this.newChatError = "";
      this.render();
      try {
        const conv = await this.bridge.createGroupConversation(
          title,
          Array.from(this.newGroupMemberIds),
          this.newGroupE2ee,
        );
        this.showNewChatDialog = false;
        this.newGroupTitle = "";
        this.newGroupMemberIds.clear();
        await this.refreshAll();
        this.activeTab = "chat";
        this.activeConvId = conv.id;
        this.mobileInThread = true;
        this.messages = await this.bridge.listMessages(conv.id);
        this.showToast(`已创建群聊「${conv.title}」`);
      } catch (err) {
        this.newChatError = err instanceof Error ? err.message : String(err);
      } finally {
        this.newChatBusy = false;
        this.render();
      }
    });
  }

  /** Stage 9 量子保险箱：沿用现有逐次渲染后按 data-* 绑定事件的风格。 */
  private bindVaultEvents(): void {
    const bindValue = (selector: string, apply: (value: string) => void): void => {
      const el = this.root.querySelector<HTMLInputElement>(selector);
      el?.addEventListener("input", () => apply(el.value));
    };
    bindValue("#vault-upload-path", (value) => {
      this.vaultUploadPath = value;
    });
    bindValue("#vault-upload-name", (value) => {
      this.vaultUploadName = value;
    });
    bindValue("#vault-output-path", (value) => {
      this.vaultOutputPath = value;
    });
    bindValue("#vault-recipient-user-id", (value) => {
      this.vaultRecipientUserId = value;
    });
    bindValue("#vault-recipient-device-id", (value) => {
      this.vaultRecipientDeviceId = value;
    });
    bindValue("#vault-peer-user-id", (value) => {
      this.vaultPeerUserId = value;
    });
    this.root.querySelectorAll<HTMLInputElement>("[data-vault-share-output]").forEach((input) => {
      input.addEventListener("input", () => {
        const grantId = input.dataset.vaultShareOutput;
        if (grantId) this.vaultShareOutputPaths.set(grantId, input.value);
      });
    });

    this.root
      .querySelector<HTMLButtonElement>("#btn-vault-refresh")
      ?.addEventListener("click", () => {
        void this.loadVaultData();
      });
    this.root
      .querySelector<HTMLButtonElement>("[data-vault-dismiss-error]")
      ?.addEventListener("click", () => {
        this.vaultError = "";
        this.render();
      });
    this.root
      .querySelector<HTMLButtonElement>("[data-vault-publish]")
      ?.addEventListener("click", () => {
        void this.publishVaultKey();
      });
    this.root
      .querySelector<HTMLFormElement>("#vault-upload-form")
      ?.addEventListener("submit", (event) => {
        event.preventDefault();
        void this.uploadVaultFile();
      });
    this.root.querySelectorAll<HTMLButtonElement>("[data-vault-download-file]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const fileId = btn.dataset.vaultDownloadFile;
        if (fileId) void this.downloadVaultFile(fileId);
      });
    });
    this.root.querySelectorAll<HTMLButtonElement>("[data-vault-share-file]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const fileId = btn.dataset.vaultShareFile;
        if (fileId) void this.shareVaultFile(fileId);
      });
    });
    this.root
      .querySelector<HTMLFormElement>("#vault-peer-form")
      ?.addEventListener("submit", (event) => {
        event.preventDefault();
        void this.refreshVaultPeerKeys(false);
      });
    this.root
      .querySelector<HTMLButtonElement>("[data-vault-accept-key-change]")
      ?.addEventListener("click", () => {
        void this.refreshVaultPeerKeys(true);
      });
    this.root
      .querySelector<HTMLButtonElement>("[data-vault-dismiss-key-change]")
      ?.addEventListener("click", () => {
        this.vaultKeyChange = null;
        this.render();
      });
    this.root.querySelectorAll<HTMLButtonElement>("[data-vault-verify-user]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const userId = btn.dataset.vaultVerifyUser;
        const deviceId = btn.dataset.vaultVerifyDevice;
        if (userId && deviceId) void this.verifyVaultPeerKey(userId, deviceId);
      });
    });
    this.root.querySelectorAll<HTMLButtonElement>("[data-vault-shares-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const tab: VaultShareDirection =
          btn.dataset.vaultSharesTab === "sent" ? "sent" : "received";
        if (this.vaultShareTab === tab) return;
        this.vaultShareTab = tab;
        this.render();
      });
    });
    this.root
      .querySelectorAll<HTMLFormElement>("[data-vault-share-download-form]")
      .forEach((form) => {
        form.addEventListener("submit", (event) => {
          event.preventDefault();
          const grantId = form.dataset.vaultShareDownloadForm;
          if (grantId) void this.downloadSharedVaultFile(grantId);
        });
      });
    this.root.querySelectorAll<HTMLButtonElement>("[data-vault-revoke-grant]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const grantId = btn.dataset.vaultRevokeGrant;
        if (grantId) void this.revokeVaultShare(grantId);
      });
    });
  }
}
