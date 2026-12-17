/**
 * 模块职责: 语梭 Yusuo 桌面端与移动端一体化响应式工作台壳层（登录/TLS切换、聊天+FTS5检索、5GB云盘、云端AI、超管控制台、设置与安全）。
 * 关键依赖: CoreBridge, renderSafeMarkdown, escapeHtml。
 * 安全不变量: 所有用户文本与代码片段均经 escapeHtml / renderSafeMarkdown 净化；切换抗量子 TLS 强制经原生 <dialog> 确认并退回登录页。
 */

import type {
  AttachmentMeta,
  ConversationDraft,
  CoreBridge,
  LocalConversation,
  LocalMessage,
  SearchHit,
  SystemStatus,
  TlsProfile,
} from "../bridge/core-bridge";
import { escapeHtml, renderSafeMarkdown } from "../utils/markdown";

type ActiveTab = "chat" | "drive" | "ai" | "admin" | "settings";
type ThemeChoice = "system" | "light" | "dark";

const COMPOSER_HEIGHT_KEY = "yusuo-composer-height";
const COMPOSER_MIN_HEIGHT = 48;
const COMPOSER_MAX_HEIGHT = 340;
const MENTION_CANDIDATES: ReadonlyArray<{ id: string; label: string; groupOnly?: boolean }> = [
  { id: "all", label: "所有人", groupOnly: true },
  { id: "peer-1", label: "安全审计" },
  { id: "peer-2", label: "部署脚本助手" },
  { id: "peer-ops", label: "运维值守节点" },
];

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
  private showLoginScreen = false;
  private mobileInThread = false;
  private conversations: LocalConversation[] = [];
  private activeConvId: string | null = null;
  private messages: LocalMessage[] = [];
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
  private previewMedia: { kind: "image" | "video"; url: string; fileName: string } | null = null;
  private dragDepth = 0;
  private toastTimer: number | null = null;
  private toastText = "";

  constructor(root: HTMLElement, bridge: CoreBridge) {
    this.root = root;
    this.bridge = bridge;
  }

  private isSuperAdmin(): boolean {
    return this.status?.current_role === "super_admin";
  }

  public async mount(): Promise<void> {
    window.addEventListener("storage", (event) => {
      if (event.key === "color-scheme") {
        applyThemeChoice(readStoredTheme());
        this.render();
      }
    });
    await this.refreshAll(true);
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
      if (!meta || this.mediaObjectUrls.has(meta.object_id)) continue;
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

  private async refreshAll(markInitialActiveRead = false): Promise<void> {
    const [status, convs, draftsList] = await Promise.all([
      this.bridge.getSystemStatus(),
      this.bridge.listConversations(),
      this.bridge.listDrafts(),
    ]);
    this.status = status;
    // SECURITY: 普通用户严禁停留在超管控制面板
    if (!this.isSuperAdmin() && this.activeTab === "admin") {
      this.activeTab = "chat";
    }
    this.conversations = convs;
    this.drafts = new Map(draftsList.map((d) => [d.conversation_id, d]));

    if (!this.activeConvId && convs.length > 0) {
      this.activeConvId = convs[0].id;
    }
    if (markInitialActiveRead && this.activeConvId && window.innerWidth > 860) {
      await this.bridge.markConversationRead(this.activeConvId);
      this.conversations = await this.bridge.listConversations();
    }
    if (this.activeConvId) {
      this.messages = await this.bridge.listMessages(this.activeConvId, 100);
      await this.hydrateMessageMediaUrls(this.messages);
    }
    this.render();
  }

  private async selectConversation(convId: string): Promise<void> {
    this.activeConvId = convId;
    this.mobileInThread = true;
    this.showAttachMenu = false;
    this.showMentionStrip = false;
    // 已读即立刻消除未读气泡与 @我 提醒
    await this.bridge.markConversationRead(convId);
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
    const serverUrl = st?.server_url ?? "https://yusuo.online";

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

          <div class="field-row">
            <label class="field-label" for="login-server">服务端入口（支持域名与 IP 双协议）</label>
            <input id="login-server" class="field-control" type="url" value="${escapeHtml(serverUrl)}" />
          </div>

          <div class="field-row">
            <span class="field-label">传输层抗量子 TLS 算法选择</span>
            <div class="segmented-row" role="group" aria-label="抗量子 TLS 传输栈">
              <button type="button" class="seg-btn" data-login-tls="x25519mlkem768" aria-pressed="${currentTls === "x25519mlkem768"}">
                X25519MLKEM768 (:443 推荐)
              </button>
              <button type="button" class="seg-btn" data-login-tls="x25519-polarlac" aria-pressed="${currentTls === "x25519-polarlac"}">
                X25519 + Polar-LAC (:8443 实验)
              </button>
            </div>
          </div>

          <div class="field-row">
            <label class="field-label" for="login-user">账号</label>
            <input id="login-user" class="field-control" type="text" value="admin" autocomplete="username" />
          </div>

          <div class="field-row">
            <label class="field-label" for="login-pass">口令</label>
            <input id="login-pass" class="field-control" type="password" placeholder="输入账号密码或进入本地离线模式" autocomplete="current-password" />
          </div>

          <div style="display:flex;gap:0.55rem;flex-wrap:wrap;margin-top:0.35rem;">
            <button type="button" class="btn-primary" id="btn-enter-workspace" style="flex:1;">
              确认 TLS 配置并进入工作台
            </button>
          </div>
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
              : (c.last_message_preview ?? "暂无消息");

            return `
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
            `;
          })
          .join("");

    return `
      <aside class="conv-sidebar" aria-label="会话列表与离线搜索">
        <div class="sidebar-header">
          <div class="sidebar-top-row">
            <h2 class="sidebar-title">消息</h2>
            <span class="conv-meta" title="本地统一增量同步游标">sync #${this.status?.local_sync_cursor ?? 0}</span>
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

  private renderChatMain(): string {
    const conv = this.conversations.find((c) => c.id === this.activeConvId);
    if (!conv) {
      return `<section class="main-pane"><div class="page-scroll"><p>请选择左侧会话开始沟通。</p></div></section>`;
    }
    const draftText = this.drafts.get(conv.id)?.draft_text ?? "";
    const msgHtml = this.messages
      .map((m, idx) => {
        const isSelf = m.sender_id === "self" || m.sender_id === "local-self";
        const isLatest = idx === this.messages.length - 1;
        const recalled = m.recalled_at_ms !== null;
        let reactionsHtml = "";
        if (m.reactions_json) {
          try {
            const parsed = JSON.parse(m.reactions_json) as Array<{ emoji: string; count: number }>;
            reactionsHtml = parsed
              .map(
                (r) =>
                  `<span class="reaction-chip">${escapeHtml(r.emoji)} ${r.count}</span>`,
              )
              .join("");
          } catch {
            reactionsHtml = "";
          }
        }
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
          if (attMeta.kind === "image") {
            bubbleInnerHtml = `
              <div class="att-media-card">
                ${
                  mediaUrl
                    ? `<button type="button" class="att-image-btn" data-preview-kind="image" data-preview-oid="${escapeHtml(attMeta.object_id)}" data-preview-name="${escapeHtml(attMeta.file_name)}" aria-label="点击在线放大预览图片 ${escapeHtml(attMeta.file_name)}">
                         <img class="att-image-thumb" src="${mediaUrl}" alt="${escapeHtml(attMeta.file_name)}" loading="lazy" />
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
        } else {
          bubbleInnerHtml = renderSafeMarkdown(m.content_plain ?? "");
        }

        return `
          <article class="msg-row ${isSelf ? "is-self" : ""} ${isLatest ? "is-latest" : ""}" ${isLatest ? 'tabindex="-1"' : ""}>
            <div class="msg-head">
              <span>${escapeHtml(m.sender_name || m.sender_id)}</span>
              <span>${formatClock(m.created_at_ms)}</span>
              <span>${originLabel}</span>
            </div>
            <div class="msg-bubble">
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

    const attachMenuHtml = this.showAttachMenu
      ? `
        <div class="attach-menu" role="menu" aria-label="选择发送附件类型">
          <button type="button" class="attach-menu-item" id="btn-pick-media" role="menuitem">🖼️ 发送图片 / 视频</button>
          <button type="button" class="attach-menu-item" id="btn-pick-file" role="menuitem">📎 发送文件（≤100 MiB）</button>
        </div>
      `
      : "";

    return `
      <section class="main-pane" id="chat-drop-zone" aria-label="对话详情">
        <div class="drop-overlay" aria-hidden="true">
          <div class="drop-overlay-card">
            <span style="font-size:1.8rem;">📥</span>
            <span class="drop-overlay-title">松开鼠标自动发送图片、视频或文件</span>
            <span class="drop-overlay-sub">图片与视频支持在线预览 · 单文件上限 100 MiB</span>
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
            <button type="button" class="btn-secondary" id="btn-toggle-pin">
              ${conv.is_pinned ? "取消置顶" : "置顶会话"}
            </button>
            <button type="button" class="btn-secondary" id="btn-toggle-mute">
              ${conv.muted_until_ms ? "恢复提醒" : "免打扰"}
            </button>
          </div>
        </header>

        <div class="message-stream" id="message-stream" role="log" aria-live="polite">
          ${msgHtml}
        </div>

        <div class="composer-shell">
          <div class="composer-resizer" id="composer-resizer" role="separator" aria-orientation="horizontal" aria-label="上下拖拽调整消息输入栏高度" title="上下拖拽调整输入栏高度"></div>
          ${mentionStripHtml}
          <div class="composer-toolbar">
            <button type="button" class="btn-attach-plus" id="btn-attach-plus" aria-label="添加图片、视频或文件" aria-expanded="${this.showAttachMenu}" title="发送图片、视频或文件">＋</button>
            <button type="button" class="btn-secondary" id="btn-toggle-mention" aria-pressed="${this.showMentionStrip}" title="展开横版 @提及栏">@ 提及</button>
            <span style="font-size:0.74rem;color:var(--text-muted);margin-inline-start:auto;">支持拖入图片 / 视频 / 文件自动发送</span>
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
    return `
      <section class="main-pane" aria-label="5 GB 个人云盘">
        <header class="pane-header">
          <div>
            <h1 class="pane-title">个人 5 GB 永久云盘</h1>
            <div class="pane-subtitle">访问模式：server_proxy（私有读写桶，仅服务端内网代理，客户端零直连暴露）</div>
          </div>
          <button type="button" class="btn-primary" id="btn-drive-hint">发起分片上传</button>
        </header>
        <div class="page-scroll">
          <div class="panel-section">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:0.75rem;">
              <strong>配额使用概览（PostgreSQL FOR UPDATE 强一致行锁）</strong>
              <span style="font-family:var(--font-mono);font-size:0.84rem;">0.62 GiB / 5.00 GiB</span>
            </div>
            <div class="meter-track"><div class="meter-fill" style="inline-size:12.4%;"></div></div>
            <div class="panel-grid">
              <div class="stat-tile"><span class="stat-label">同用户 SHA-256 秒传</span><span class="stat-value">已启用</span></div>
              <div class="stat-tile"><span class="stat-label">回收站保护期</span><span class="stat-value">14 天</span></div>
              <div class="stat-tile"><span class="stat-label">量子保险箱密文</span><span class="stat-value">X25519+ML-KEM</span></div>
            </div>
          </div>
        </div>
      </section>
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
        </header>
        <div class="message-stream">${items}</div>
        <form class="composer-bar" id="ai-form">
          <input id="ai-input" class="field-control" style="flex:1;" type="text" placeholder="向云端 AI 提问（代码评审、运维排障、总结）..." value="${escapeHtml(this.aiPrompt)}" />
          <button type="submit" class="btn-primary">发送</button>
        </form>
      </section>
    `;
  }

  private renderAdminView(): string {
    return `
      <section class="main-pane" aria-label="超级管理员控制台">
        <header class="pane-header">
          <div>
            <h1 class="pane-title">超级管理员控制台</h1>
            <div class="pane-subtitle">所有写操作强校验 Ed25519 + ML-DSA-65 二次签名并落盘不可篡改审计表</div>
          </div>
        </header>
        <div class="page-scroll">
          <div class="panel-section">
            <h2 style="font-size:0.96rem;">100 GB 私有对象存储四级水位与服务健康</h2>
            <div class="panel-grid">
              <div class="stat-tile"><span class="stat-label">对象存储模式</span><span class="stat-value">server_proxy</span></div>
              <div class="stat-tile"><span class="stat-label">总桶水位状态</span><span class="stat-value" style="color:var(--accent-secure);">normal (18.4%)</span></div>
              <div class="stat-tile"><span class="stat-label">APScheduler 清理引擎</span><span class="stat-value">5 Jobs 运行中</span></div>
              <div class="stat-tile"><span class="stat-label">最后 1 个活跃超管保护</span><span class="stat-value">已锁定</span></div>
            </div>
          </div>
          <div class="panel-section">
            <h2 style="font-size:0.96rem;">唯一云端 OpenAI 兼容提供商热配置（无需重启）</h2>
            <div class="panel-grid">
              <div class="field-row">
                <label class="field-label" for="admin-base-url">Base URL</label>
                <input id="admin-base-url" class="field-control" value="https://api.deepseek.com/v1" />
              </div>
              <div class="field-row">
                <label class="field-label" for="admin-model">默认模型</label>
                <input id="admin-model" class="field-control" value="deepseek-chat" />
              </div>
            </div>
            <div style="display:flex;gap:0.55rem;flex-wrap:wrap;">
              <button type="button" class="btn-primary" id="btn-admin-save-hint">经 ML-DSA 二次签名保存并热生效</button>
              <button type="button" class="btn-secondary" id="btn-admin-cleanup-hint">触发 SOP 2 立即清理</button>
            </div>
          </div>
        </div>
      </section>
    `;
  }

  private renderSettingsView(): string {
    const st = this.status;
    const theme = readStoredTheme();
    const isDesktop = st?.platform !== "mobile";
    const cacheUsed = formatBytes(st?.media_cache.used_bytes ?? 0);
    const cacheCap = formatBytes(st?.media_cache.cap_bytes ?? 0);

    return `
      <section class="main-pane" aria-label="安全与客户端设置">
        <header class="pane-header">
          <div>
            <h1 class="pane-title">安全、传输栈与本机能力</h1>
            <div class="pane-subtitle">运行形态：${isDesktop ? "桌面端 (Tauri v2 Desktop)" : "移动端 (Tauri v2 Mobile 静态链接)"}</div>
          </div>
        </header>
        <div class="page-scroll">
          <div class="panel-section">
            <h2 style="font-size:0.96rem;">界面外观（跟随系统 / 浅色 / 深色）</h2>
            <div class="segmented-row" role="group" aria-label="界面主题选择">
              <button type="button" class="seg-btn" data-theme="system" aria-pressed="${theme === "system"}">跟随系统</button>
              <button type="button" class="seg-btn" data-theme="light" aria-pressed="${theme === "light"}">浅色模式</button>
              <button type="button" class="seg-btn" data-theme="dark" aria-pressed="${theme === "dark"}">深色模式</button>
            </div>
          </div>

          <div class="panel-section">
            <h2 style="font-size:0.96rem;">抗量子 TLS 1.3 传输栈切换</h2>
            <p style="margin:0;font-size:0.84rem;color:var(--text-secondary);">
              当前激活：<code class="md-inline-code">${escapeHtml(st?.tls_profile ?? "x25519mlkem768")}</code>。
              切换算法将优雅断开旧连接并退回登录页重连，本地 SQLite 聊天记录与草稿 100% 保留。
            </p>
            <div class="segmented-row">
              <button type="button" class="seg-btn" data-request-tls="x25519mlkem768" aria-pressed="${st?.tls_profile === "x25519mlkem768"}">
                X25519MLKEM768 (:443)
              </button>
              <button type="button" class="seg-btn" data-request-tls="x25519-polarlac" aria-pressed="${st?.tls_profile === "x25519-polarlac"}">
                X25519 + Polar-LAC (:8443)
              </button>
            </div>
          </div>

          <div class="panel-section">
            <h2 style="font-size:0.96rem;">${isDesktop ? "桌面可编程本地 API 与内置 MCP Server" : "移动端静态链接合规与存储护栏"}</h2>
            <div class="panel-grid">
              <div class="stat-tile">
                <span class="stat-label">${isDesktop ? "本地监听地址（仅 127.0.0.1）" : "本地监听端口"}</span>
                <span class="stat-value">${escapeHtml(st?.local_api_address ?? "已禁用（零端口合规）")}</span>
              </div>
              <div class="stat-tile">
                <span class="stat-label">本地媒体 LRU 缓存</span>
                <span class="stat-value">${cacheUsed} / ${cacheCap}</span>
              </div>
            </div>
            <div>
              <button type="button" class="btn-danger" id="btn-clear-cache">一键清空本地媒体缓存</button>
            </div>
          </div>
        </div>
      </section>
    `;
  }

  private renderMainContent(): string {
    switch (this.activeTab) {
      case "chat":
        return this.renderChatMain();
      case "drive":
        return this.renderDriveView();
      case "ai":
        return this.renderAiView();
      case "admin":
        return this.isSuperAdmin() ? this.renderAdminView() : this.renderChatMain();
      case "settings":
        return this.renderSettingsView();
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

    this.root.innerHTML = `
      <div class="yusuo-shell" data-view="${this.activeTab}" data-mobile-thread="${this.mobileInThread}">
        <nav class="nav-rail" aria-label="主导航">
          <div class="brand-mark" aria-hidden="true">语</div>
          <div class="nav-group">
            <button type="button" class="nav-btn" data-nav="chat" aria-current="${this.activeTab === "chat" ? "page" : "false"}">
              <span aria-hidden="true">💬</span><span>消息</span>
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

      ${this.toastText ? `<div class="toast-banner" role="status">${escapeHtml(this.toastText)}</div>` : ""}
    `;

    this.bindWorkspaceEvents();
  }

  private bindLoginEvents(): void {
    this.root.querySelectorAll<HTMLButtonElement>("[data-login-tls]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const target = btn.dataset.loginTls as TlsProfile;
        await this.bridge.switchTlsProfile(target);
        this.status = await this.bridge.getSystemStatus();
        this.render();
      });
    });

    this.root.querySelector<HTMLButtonElement>("#btn-enter-workspace")?.addEventListener("click", () => {
      this.showLoginScreen = false;
      this.render();
      this.showToast(`已启用 ${this.status?.tls_profile ?? "x25519mlkem768"} 通道进入工作台`);
    });
  }

  private bindWorkspaceEvents(): void {
    // 导航切换
    this.root.querySelectorAll<HTMLButtonElement>("[data-nav]").forEach((btn) => {
      btn.addEventListener("click", () => {
        this.activeTab = btn.dataset.nav as ActiveTab;
        if (this.activeTab === "chat") {
          this.mobileInThread = false;
        }
        this.render();
      });
    });

    this.root.querySelector<HTMLButtonElement>("#btn-rail-tls")?.addEventListener("click", () => {
      this.activeTab = "settings";
      this.render();
    });

    // 移动端返回会话列表
    this.root.querySelector<HTMLButtonElement>("#btn-mobile-back")?.addEventListener("click", () => {
      this.mobileInThread = false;
      this.render();
    });

    // 会话选择
    this.root.querySelectorAll<HTMLButtonElement>("[data-conv-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const cid = btn.dataset.convId;
        if (cid) {
          void this.selectConversation(cid);
        }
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
        if (composer.value.endsWith("@") && !this.showMentionStrip) {
          this.showMentionStrip = true;
          const pos = composer.selectionStart;
          this.render();
          const refreshed = this.root.querySelector<HTMLTextAreaElement>("#composer-input");
          if (refreshed) {
            refreshed.focus();
            refreshed.setSelectionRange(pos, pos);
          }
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
      this.render();
      this.root.querySelector<HTMLTextAreaElement>("#composer-input")?.focus();
    });

    this.root.querySelectorAll<HTMLButtonElement>("[data-insert-mention]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const label = btn.dataset.insertMention;
        const input = this.root.querySelector<HTMLTextAreaElement>("#composer-input");
        if (!label || !input || !this.activeConvId) return;
        const base = input.value.endsWith("@") ? input.value.slice(0, -1) : input.value;
        const next = `${base}@${label} `;
        input.value = next;
        void this.bridge.setDraft(this.activeConvId, next);
        this.showMentionStrip = false;
        this.render();
        const refreshed = this.root.querySelector<HTMLTextAreaElement>("#composer-input");
        if (refreshed) {
          refreshed.focus();
          refreshed.setSelectionRange(next.length, next.length);
        }
      });
    });

    // + 号附件菜单与文件/图片视频选择
    this.root.querySelector<HTMLButtonElement>("#btn-attach-plus")?.addEventListener("click", () => {
      this.showAttachMenu = !this.showAttachMenu;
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

    this.root.querySelector<HTMLFormElement>("#composer-form")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = this.root.querySelector<HTMLTextAreaElement>("#composer-input");
      if (!input || !this.activeConvId || !input.value.trim()) return;
      await this.bridge.sendMessage(this.activeConvId, input.value.trim());
      await this.refreshAll();
      this.scrollLatestIntoViewFallback();
    });

    // AI 面板交互
    this.root.querySelector<HTMLFormElement>("#ai-form")?.addEventListener("submit", (e) => {
      e.preventDefault();
      const input = this.root.querySelector<HTMLInputElement>("#ai-input");
      if (!input || !input.value.trim()) return;
      const q = input.value.trim();
      this.aiTranscript.push({ role: "user", text: q });
      this.aiTranscript.push({
        role: "assistant",
        text: `已收到请求（\`${q.slice(0, 32)}\`）。连接真实云端后将经 \`POST /v1/ai/chat\` 流式返回模型输出。`,
      });
      this.aiPrompt = "";
      this.render();
    });

    // 云盘/超管演示反馈
    this.root.querySelector<HTMLButtonElement>("#btn-drive-hint")?.addEventListener("click", () => {
      this.showToast("将通过 POST /v1/files/uploads/init 经服务端内网代理写入私有桶");
    });
    this.root.querySelector<HTMLButtonElement>("#btn-admin-save-hint")?.addEventListener("click", () => {
      this.showToast("已触发 PUT /v1/admin/ai-config（需设备 Ed25519 + ML-DSA-65 二次签名）");
    });
    this.root.querySelector<HTMLButtonElement>("#btn-admin-cleanup-hint")?.addEventListener("click", () => {
      this.showToast("已触发 POST /v1/admin/system/cleanup-now 双层清理任务");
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
  }
}
