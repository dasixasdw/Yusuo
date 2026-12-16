import { initQuantumEmblem } from "./quantum-emblem.js?v=20261217c";

const DEFAULT_REPO = "dasixasdw/Yusuo";
const CACHE_KEY = "yusuo_github_release_cache_v1";
const CACHE_TTL_MS = 10 * 60 * 1000;

const PLATFORM_LABELS = {
  windows: "Windows",
  macos: "macOS",
  android: "Android",
  ios: "iOS",
};

const PLATFORM_PATTERNS = {
  windows: [/\.(msi|exe)$/i, /(win|windows).*\.(zip|msix|7z)$/i],
  macos: [/\.(dmg|pkg)$/i, /(mac|macos|darwin|osx).*\.(zip|tar\.gz)$/i],
  android: [/\.(apk|aab)$/i],
  ios: [/\.ipa$/i],
};

function detectPlatform(filename) {
  for (const [platform, patterns] of Object.entries(PLATFORM_PATTERNS)) {
    if (patterns.some((pattern) => pattern.test(filename))) {
      return platform;
    }
  }
  return null;
}

function detectVisitorPlatform() {
  const ua = navigator.userAgent || "";
  const platformHint = navigator.userAgentData?.platform || navigator.platform || "";
  const combined = `${platformHint} ${ua}`;

  if (/android/i.test(combined)) return "android";
  if (/iphone|ipad|ipod/i.test(combined)) return "ios";
  if (/mac/i.test(combined)) return "macos";
  if (/win/i.test(combined)) return "windows";
  return null;
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "";
  const units = ["B", "KB", "MB", "GB"];
  let value = bytes;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  return `${value.toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

function formatDate(isoString) {
  if (!isoString) return null;
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return null;
  return new Intl.DateTimeFormat("zh-CN", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).format(date);
}

async function fetchWithTimeout(url, options = {}, timeoutMs = 6000) {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    window.clearTimeout(timer);
  }
}

async function loadStaticManifest() {
  const response = await fetchWithTimeout("./data/latest-release.json", { cache: "no-cache" }, 4000);
  if (!response.ok) throw new Error(`Manifest HTTP ${response.status}`);
  return response.json();
}

function readCachedLiveManifest(repo) {
  try {
    const raw = window.sessionStorage.getItem(CACHE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    if (parsed.repo !== repo) return null;
    if (Date.now() - parsed.fetchedAt > CACHE_TTL_MS) return null;
    return parsed.manifest;
  } catch {
    return null;
  }
}

function writeCachedLiveManifest(repo, manifest) {
  try {
    window.sessionStorage.setItem(
      CACHE_KEY,
      JSON.stringify({ repo, fetchedAt: Date.now(), manifest }),
    );
  } catch {
    // Ignore storage limitations.
  }
}

async function fetchLiveFromGitHub(repo) {
  const headers = { Accept: "application/vnd.github+json" };
  const baseHtml = `https://github.com/${repo}`;

  const [relRes, tagsRes] = await Promise.all([
    fetchWithTimeout(`https://api.github.com/repos/${repo}/releases/latest`, { headers }, 6000),
    fetchWithTimeout(`https://api.github.com/repos/${repo}/tags?per_page=8`, { headers }, 6000),
  ]);

  let recentTags = [];
  if (tagsRes.ok) {
    const rawTags = await tagsRes.json();
    if (Array.isArray(rawTags)) {
      recentTags = rawTags
        .filter((item) => item && item.name)
        .map((item) => ({
          name: item.name,
          commit_sha: (item.commit?.sha || "").slice(0, 7),
          url: `${baseHtml}/releases/tag/${encodeURIComponent(item.name)}`,
        }));
    }
  }

  if (relRes.ok) {
    const rel = await relRes.json();
    const platforms = { windows: null, macos: null, android: null, ios: null };
    const assets = [];

    for (const asset of rel.assets || []) {
      const platform = detectPlatform(asset.name || "");
      const entry = {
        name: asset.name,
        size: Number(asset.size) || 0,
        download_url: asset.browser_download_url,
        github_url: asset.browser_download_url,
        digest: asset.digest || null,
        platform,
      };
      assets.push(entry);
      if (platform && !platforms[platform]) {
        platforms[platform] = entry;
      }
    }

    return {
      repository: repo,
      source: "github_live_release",
      synced_at: new Date().toISOString(),
      has_release: true,
      tag_name: rel.tag_name,
      release_name: rel.name || rel.tag_name,
      published_at: rel.published_at || rel.created_at || null,
      prerelease: Boolean(rel.prerelease),
      html_url: rel.html_url || `${baseHtml}/releases/tag/${encodeURIComponent(rel.tag_name)}`,
      tags_url: `${baseHtml}/tags`,
      body: (rel.body || "").trim(),
      recent_tags: recentTags,
      platforms,
      assets,
    };
  }

  if (recentTags.length > 0) {
    const latest = recentTags[0];
    return {
      repository: repo,
      source: "github_live_tag",
      synced_at: new Date().toISOString(),
      has_release: true,
      tag_name: latest.name,
      release_name: latest.name,
      published_at: null,
      prerelease: false,
      html_url: latest.url,
      tags_url: `${baseHtml}/tags`,
      body: `已从 GitHub 同步最新标签 ${latest.name}（commit ${latest.commit_sha}）。发布附带安装包的 Release 后，各平台下载按钮将自动启用。`,
      recent_tags: recentTags,
      platforms: { windows: null, macos: null, android: null, ios: null },
      assets: [],
    };
  }

  if (relRes.status === 404 && (tagsRes.ok || tagsRes.status === 404)) {
    return {
      repository: repo,
      source: "github_live_empty",
      synced_at: new Date().toISOString(),
      has_release: false,
      tag_name: null,
      release_name: null,
      published_at: null,
      prerelease: false,
      html_url: `${baseHtml}/releases`,
      tags_url: `${baseHtml}/tags`,
      body: "已连通 GitHub 仓库，目前尚未推送首个版本标签。推送 Tag 并发布 Release 后，各端安装包会自动同步显示在这里。",
      recent_tags: [],
      platforms: { windows: null, macos: null, android: null, ios: null },
      assets: [],
    };
  }

  throw new Error(`GitHub API HTTP ${relRes.status}/${tagsRes.status}`);
}

function createExternalLink(text, href, className = "") {
  const anchor = document.createElement("a");
  anchor.textContent = text;
  anchor.href = href;
  anchor.target = "_blank";
  anchor.rel = "noopener noreferrer";
  if (className) anchor.className = className;
  return anchor;
}

function renderRelease(manifest, statusText, statusState) {
  const visitorPlatform = detectVisitorPlatform();
  const repo = manifest.repository || DEFAULT_REPO;

  const heroTag = document.getElementById("hero-tag");
  const heroStatus = document.getElementById("hero-sync-status");
  const heroDlLink = document.getElementById("hero-dl-link");
  const heroHint = document.getElementById("hero-platform-hint");

  const releaseDate = document.getElementById("release-date");
  const releasePageLink = document.getElementById("release-page-link");
  const releaseTitle = document.getElementById("release-title");
  const releaseSourceBadge = document.getElementById("release-source-badge");
  const releaseNotes = document.getElementById("release-notes");
  const platformGrid = document.getElementById("platform-grid");
  const assetsList = document.getElementById("assets-list");
  const tagsList = document.getElementById("tags-list");

  heroTag.textContent = manifest.tag_name || "预备发布";
  heroStatus.textContent = statusText;
  heroStatus.dataset.state = statusState;
  releaseSourceBadge.textContent = statusText;

  const publishedText = formatDate(manifest.published_at);
  const syncedText = formatDate(manifest.synced_at);
  if (publishedText) {
    releaseDate.textContent = `发布时间 ${publishedText}（同步自 ${repo}）`;
  } else if (syncedText) {
    releaseDate.textContent = `最近同步 ${syncedText}（仓库 ${repo}）`;
  } else {
    releaseDate.textContent = `同步来源 ${repo}`;
  }

  releasePageLink.href = manifest.html_url || `https://github.com/${repo}/releases`;
  releaseTitle.textContent = manifest.tag_name
    ? `${manifest.release_name || manifest.tag_name} 发行说明`
    : "发行说明";

  const platforms = manifest.platforms || {};
  const recommendedAsset = visitorPlatform ? platforms[visitorPlatform] : null;

  if (recommendedAsset?.download_url) {
    const label = PLATFORM_LABELS[visitorPlatform];
    const sizeText = formatBytes(recommendedAsset.size);
    heroDlLink.href = recommendedAsset.download_url;
    heroDlLink.target = "_blank";
    heroDlLink.rel = "noopener noreferrer";
    heroDlLink.textContent = `下载 ${label} 安装包${sizeText ? ` (${sizeText})` : ""}`;
    heroHint.textContent = `已识别当前设备为 ${label}，版本 ${manifest.tag_name}，文件 ${recommendedAsset.name}`;
  } else if (manifest.has_release && manifest.tag_name) {
    heroDlLink.href = manifest.html_url || `https://github.com/${repo}/releases`;
    heroDlLink.target = "_blank";
    heroDlLink.rel = "noopener noreferrer";
    heroDlLink.textContent = `查看 ${manifest.tag_name} 发行版`;
    heroHint.textContent = visitorPlatform
      ? `已识别当前设备为 ${PLATFORM_LABELS[visitorPlatform]}，当前标签暂未上传对应平台安装包`
      : "当前标签暂未上传安装包附件";
  } else {
    heroDlLink.href = "#downloads";
    heroDlLink.removeAttribute("target");
    heroDlLink.removeAttribute("rel");
    heroDlLink.textContent = "查看各平台下载状态";
    heroHint.textContent = visitorPlatform
      ? `已识别当前设备为 ${PLATFORM_LABELS[visitorPlatform]}，等待推送首个 GitHub Tag`
      : "等待推送首个 GitHub Tag";
  }

  for (const card of platformGrid.querySelectorAll(".platform-card[data-platform]")) {
    const key = card.dataset.platform;
    const isCurrent = key === visitorPlatform;
    card.dataset.current = String(isCurrent);
    const badge = card.querySelector(".current-badge");
    if (badge) badge.hidden = !isCurrent;

    const slot = card.querySelector(".platform-action-slot");
    slot.textContent = "";

    const asset = platforms[key];
    if (asset?.download_url) {
      const sizeText = formatBytes(asset.size);
      slot.append(
        createExternalLink(
          `下载安装包${sizeText ? ` (${sizeText})` : ""}`,
          asset.download_url,
          "platform-dl-btn",
        ),
      );
    } else {
      const span = document.createElement("span");
      span.className = "pending-label";
      span.textContent = key === "ios" ? "将经 App Store / TestFlight 分发" : "等待首个发行版上传";
      slot.append(span);
    }
  }

  releaseNotes.textContent = manifest.body || "该版本暂无发行说明。";

  assetsList.textContent = "";
  const assets = Array.isArray(manifest.assets) ? manifest.assets : [];
  if (assets.length === 0) {
    const li = document.createElement("li");
    li.textContent = "当前版本暂无安装包附件";
    assetsList.append(li);
  } else {
    for (const asset of assets) {
      const li = document.createElement("li");
      li.append(createExternalLink(asset.name, asset.download_url));
      const meta = document.createElement("code");
      const sizeStr = formatBytes(asset.size);
      const digestStr = asset.digest ? ` / ${asset.digest.slice(0, 19)}…` : "";
      meta.textContent = `${sizeStr}${digestStr}`;
      li.append(meta);
      assetsList.append(li);
    }
  }

  tagsList.textContent = "";
  const tags = Array.isArray(manifest.recent_tags) ? manifest.recent_tags : [];
  if (tags.length === 0) {
    const li = document.createElement("li");
    li.textContent = "暂无已推送标签";
    tagsList.append(li);
  } else {
    for (const tag of tags) {
      const li = document.createElement("li");
      li.append(createExternalLink(tag.name, tag.url));
      if (tag.commit_sha) {
        const sha = document.createElement("code");
        sha.textContent = tag.commit_sha;
        li.append(sha);
      }
      tagsList.append(li);
    }
  }
}

async function initReleaseSync() {
  const syncBtn = document.getElementById("sync-btn");
  let fallbackManifest = {
    repository: DEFAULT_REPO,
    has_release: false,
    tag_name: null,
    html_url: `https://github.com/${DEFAULT_REPO}/releases`,
    tags_url: `https://github.com/${DEFAULT_REPO}/tags`,
    body: "等待同步版本清单。",
    platforms: {},
    assets: [],
    recent_tags: [],
  };

  try {
    fallbackManifest = await loadStaticManifest();
    const label = fallbackManifest.has_release ? "已同步最新发行版" : "已同步站点清单";
    renderRelease(fallbackManifest, label, "live");
  } catch {
    renderRelease(fallbackManifest, "正在连接 GitHub", "idle");
  }

  const repo = fallbackManifest.repository || DEFAULT_REPO;

  async function syncWithGitHub(forceRefresh) {
    if (forceRefresh) {
      syncBtn.disabled = true;
      syncBtn.textContent = "同步中…";
    }
    try {
      let live = forceRefresh ? null : readCachedLiveManifest(repo);
      if (!live) {
        live = await fetchLiveFromGitHub(repo);
        writeCachedLiveManifest(repo, live);
      }
      const label = live.has_release ? "已与 GitHub 实时同步" : "GitHub 实时同步正常";
      renderRelease(live, label, "live");
    } catch {
      if (forceRefresh) {
        renderRelease(fallbackManifest, "浏览器直连 GitHub 超时，已保持站点同步快照", "warn");
      }
    } finally {
      if (forceRefresh) {
        syncBtn.disabled = false;
        syncBtn.textContent = "同步最新 Tag";
      }
    }
  }

  syncBtn.addEventListener("click", () => {
    void syncWithGitHub(true);
  });

  await syncWithGitHub(false);
}

function setupMobileNavAutoClose() {
  const nav = document.getElementById("mobile-nav");
  if (!nav) return;
  for (const link of nav.querySelectorAll("a")) {
    link.addEventListener("click", () => {
      if (typeof nav.hidePopover === "function") {
        try {
          nav.hidePopover();
        } catch {
          // Ignore if already hidden.
        }
      }
    });
  }
}

function setupQuantumStage() {
  const canvas = document.getElementById("quantum-emblem");
  const metaEl = document.getElementById("quantum-meta");
  const pulseBtn = document.getElementById("quantum-pulse-btn");
  const modeBtn = document.getElementById("quantum-mode-btn");
  let particleCount = 0;
  let activeMode = "coherent";

  function updateReadout(currentMode) {
    activeMode = currentMode;
    const modeLabel = currentMode === "dispersed" ? "银河旋臂态" : "相干凝聚态";
    metaEl.textContent = particleCount > 0
      ? `${modeLabel}（${particleCount} 量子点）`
      : modeLabel;
  }

  const controller = initQuantumEmblem(canvas, {
    onReady: ({ count }) => {
      particleCount = count;
      updateReadout(activeMode);
    },
  });

  if (!controller) return;
  updateReadout(controller.getMode());

  pulseBtn?.addEventListener("click", () => {
    controller.triggerPulse();
  });

  modeBtn?.addEventListener("click", () => {
    const next = controller.getMode() === "coherent" ? "dispersed" : "coherent";
    controller.setMode(next);
    const isDispersed = next === "dispersed";
    modeBtn.setAttribute("aria-pressed", String(isDispersed));
    modeBtn.textContent = isDispersed ? "相干凝聚态" : "银河离散态";
    updateReadout(next);
  });
}

function setupDialogLightDismissFallback(dialog) {
  if ("closedBy" in HTMLDialogElement.prototype) return;
  dialog.addEventListener("click", (event) => {
    if (event.target !== dialog) return;
    const rect = dialog.getBoundingClientRect();
    const inside =
      rect.top <= event.clientY &&
      event.clientY <= rect.top + rect.height &&
      rect.left <= event.clientX &&
      event.clientX <= rect.left + rect.width;
    if (!inside) {
      dialog.close();
    }
  });
}

async function initBlog() {
  const streamEl = document.getElementById("posts-stream");
  const countEl = document.getElementById("post-count");
  const filtersEl = document.getElementById("category-filters");
  const dialog = document.getElementById("post-dialog");
  const titleEl = document.getElementById("post-dialog-title");
  const metaEl = document.getElementById("post-dialog-meta");
  const bodyEl = document.getElementById("post-dialog-body");
  const copyBtn = document.getElementById("copy-post-link");

  setupDialogLightDismissFallback(dialog);

  let posts = [];
  let activeCategory = "all";
  let currentPostId = null;

  try {
    const response = await fetchWithTimeout("./data/posts.json", {}, 4000);
    if (!response.ok) throw new Error(`Posts HTTP ${response.status}`);
    posts = await response.json();
  } catch {
    streamEl.textContent = "";
    const p = document.createElement("p");
    p.className = "empty-note";
    p.textContent = "开发日志暂时加载失败，请刷新页面重试。";
    streamEl.append(p);
    countEl.textContent = "加载失败";
    return;
  }

  function openPost(post, updateHash = true) {
    currentPostId = post.id;
    titleEl.textContent = post.title;
    metaEl.textContent = `${post.date} / ${post.category} / 约 ${post.reading_minutes} 分钟阅读`;
    bodyEl.textContent = "";

    for (const section of post.sections || []) {
      const h3 = document.createElement("h3");
      h3.textContent = section.heading;
      bodyEl.append(h3);

      for (const text of section.paragraphs || []) {
        const p = document.createElement("p");
        p.textContent = text;
        bodyEl.append(p);
      }
    }

    copyBtn.textContent = "复制链接";
    if (updateHash) {
      window.history.replaceState(null, "", `#post/${encodeURIComponent(post.id)}`);
    }
    if (!dialog.open) {
      dialog.showModal();
    }
  }

  dialog.addEventListener("close", () => {
    currentPostId = null;
    if (window.location.hash.startsWith("#post/")) {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }
  });

  copyBtn.addEventListener("click", async () => {
    if (!currentPostId) return;
    const url = `${window.location.origin}${window.location.pathname}#post/${encodeURIComponent(currentPostId)}`;
    try {
      await navigator.clipboard.writeText(url);
      copyBtn.textContent = "已复制";
    } catch {
      copyBtn.textContent = "复制失败";
    }
  });

  const categories = ["all", ...new Set(posts.map((post) => post.category).filter(Boolean))];
  filtersEl.textContent = "";
  for (const cat of categories) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "filter-chip";
    btn.dataset.category = cat;
    btn.setAttribute("aria-pressed", String(cat === activeCategory));
    btn.textContent = cat === "all" ? "全部" : cat;
    btn.addEventListener("click", () => {
      activeCategory = cat;
      for (const chip of filtersEl.querySelectorAll(".filter-chip")) {
        chip.setAttribute("aria-pressed", String(chip.dataset.category === activeCategory));
      }
      renderPosts();
    });
    filtersEl.append(btn);
  }

  function renderPosts() {
    const visible =
      activeCategory === "all"
        ? posts
        : posts.filter((post) => post.category === activeCategory);

    countEl.textContent = `记录架构演进与工程笔记，共 ${visible.length} 篇`;
    streamEl.textContent = "";

    for (const post of visible) {
      const article = document.createElement("article");
      article.className = "post-entry";

      const meta = document.createElement("div");
      meta.className = "post-entry-meta";
      const time = document.createElement("time");
      time.dateTime = post.date;
      time.textContent = post.date;
      const cat = document.createElement("span");
      cat.className = "post-category";
      cat.textContent = post.category;
      meta.append(time, cat);

      const content = document.createElement("div");
      content.className = "post-content";
      const h3 = document.createElement("h3");
      const titleBtn = document.createElement("button");
      titleBtn.type = "button";
      titleBtn.className = "post-title-btn";
      titleBtn.textContent = post.title;
      titleBtn.addEventListener("click", () => openPost(post));
      h3.append(titleBtn);

      const summary = document.createElement("p");
      summary.className = "post-summary";
      summary.textContent = post.summary;
      content.append(h3, summary);

      const actions = document.createElement("div");
      actions.className = "post-actions";
      const readBtn = document.createElement("button");
      readBtn.type = "button";
      readBtn.className = "btn btn-secondary btn-compact";
      readBtn.textContent = "阅读全文";
      readBtn.addEventListener("click", () => openPost(post));
      actions.append(readBtn);

      article.append(meta, content, actions);
      streamEl.append(article);
    }
  }

  renderPosts();

  function openFromHash() {
    if (!window.location.hash.startsWith("#post/")) return;
    const id = decodeURIComponent(window.location.hash.slice("#post/".length));
    const found = posts.find((post) => post.id === id);
    if (found) openPost(found, false);
  }

  window.addEventListener("hashchange", openFromHash);
  openFromHash();
}

setupMobileNavAutoClose();
setupQuantumStage();
void Promise.all([initReleaseSync(), initBlog()]);
