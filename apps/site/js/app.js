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
    // Ignore restricted storage environments.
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
      body: `已同步最新 Git 标签 ${latest.name}（commit ${latest.commit_sha}）。发布含安装包的 Release 后，各平台下载链接会自动出现。`,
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
      body: "已连通 GitHub 仓库，目前尚未推送首个版本标签。发布新 Tag / Release 后会自动出现在这里。",
      recent_tags: [],
      platforms: { windows: null, macos: null, android: null, ios: null },
      assets: [],
    };
  }

  throw new Error(`GitHub API HTTP ${relRes.status}/${tagsRes.status}`);
}

function createExternalLink(text, href) {
  const anchor = document.createElement("a");
  anchor.textContent = text;
  anchor.href = href;
  anchor.target = "_blank";
  anchor.rel = "noopener noreferrer";
  return anchor;
}

function renderRelease(manifest, statusText, statusState) {
  const visitorPlatform = detectVisitorPlatform();
  const repo = manifest.repository || DEFAULT_REPO;

  const tagEl = document.getElementById("release-tag");
  const statusEl = document.getElementById("release-status");
  const dateEl = document.getElementById("release-date");
  const primaryLink = document.getElementById("primary-dl-link");
  const detectedNote = document.getElementById("detected-platform-note");
  const notesEl = document.getElementById("release-notes");
  const platformList = document.getElementById("platform-list");
  const assetsList = document.getElementById("assets-list");
  const tagsList = document.getElementById("tags-list");

  tagEl.textContent = manifest.tag_name || "待发布 Tag";
  statusEl.textContent = statusText;
  statusEl.dataset.state = statusState;

  const publishedText = formatDate(manifest.published_at);
  const syncedText = formatDate(manifest.synced_at);
  if (publishedText) {
    dateEl.textContent = `发布于 ${publishedText}`;
  } else if (syncedText) {
    dateEl.textContent = `最近同步 ${syncedText}`;
  } else {
    dateEl.textContent = `仓库 ${repo}`;
  }

  const platforms = manifest.platforms || {};
  const recommendedAsset = visitorPlatform ? platforms[visitorPlatform] : null;

  if (recommendedAsset?.download_url) {
    const label = PLATFORM_LABELS[visitorPlatform];
    const sizeText = formatBytes(recommendedAsset.size);
    primaryLink.href = recommendedAsset.download_url;
    primaryLink.textContent = `下载 ${label} 安装包${sizeText ? ` (${sizeText})` : ""}`;
    detectedNote.textContent = `当前设备 ${label}，文件 ${recommendedAsset.name}`;
  } else if (manifest.has_release && manifest.tag_name) {
    primaryLink.href = manifest.html_url || `https://github.com/${repo}/releases`;
    primaryLink.textContent = `查看 ${manifest.tag_name} 发行页`;
    detectedNote.textContent = visitorPlatform
      ? `当前设备 ${PLATFORM_LABELS[visitorPlatform]}，此标签暂未上传对应安装包`
      : "此标签暂未上传安装包";
  } else {
    primaryLink.href = manifest.tags_url || `https://github.com/${repo}/tags`;
    primaryLink.textContent = "前往 GitHub 查看版本标签";
    detectedNote.textContent = visitorPlatform
      ? `当前设备 ${PLATFORM_LABELS[visitorPlatform]}，等待首个 Tag 发布`
      : "等待首个 Tag 发布";
  }

  for (const row of platformList.querySelectorAll("li[data-platform]")) {
    const key = row.dataset.platform;
    row.dataset.current = String(key === visitorPlatform);
    const action = row.querySelector(".plat-action");
    action.textContent = "";

    const asset = platforms[key];
    if (asset?.download_url) {
      const sizeText = formatBytes(asset.size);
      action.append(createExternalLink(`下载${sizeText ? ` (${sizeText})` : ""}`, asset.download_url));
    } else if (key === "ios") {
      action.textContent = "App Store / TestFlight";
    } else {
      action.textContent = "待发布";
    }
  }

  notesEl.textContent = manifest.body || "该版本暂无发行说明。";

  assetsList.textContent = "";
  const assets = Array.isArray(manifest.assets) ? manifest.assets : [];
  if (assets.length === 0) {
    const li = document.createElement("li");
    li.textContent = "暂无安装包附件";
    assetsList.append(li);
  } else {
    for (const asset of assets) {
      const li = document.createElement("li");
      li.append(createExternalLink(asset.name, asset.download_url));
      const meta = document.createElement("code");
      meta.textContent = formatBytes(asset.size);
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

async function initReleaseRail() {
  const syncBtn = document.getElementById("sync-btn");
  let fallbackManifest = {
    repository: DEFAULT_REPO,
    has_release: false,
    tag_name: null,
    html_url: `https://github.com/${DEFAULT_REPO}/releases`,
    tags_url: `https://github.com/${DEFAULT_REPO}/tags`,
    body: "等待同步版本信息。",
    platforms: {},
    assets: [],
    recent_tags: [],
  };

  try {
    fallbackManifest = await loadStaticManifest();
    const state = fallbackManifest.has_release ? "live" : "idle";
    const label = fallbackManifest.has_release ? "站点快照" : "等待首个 Tag";
    renderRelease(fallbackManifest, label, state);
  } catch {
    renderRelease(fallbackManifest, "尝试直连 GitHub", "warn");
  }

  const repo = fallbackManifest.repository || DEFAULT_REPO;

  async function syncWithGitHub(forceRefresh) {
    syncBtn.disabled = true;
    syncBtn.textContent = "同步中…";
    try {
      let live = forceRefresh ? null : readCachedLiveManifest(repo);
      if (!live) {
        live = await fetchLiveFromGitHub(repo);
        writeCachedLiveManifest(repo, live);
      }
      const label = live.has_release ? "GitHub 实时同步" : "已连通（暂无 Tag）";
      renderRelease(live, label, "live");
    } catch {
      renderRelease(fallbackManifest, "已回退站点快照", "warn");
    } finally {
      syncBtn.disabled = false;
      syncBtn.textContent = "刷新 Tag";
    }
  }

  syncBtn.addEventListener("click", () => {
    void syncWithGitHub(true);
  });

  await syncWithGitHub(false);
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

    countEl.textContent = `共 ${visible.length} 篇`;
    streamEl.textContent = "";

    if (visible.length === 0) {
      const p = document.createElement("p");
      p.className = "empty-note";
      p.textContent = "该分类下暂无文章。";
      streamEl.append(p);
      return;
    }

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
      const readTime = document.createElement("span");
      readTime.textContent = `约 ${post.reading_minutes} 分钟`;
      meta.append(time, cat, readTime);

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

      const firstParagraph = post.sections?.[0]?.paragraphs?.[0];
      const actions = document.createElement("div");
      actions.className = "post-entry-actions";

      const readBtn = document.createElement("button");
      readBtn.type = "button";
      readBtn.className = "read-more-btn";
      readBtn.textContent = "阅读全文";
      readBtn.addEventListener("click", () => openPost(post));

      const permalink = document.createElement("a");
      permalink.className = "permalink-link";
      permalink.href = `#post/${encodeURIComponent(post.id)}`;
      permalink.textContent = "直达链接";
      permalink.addEventListener("click", (event) => {
        event.preventDefault();
        openPost(post);
      });

      actions.append(readBtn, permalink);
      article.append(meta, h3, summary);

      if (firstParagraph) {
        const preview = document.createElement("p");
        preview.className = "post-preview";
        preview.textContent = firstParagraph;
        article.append(preview);
      }

      article.append(actions);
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

void Promise.all([initReleaseRail(), initBlog()]);
