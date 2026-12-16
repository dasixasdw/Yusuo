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
  if (!response.ok) {
    throw new Error(`Manifest HTTP ${response.status}`);
  }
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
    // Ignore storage quota or privacy-mode errors.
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
      body: `已从 GitHub 同步到最新标签 ${latest.name}（commit ${latest.commit_sha}）。发布附带安装包的 GitHub Release 后，各端下载按钮会自动启用。`,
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
      body: "已连通 GitHub 仓库，目前尚未推送首个版本标签。推送 Tag 并发布 Release 后将自动展示下载链接。",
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

  const repoLink = document.getElementById("repo-link");
  const tagEl = document.getElementById("release-tag");
  const statusEl = document.getElementById("release-status");
  const dateEl = document.getElementById("release-date");
  const primaryLink = document.getElementById("primary-dl-link");
  const detectedNote = document.getElementById("detected-platform-note");
  const notesEl = document.getElementById("release-notes");
  const platformList = document.getElementById("platform-list");
  const assetsList = document.getElementById("assets-list");
  const tagsList = document.getElementById("tags-list");

  repoLink.textContent = repo;
  repoLink.href = manifest.html_url || `https://github.com/${repo}/releases`;

  tagEl.textContent = manifest.tag_name || "待发布首个 Tag";
  statusEl.textContent = statusText;
  statusEl.dataset.state = statusState;

  const publishedText = formatDate(manifest.published_at);
  const syncedText = formatDate(manifest.synced_at);
  if (publishedText) {
    dateEl.textContent = `发布时间：${publishedText}${syncedText ? `（同步于 ${syncedText}）` : ""}`;
  } else if (syncedText) {
    dateEl.textContent = `最近同步：${syncedText}`;
  } else {
    dateEl.textContent = "等待首个版本同步";
  }

  const platforms = manifest.platforms || {};
  const recommendedAsset = visitorPlatform ? platforms[visitorPlatform] : null;

  if (recommendedAsset?.download_url) {
    const label = PLATFORM_LABELS[visitorPlatform];
    const sizeText = formatBytes(recommendedAsset.size);
    primaryLink.href = recommendedAsset.download_url;
    primaryLink.textContent = `下载 ${label} 安装包${sizeText ? ` (${sizeText})` : ""}`;
    detectedNote.textContent = `已识别当前系统为 ${label}，文件名 ${recommendedAsset.name}`;
  } else if (manifest.has_release && manifest.tag_name) {
    primaryLink.href = manifest.html_url || `https://github.com/${repo}/releases`;
    primaryLink.textContent = `查看 ${manifest.tag_name} 发行页`;
    detectedNote.textContent = visitorPlatform
      ? `已识别当前系统为 ${PLATFORM_LABELS[visitorPlatform]}，当前标签暂未上传对应安装包`
      : "当前标签暂未上传对应平台安装包";
  } else {
    primaryLink.href = manifest.tags_url || `https://github.com/${repo}/tags`;
    primaryLink.textContent = "前往 GitHub 关注首个发行版";
    detectedNote.textContent = visitorPlatform
      ? `已识别当前系统为 ${PLATFORM_LABELS[visitorPlatform]}，等待首个版本标签发布`
      : "等待首个版本标签发布";
  }

  for (const row of platformList.querySelectorAll("li[data-platform]")) {
    const key = row.dataset.platform;
    row.dataset.current = String(key === visitorPlatform);
    const detail = row.querySelector(".platform-detail");
    detail.textContent = "";

    const asset = platforms[key];
    if (asset?.download_url) {
      const sizeText = formatBytes(asset.size);
      detail.append(
        createExternalLink(
          `下载${sizeText ? ` (${sizeText})` : ""}`,
          asset.download_url,
        ),
      );
    } else if (key === "ios") {
      detail.textContent = "将经 App Store / TestFlight 分发";
    } else {
      detail.textContent = "待发布";
    }
  }

  notesEl.textContent = manifest.body || "该版本未填写更新说明。";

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
    li.textContent = "暂无已推送的 Git 标签";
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

async function initReleaseWorkbench() {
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
    const initialState = fallbackManifest.has_release ? "live" : "idle";
    const initialLabel = fallbackManifest.has_release ? "已加载站点同步快照" : "等待首个 Tag 发布";
    renderRelease(fallbackManifest, initialLabel, initialState);
  } catch {
    renderRelease(fallbackManifest, "正在尝试直连 GitHub", "warn");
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
      const label = live.has_release ? "已与 GitHub 实时同步" : "已连通 GitHub（暂无 Tag）";
      renderRelease(live, label, "live");
    } catch {
      renderRelease(fallbackManifest, "GitHub 暂不可达，已展示站点快照", "warn");
    } finally {
      syncBtn.disabled = false;
      syncBtn.textContent = "同步最新 Tag";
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
  const listEl = document.getElementById("posts-list");
  const dialog = document.getElementById("post-dialog");
  const titleEl = document.getElementById("post-dialog-title");
  const metaEl = document.getElementById("post-dialog-meta");
  const bodyEl = document.getElementById("post-dialog-body");

  setupDialogLightDismissFallback(dialog);

  let posts = [];
  try {
    const response = await fetchWithTimeout("./data/posts.json", {}, 4000);
    if (!response.ok) throw new Error(`Posts HTTP ${response.status}`);
    posts = await response.json();
  } catch {
    listEl.textContent = "";
    const p = document.createElement("p");
    p.className = "posts-loading";
    p.textContent = "工程日志暂时加载失败，请刷新页面重试。";
    listEl.append(p);
    return;
  }

  function openPost(post) {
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

    dialog.showModal();
  }

  listEl.textContent = "";
  for (const post of posts) {
    const article = document.createElement("article");
    article.className = "post-row";

    const meta = document.createElement("div");
    meta.className = "post-meta";
    const time = document.createElement("time");
    time.dateTime = post.date;
    time.textContent = post.date;
    const cat = document.createElement("span");
    cat.textContent = post.category;
    meta.append(time, cat);

    const content = document.createElement("div");
    content.className = "post-content";
    const h3 = document.createElement("h3");
    h3.textContent = post.title;
    const summary = document.createElement("p");
    summary.textContent = post.summary;
    content.append(h3, summary);

    const button = document.createElement("button");
    button.type = "button";
    button.className = "btn btn-secondary";
    button.textContent = "阅读全文";
    button.addEventListener("click", () => openPost(post));

    article.append(meta, content, button);
    listEl.append(article);
  }
}

void Promise.all([initReleaseWorkbench(), initBlog()]);
