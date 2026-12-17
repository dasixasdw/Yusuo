import { initQuantumEmblem } from "./quantum-emblem.js?v=20261217d";

const DEFAULT_REPO = "dasixasdw/Yusuo";
const CACHE_KEY = "yusuo_github_release_cache_v1";
const THEME_KEY = "yusuo_color_scheme";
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

const SANDBOX_DEMOS = {
  ls: {
    copyText: "/terminal ls -la",
    lines: [
      "$ /terminal ls -la",
      "[preflight] 桶水位 24.1% · 宿主机剩余 28.4 GB · 活跃沙箱 1/3 (ok)",
      "[sandbox] 容器已就绪 (0.5 vCPU · 512 MB · 5 GB ext4 · 1.2s)",
      "drwxr-xr-x  yusuo yusuo  4.0K  Dec 17 03:10  .",
      "-rw-r--r--  yusuo yusuo  1.8K  Dec 17 02:58  pyproject.toml",
      "drwxr-xr-x  yusuo yusuo  4.0K  Dec 17 03:04  src/",
      "-rw-r--r--  yusuo yusuo   940  Dec 17 03:09  README.md",
      "✓ exit 0 · 耗时 42 ms · 已流式同步至群聊终端卡片",
    ],
  },
  status: {
    copyText: "/terminal status",
    lines: [
      "$ /terminal status",
      "群组沙箱 : running (group_dev_0196a3)",
      "镜像环境 : yusuo-sandbox:base (Debian · git / uv / node / tmux)",
      "工作区容量 : 1.18 GB / 5.00 GB (ext4 稀疏硬上限)",
      "网络隔离 : 公网出网允许 · 宿主机回环与 169.254.169.254 已封禁",
      "空闲休眠 : 无交互 15 分钟后自动回传对象存储并释放 2C4G 内存",
    ],
  },
  pair: {
    copyText: "yusuo sandbox shell group_dev_0196a3 --pair sprint",
    lines: [
      "$ yusuo sandbox shell group_dev_0196a3 --pair sprint",
      "[core] 从 127.0.0.1 本地核心换取 30s 一次性 PTY 票据…",
      "[tls]  WSS :443 握手完成 (X25519MLKEM768 · 零额外公网端口)",
      "[tmux] 已加入共享会话 'sprint' (当前 2 人协同 · 1 人只读围观)",
      "yusuo@sandbox:/workspace$ pytest -q",
      "18 passed in 0.64s",
    ],
  },
  ssh: {
    copyText: "ProxyCommand yusuo sandbox proxy %h",
    lines: [
      "# ~/.ssh/config（桌面端支持一键写入）",
      "Host yusuo-group-*",
      "    User yusuo",
      "    ProxyCommand yusuo sandbox proxy %h",
      "    StrictHostKeyChecking no",
      "",
      "$ ssh yusuo-group-dev  # 亦支持 VS Code / Cursor Remote-SSH",
      "[tunnel] 经现有抗量子 TLS 网关直连容器内置非特权 sshd",
      "yusuo@sandbox:/workspace$",
    ],
  },
};

const ROUTE_PROFILES = {
  lan: {
    path: "设备 A (Rust Core)  ⇄  局域网 mDNS + 加密 QUIC  ⇄  设备 B (Rust Core)",
    latency: "1 – 3 ms（千兆内网满速）",
    cloudCost: "0 服务器带宽 · 0 对象存储流量",
    crypto: "本地 peer_cache ML-DSA-65 互认 + 临时混合 KEM",
    note: "即使公网服务器离线或断外网，只要双方曾互为好友并缓存公钥，在同一 Wi-Fi / 办公网内即可直接聊天与秒传数 GB 大文件。",
  },
  wan: {
    path: "设备 A  →  /v1/p2p/signal (仅几百字节)  →  UDP STUN 打洞加密 QUIC  ⇄  设备 B",
    latency: "直连 RTT（不经服务端中转）",
    cloudCost: "几乎为 0（仅一次性轻量信令）",
    crypto: "ML-DSA-65 双向验签 + 端到端 QUIC 加密流",
    note: "双方均在线且未开启「隐藏 IP」时自动尝试跨公网打洞；若遇到对称 NAT，2 秒超时后无缝回退至服务端中转，用户无感知。",
  },
  relay: {
    path: "设备 A  →  抗量子 TLS 1.3 网关 (:443/:8443)  →  FastAPI + 100 GB COS + TPNS  →  设备 B",
    latency: "常规云端中转 RTT",
    cloudCost: "ThumbHash + WebP 预览图省 90% 下行流量",
    crypto: "X25519MLKEM768 或可选 Polar-LAC TLS + 可选 E2EE",
    note: "对方离线、开启「隐藏我的 IP」隐私模式或对称 NAT 场景下 100% 兜底可达，并通过 TPNS / APNs 下发不含聊天明文的离线唤醒通知。",
  },
};

const TLS_PROFILES = {
  standard: {
    path: "客户端 rustls (aws-lc-rs)  →  Caddy :443  →  FastAPI 127.0.0.1:8000",
    group: "X25519MLKEM768 (NIST FIPS 203 混合，自动回退 X25519)",
    cert: "Let's Encrypt 自动续期域名与 shortlived IP 证书",
    switchRule: "开箱即用默认通道，兼容绝大多数企业与移动网络",
    note: "Caddy 剥离外部伪造请求头并注入可信 X-Yusuo-TLS-Group，登录成功与状态面板实时核验协商结果。",
  },
  polarlac: {
    path: "客户端 openHiTLS FFI  →  openHiTLS + PQCP :8443  →  FastAPI 127.0.0.1:8000",
    group: "X25519 + Polar-LAC 混合 NamedGroup (绝不裸跑实验算法)",
    cert: "只读共享 Caddy 续期证书，inotify 零停机热重载",
    switchRule: "软件内切换时排空连接并自动退回登录页，保留本地 SQLite 缓存",
    note: "退回登录页后凭本机安全区内的 ML-DSA-65 设备私钥一键秒登；若所处网络拦截 8443 端口，登录页提供一键回退标准通道。",
  },
};

const API_SNIPPETS = {
  pwsh: {
    copyText:
      '$s = Get-Content "$env:APPDATA\\Yusuo\\runtime\\server.json" | ConvertFrom-Json\n' +
      'Invoke-RestMethod -Uri "http://127.0.0.1:$($s.port)/v1/system/status" -Headers @{ "X-Yusuo-Token" = $s.token }',
    code:
      '# PowerShell 7：自动发现桌面本地 Core 并查询实时协商 TLS 组\n' +
      '$s = Get-Content "$env:APPDATA\\Yusuo\\runtime\\server.json" | ConvertFrom-Json\n\n' +
      'Invoke-RestMethod -Method Get `\n' +
      '  -Uri "http://127.0.0.1:$($s.port)/v1/system/status" `\n' +
      '  -Headers @{ "X-Yusuo-Token" = $s.token }\n\n' +
      '# 仅绑定 127.0.0.1 · 校验 Host / Origin 防 CSRF · P3 升级 ML-DSA-65 能力令牌',
  },
  cli: {
    copyText: 'yusuo search "部署脚本" --json\nyusuo chat send conv_dev "构建已通过"\nyusuo sandbox shell group_dev --pair',
    code:
      '# yusuo CLI：与桌面 UI 共用同一套本地 API，支持 --json 管道\n' +
      'yusuo search "部署脚本" --json                  # 调用本地 SQLite FTS5 离线秒搜\n' +
      'yusuo chat send conv_dev "构建已通过"            # 自动择优 P2P 或云端中转\n' +
      'yusuo files upload ./release.zip --vault        # 本地混合 KEM 加密入量子保险箱\n' +
      'yusuo sandbox shell group_dev --pair            # 接入群组 5 GB 远程沙箱\n' +
      'yusuo serve --headless                          # 无界面常驻模式',
  },
  mcp: {
    copyText:
      '{\n  "mcpServers": {\n    "yusuo": {\n      "url": "http://127.0.0.1:<port>/mcp"\n    }\n  }\n}',
    code:
      '// Antigravity / Cursor 接入桌面内置 MCP Server（首次连接弹窗按 Scope 授权）\n' +
      '{\n' +
      '  "mcpServers": {\n' +
      '    "yusuo": {\n' +
      '      "url": "http://127.0.0.1:<port>/mcp"\n' +
      '    }\n' +
      '  }\n' +
      '}\n\n' +
      '// 暴露工具：yusuo_search_messages · yusuo_send_message · yusuo_sandbox_exec',
  },
};

let toastTimer = null;

function showToast(message) {
  const toast = document.getElementById("toast-banner");
  if (!toast) return;
  toast.textContent = message;
  toast.hidden = false;
  if (toastTimer) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    toast.hidden = true;
    toastTimer = null;
  }, 2400);
}

async function copyText(text, successMsg) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(successMsg || "已复制到剪贴板");
    return true;
  } catch {
    showToast("复制失败，请手动选中复制");
    return false;
  }
}

/* 1. Two-State Dark/Light Theme Toggle (reverts to OS system preference cleanly) */
function setupThemeToggle() {
  const btn = document.getElementById("theme-toggle");
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (!btn || !meta) return;

  const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");

  function getStoredScheme() {
    try {
      const value = localStorage.getItem(THEME_KEY);
      return value === "light" || value === "dark" ? value : null;
    } catch {
      return null;
    }
  }

  function applyMeta(stored) {
    meta.content = stored || "light dark";
  }

  btn.addEventListener("click", () => {
    const systemScheme = darkQuery.matches ? "dark" : "light";
    const renderedScheme = getStoredScheme() || systemScheme;
    const targetScheme = renderedScheme === "dark" ? "light" : "dark";

    if (targetScheme === systemScheme) {
      try {
        localStorage.removeItem(THEME_KEY);
      } catch {
        // Ignore restricted storage.
      }
      applyMeta(null);
      showToast(`已恢复跟随系统主题（当前${systemScheme === "dark" ? "深色" : "浅色"}）`);
    } else {
      try {
        localStorage.setItem(THEME_KEY, targetScheme);
      } catch {
        // Ignore restricted storage.
      }
      applyMeta(targetScheme);
      showToast(`已切换至${targetScheme === "dark" ? "深色" : "浅色"}模式`);
    }
  });

  window.addEventListener("storage", (event) => {
    if (event.key === THEME_KEY) {
      applyMeta(getStoredScheme());
    }
  });
}

/* 2. Scroll Progress Indicator Fallback (when CSS scroll() timeline is unsupported) */
function setupScrollProgressFallback() {
  const bar = document.getElementById("scroll-progress");
  if (!bar) return;
  if (CSS.supports("animation-timeline", "scroll()")) return;

  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)");
  if (reduced.matches) return;

  let ticking = false;
  const update = () => {
    ticking = false;
    const maxScroll = document.documentElement.scrollHeight - window.innerHeight;
    const ratio = maxScroll > 0 ? Math.min(1, Math.max(0, window.scrollY / maxScroll)) : 0;
    bar.style.transform = `scaleX(${ratio})`;
  };

  window.addEventListener(
    "scroll",
    () => {
      if (!ticking) {
        ticking = true;
        window.requestAnimationFrame(update);
      }
    },
    { passive: true },
  );
  update();
}

/* 3. Scrollspy (Native scroll-target-group + IntersectionObserver Fallback + aria-current) */
function setupScrollspy() {
  const navLinks = Array.from(document.querySelectorAll(".desktop-nav a[href^='#']"));
  if (navLinks.length === 0) return;

  if (CSS.supports("scroll-target-group", "auto")) {
    const syncAriaCurrent = () => {
      const current = document.querySelector(".desktop-nav a:target-current");
      for (const link of navLinks) {
        link.setAttribute("aria-current", link === current ? "true" : "false");
      }
    };
    syncAriaCurrent();
    document.addEventListener("scrollend", syncAriaCurrent);
    return;
  }

  const sections = navLinks
    .map((link) => document.querySelector(link.getAttribute("href")))
    .filter(Boolean);

  if (sections.length === 0) return;

  const setActive = (id) => {
    for (const link of navLinks) {
      const active = link.getAttribute("href") === `#${id}`;
      link.classList.toggle("target-current", active);
      link.setAttribute("aria-current", active ? "true" : "false");
    }
  };

  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          setActive(entry.target.id);
        }
      }
    },
    { rootMargin: "-35% 0px -55% 0px", threshold: 0 },
  );

  for (const section of sections) {
    observer.observe(section);
  }
  setActive(sections[0].id);
}

/* 4. Preserved Discrete Quantum Particle Stage + WCAG Pause/Resume Control */
function setupQuantumStage() {
  const canvas = document.getElementById("quantum-emblem");
  const metaEl = document.getElementById("quantum-meta");
  const pulseBtn = document.getElementById("quantum-pulse-btn");
  const modeBtn = document.getElementById("quantum-mode-btn");
  const pauseBtn = document.getElementById("quantum-pause-btn");
  let particleCount = 0;
  let activeMode = "coherent";
  let pausedState = false;

  function updateReadout(currentMode, isPaused = false) {
    activeMode = currentMode;
    pausedState = isPaused;
    const modeLabel = currentMode === "dispersed" ? "银河旋臂态" : "相干凝聚态";
    const pauseLabel = isPaused ? " · 已暂停" : "";
    metaEl.textContent = particleCount > 0
      ? `${modeLabel}（${particleCount} 量子点${pauseLabel}）`
      : `${modeLabel}${pauseLabel}`;
  }

  const controller = initQuantumEmblem(canvas, {
    onReady: ({ count }) => {
      particleCount = count;
      updateReadout(activeMode, pausedState);
    },
  });

  if (!controller) return;

  function syncPauseControl() {
    if (!pauseBtn) return;
    const paused = controller.isPaused();
    pauseBtn.textContent = paused ? "继续" : "暂停";
    updateReadout(controller.getMode(), paused);
  }

  updateReadout(controller.getMode(), controller.isPaused());

  pulseBtn?.addEventListener("click", () => {
    controller.triggerPulse();
    syncPauseControl();
  });

  modeBtn?.addEventListener("click", () => {
    const next = controller.getMode() === "coherent" ? "dispersed" : "coherent";
    controller.setMode(next);
    const isDispersed = next === "dispersed";
    modeBtn.setAttribute("aria-pressed", String(isDispersed));
    modeBtn.textContent = isDispersed ? "相干凝聚态" : "银河离散态";
    syncPauseControl();
  });

  pauseBtn?.addEventListener("click", () => {
    controller.setPaused(!controller.isPaused());
    syncPauseControl();
  });
}

/* 5. Accessible Architecture Explorer Tabs + 4 Interactive Micro-Playgrounds */
function setupArchitectureTabs() {
  const container = document.querySelector('[data-tabs="architecture"]');
  if (!container) return;

  const tabs = Array.from(container.querySelectorAll('[role="tab"]'));
  const panels = Array.from(container.querySelectorAll('[role="tabpanel"]'));

  function selectTab(targetTab, focusTab = false) {
    for (const tab of tabs) {
      const selected = tab === targetTab;
      tab.setAttribute("aria-selected", String(selected));
      tab.tabIndex = selected ? 0 : -1;
      tab.toggleAttribute("focusgroupstart", selected);
    }

    for (const panel of panels) {
      const match = panel.getAttribute("aria-labelledby") === targetTab.id;
      if (match) {
        panel.removeAttribute("hidden");
        panel.tabIndex = 0;
      } else {
        panel.setAttribute("hidden", "until-found");
        panel.removeAttribute("tabindex");
      }
    }

    targetTab.scrollIntoView({ block: "nearest", inline: "nearest", container: "nearest" });
    if (focusTab) targetTab.focus();
  }

  for (const tab of tabs) {
    tab.addEventListener("click", () => selectTab(tab, false));
    tab.addEventListener("keydown", (event) => {
      const index = tabs.indexOf(tab);
      let nextIndex = null;
      if (event.key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
      else if (event.key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
      else if (event.key === "Home") nextIndex = 0;
      else if (event.key === "End") nextIndex = tabs.length - 1;

      if (nextIndex !== null) {
        event.preventDefault();
        selectTab(tabs[nextIndex], true);
      }
    });
  }

  for (const panel of panels) {
    panel.addEventListener("beforematch", () => {
      const ownerId = panel.getAttribute("aria-labelledby");
      const ownerTab = tabs.find((tab) => tab.id === ownerId);
      if (ownerTab) selectTab(ownerTab, false);
    });
  }

  // Playground 1: Group Sandbox Terminal Preview
  const sandboxOutput = document.getElementById("sandbox-output");
  const sandboxCopyBtn = document.getElementById("sandbox-copy-cmd");
  const sandboxBtns = Array.from(container.querySelectorAll(".demo-cmd-btn"));
  let currentCmdKey = "ls";
  let streamTimer = null;

  function runSandboxDemo(key, animate = true) {
    const demo = SANDBOX_DEMOS[key] || SANDBOX_DEMOS.ls;
    currentCmdKey = key;
    for (const btn of sandboxBtns) {
      btn.setAttribute("aria-pressed", String(btn.dataset.cmd === key));
    }

    if (streamTimer) {
      window.clearInterval(streamTimer);
      streamTimer = null;
    }

    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (!animate || reduceMotion) {
      sandboxOutput.textContent = demo.lines.join("\n");
      return;
    }

    let lineIndex = 1;
    sandboxOutput.textContent = demo.lines[0];
    streamTimer = window.setInterval(() => {
      if (lineIndex >= demo.lines.length) {
        window.clearInterval(streamTimer);
        streamTimer = null;
        return;
      }
      sandboxOutput.textContent += `\n${demo.lines[lineIndex]}`;
      lineIndex += 1;
    }, 85);
  }

  for (const btn of sandboxBtns) {
    btn.addEventListener("click", () => runSandboxDemo(btn.dataset.cmd, true));
  }
  sandboxCopyBtn?.addEventListener("click", () => {
    const demo = SANDBOX_DEMOS[currentCmdKey] || SANDBOX_DEMOS.ls;
    void copyText(demo.copyText, "已复制沙箱示例命令");
  });
  if (sandboxOutput) runSandboxDemo("ls", false);

  // Playground 2: 3-Tier P2P / Relay Route Inspector
  const routeInspector = document.getElementById("route-inspector");
  const routeBtns = Array.from(container.querySelectorAll(".route-btn"));

  function renderInspector(targetEl, profile) {
    if (!targetEl || !profile) return;
    targetEl.textContent = "";

    const pathEl = document.createElement("div");
    pathEl.className = "inspector-path";
    pathEl.textContent = profile.path;

    const dl = document.createElement("dl");
    dl.className = "inspector-grid";

    const entries = profile.latency
      ? [
          ["典型延迟", profile.latency],
          ["云端带宽消耗", profile.cloudCost],
          ["安全机制", profile.crypto],
        ]
      : [
          ["密钥交换组", profile.group],
          ["证书管理", profile.cert],
          ["切换体验", profile.switchRule],
        ];

    for (const [label, value] of entries) {
      const wrap = document.createElement("div");
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      dd.textContent = value;
      wrap.append(dt, dd);
      dl.append(wrap);
    }

    const noteEl = document.createElement("p");
    noteEl.className = "inspector-note";
    noteEl.textContent = profile.note;

    targetEl.append(pathEl, dl, noteEl);
  }

  function selectRoute(key) {
    for (const btn of routeBtns) {
      btn.setAttribute("aria-pressed", String(btn.dataset.route === key));
    }
    renderInspector(routeInspector, ROUTE_PROFILES[key] || ROUTE_PROFILES.lan);
  }

  for (const btn of routeBtns) {
    btn.addEventListener("click", () => selectRoute(btn.dataset.route));
  }
  selectRoute("lan");

  // Playground 3: Dual TLS 1.3 Profile Inspector
  const tlsInspector = document.getElementById("tls-inspector");
  const tlsBtns = Array.from(container.querySelectorAll(".tls-btn"));

  function selectTls(key) {
    for (const btn of tlsBtns) {
      btn.setAttribute("aria-pressed", String(btn.dataset.tls === key));
    }
    renderInspector(tlsInspector, TLS_PROFILES[key] || TLS_PROFILES.standard);
  }

  for (const btn of tlsBtns) {
    btn.addEventListener("click", () => selectTls(btn.dataset.tls));
  }
  selectTls("standard");

  // Playground 4: Desktop Local API / CLI / MCP Snippet Switcher
  const snippetScreen = document.getElementById("api-snippet-screen");
  const apiCopyBtn = document.getElementById("api-copy-snippet");
  const apiBtns = Array.from(container.querySelectorAll(".api-tab-btn"));
  let currentSnippetKey = "pwsh";

  function selectSnippet(key) {
    const snippet = API_SNIPPETS[key] || API_SNIPPETS.pwsh;
    currentSnippetKey = key;
    for (const btn of apiBtns) {
      btn.setAttribute("aria-pressed", String(btn.dataset.snippet === key));
    }
    if (snippetScreen) snippetScreen.textContent = snippet.code;
  }

  for (const btn of apiBtns) {
    btn.addEventListener("click", () => selectSnippet(btn.dataset.snippet));
  }
  apiCopyBtn?.addEventListener("click", () => {
    const snippet = API_SNIPPETS[currentSnippetKey] || API_SNIPPETS.pwsh;
    void copyText(snippet.copyText, "已复制调用代码片段");
  });
  selectSnippet("pwsh");
}

/* 6. GitHub Release & Tag Sync */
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
    // Ignore storage limits.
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
      body: "已连通 GitHub 仓库，当前正处于 P0 服务端底座开发准备期，尚未推送首个发行版 Tag。发布首个 Release 后安装包会自动同步到此处。",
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
  const heroPrimaryCta = document.getElementById("hero-primary-cta");
  const heroHint = document.getElementById("hero-platform-hint");

  const releaseDate = document.getElementById("release-date");
  const releasePageLink = document.getElementById("release-page-link");
  const releaseTitle = document.getElementById("release-title");
  const releaseSourceBadge = document.getElementById("release-source-badge");
  const releaseNotes = document.getElementById("release-notes");
  const platformGrid = document.getElementById("platform-grid");
  const assetsList = document.getElementById("assets-list");
  const tagsList = document.getElementById("tags-list");

  heroTag.textContent = manifest.tag_name || "P0 架构定稿";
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
    : "版本清单状态";

  const platforms = manifest.platforms || {};
  const recommendedAsset = visitorPlatform ? platforms[visitorPlatform] : null;

  if (recommendedAsset?.download_url) {
    const label = PLATFORM_LABELS[visitorPlatform];
    const sizeText = formatBytes(recommendedAsset.size);
    heroPrimaryCta.href = recommendedAsset.download_url;
    heroPrimaryCta.target = "_blank";
    heroPrimaryCta.rel = "noopener noreferrer";
    heroPrimaryCta.textContent = `下载 ${label} 安装包${sizeText ? ` (${sizeText})` : ""}`;
    heroHint.textContent = `已识别当前设备为 ${label} · 版本 ${manifest.tag_name} · ${recommendedAsset.name}`;
  } else {
    heroPrimaryCta.href = "#architecture";
    heroPrimaryCta.removeAttribute("target");
    heroPrimaryCta.removeAttribute("rel");
    heroPrimaryCta.textContent = "探索架构与交互演示";
    heroHint.textContent = visitorPlatform
      ? `已识别当前设备为 ${PLATFORM_LABELS[visitorPlatform]}；网页仅作个人项目展示、开发日志与安装包同步，不承载聊天会话。`
      : "网页仅作个人项目展示、开发日志与安装包同步，不承载聊天会话。";
  }

  const pendingCopy = {
    windows: "P1 阶段推出首个安装包",
    macos: "P1 阶段推出首个安装包",
    android: "P2 阶段随移动端同步发布",
    ios: "P2 阶段开放 TestFlight",
  };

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
      span.textContent = pendingCopy[key] || "等待首个发行版上传";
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
      const label = live.has_release ? "已与 GitHub 实时同步" : "GitHub 仓库连通正常";
      renderRelease(live, label, "live");
      if (forceRefresh) showToast("已完成 GitHub 最新状态同步");
    } catch {
      if (forceRefresh) {
        renderRelease(fallbackManifest, "直连 GitHub 超时，保持站点快照", "warn");
        showToast("浏览器直连 GitHub 超时，已保持同域快照");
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

/* 7. Mobile Popover Auto Close & Quick Clone Copy */
function setupChromeHelpers() {
  const nav = document.getElementById("mobile-nav");
  const menuBtn = document.querySelector(".mobile-menu-btn");
  if (nav) {
    nav.addEventListener("toggle", (event) => {
      if (menuBtn) {
        menuBtn.setAttribute("aria-expanded", String(event.newState === "open"));
      }
    });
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

  const copyCloneBtn = document.getElementById("copy-clone-btn");
  const cloneCmd = document.getElementById("clone-cmd");
  copyCloneBtn?.addEventListener("click", () => {
    void copyText(cloneCmd?.textContent?.trim() || "git clone https://github.com/dasixasdw/Yusuo.git", "已复制克隆命令");
  });
}

/* 8. Top-Layer Dialog Exit Fallback (Firefox/Safari smooth close) */
let supportsDisplayTransitionCache;
function canTransitionDisplay() {
  if (supportsDisplayTransitionCache !== undefined) return supportsDisplayTransitionCache;
  if (!window.CSS?.supports?.("transition-behavior", "allow-discrete") || !document.body) {
    return false;
  }
  const probe = document.createElement("div");
  probe.style.cssText = "transition: display 1s allow-discrete !important; display: block;";
  document.body.appendChild(probe);
  window.getComputedStyle(probe).display;
  probe.style.display = "none";
  supportsDisplayTransitionCache = window.getComputedStyle(probe).display === "block";
  probe.remove();
  return supportsDisplayTransitionCache;
}

function supportsTopLayerExit() {
  return window.CSS?.supports?.("overlay", "auto") && canTransitionDisplay();
}

async function closeDialogSmoothly(dialog) {
  if (!dialog.open) return;
  if (!supportsTopLayerExit()) {
    dialog.setAttribute("data-closing", "");
    const animations = dialog.getAnimations({ subtree: true });
    if (animations.length > 0) {
      await Promise.race([
        Promise.allSettled(animations.map((anim) => anim.finished)),
        new Promise((resolve) => window.setTimeout(resolve, 600)),
      ]);
    }
    if (!dialog.hasAttribute("data-closing")) return;
    dialog.removeAttribute("data-closing");
  }
  dialog.close();
}

function setupDialogDismissHandlers(dialog) {
  dialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    void closeDialogSmoothly(dialog);
  });

  if (!("closedBy" in HTMLDialogElement.prototype)) {
    dialog.addEventListener("click", (event) => {
      if (event.target !== dialog) return;
      const rect = dialog.getBoundingClientRect();
      const inside =
        rect.top <= event.clientY &&
        event.clientY <= rect.top + rect.height &&
        rect.left <= event.clientX &&
        event.clientX <= rect.left + rect.width;
      if (!inside) {
        void closeDialogSmoothly(dialog);
      }
    });
  }
}

/* 9. Devlog Reader with Live Search + Category Chips + Prev/Next Keyboard Pager */
async function initBlog() {
  const streamEl = document.getElementById("posts-stream");
  const countEl = document.getElementById("post-count");
  const filtersEl = document.getElementById("category-filters");
  const searchInput = document.getElementById("post-search");
  const dialog = document.getElementById("post-dialog");
  const titleEl = document.getElementById("post-dialog-title");
  const metaEl = document.getElementById("post-dialog-meta");
  const bodyEl = document.getElementById("post-dialog-body");
  const copyBtn = document.getElementById("copy-post-link");
  const closeTopBtn = document.getElementById("dialog-close-top");
  const closeBottomBtn = document.getElementById("dialog-close-bottom");
  const prevBtn = document.getElementById("post-prev-btn");
  const nextBtn = document.getElementById("post-next-btn");

  setupDialogDismissHandlers(dialog);
  closeTopBtn?.addEventListener("click", () => void closeDialogSmoothly(dialog));
  closeBottomBtn?.addEventListener("click", () => void closeDialogSmoothly(dialog));

  let posts = [];
  let visiblePosts = [];
  let activeCategory = "all";
  let queryText = "";
  let currentPostId = null;

  try {
    const response = await fetchWithTimeout("./data/posts.json", {}, 4000);
    if (!response.ok) throw new Error(`Posts HTTP ${response.status}`);
    posts = await response.json();
  } catch {
    streamEl.textContent = "";
    const p = document.createElement("p");
    p.className = "empty-note";
    p.textContent = "开发手记加载失败，请刷新页面重试。";
    streamEl.append(p);
    countEl.textContent = "加载失败";
    return;
  }

  function updatePagerState() {
    const list = visiblePosts.length > 0 ? visiblePosts : posts;
    const idx = list.findIndex((p) => p.id === currentPostId);
    prevBtn.disabled = idx <= 0;
    nextBtn.disabled = idx < 0 || idx >= list.length - 1;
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

    bodyEl.scrollTop = 0;
    copyBtn.textContent = "复制链接";
    updatePagerState();

    if (updateHash) {
      window.history.replaceState(null, "", `#post/${encodeURIComponent(post.id)}`);
    }
    if (!dialog.open) {
      dialog.removeAttribute("data-closing");
      dialog.showModal();
    }
  }

  function navigatePost(delta) {
    const list = visiblePosts.length > 0 ? visiblePosts : posts;
    const idx = list.findIndex((p) => p.id === currentPostId);
    const nextIdx = idx + delta;
    if (nextIdx >= 0 && nextIdx < list.length) {
      openPost(list[nextIdx], true);
    }
  }

  prevBtn?.addEventListener("click", () => navigatePost(-1));
  nextBtn?.addEventListener("click", () => navigatePost(1));

  dialog.addEventListener("keydown", (event) => {
    if (!dialog.open) return;
    if (event.key === "ArrowLeft" && !prevBtn.disabled) {
      event.preventDefault();
      navigatePost(-1);
    } else if (event.key === "ArrowRight" && !nextBtn.disabled) {
      event.preventDefault();
      navigatePost(1);
    }
  });

  dialog.addEventListener("close", () => {
    currentPostId = null;
    if (window.location.hash.startsWith("#post/")) {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    }
  });

  copyBtn.addEventListener("click", async () => {
    if (!currentPostId) return;
    const url = `${window.location.origin}${window.location.pathname}#post/${encodeURIComponent(currentPostId)}`;
    const ok = await copyText(url, "已复制文章直达链接");
    copyBtn.textContent = ok ? "已复制" : "复制失败";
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

  searchInput?.addEventListener("input", () => {
    queryText = searchInput.value.trim().toLowerCase();
    renderPosts();
  });

  function matchesQuery(post, q) {
    if (!q) return true;
    const haystack = [
      post.title,
      post.summary,
      post.category,
      ...(post.sections || []).flatMap((s) => [s.heading, ...(s.paragraphs || [])]),
    ]
      .join(" ")
      .toLowerCase();
    return haystack.includes(q);
  }

  function renderPosts() {
    visiblePosts = posts.filter((post) => {
      const catOk = activeCategory === "all" || post.category === activeCategory;
      return catOk && matchesQuery(post, queryText);
    });

    countEl.textContent = queryText
      ? `匹配「${searchInput.value.trim()}」的手记共 ${visiblePosts.length} 篇`
      : `记录个人项目的架构思考与踩坑笔记，共 ${visiblePosts.length} 篇`;

    streamEl.textContent = "";

    if (visiblePosts.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-note";
      const text = document.createElement("span");
      text.textContent = "没有找到匹配的手记。";
      const resetBtn = document.createElement("button");
      resetBtn.type = "button";
      resetBtn.className = "btn-mini";
      resetBtn.textContent = "重置筛选";
      resetBtn.addEventListener("click", () => {
        activeCategory = "all";
        queryText = "";
        if (searchInput) searchInput.value = "";
        for (const chip of filtersEl.querySelectorAll(".filter-chip")) {
          chip.setAttribute("aria-pressed", String(chip.dataset.category === "all"));
        }
        renderPosts();
      });
      empty.append(text, resetBtn);
      streamEl.append(empty);
      return;
    }

    for (const post of visiblePosts) {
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

setupThemeToggle();
setupScrollProgressFallback();
setupScrollspy();
setupChromeHelpers();
setupQuantumStage();
setupArchitectureTabs();
void Promise.all([initReleaseSync(), initBlog()]);
