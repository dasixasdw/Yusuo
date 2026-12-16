/**
 * Discrete Quantum Particle Emblem for Yusuo (语梭).
 * High-contrast quantized lattice reconstruction of yusuo-icon-indigo.svg:
 * deep-ocean indigo squircle field, bright pearl-white/sky upper shuttle ribbon,
 * vivid cyan-teal lower shuttle ribbon, and radiant central dialogue core.
 */

const VIRTUAL_SIZE = 512;
const ROTATION_RAD = (-38 * Math.PI) / 180;

const RIBBON_A_PATH =
  "M -166,0 C -84,-114 84,-114 166,0 C 104,-26 12,-52 -68,0 C -108,26 -132,38 -166,0 Z";
const RIBBON_B_PATH =
  "M 166,0 C 84,114 -84,114 -166,0 C -104,26 -12,52 68,0 C 108,-26 132,-38 166,0 Z";

function lerp(a, b, t) {
  return a + (b - a) * t;
}

function mixRgb(c1, c2, t) {
  const k = Math.max(0, Math.min(1, t));
  return [
    Math.round(lerp(c1[0], c2[0], k)),
    Math.round(lerp(c1[1], c2[1], k)),
    Math.round(lerp(c1[2], c2[2], k)),
  ];
}

function sampleYusuoLattice(isCompact) {
  const off = document.createElement("canvas");
  off.width = VIRTUAL_SIZE;
  off.height = VIRTUAL_SIZE;
  const ctx = off.getContext("2d", { willReadFrequently: true });
  if (!ctx) return [];

  const particles = [];
  const ribbonA = new Path2D(RIBBON_A_PATH);
  const ribbonB = new Path2D(RIBBON_B_PATH);

  ctx.clearRect(0, 0, VIRTUAL_SIZE, VIRTUAL_SIZE);
  ctx.save();
  ctx.translate(256, 256);
  ctx.rotate(ROTATION_RAD);

  ctx.globalCompositeOperation = "lighter";
  ctx.fillStyle = "rgb(255, 0, 0)";
  ctx.fill(ribbonA);

  ctx.fillStyle = "rgb(0, 255, 0)";
  ctx.fill(ribbonB);

  ctx.fillStyle = "rgb(0, 0, 255)";
  ctx.beginPath();
  if (typeof ctx.roundRect === "function") {
    ctx.roundRect(-26, -12, 52, 24, 12);
  } else {
    ctx.arc(-14, 0, 12, Math.PI * 0.5, Math.PI * 1.5);
    ctx.arc(14, 0, 12, -Math.PI * 0.5, Math.PI * 0.5);
    ctx.closePath();
  }
  ctx.fill();
  ctx.restore();

  const imgData = ctx.getImageData(0, 0, VIRTUAL_SIZE, VIRTUAL_SIZE).data;

  // Dense, jewel-sharp discrete quantum lattice (auto-tuned for mobile 60fps)
  const step = isCompact ? 8 : 6;
  const half = VIRTUAL_SIZE / 2;

  for (let y = 26; y <= VIRTUAL_SIZE - 26; y += step) {
    for (let x = 26; x <= VIRTUAL_SIZE - 26; x += step) {
      const idx = (y * VIRTUAL_SIZE + x) * 4;
      const inA = imgData[idx] > 90;
      const inB = imgData[idx + 1] > 90;
      const inCore = imgData[idx + 2] > 90;

      // Signed distance check for squircle [26, 486], corner radius 110
      const dx = Math.max(Math.abs(x - half) - (230 - 110), 0);
      const dy = Math.max(Math.abs(y - half) - (230 - 110), 0);
      const distCorner = Math.hypot(dx, dy);
      const insideSquircle = distCorner <= 110;
      const onSquircleEdge = distCorner >= 103 && distCorner <= 111;

      if (!insideSquircle && !onSquircleEdge) continue;

      const u = (x - 26) / 460;
      const v = (y - 26) / 460;
      const diag = Math.max(0, Math.min(1, (u + (1 - v)) * 0.5));
      const gx = Math.round((x - 26) / step);
      const gy = Math.round((y - 26) / step);

      let role = null;
      let rgb = [96, 165, 250];
      let baseSize = isCompact ? 3.2 : 2.7;
      let baseAlpha = 0.92;
      let glow = false;

      if (inCore) {
        role = "core";
        rgb = [255, 255, 255];
        baseSize = isCompact ? 4.4 : 3.7;
        baseAlpha = 1.0;
        glow = true;
      } else if (inA) {
        role = "ribbonA";
        // Bright luminous pearl-white -> electric ice sky (matches ribbon-a in yusuo-icon-indigo.svg)
        rgb = diag < 0.45
          ? mixRgb([255, 255, 255], [224, 244, 255], diag / 0.45)
          : mixRgb([224, 244, 255], [147, 219, 255], (diag - 0.45) / 0.55);
        baseSize = isCompact ? 4.0 : 3.35;
        baseAlpha = 0.96;
        glow = (gx + gy) % 3 === 0;
      } else if (inB) {
        role = "ribbonB";
        // Vivid cyan -> luminous aqua (distinct chromatic contrast against white upper thread)
        rgb = diag < 0.5
          ? mixRgb([6, 182, 212], [56, 219, 244], diag / 0.5)
          : mixRgb([56, 219, 244], [165, 243, 252], (diag - 0.5) / 0.5);
        baseSize = isCompact ? 3.8 : 3.15;
        baseAlpha = 0.92;
        glow = (gx + gy) % 4 === 0;
      } else if (onSquircleEdge) {
        role = "border";
        rgb = mixRgb([79, 108, 248], [34, 211, 238], diag);
        baseSize = isCompact ? 2.6 : 2.25;
        baseAlpha = 0.72;
      } else if (gx % 2 === 0 && gy % 2 === 0) {
        // Quantized indigo-to-cobalt interior lattice echoing the icon squircle gradient
        role = "field";
        rgb = diag < 0.5
          ? mixRgb([46, 56, 168], [37, 99, 235], diag / 0.5)
          : mixRgb([37, 99, 235], [14, 165, 219], (diag - 0.5) / 0.5);
        baseSize = isCompact ? 2.4 : 2.05;
        baseAlpha = 0.34;
      } else {
        continue;
      }

      const seed = Math.abs(Math.sin(x * 12.9898 + y * 78.233) * 43758.5453) % 1;
      const angle = seed * Math.PI * 2;
      const spread = role === "core" ? 42 : role === "field" ? 28 : 95 + seed * 85;

      particles.push({
        tx: x,
        ty: y,
        x: x + Math.cos(angle) * spread,
        y: y + Math.sin(angle) * spread,
        vx: 0,
        vy: 0,
        role,
        r: rgb[0],
        g: rgb[1],
        b: rgb[2],
        size: baseSize,
        alpha: baseAlpha,
        glow,
        phase: seed * Math.PI * 2,
        freq: 0.7 + seed * 1.4,
        energy: 0,
        hopX: 0,
        hopY: 0,
        hopTimer: Math.floor(seed * 180),
        disperseAngle: angle,
        disperseRadius: role === "field" ? 16 : role === "border" ? 26 : 38 + seed * 62,
      });
    }
  }

  // Sparse quantized ambient quanta orbiting just outside the squircle
  const ambientCount = isCompact ? 20 : 32;
  for (let k = 0; k < ambientCount; k += 1) {
    const theta = (k / ambientCount) * Math.PI * 2 + 0.21;
    const radius = 224 + ((k * 29) % 24);
    const ax = Math.round((half + Math.cos(theta) * radius) / step) * step;
    const ay = Math.round((half + Math.sin(theta) * radius) / step) * step;
    if (ax < 10 || ax > VIRTUAL_SIZE - 10 || ay < 10 || ay > VIRTUAL_SIZE - 10) continue;
    const seed = Math.abs(Math.sin(k * 91.7) * 14231.9) % 1;
    const rgb = k % 2 === 0 ? [129, 140, 248] : [56, 224, 245];
    particles.push({
      tx: ax,
      ty: ay,
      x: ax + Math.cos(theta) * 36,
      y: ay + Math.sin(theta) * 36,
      vx: 0,
      vy: 0,
      role: "ambient",
      r: rgb[0],
      g: rgb[1],
      b: rgb[2],
      size: isCompact ? 2.2 : 1.9,
      alpha: 0.5,
      glow: false,
      phase: seed * Math.PI * 2,
      freq: 0.55 + seed * 0.9,
      energy: 0,
      hopX: 0,
      hopY: 0,
      hopTimer: Math.floor(seed * 140),
      disperseAngle: theta,
      disperseRadius: 20 + seed * 24,
    });
  }

  return particles;
}

export function initQuantumEmblem(canvas, options = {}) {
  if (!canvas) return null;
  const ctx = canvas.getContext("2d");
  if (!ctx) return null;

  const reducedMotionQuery = window.matchMedia("(prefers-reduced-motion: reduce)");
  let reducedMotion = reducedMotionQuery.matches;
  let mode = "coherent";
  let isVisible = true;
  let rafId = null;
  let frame = 0;

  let width = 360;
  let height = 360;
  let scale = width / VIRTUAL_SIZE;
  let dpr = Math.min(window.devicePixelRatio || 1, 2);
  let particles = [];
  let currentCompact = null;

  const pointer = {
    active: false,
    x: VIRTUAL_SIZE / 2,
    y: VIRTUAL_SIZE / 2,
  };

  let pulseWave = {
    active: false,
    radius: 0,
    originX: VIRTUAL_SIZE / 2,
    originY: VIRTUAL_SIZE / 2,
  };

  function rebuild() {
    const rect = canvas.getBoundingClientRect();
    const cssSize = Math.max(220, Math.round(rect.width || 340));
    width = cssSize;
    height = cssSize;
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    scale = width / VIRTUAL_SIZE;

    const compact = width < 320;
    if (particles.length === 0 || compact !== currentCompact) {
      currentCompact = compact;
      particles = sampleYusuoLattice(compact);
      if (reducedMotion) {
        for (const p of particles) {
          p.x = p.tx;
          p.y = p.ty;
        }
      }
      if (typeof options.onReady === "function") {
        options.onReady({ count: particles.length });
      }
    }
    renderFrame(false);
  }

  function triggerPulse(vx = VIRTUAL_SIZE / 2, vy = VIRTUAL_SIZE / 2) {
    if (reducedMotion) return;
    pulseWave = { active: true, radius: 6, originX: vx, originY: vy };
    for (const p of particles) {
      const dx = p.x - vx;
      const dy = p.y - vy;
      const dist = Math.hypot(dx, dy) || 1;
      const push = (p.role === "field" ? 4.5 : 13.5) * Math.exp(-dist / 195);
      p.vx += (dx / dist) * push + (Math.random() - 0.5) * 2.0;
      p.vy += (dy / dist) * push + (Math.random() - 0.5) * 2.0;
      p.energy = Math.min(1, p.energy + 0.9 * Math.exp(-dist / 230));
    }
    ensureLoop();
  }

  function setMode(nextMode) {
    mode = nextMode === "dispersed" ? "dispersed" : "coherent";
    if (reducedMotion) {
      for (const p of particles) {
        if (mode === "dispersed") {
          p.x = p.tx + Math.cos(p.disperseAngle) * p.disperseRadius;
          p.y = p.ty + Math.sin(p.disperseAngle) * p.disperseRadius;
        } else {
          p.x = p.tx;
          p.y = p.ty;
        }
      }
      renderFrame(false);
      return;
    }
    triggerPulse(VIRTUAL_SIZE / 2, VIRTUAL_SIZE / 2);
  }

  function renderFrame(advancePhysics) {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    // Rich deep-indigo-to-cyan optical chamber aura behind the quantized squircle
    const squircleAura = ctx.createLinearGradient(
      width * 0.1,
      height * 0.9,
      width * 0.9,
      height * 0.1,
    );
    squircleAura.addColorStop(0, "rgba(30, 27, 110, 0.42)");
    squircleAura.addColorStop(0.5, "rgba(37, 99, 235, 0.28)");
    squircleAura.addColorStop(1, "rgba(6, 182, 212, 0.24)");

    ctx.save();
    const pad = 26 * scale;
    const boxSize = (VIRTUAL_SIZE - 52) * scale;
    const radius = 110 * scale;
    ctx.beginPath();
    if (typeof ctx.roundRect === "function") {
      ctx.roundRect(pad, pad, boxSize, boxSize, radius);
    } else {
      ctx.rect(pad, pad, boxSize, boxSize);
    }
    ctx.fillStyle = squircleAura;
    ctx.fill();
    ctx.restore();

    // Central luminous core bloom
    const coreBloom = ctx.createRadialGradient(
      width * 0.5,
      height * 0.5,
      width * 0.02,
      width * 0.5,
      height * 0.5,
      width * 0.36,
    );
    coreBloom.addColorStop(0, "rgba(186, 230, 253, 0.22)");
    coreBloom.addColorStop(0.45, "rgba(56, 189, 248, 0.08)");
    coreBloom.addColorStop(1, "rgba(6, 12, 24, 0)");
    ctx.fillStyle = coreBloom;
    ctx.fillRect(0, 0, width, height);

    if (pulseWave.active && advancePhysics) {
      pulseWave.radius += 11;
      const ringAlpha = Math.max(0, 0.38 * (1 - pulseWave.radius / 315));
      if (ringAlpha > 0.01) {
        ctx.beginPath();
        ctx.arc(
          pulseWave.originX * scale,
          pulseWave.originY * scale,
          pulseWave.radius * scale,
          0,
          Math.PI * 2,
        );
        ctx.strokeStyle = `rgba(125, 211, 252, ${ringAlpha.toFixed(3)})`;
        ctx.lineWidth = 1.4;
        ctx.stroke();
      } else {
        pulseWave.active = false;
      }
    }

    const t = frame * 0.025;
    const pointerRadius = 82;
    const isDispersed = mode === "dispersed";

    for (let i = 0; i < particles.length; i += 1) {
      const p = particles[i];

      if (advancePhysics) {
        p.hopTimer -= 1;
        if (p.hopTimer <= 0) {
          p.hopTimer = 75 + Math.floor(Math.random() * 190);
          if (p.role === "ribbonA" || p.role === "ribbonB" || p.role === "core") {
            const quantumStep = p.role === "core" ? 2.0 : 3.5;
            const dir = Math.floor(Math.random() * 4);
            p.hopX = dir === 0 ? quantumStep : dir === 1 ? -quantumStep : 0;
            p.hopY = dir === 2 ? quantumStep : dir === 3 ? -quantumStep : 0;
            p.energy = Math.min(1, p.energy + 0.42);
          }
        } else if (p.hopTimer === 62) {
          p.hopX = 0;
          p.hopY = 0;
        }

        let targetX = p.tx + p.hopX;
        let targetY = p.ty + p.hopY;

        if (isDispersed) {
          const orbit = t * p.freq + p.phase;
          targetX = p.tx + Math.cos(p.disperseAngle + orbit * 0.25) * p.disperseRadius;
          targetY = p.ty + Math.sin(p.disperseAngle + orbit * 0.25) * p.disperseRadius;
        }

        const stiffness = isDispersed ? 0.045 : 0.12;
        p.vx += (targetX - p.x) * stiffness;
        p.vy += (targetY - p.y) * stiffness;

        if (pointer.active) {
          const dx = p.x - pointer.x;
          const dy = p.y - pointer.y;
          const distSq = dx * dx + dy * dy;
          if (distSq < pointerRadius * pointerRadius && distSq > 0.01) {
            const dist = Math.sqrt(distSq);
            const force = ((pointerRadius - dist) / pointerRadius) * 4.5;
            p.vx += (dx / dist) * force;
            p.vy += (dy / dist) * force;
            p.energy = Math.min(1, p.energy + 0.2);
          }
        }

        p.vx *= 0.80;
        p.vy *= 0.80;
        p.x += p.vx;
        p.y += p.vy;
        p.energy *= 0.94;
      }

      const quantizedLevel = Math.sin(t * p.freq + p.phase) > 0.7 ? 0.12 : 0;
      const alpha = Math.min(1, p.alpha + quantizedLevel + p.energy * 0.35);
      const sx = p.x * scale;
      const sy = p.y * scale;
      const sz = Math.max(1.35, (p.size + p.energy * 1.1) * scale);

      if (p.glow || p.energy > 0.32) {
        const haloSize = sz * (p.role === "core" ? 2.5 : 1.9);
        ctx.fillStyle = `rgba(${p.r}, ${p.g}, ${p.b}, ${(0.22 * alpha).toFixed(3)})`;
        ctx.fillRect(sx - haloSize * 0.5, sy - haloSize * 0.5, haloSize, haloSize);
      }

      ctx.fillStyle = `rgba(${p.r}, ${p.g}, ${p.b}, ${alpha.toFixed(3)})`;
      ctx.fillRect(sx - sz * 0.5, sy - sz * 0.5, sz, sz);
    }

    if (advancePhysics) {
      frame += 1;
    }
  }

  function loop() {
    if (!isVisible || document.hidden || reducedMotion) {
      rafId = null;
      return;
    }
    renderFrame(true);
    rafId = window.requestAnimationFrame(loop);
  }

  function ensureLoop() {
    if (reducedMotion || !isVisible || document.hidden || rafId !== null) return;
    rafId = window.requestAnimationFrame(loop);
  }

  function toVirtualCoords(clientX, clientY) {
    const rect = canvas.getBoundingClientRect();
    return {
      x: ((clientX - rect.left) / (rect.width || 1)) * VIRTUAL_SIZE,
      y: ((clientY - rect.top) / (rect.height || 1)) * VIRTUAL_SIZE,
    };
  }

  canvas.addEventListener("pointermove", (event) => {
    const pos = toVirtualCoords(event.clientX, event.clientY);
    pointer.active = true;
    pointer.x = pos.x;
    pointer.y = pos.y;
  });

  canvas.addEventListener("pointerleave", () => {
    pointer.active = false;
  });

  canvas.addEventListener("pointercancel", () => {
    pointer.active = false;
  });

  canvas.addEventListener("pointerdown", (event) => {
    const pos = toVirtualCoords(event.clientX, event.clientY);
    pointer.active = true;
    pointer.x = pos.x;
    pointer.y = pos.y;
    triggerPulse(pos.x, pos.y);
  });

  const resizeObserver = new ResizeObserver(() => rebuild());
  resizeObserver.observe(canvas);

  const intersectionObserver = new IntersectionObserver(
    (entries) => {
      isVisible = Boolean(entries[0]?.isIntersecting);
      if (isVisible) ensureLoop();
    },
    { threshold: 0.05 },
  );
  intersectionObserver.observe(canvas);

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && isVisible) ensureLoop();
  });

  reducedMotionQuery.addEventListener("change", (event) => {
    reducedMotion = event.matches;
    if (reducedMotion) {
      for (const p of particles) {
        p.x = p.tx;
        p.y = p.ty;
      }
      renderFrame(false);
    } else {
      ensureLoop();
    }
  });

  rebuild();
  if (!reducedMotion) {
    ensureLoop();
  }

  return {
    triggerPulse: () => triggerPulse(VIRTUAL_SIZE / 2, VIRTUAL_SIZE / 2),
    setMode,
    getMode: () => mode,
  };
}
