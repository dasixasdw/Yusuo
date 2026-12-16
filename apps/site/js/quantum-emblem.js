/**
 * Discrete Quantum Particle Emblem for Yusuo (语梭).
 * Samples the exact weaving-shuttle + dialogue-core SVG geometry onto a quantized
 * lattice so particles assemble into the authentic Yusuo app icon with discrete
 * quantum energy-level transitions and desktop/mobile touch interaction.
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

  // 1. Sample interior masks into an alpha-encoded offscreen map:
  //    R channel: Ribbon A (upper-left shuttle thread)
  //    G channel: Ribbon B (lower-right shuttle thread)
  //    B channel: Central dialogue core pill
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
    ctx.roundRect(-24, -11, 48, 22, 11);
  } else {
    ctx.arc(-13, 0, 11, Math.PI * 0.5, Math.PI * 1.5);
    ctx.arc(13, 0, 11, -Math.PI * 0.5, Math.PI * 0.5);
    ctx.closePath();
  }
  ctx.fill();
  ctx.restore();

  const imgData = ctx.getImageData(0, 0, VIRTUAL_SIZE, VIRTUAL_SIZE).data;

  // Quantized lattice spacing (slightly sparser on small mobile screens for crispness + 60fps)
  const step = isCompact ? 11 : 8;
  const half = VIRTUAL_SIZE / 2;

  for (let y = 24; y <= VIRTUAL_SIZE - 24; y += step) {
    for (let x = 24; x <= VIRTUAL_SIZE - 24; x += step) {
      const idx = (y * VIRTUAL_SIZE + x) * 4;
      const inA = imgData[idx] > 100;
      const inB = imgData[idx + 1] > 100;
      const inCore = imgData[idx + 2] > 100;

      // Signed distance check for squircle container (x,y in [24, 488], r=112)
      const dx = Math.max(Math.abs(x - half) - (232 - 112), 0);
      const dy = Math.max(Math.abs(y - half) - (232 - 112), 0);
      const distCorner = Math.hypot(dx, dy);
      const insideSquircle = distCorner <= 112;
      const onSquircleEdge = distCorner >= 104 && distCorner <= 113;

      if (!insideSquircle && !onSquircleEdge) continue;

      const u = (x - 24) / 464;
      const v = (y - 24) / 464;
      const diag = Math.max(0, Math.min(1, (u + (1 - v)) * 0.5));

      let role = null;
      let rgb = [96, 165, 250];
      let baseSize = isCompact ? 2.4 : 2.1;
      let baseAlpha = 0.85;

      if (inCore) {
        role = "core";
        rgb = mixRgb([224, 247, 255], [255, 255, 255], 0.72);
        baseSize = isCompact ? 3.2 : 2.8;
        baseAlpha = 0.98;
      } else if (inA) {
        role = "ribbonA";
        // Deep indigo -> luminous sky white along the shuttle sweep
        rgb = diag < 0.52
          ? mixRgb([99, 102, 241], [56, 189, 248], diag / 0.52)
          : mixRgb([56, 189, 248], [236, 248, 255], (diag - 0.52) / 0.48);
        baseSize = isCompact ? 2.75 : 2.35;
        baseAlpha = 0.94;
      } else if (inB) {
        role = "ribbonB";
        // Emerald teal -> crisp quantum cyan
        rgb = diag < 0.55
          ? mixRgb([20, 184, 166], [34, 211, 238], diag / 0.55)
          : mixRgb([34, 211, 238], [186, 244, 255], (diag - 0.55) / 0.45);
        baseSize = isCompact ? 2.65 : 2.25;
        baseAlpha = 0.88;
      } else if (onSquircleEdge) {
        // Quantized outer squircle contour ticks (skip every other on mobile for crisp airiness)
        if (((x + y) / step) % 2 !== 0 && isCompact) continue;
        role = "border";
        rgb = mixRgb([79, 110, 242], [34, 211, 238], diag);
        baseSize = isCompact ? 1.85 : 1.55;
        baseAlpha = 0.46;
      } else if (((x / step) % 3 === 0) && ((y / step) % 3 === 0)) {
        // Subtle background lattice matrix inside the squircle
        role = "field";
        rgb = mixRgb([44, 82, 198], [14, 165, 233], diag);
        baseSize = isCompact ? 1.35 : 1.15;
        baseAlpha = 0.17;
      } else {
        continue;
      }

      // Deterministic pseudo-random seed per lattice point for repeatable organic quantum phases
      const seed = Math.abs(Math.sin(x * 12.9898 + y * 78.233) * 43758.5453) % 1;
      const angle = seed * Math.PI * 2;
      const spread = role === "core" ? 55 : role === "field" ? 36 : 120 + seed * 95;

      particles.push({
        tx: x,
        ty: y,
        // Start slightly dispersed so first load coherently snaps into the icon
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
        phase: seed * Math.PI * 2,
        freq: 0.7 + seed * 1.4,
        energy: 0,
        hopX: 0,
        hopY: 0,
        hopTimer: Math.floor(seed * 180),
        disperseAngle: angle,
        disperseRadius: role === "field" ? 14 : role === "border" ? 28 : 42 + seed * 68,
      });
    }
  }

  // Add sparse ambient orbital quantum specks near the outer field for depth
  const ambientCount = isCompact ? 22 : 38;
  for (let k = 0; k < ambientCount; k += 1) {
    const theta = (k / ambientCount) * Math.PI * 2 + 0.17;
    const radius = 212 + ((k * 37) % 34);
    const ax = Math.round((half + Math.cos(theta) * radius) / step) * step;
    const ay = Math.round((half + Math.sin(theta) * radius) / step) * step;
    if (ax < 12 || ax > VIRTUAL_SIZE - 12 || ay < 12 || ay > VIRTUAL_SIZE - 12) continue;
    const seed = Math.abs(Math.sin(k * 91.7) * 14231.9) % 1;
    const rgb = k % 2 === 0 ? [99, 102, 241] : [34, 211, 238];
    particles.push({
      tx: ax,
      ty: ay,
      x: ax + Math.cos(theta) * 45,
      y: ay + Math.sin(theta) * 45,
      vx: 0,
      vy: 0,
      role: "ambient",
      r: rgb[0],
      g: rgb[1],
      b: rgb[2],
      size: isCompact ? 1.8 : 1.5,
      alpha: 0.38,
      phase: seed * Math.PI * 2,
      freq: 0.5 + seed * 0.9,
      energy: 0,
      hopX: 0,
      hopY: 0,
      hopTimer: Math.floor(seed * 120),
      disperseAngle: theta,
      disperseRadius: 24 + seed * 30,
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
  let mode = "coherent"; // "coherent" | "dispersed"
  let isVisible = true;
  let rafId = null;
  let frame = 0;

  let width = 360;
  let height = 360;
  let scale = width / VIRTUAL_SIZE;
  let dpr = Math.min(window.devicePixelRatio || 1, 2);
  let particles = [];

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
    const cssSize = Math.max(220, Math.round(rect.width || 320));
    width = cssSize;
    height = cssSize;
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    scale = width / VIRTUAL_SIZE;

    const compact = width < 320;
    const prevCompact = particles.length > 0 && particles.length < 1050;
    if (particles.length === 0 || compact !== prevCompact) {
      particles = sampleYusuoLattice(compact);
      if (reducedMotion) {
        for (const p of particles) {
          p.x = p.tx;
          p.y = p.ty;
        }
      }
    }
    renderFrame(false);
  }

  function triggerPulse(vx = VIRTUAL_SIZE / 2, vy = VIRTUAL_SIZE / 2) {
    if (reducedMotion) return;
    pulseWave = { active: true, radius: 4, originX: vx, originY: vy };
    for (const p of particles) {
      const dx = p.x - vx;
      const dy = p.y - vy;
      const dist = Math.hypot(dx, dy) || 1;
      const push = (p.role === "field" ? 4.5 : 13.5) * Math.exp(-dist / 190);
      p.vx += (dx / dist) * push + (Math.random() - 0.5) * 2.2;
      p.vy += (dy / dist) * push + (Math.random() - 0.5) * 2.2;
      p.energy = Math.min(1, p.energy + 0.85 * Math.exp(-dist / 220));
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

    // Subtle deep-ocean optical radial glow behind the lattice
    const bgGlow = ctx.createRadialGradient(
      width * 0.42,
      height * 0.38,
      width * 0.04,
      width * 0.5,
      height * 0.5,
      width * 0.54,
    );
    bgGlow.addColorStop(0, "rgba(37, 99, 235, 0.20)");
    bgGlow.addColorStop(0.5, "rgba(6, 182, 212, 0.08)");
    bgGlow.addColorStop(1, "rgba(6, 12, 24, 0)");
    ctx.fillStyle = bgGlow;
    ctx.fillRect(0, 0, width, height);

    // Optional faint pulse wave ring during active quantum dispersion pulse
    if (pulseWave.active && advancePhysics) {
      pulseWave.radius += 11;
      const ringAlpha = Math.max(0, 0.32 * (1 - pulseWave.radius / 310));
      if (ringAlpha > 0.01) {
        ctx.beginPath();
        ctx.arc(
          pulseWave.originX * scale,
          pulseWave.originY * scale,
          pulseWave.radius * scale,
          0,
          Math.PI * 2,
        );
        ctx.strokeStyle = `rgba(103, 232, 249, ${ringAlpha.toFixed(3)})`;
        ctx.lineWidth = 1.2;
        ctx.stroke();
      } else {
        pulseWave.active = false;
      }
    }

    const t = frame * 0.025;
    const pointerRadius = 78;
    const isDispersed = mode === "dispersed";

    for (let i = 0; i < particles.length; i += 1) {
      const p = particles[i];

      if (advancePhysics) {
        // Discrete quantum micro-hop every few seconds on active ribbons
        p.hopTimer -= 1;
        if (p.hopTimer <= 0) {
          p.hopTimer = 70 + Math.floor(Math.random() * 190);
          if (p.role === "ribbonA" || p.role === "ribbonB" || p.role === "core") {
            const quantumStep = p.role === "core" ? 2.5 : 4.5;
            const dir = Math.floor(Math.random() * 4);
            p.hopX = dir === 0 ? quantumStep : dir === 1 ? -quantumStep : 0;
            p.hopY = dir === 2 ? quantumStep : dir === 3 ? -quantumStep : 0;
            p.energy = Math.min(1, p.energy + 0.45);
          }
        } else if (p.hopTimer === 58) {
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

        // Spring pull back to quantized target site
        const stiffness = isDispersed ? 0.045 : 0.11;
        p.vx += (targetX - p.x) * stiffness;
        p.vy += (targetY - p.y) * stiffness;

        // Pointer / touch perturbation field
        if (pointer.active) {
          const dx = p.x - pointer.x;
          const dy = p.y - pointer.y;
          const distSq = dx * dx + dy * dy;
          if (distSq < pointerRadius * pointerRadius && distSq > 0.01) {
            const dist = Math.sqrt(distSq);
            const force = ((pointerRadius - dist) / pointerRadius) * 4.4;
            p.vx += (dx / dist) * force;
            p.vy += (dy / dist) * force;
            p.energy = Math.min(1, p.energy + 0.18);
          }
        }

        p.vx *= 0.80;
        p.vy *= 0.80;
        p.x += p.vx;
        p.y += p.vy;
        p.energy *= 0.94;
      }

      // Quantized discrete energy flicker (step-quantized shimmer, not blurry wash)
      const quantizedLevel = Math.sin(t * p.freq + p.phase) > 0.72 ? 0.12 : 0;
      const alpha = Math.min(1, p.alpha + quantizedLevel + p.energy * 0.35);
      const sx = p.x * scale;
      const sy = p.y * scale;
      const sz = Math.max(1.1, (p.size + p.energy * 1.15) * scale);

      // Draw crisp discrete quantum square (lattice node)
      ctx.fillStyle = `rgba(${p.r}, ${p.g}, ${p.b}, ${alpha.toFixed(3)})`;
      ctx.fillRect(sx - sz * 0.5, sy - sz * 0.5, sz, sz);

      // Core & high-energy quanta get a subtle discrete cross/corona pixel highlight
      if (p.role === "core" || p.energy > 0.38) {
        const haloSize = sz * 2.1;
        ctx.fillStyle = `rgba(186, 230, 253, ${(0.22 * alpha).toFixed(3)})`;
        ctx.fillRect(sx - haloSize * 0.5, sy - haloSize * 0.5, haloSize, haloSize);
      }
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

  if (typeof options.onReady === "function") {
    options.onReady({ count: particles.length });
  }

  return {
    triggerPulse: () => triggerPulse(VIRTUAL_SIZE / 2, VIRTUAL_SIZE / 2),
    setMode,
    getMode: () => mode,
  };
}
