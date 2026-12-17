/**
 * Discrete Quantum Particle Emblem for Yusuo (语梭).
 *
 * Two physical states:
 * 1. Coherent (凝聚态): Exact quantized lattice reconstruction of yusuo-icon-indigo.svg,
 *    restored via frame-rate-independent damped harmonic springs, angular-momentum
 *    infall, core-outward crystal nucleation, and lattice-capture photon flashes.
 * 2. Dispersed (银河态): 3D-tilted differentially rotating logarithmic spiral galaxy
 *    (bright galactic bulge, 4 spiral arms, outer star halo, and elliptical nebula glow).
 */

const VIRTUAL_SIZE = 512;
const HALF = VIRTUAL_SIZE / 2;
const ROTATION_RAD = (-38 * Math.PI) / 180;

// 3D Milky Way projection constants (tilted galactic plane)
const GALAXY_TILT_Y = 0.6;
const GALAXY_ROLL = (-22 * Math.PI) / 180;
const COS_ROLL = Math.cos(GALAXY_ROLL);
const SIN_ROLL = Math.sin(GALAXY_ROLL);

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

function hash01(a, b) {
  const s = Math.sin(a * 12.9898 + b * 78.233) * 43758.5453;
  return s - Math.floor(s);
}

function assignGalaxyOrbit(role, seed1, seed2, seed3) {
  // 2 prominent main spiral arms (0, PI) + 2 delicate secondary arms (PI/2, 3PI/2)
  const spiralTwist = 2.65;

  if (role === "core") {
    // Dense luminous galactic bulge
    const r = Math.pow(seed1, 0.7) * 34;
    const baseAngle = seed2 * Math.PI * 2;
    const zOffset = (seed3 - 0.5) * 18;
    const omega = 0.019 / (0.32 + r / 55);
    const starRgb = mixRgb([255, 250, 232], [224, 246, 255], seed3);
    return { r, baseAngle, zOffset, omega, starRgb };
  }

  if (role === "ribbonA" || role === "ribbonB") {
    // Primary arms carry bright ribbon stars along logarithmic spiral curves
    const isPrimary = seed3 < 0.76;
    const armIndex = role === "ribbonA"
      ? (isPrimary ? 0 : 1)
      : (isPrimary ? 2 : 3);
    const armBase = armIndex * (Math.PI * 0.5);

    const rNorm = Math.pow(seed1, 0.78);
    const r = 20 + rNorm * 196;

    // Arm width widens gracefully toward outer rim (Gaussian-like spread via sum of two seeds)
    const spread = ((seed2 + seed3) - 1.0) * (0.24 + rNorm * 0.42);
    const baseAngle = armBase + spiralTwist * Math.log(1 + r / 36) + spread;
    const zOffset = (seed2 - 0.5) * (10 + rNorm * 16);
    const omega = 0.015 / (0.35 + r / 92);

    // Galactic color temperature: warm pearl core -> electric blue-cyan young arm stars -> deep indigo rim
    let starRgb;
    if (rNorm < 0.25) {
      starRgb = mixRgb([255, 246, 224], [218, 242, 255], rNorm / 0.25);
    } else if (role === "ribbonA") {
      starRgb = mixRgb([186, 230, 253], [129, 140, 248], (rNorm - 0.25) / 0.75);
    } else {
      starRgb = mixRgb([103, 232, 249], [56, 189, 248], (rNorm - 0.25) / 0.75);
    }
    return { r, baseAngle, zOffset, omega, starRgb };
  }

  // Border, field, and ambient particles form the outer star disc & galactic halo
  const r = 72 + Math.pow(seed1, 0.65) * 166;
  const armBias = (Math.floor(seed2 * 4) * Math.PI) * 0.5;
  const baseAngle = armBias + spiralTwist * Math.log(1 + r / 36) + (seed3 - 0.5) * 1.45;
  const zOffset = (seed2 - 0.5) * 56;
  const omega = 0.011 / (0.4 + r / 110);
  const starRgb = mixRgb([125, 211, 252], [165, 180, 252], seed3);
  return { r, baseAngle, zOffset, omega, starRgb };
}

function projectGalaxyPoint(r, angle, zOffset) {
  const gx = Math.cos(angle) * r;
  const gy = Math.sin(angle) * r;
  // Foreshorten Y for 3D disk tilt, then roll galactic plane
  const ty = gy * GALAXY_TILT_Y + zOffset;
  const px = HALF + gx * COS_ROLL - ty * SIN_ROLL;
  const py = HALF + gx * SIN_ROLL + ty * COS_ROLL;
  // Depth cue (-1 far edge .. +1 near edge)
  const depth = Math.sin(angle);
  return { x: px, y: py, depth };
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
  ctx.translate(HALF, HALF);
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

  const step = isCompact ? 8 : 6;

  for (let y = 26; y <= VIRTUAL_SIZE - 26; y += step) {
    for (let x = 26; x <= VIRTUAL_SIZE - 26; x += step) {
      const idx = (y * VIRTUAL_SIZE + x) * 4;
      const inA = imgData[idx] > 90;
      const inB = imgData[idx + 1] > 90;
      const inCore = imgData[idx + 2] > 90;

      const dx = Math.max(Math.abs(x - HALF) - (230 - 110), 0);
      const dy = Math.max(Math.abs(y - HALF) - (230 - 110), 0);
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
      let mass = 1.0;

      if (inCore) {
        role = "core";
        rgb = [255, 255, 255];
        baseSize = isCompact ? 4.4 : 3.7;
        baseAlpha = 1.0;
        glow = true;
        mass = 0.72; // Locks fast at the nucleation center
      } else if (inA) {
        role = "ribbonA";
        rgb = diag < 0.45
          ? mixRgb([255, 255, 255], [224, 244, 255], diag / 0.45)
          : mixRgb([224, 244, 255], [147, 219, 255], (diag - 0.45) / 0.55);
        baseSize = isCompact ? 4.0 : 3.35;
        baseAlpha = 0.96;
        glow = (gx + gy) % 3 === 0;
        mass = 0.92;
      } else if (inB) {
        role = "ribbonB";
        rgb = diag < 0.5
          ? mixRgb([6, 182, 212], [56, 219, 244], diag / 0.5)
          : mixRgb([56, 219, 244], [165, 243, 252], (diag - 0.5) / 0.5);
        baseSize = isCompact ? 3.8 : 3.15;
        baseAlpha = 0.92;
        glow = (gx + gy) % 4 === 0;
        mass = 1.02;
      } else if (onSquircleEdge) {
        role = "border";
        rgb = mixRgb([79, 108, 248], [34, 211, 238], diag);
        baseSize = isCompact ? 2.6 : 2.25;
        baseAlpha = 0.72;
        mass = 1.18;
      } else if (gx % 2 === 0 && gy % 2 === 0) {
        role = "field";
        rgb = diag < 0.5
          ? mixRgb([46, 56, 168], [37, 99, 235], diag / 0.5)
          : mixRgb([37, 99, 235], [14, 165, 219], (diag - 0.5) / 0.5);
        baseSize = isCompact ? 2.4 : 2.05;
        baseAlpha = 0.34;
        mass = 1.28;
      } else {
        continue;
      }

      const seed1 = hash01(x, y);
      const seed2 = hash01(y + 17.3, x * 1.7);
      const seed3 = hash01(x * 0.63 + 5.1, y * 1.19);
      const orbit = assignGalaxyOrbit(role, seed1, seed2, seed3);

      // Start from a slightly condensed galaxy formation so initial load swirls coherently into the icon
      const initPos = projectGalaxyPoint(orbit.r * 0.72, orbit.baseAngle - 0.55, orbit.zOffset * 0.6);
      const distFromCenter = Math.hypot(x - HALF, y - HALF);

      particles.push({
        tx: x,
        ty: y,
        x: initPos.x,
        y: initPos.y,
        vx: (seed2 - 0.5) * 1.8,
        vy: (seed3 - 0.5) * 1.8,
        role,
        r: rgb[0],
        g: rgb[1],
        b: rgb[2],
        sr: orbit.starRgb[0],
        sg: orbit.starRgb[1],
        sb: orbit.starRgb[2],
        size: baseSize,
        alpha: baseAlpha,
        glow,
        mass: mass * (0.88 + seed2 * 0.24),
        // Normalized radial distance for core-outward condensation wave
        radialNorm: Math.min(1, distFromCenter / 245),
        // Spiral galaxy orbital parameters
        galR: orbit.r,
        galAngle: orbit.baseAngle,
        galZ: orbit.zOffset,
        galOmega: orbit.omega,
        // Discrete quantum micro-state
        phase: seed1 * Math.PI * 2,
        freq: 0.7 + seed2 * 1.4,
        energy: 0.35,
        captureFlash: 0,
        locked: false,
        hopX: 0,
        hopY: 0,
        hopTimer: Math.floor(seed3 * 180),
      });
    }
  }

  // Sparse outer field stars (enhance both emblem halo and Milky Way starfield)
  const ambientCount = isCompact ? 26 : 44;
  for (let k = 0; k < ambientCount; k += 1) {
    const theta = (k / ambientCount) * Math.PI * 2 + 0.21;
    const radius = 224 + ((k * 29) % 24);
    const ax = Math.round((HALF + Math.cos(theta) * radius) / step) * step;
    const ay = Math.round((HALF + Math.sin(theta) * radius) / step) * step;
    if (ax < 10 || ax > VIRTUAL_SIZE - 10 || ay < 10 || ay > VIRTUAL_SIZE - 10) continue;

    const s1 = hash01(k + 3.1, 11.7);
    const s2 = hash01(k * 2.3, 41.9);
    const s3 = hash01(k * 0.71, 83.2);
    const orbit = assignGalaxyOrbit("ambient", s1, s2, s3);
    const initPos = projectGalaxyPoint(orbit.r, orbit.baseAngle, orbit.zOffset);
    const rgb = k % 2 === 0 ? [129, 140, 248] : [56, 224, 245];

    particles.push({
      tx: ax,
      ty: ay,
      x: initPos.x,
      y: initPos.y,
      vx: 0,
      vy: 0,
      role: "ambient",
      r: rgb[0],
      g: rgb[1],
      b: rgb[2],
      sr: orbit.starRgb[0],
      sg: orbit.starRgb[1],
      sb: orbit.starRgb[2],
      size: isCompact ? 2.1 : 1.85,
      alpha: 0.48,
      glow: false,
      mass: 1.25,
      radialNorm: 1.0,
      galR: orbit.r,
      galAngle: orbit.baseAngle,
      galZ: orbit.zOffset,
      galOmega: orbit.omega,
      phase: s1 * Math.PI * 2,
      freq: 0.55 + s2 * 0.9,
      energy: 0,
      captureFlash: 0,
      locked: false,
      hopX: 0,
      hopY: 0,
      hopTimer: Math.floor(s3 * 140),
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
  let modeBlend = 0; // Smooth 0 (coherent) <-> 1 (Milky Way galaxy) backdrop/color blend
  let condenseElapsed = 0; // Tracks core-outward nucleation clock on restoration
  let isVisible = true;
  let userPaused = false;
  let rafId = null;
  let lastTime = 0;
  let simTime = 0;

  let width = 360;
  let height = 360;
  let scale = width / VIRTUAL_SIZE;
  let dpr = Math.min(window.devicePixelRatio || 1, 2);
  let particles = [];
  let currentCompact = null;

  const pointer = {
    active: false,
    x: HALF,
    y: HALF,
    vx: 0,
    vy: 0,
  };

  // Propagating physical shockwaves (each particle gets kicked right when the wave front arrives!)
  const shockwaves = [];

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
      condenseElapsed = 0;
      if (reducedMotion) {
        snapToStaticMode();
      }
      if (typeof options.onReady === "function") {
        options.onReady({ count: particles.length });
      }
    }
    renderFrame(0);
  }

  function snapToStaticMode() {
    modeBlend = mode === "dispersed" ? 1 : 0;
    for (const p of particles) {
      if (mode === "dispersed") {
        const pos = projectGalaxyPoint(p.galR, p.galAngle, p.galZ);
        p.x = pos.x;
        p.y = pos.y;
      } else {
        p.x = p.tx;
        p.y = p.ty;
      }
      p.vx = 0;
      p.vy = 0;
      p.energy = 0;
      p.captureFlash = 0;
      p.locked = mode === "coherent";
    }
  }

  function triggerPulse(vx = HALF, vy = HALF) {
    if (reducedMotion) return;
    shockwaves.push({
      x: vx,
      y: vy,
      radius: 4,
      prevRadius: 0,
      speed: 9.5,
      maxRadius: 340,
      strength: mode === "dispersed" ? 7.5 : 11.5,
    });
    if (mode === "coherent") {
      // Allow re-capture shimmer as displaced particles physically settle back
      for (const p of particles) {
        p.locked = false;
      }
    }
    ensureLoop();
  }

  function setMode(nextMode) {
    const targetMode = nextMode === "dispersed" ? "dispersed" : "coherent";
    if (targetMode === mode) return;
    mode = targetMode;

    if (reducedMotion) {
      snapToStaticMode();
      renderFrame(0);
      return;
    }

    if (mode === "dispersed") {
      // Impart realistic angular swirl impulse as the crystal breaks into the Milky Way galaxy
      for (const p of particles) {
        p.locked = false;
        const dx = p.x - HALF;
        const dy = p.y - HALF;
        const dist = Math.hypot(dx, dy) || 1;
        // Outward radial + counter-clockwise tangential orbital kick
        const radKick = 1.4 + (1 - p.radialNorm) * 2.2;
        const tanKick = 3.2 + p.radialNorm * 2.6;
        p.vx += (dx / dist) * radKick - (dy / dist) * tanKick;
        p.vy += (dy / dist) * radKick + (dx / dist) * tanKick;
        p.energy = Math.min(1, p.energy + 0.55);
      }
    } else {
      // Realistic condensation: restart core-outward nucleation timer while preserving orbital momentum
      condenseElapsed = 0;
      for (const p of particles) {
        p.locked = false;
        p.captureFlash = 0;
        // Slight inward gravitational tug while keeping residual tangential velocity for spiral infall
        const dx = HALF - p.x;
        const dy = HALF - p.y;
        const dist = Math.hypot(dx, dy) || 1;
        p.vx += (dx / dist) * 1.4;
        p.vy += (dy / dist) * 1.4;
      }
    }

    ensureLoop();
  }

  function drawBackdrop() {
    // 1. Coherent squircle deep-ocean field (fades out cleanly in Milky Way mode)
    const iconAlpha = 1 - modeBlend;
    if (iconAlpha > 0.01) {
      const squircleAura = ctx.createLinearGradient(
        width * 0.1,
        height * 0.9,
        width * 0.9,
        height * 0.1,
      );
      squircleAura.addColorStop(0, `rgba(30, 27, 110, ${(0.42 * iconAlpha).toFixed(3)})`);
      squircleAura.addColorStop(0.5, `rgba(37, 99, 235, ${(0.28 * iconAlpha).toFixed(3)})`);
      squircleAura.addColorStop(1, `rgba(6, 182, 212, ${(0.24 * iconAlpha).toFixed(3)})`);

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

      const coreBloom = ctx.createRadialGradient(
        width * 0.5,
        height * 0.5,
        width * 0.02,
        width * 0.5,
        height * 0.5,
        width * 0.36,
      );
      coreBloom.addColorStop(0, `rgba(186, 230, 253, ${(0.22 * iconAlpha).toFixed(3)})`);
      coreBloom.addColorStop(0.45, `rgba(56, 189, 248, ${(0.08 * iconAlpha).toFixed(3)})`);
      coreBloom.addColorStop(1, "rgba(6, 12, 24, 0)");
      ctx.fillStyle = coreBloom;
      ctx.fillRect(0, 0, width, height);
    }

    // 2. Milky Way tilted elliptical galactic bulge & dust nebula (fades in smoothly in dispersed mode)
    if (modeBlend > 0.01) {
      ctx.save();
      ctx.translate(width * 0.5, height * 0.5);
      ctx.rotate(GALAXY_ROLL);
      ctx.scale(1, GALAXY_TILT_Y);

      const nebula = ctx.createRadialGradient(0, 0, width * 0.01, 0, 0, width * 0.46);
      nebula.addColorStop(0, `rgba(255, 248, 232, ${(0.32 * modeBlend).toFixed(3)})`);
      nebula.addColorStop(0.18, `rgba(186, 230, 253, ${(0.22 * modeBlend).toFixed(3)})`);
      nebula.addColorStop(0.45, `rgba(56, 130, 246, ${(0.14 * modeBlend).toFixed(3)})`);
      nebula.addColorStop(0.75, `rgba(49, 46, 129, ${(0.08 * modeBlend).toFixed(3)})`);
      nebula.addColorStop(1, "rgba(6, 12, 24, 0)");

      ctx.fillStyle = nebula;
      ctx.beginPath();
      ctx.arc(0, 0, width * 0.48, 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
    }
  }

  function renderFrame(dtScale) {
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);

    const advancePhysics = dtScale > 0;
    const isGalaxy = mode === "dispersed";

    if (advancePhysics) {
      simTime += dtScale * 0.025;
      const blendTarget = isGalaxy ? 1 : 0;
      modeBlend += (blendTarget - modeBlend) * Math.min(1, 0.065 * dtScale);
      if (!isGalaxy) {
        condenseElapsed = Math.min(3.5, condenseElapsed + dtScale / 60);
      }
      // Decay pointer momentum smoothly
      pointer.vx *= Math.pow(0.75, dtScale);
      pointer.vy *= Math.pow(0.75, dtScale);
    }

    drawBackdrop();

    // Advance propagating shockwaves and draw expanding ring fronts
    for (let w = shockwaves.length - 1; w >= 0; w -= 1) {
      const wave = shockwaves[w];
      if (advancePhysics) {
        wave.prevRadius = wave.radius;
        wave.radius += wave.speed * dtScale;
      }
      const progress = wave.radius / wave.maxRadius;
      if (progress >= 1) {
        shockwaves.splice(w, 1);
        continue;
      }
      const ringAlpha = 0.36 * (1 - progress) * (1 - progress);
      ctx.beginPath();
      ctx.arc(wave.x * scale, wave.y * scale, wave.radius * scale, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(125, 211, 252, ${ringAlpha.toFixed(3)})`;
      ctx.lineWidth = 1.4;
      ctx.stroke();
    }

    const pointerRadius = 86;
    const pointerRadiusSq = pointerRadius * pointerRadius;

    for (let i = 0; i < particles.length; i += 1) {
      const p = particles[i];
      let depthScale = 1.0;

      if (advancePhysics) {
        // Advance Keplerian differential orbit angle even gently so switching feels continuous
        p.galAngle += p.galOmega * dtScale * (isGalaxy ? 1.0 : 0.25);

        // Apply propagating shockwave impulse only when wavefront ring actually crosses this particle!
        for (let w = 0; w < shockwaves.length; w += 1) {
          const wave = shockwaves[w];
          const sdx = p.x - wave.x;
          const sdy = p.y - wave.y;
          const dist = Math.hypot(sdx, sdy) || 0.001;
          if (dist >= wave.prevRadius - 8 && dist <= wave.radius + 8) {
            const falloff = Math.exp(-dist / 220);
            const invMass = 1 / p.mass;
            const impulse = wave.strength * falloff * invMass;
            // Radial wave push + subtle tangential swirl
            p.vx += ((sdx / dist) * impulse - (sdy / dist) * impulse * 0.22);
            p.vy += ((sdy / dist) * impulse + (sdx / dist) * impulse * 0.22);
            p.energy = Math.min(1, p.energy + 0.85 * falloff);
            p.locked = false;
          }
        }

        if (isGalaxy) {
          // 1. Milky Way Spiral Galaxy orbital tracking
          const projected = projectGalaxyPoint(p.galR, p.galAngle, p.galZ);
          depthScale = 0.82 + (projected.depth + 1) * 0.19;

          const ax = (projected.x - p.x) * (0.048 / p.mass);
          const ay = (projected.y - p.y) * (0.048 / p.mass);
          p.vx += ax * dtScale;
          p.vy += ay * dtScale;

          const drag = Math.pow(0.87, dtScale);
          p.vx *= drag;
          p.vy *= drag;
        } else {
          // 2. Realistic Coherent Condensation (core-outward nucleation + curved infall + damped spring)
          p.hopTimer -= dtScale;
          if (p.hopTimer <= 0) {
            p.hopTimer = 85 + Math.random() * 200;
            if (p.locked && (p.role === "ribbonA" || p.role === "ribbonB" || p.role === "core")) {
              const qStep = p.role === "core" ? 1.8 : 3.2;
              const dir = Math.floor(Math.random() * 4);
              p.hopX = dir === 0 ? qStep : dir === 1 ? -qStep : 0;
              p.hopY = dir === 2 ? qStep : dir === 3 ? -qStep : 0;
              p.energy = Math.min(1, p.energy + 0.38);
            }
          } else if (p.hopTimer < 68 && (p.hopX !== 0 || p.hopY !== 0)) {
            p.hopX = 0;
            p.hopY = 0;
          }

          const targetX = p.tx + p.hopX;
          const targetY = p.ty + p.hopY;
          const dx = targetX - p.x;
          const dy = targetY - p.y;
          const dist = Math.hypot(dx, dy);

          // Core-outward nucleation ramp: center locks first, outer ribbons cascade in realistically
          const nucleationDelay = p.radialNorm * 0.28;
          const ramp = Math.max(0.18, Math.min(1, (condenseElapsed - nucleationDelay) / 0.42));

          // Slightly underdamped spring-damper physics: gentle realistic overshoot & settle!
          const stiffness = (0.068 + 0.055 * ramp) / p.mass;
          let ax = dx * stiffness;
          let ay = dy * stiffness;

          // When far from lattice site, add gentle Coriolis swirl so infall traces realistic spiral arcs
          if (dist > 14) {
            const swirlFactor = Math.min(1, (dist - 14) / 140) * (0.022 / p.mass);
            ax += -dy * swirlFactor;
            ay += dx * swirlFactor;
          }

          p.vx += ax * dtScale;
          p.vy += ay * dtScale;

          // Physical viscous damping: lower drag while falling fast (inertia), tighter braking near capture
          const dampingBase = dist > 10 ? 0.855 : 0.78;
          const drag = Math.pow(dampingBase, dtScale);
          p.vx *= drag;
          p.vy *= drag;

          // Lattice capture photon flash when a falling particle locks into its crystal site
          const speed = Math.hypot(p.vx, p.vy);
          if (!p.locked && dist < 2.4 && speed < 1.1 && condenseElapsed > 0.12) {
            p.locked = true;
            p.captureFlash = p.role === "field" ? 0.25 : 0.72;
          } else if (p.locked && dist > 9) {
            p.locked = false;
          }
        }

        // Interactive pointer/touch physics: radial repulsion + directional pointer momentum transfer + local swirl
        if (pointer.active) {
          const pdx = p.x - pointer.x;
          const pdy = p.y - pointer.y;
          const distSq = pdx * pdx + pdy * pdy;
          if (distSq < pointerRadiusSq && distSq > 0.01) {
            const dist = Math.sqrt(distSq);
            const falloff = 1 - dist / pointerRadius;
            const invMass = 1 / p.mass;
            const repulse = falloff * falloff * 5.2 * invMass;
            p.vx += ((pdx / dist) * repulse + pointer.vx * falloff * 0.34 * invMass) * dtScale;
            p.vy += ((pdy / dist) * repulse + pointer.vy * falloff * 0.34 * invMass) * dtScale;
            p.energy = Math.min(1, p.energy + 0.22 * falloff);
            p.locked = false;
          }
        }

        p.x += p.vx * dtScale;
        p.y += p.vy * dtScale;

        const decay = Math.pow(0.925, dtScale);
        p.energy *= decay;
        p.captureFlash *= Math.pow(0.88, dtScale);
      } else if (isGalaxy) {
        const projected = projectGalaxyPoint(p.galR, p.galAngle, p.galZ);
        depthScale = 0.82 + (projected.depth + 1) * 0.19;
      }

      // Blend color smoothly between coherent icon palette and Milky Way star temperature
      const r = Math.round(lerp(p.r, p.sr, modeBlend));
      const g = Math.round(lerp(p.g, p.sg, modeBlend));
      const b = Math.round(lerp(p.b, p.sb, modeBlend));

      // Discrete scintillation + lattice capture flash
      const shimmer = Math.sin(simTime * p.freq + p.phase) > 0.72 ? 0.14 : 0;
      const baseA = isGalaxy && p.role === "field" ? 0.56 : p.alpha;
      const alpha = Math.min(1, (baseA + shimmer + p.energy * 0.35 + p.captureFlash * 0.45) * depthScale);

      const sx = p.x * scale;
      const sy = p.y * scale;
      const sizeBoost = p.energy * 1.05 + p.captureFlash * 1.45;
      const sz = Math.max(1.25, (p.size * depthScale + sizeBoost) * scale);

      if (p.glow || p.energy > 0.3 || p.captureFlash > 0.2 || (isGalaxy && p.role === "core")) {
        const haloScale = p.role === "core" ? 2.6 : p.captureFlash > 0.2 ? 2.3 : 1.9;
        const haloSize = sz * haloScale;
        const haloAlpha = (0.20 + p.captureFlash * 0.25) * alpha;
        ctx.fillStyle = `rgba(${r},${g},${b},${haloAlpha.toFixed(3)})`;
        ctx.fillRect(sx - haloSize * 0.5, sy - haloSize * 0.5, haloSize, haloSize);
      }

      ctx.fillStyle = `rgba(${r},${g},${b},${alpha.toFixed(3)})`;
      ctx.fillRect(sx - sz * 0.5, sy - sz * 0.5, sz, sz);
    }
  }

  function setPaused(nextPaused) {
    userPaused = Boolean(nextPaused);
    if (userPaused) {
      if (rafId !== null) {
        window.cancelAnimationFrame(rafId);
        rafId = null;
      }
      lastTime = 0;
    } else if (!reducedMotion) {
      ensureLoop();
    }
  }

  function loop(now) {
    if (!isVisible || document.hidden || reducedMotion || userPaused) {
      rafId = null;
      lastTime = 0;
      return;
    }
    const elapsedMs = lastTime ? Math.min(34, Math.max(4, now - lastTime)) : 16.67;
    lastTime = now;
    renderFrame(elapsedMs / 16.67);
    rafId = window.requestAnimationFrame(loop);
  }

  function ensureLoop() {
    if (reducedMotion || userPaused || !isVisible || document.hidden || rafId !== null) return;
    lastTime = 0;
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
    if (pointer.active) {
      pointer.vx = Math.max(-18, Math.min(18, pos.x - pointer.x));
      pointer.vy = Math.max(-18, Math.min(18, pos.y - pointer.y));
    }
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
    pointer.vx = 0;
    pointer.vy = 0;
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
      snapToStaticMode();
      renderFrame(0);
    } else {
      ensureLoop();
    }
  });

  rebuild();
  if (!reducedMotion) {
    ensureLoop();
  }

  return {
    triggerPulse: () => {
      if (userPaused) setPaused(false);
      triggerPulse(HALF, HALF);
    },
    setMode: (nextMode) => {
      if (userPaused) setPaused(false);
      setMode(nextMode);
    },
    getMode: () => mode,
    setPaused,
    isPaused: () => userPaused,
  };
}
