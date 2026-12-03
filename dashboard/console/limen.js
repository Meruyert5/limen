/* Limen
   Project dashboard. Wormhole console, radial instruments, dependency-free. */
(() => {
  "use strict";

  const D = window.LIMEN_DATA;
  if (!D) return;

  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const RM = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const esc = (v) => String(v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmt = (n) => new Intl.NumberFormat("en-US").format(n);
  const pad = (n) => String(n).padStart(2, "0");
  const clamp = (v, a, b) => Math.min(b, Math.max(a, v));
  const TAU = Math.PI * 2;
  const C = 500;
  const fmtBytes = (n) => {
    if (!n) return "0 B";
    if (n >= 1e9) return (n / 1e9).toFixed(2) + " GB";
    if (n >= 1e6) return (n / 1e6).toFixed(1) + " MB";
    if (n >= 1e3) return (n / 1e3).toFixed(1) + " kB";
    return n + " B";
  };
  const shortTime = (iso) => (iso || "").replace("T", " ").replace(/\.\d+Z$/, "Z");

  const PAL = {
    mag: "#ff2e88",
    amb: "#ffb020",
    vio: "#7a5cff",
    cyan: "#4de8ff",
    bone: "#f2ede4",
    mute: "#958da2",
    dim: "#5c5568",
    line: "rgba(242,237,228,0.15)",
    soft: "rgba(242,237,228,0.06)",
  };
  const KIND_COLORS = { flow: PAL.cyan, dns: PAL.vio, ids: PAL.amb, tls: PAL.bone, http: PAL.mag, smb: PAL.dim };

  const MODES = [
    { id: "signal", name: "SIGNAL", freq: "40 HZ", value: "493,620", label: "NORMALIZED EVENTS", acc: [255, 46, 136], acc2: [122, 92, 255] },
    { id: "captures", name: "CAPTURES", freq: "80 HZ", value: "35", label: "PUBLIC CAPTURES", acc: [255, 46, 136], acc2: [255, 176, 32] },
    { id: "noise", name: "NOISE", freq: "160 HZ", value: "452,360", label: "FLOWS IN CORPUS", acc: [255, 176, 32], acc2: [122, 92, 255] },
    { id: "hunt", name: "HUNT", freq: "320 HZ", value: "05", label: "HYPOTHESES", acc: [255, 46, 136], acc2: [255, 176, 32] },
    { id: "rules", name: "RULES", freq: "640 HZ", value: "12", label: "DETECTION RULES", acc: [122, 92, 255], acc2: [255, 176, 32] },
    { id: "flow", name: "FLOW", freq: "1.2 KHZ", value: "452,360", label: "FLOWS · 762 SAMPLED", acc: [255, 46, 136], acc2: [77, 232, 255] },
    { id: "time", name: "TIME", freq: "2.4 KHZ", value: "24", label: "BINS PER CAPTURE", acc: [255, 176, 32], acc2: [122, 92, 255] },
    { id: "argument", name: "ARGUMENT", freq: "4.8 KHZ", value: "03", label: "REPORTS", acc: [242, 237, 228], acc2: [255, 46, 136] },
    { id: "contract", name: "CONTRACT", freq: "9.6 KHZ", value: "26", label: "CITED EVENTS", acc: [255, 46, 136], acc2: [77, 232, 255] }
  ];

  const tip = $("#tip");
  const showTip = (title, sub, x, y) => {
    tip.innerHTML = `<b>${esc(title)}</b>${sub ? `<span>${esc(sub)}</span>` : ""}`;
    tip.style.left = `${Math.round(x)}px`;
    tip.style.top = `${Math.round(y - 10)}px`;
    tip.classList.add("is-on");
  };
  const hideTip = () => tip.classList.remove("is-on");

  const pol = (r, a) => [C + Math.cos(a) * r, C + Math.sin(a) * r];
  const arcPath = (r, a0, a1) => {
    const [x0, y0] = pol(r, a0);
    const [x1, y1] = pol(r, a1);
    const large = a1 - a0 > Math.PI ? 1 : 0;
    return `M${x0.toFixed(2)} ${y0.toFixed(2)} A${r} ${r} 0 ${large} 1 ${x1.toFixed(2)} ${y1.toFixed(2)}`;
  };
  const wedgePath = (r0, r1, a0, a1) => `${arcPath(r1, a0, a1)} L${pol(r0, a1)[0].toFixed(2)} ${pol(r0, a1)[1].toFixed(2)} ${arcPath(r0, a1, a0).replace(/^M/, "L")} Z`;

  /* ---------- wormhole ---------- */

  const tunnel = (() => {
    const canvas = $("#tunnel");
    const ctx = canvas.getContext("2d");
    const N = 60;
    let W = 0;
    let H = 0;
    let dpr = 1;
    let raf = 0;
    let last = 0;
    let phase = 0;
    let frame = { cx: innerWidth * 0.66, cy: innerHeight * 0.5, R: 370 };
    let pointer = { x: 0, y: 0 };
    let cur = { cx: frame.cx, cy: frame.cy, R: frame.R, acc: [255, 46, 136], acc2: [122, 92, 255], spin: 1 };
    let tgt = { ...cur };
    let parts = [];

    const seed = () => {
      parts = Array.from({ length: N }, () => ({
        a: Math.random() * TAU,
        z: Math.random(),
        speed: 0.25 + Math.random() * 0.9,
        size: 0.5 + Math.random() * 1.5,
        alpha: 0.25 + Math.random() * 0.55,
      }));
    };

    const resize = () => {
      dpr = 1;
      W = window.innerWidth;
      H = window.innerHeight;
      canvas.width = Math.floor(W * dpr);
      canvas.height = Math.floor(H * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (RM) drawStatic();
    };

    const rgb = (c, a) => `rgba(${Math.round(c[0])},${Math.round(c[1])},${Math.round(c[2])},${a})`;

    const draw = (motion = true, dt = 16) => {
      ctx.clearRect(0, 0, W, H);
      const cx = cur.cx + pointer.x * cur.R * 0.018;
      const cy = cur.cy + pointer.y * cur.R * 0.018;
      const R = cur.R;

      ctx.save();
      ctx.translate(cx, cy);
      ctx.scale(1, 0.96);
      ctx.lineCap = "butt";

      for (let i = 0; i < 18; i++) {
        const z = (i / 18 + phase) % 1;
        const r = R * (0.05 + z * 1.12);
        const a = Math.pow(1 - z, 1.7) * 0.52;
        if (a < 0.012) continue;
        const col = i % 7 === 0 ? cur.acc2 : cur.acc;
        ctx.beginPath();
        ctx.ellipse(0, 0, r, r * (0.88 + 0.06 * Math.sin(z * 7)), 0.1 + z * 0.4, 0, TAU);
        ctx.strokeStyle = rgb(col, a);
        ctx.lineWidth = i % 7 === 0 ? 3.2 : 1.4;
        ctx.stroke();
      }

      for (let i = 0; i < 8; i++) {
        const a = (i / 8) * TAU + phase * 1.4;
        ctx.beginPath();
        ctx.moveTo(Math.cos(a) * R * 0.2, Math.sin(a) * R * 0.2);
        ctx.lineTo(Math.cos(a) * R * 1.04, Math.sin(a) * R * 1.04);
        ctx.strokeStyle = rgb(cur.acc, 0.025);
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      ctx.globalCompositeOperation = "lighter";
      for (const p of parts) {
        if (motion) {
          p.z -= (dt * 0.000045) * p.speed;
          p.a += 0.00012 * cur.spin * (0.3 + p.z);
          if (p.z < 0.02) {
            p.z = 1;
            p.a = Math.random() * TAU;
          }
        }
        const r = R * (0.06 + p.z * 1.06);
        const a = p.a + p.z * 2.2 + phase * TAU * 0.15;
        const x = Math.cos(a) * r;
        const y = Math.sin(a) * r * 0.94;
        const r2 = r + R * 0.065;
        const x2 = Math.cos(a - 0.055 * cur.spin) * r2;
        const y2 = Math.sin(a - 0.055 * cur.spin) * r2 * 0.94;
        ctx.beginPath();
        ctx.moveTo(x2, y2);
        ctx.lineTo(x, y);
        ctx.strokeStyle = p.size > 1.2 ? rgb(cur.acc2, p.alpha * 0.7) : rgb(cur.acc, p.alpha * 0.52);
        ctx.lineWidth = p.size;
        ctx.stroke();
      }
      ctx.globalCompositeOperation = "source-over";

      const core = ctx.createRadialGradient(0, 0, 0, 0, 0, R * 0.24);
      core.addColorStop(0, "rgba(4,3,8,1)");
      core.addColorStop(0.68, "rgba(4,3,8,0.97)");
      core.addColorStop(1, "rgba(4,3,8,0)");
      ctx.fillStyle = core;
      ctx.beginPath();
      ctx.arc(0, 0, R * 0.24, 0, TAU);
      ctx.fill();

      ctx.globalCompositeOperation = "lighter";
      [0, 1, 2].forEach((pass) => {
        ctx.beginPath();
        ctx.arc(0, 0, R * (0.235 + pass * 0.004), 0, TAU);
        ctx.strokeStyle = rgb(pass === 0 ? cur.acc : pass === 1 ? cur.acc2 : [77, 232, 255], pass === 0 ? 0.55 : 0.22);
        ctx.lineWidth = pass === 0 ? 3.4 : 1.2;
        ctx.stroke();
      });
      ctx.beginPath();
      ctx.ellipse(0, 0, R * 0.33, R * 0.18, -0.35, 0, TAU);
      ctx.strokeStyle = rgb(cur.acc2, 0.25);
      ctx.lineWidth = 2;
      ctx.stroke();
      ctx.beginPath();
      ctx.ellipse(0, 0, R * 0.48, R * 0.29, 0.5, 0, TAU);
      ctx.strokeStyle = rgb(cur.acc, 0.14);
      ctx.lineWidth = 1.5;
      ctx.stroke();
      ctx.globalCompositeOperation = "source-over";

      for (let i = 0; i < 24; i++) {
        const a = (i / 24) * TAU;
        const r1 = R * (i % 6 === 0 ? 0.91 : 0.94);
        const r2 = R * 0.975;
        ctx.beginPath();
        ctx.moveTo(Math.cos(a) * r1, Math.sin(a) * r1);
        ctx.lineTo(Math.cos(a) * r2, Math.sin(a) * r2);
        ctx.strokeStyle = `rgba(242,237,228,${i % 6 === 0 ? 0.2 : 0.08})`;
        ctx.lineWidth = 1;
        ctx.stroke();
      }
      ctx.beginPath();
      ctx.arc(0, 0, R * 0.975, 0, TAU);
      ctx.strokeStyle = "rgba(242,237,228,0.14)";
      ctx.lineWidth = 1;
      ctx.stroke();
      ctx.restore();
    };

    const drawStatic = () => {
      cur.cx = frame.cx;
      cur.cy = frame.cy;
      cur.R = frame.R;
      draw(false, 0);
    };

    const frameLoop = (t) => {
      raf = 0;
      if (last && t - last < 31) {
        raf = requestAnimationFrame(frameLoop);
        return;
      }
      const dt = Math.min(48, t - last || 16);
      last = t;
      const ease = 0.14;
      cur.cx += (tgt.cx - cur.cx) * ease;
      cur.cy += (tgt.cy - cur.cy) * ease;
      cur.R += (tgt.R - cur.R) * ease;
      cur.spin += (tgt.spin - cur.spin) * ease;
      cur.acc = cur.acc.map((v, i) => v + (tgt.acc[i] - v) * ease);
      cur.acc2 = cur.acc2.map((v, i) => v + (tgt.acc2[i] - v) * ease);
      phase = (phase + dt * 0.000035 * cur.spin) % 1;
      draw(true, dt);
      raf = requestAnimationFrame(frameLoop);
    };

    const start = () => {
      if (RM || raf) return;
      last = performance.now();
      raf = requestAnimationFrame(frameLoop);
    };
    const stop = () => {
      if (raf) cancelAnimationFrame(raf);
      raf = 0;
    };

    const setFrame = (cx, cy, R) => {
      frame = { cx, cy, R };
      tgt.cx = cx;
      tgt.cy = cy;
      tgt.R = R;
      if (RM) drawStatic();
    };

    const setMode = (mode) => {
      tgt.acc = mode.acc;
      tgt.acc2 = mode.acc2;
      tgt.spin = mode.id === "argument" ? 0.35 : mode.id === "flow" ? 1.25 : 1;
      if (RM) {
        cur.acc = [...mode.acc];
        cur.acc2 = [...mode.acc2];
        drawStatic();
      }
    };

    window.addEventListener("pointermove", (e) => {
      pointer.x = (e.clientX / window.innerWidth - 0.5) * 2;
      pointer.y = (e.clientY / window.innerHeight - 0.5) * 2;
    }, { passive: true });

    document.addEventListener("visibilitychange", () => {
      if (document.hidden) stop();
      else start();
    });

    seed();
    resize();
    return { resize, setFrame, setMode, start, stop, drawStatic };
  })();

  /* ---------- radial layers ---------- */

  const radial = $("#radial");
  const frameLayer = () => {
    let s = `<g class="frame-layer">`;
    [180, 340, 430].forEach((r, i) => {
      s += `<circle class="frame" cx="${C}" cy="${C}" r="${r}" opacity="${i === 0 ? 0.34 : 0.2}"/>`;
    });
    for (let i = 0; i < 36; i++) {
      const a = (i / 36) * TAU;
      const major = i % 9 === 0;
      const [x1, y1] = pol(major ? 438 : 448, a);
      const [x2, y2] = pol(464, a);
      s += `<line class="tick" x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" opacity="${major ? 0.5 : 0.22}"/>`;
    }
    s += `<path class="frame-sweep" d="${arcPath(456, -Math.PI / 2 - 0.16, -Math.PI / 2 + 0.03)}" fill="none" stroke-width="2" opacity=".55"/>`;
    s += `<circle class="frame" cx="${C}" cy="${C}" r="470" opacity=".1"/>`;
    s += `</g>`;
    return s;
  };

  const ringPath = (base, amp, cycles, phase = 0, steps = 160, wobble = 0) => {
    const pts = [];
    for (let i = 0; i <= steps; i++) {
      const a = -Math.PI / 2 + (i / steps) * TAU;
      const r = base + Math.sin((i / steps) * TAU * cycles + phase) * amp + Math.sin((i / steps) * TAU * 3 + phase * 2) * wobble;
      const [x, y] = pol(r, a);
      pts.push(`${i ? "L" : "M"}${x.toFixed(1)} ${y.toFixed(1)}`);
    }
    return pts.join(" ") + " Z";
  };

  const signalLayer = () => {
    const max = Math.max(...D.captures.map((c) => c.events), 1);
    let s = `<g class="layer" data-layer="signal">`;
    s += `<circle class="frame" cx="${C}" cy="${C}" r="176" opacity=".28"/>`;
    D.captures.forEach((cap, i) => {
      const a = -Math.PI / 2 + (i / D.captures.length) * TAU;
      const len = Math.pow(cap.events / max, 0.6) * 246;
      const [x1, y1] = pol(178, a);
      const [x2, y2] = pol(178 + len, a);
      const color = cap.label === "malicious" ? PAL.mag : PAL.cyan;
      s += `<line class="signal-bar" data-capture="${esc(cap.id)}" x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="${color}" stroke-width="6" opacity=".88" data-tip="${esc(cap.id)}" data-tip2="${esc(cap.label)} · ${fmt(cap.events)} events"/>`;
      s += `<circle class="hit" cx="${x2.toFixed(1)}" cy="${y2.toFixed(1)}" r="12" fill="transparent" data-capture="${esc(cap.id)}" data-tip="${esc(cap.id)}" data-tip2="${esc(cap.label)} · ${fmt(cap.events)} events"/>`;
    });
    const kinds = Object.entries(D.totals.kinds).sort((a, b) => b[1] - a[1]);
    const total = kinds.reduce((sum, [, n]) => sum + n, 0);
    let acc = -Math.PI / 2;
    kinds.forEach(([kind, n]) => {
      const sweep = (n / total) * TAU * 0.985;
      s += `<path d="${arcPath(438, acc, acc + sweep)}" fill="none" stroke="${KIND_COLORS[kind]}" stroke-width="3" opacity=".7"/>`;
      acc += sweep;
    });
    s += `<g class="sig-signature-set"><path d="${ringPath(132, 16, 9, 0.4, 180, 4)}" fill="none" stroke="${PAL.mag}" stroke-width="1.4" opacity=".5"/><path d="${ringPath(116, 8, 21, 1.2, 160, 2)}" fill="none" stroke="${PAL.cyan}" stroke-width=".9" opacity=".35"/></g>`;
    s += `</g>`;
    return s;
  };

  const capturesLayer = () => {
    const max = Math.max(...D.captures.map((c) => c.events), 1);
    let s = `<g class="layer" data-layer="captures">`;
    s += `<circle class="frame" cx="${C}" cy="${C}" r="180" opacity=".25"/>`;
    D.captures.forEach((cap, i) => {
      const a = -Math.PI / 2 + (i / D.captures.length) * TAU;
      const len = Math.pow(cap.events / max, 0.55) * 235;
      const [x1, y1] = pol(182, a);
      const [x2, y2] = pol(182 + len, a);
      s += `<line class="bar" data-bar="${esc(cap.id)}" x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="${cap.label === "malicious" ? PAL.mag : PAL.cyan}" stroke-width="4" opacity=".82"/>`;
      s += `<circle class="hit" cx="${x2.toFixed(1)}" cy="${y2.toFixed(1)}" r="12" fill="transparent" data-capture="${esc(cap.id)}" data-tip="${esc(cap.id)}" data-tip2="${cap.label} · ${fmt(cap.events)} events"/>`;
    });
    s += `<g class="cap-strata-set">`;
    D.captures.forEach((cap, i) => {
      const r = 128 + i * 1.15;
      const start = -Math.PI / 2 + i * 0.21;
      const span = 0.5 + (cap.events / max) * 1.3;
      s += `<path class="cap-strata" d="${arcPath(r, start, start + span)}" fill="none" stroke="${cap.label === "malicious" ? PAL.mag : PAL.cyan}" stroke-width="1.2" opacity="${0.18 + (i % 5) * 0.035}"/>`;
    });
    s += `</g>`;
    s += `<g class="cap-scan"><path d="${arcPath(166, -0.1, 0.1)}" fill="none" stroke="${PAL.cyan}" stroke-width="2" opacity=".55"/></g>`;
    s += `</g>`;
    return s;
  };

  const noiseLayer = () => {
    const kinds = Object.entries(D.totals.kinds).sort((a, b) => b[1] - a[1]);
    const total = kinds.reduce((sum, [, n]) => sum + n, 0);
    const maxLog = Math.log10(Math.max(...kinds.map(([, n]) => n)));
    let s = `<g class="layer" data-layer="noise">`;
    kinds.forEach(([kind, n], i) => {
      const a0 = -Math.PI / 2 + (i / kinds.length) * TAU + 0.035;
      const a1 = a0 + (TAU / kinds.length) - 0.07;
      const mid = (a0 + a1) / 2;
      const len = Math.max(35, (Math.log10(n) / maxLog) * 230);
      const color = KIND_COLORS[kind];
      const d = wedgePath(176, 176 + len, a0, a1);
      s += `<path class="hit" d="${d}" fill="${color}" fill-opacity=".16" stroke="${color}" stroke-opacity=".8" data-kind="${esc(kind)}" data-tip="${esc(kind)}" data-tip2="${fmt(n)} events · ${((n / total) * 100).toFixed(1)}%"/>`;
      const [mx1, my1] = pol(176, mid);
      const [mx2, my2] = pol(176 + len, mid);
      s += `<line x1="${mx1.toFixed(1)}" y1="${my1.toFixed(1)}" x2="${mx2.toFixed(1)}" y2="${my2.toFixed(1)}" stroke="${color}" stroke-width="1.4" opacity=".8"/>`;
      const [ex, ey] = pol(408, mid);
      const [lx, ly] = pol(422, mid);
      s += `<line x1="${pol(176 + len, mid)[0].toFixed(1)}" y1="${pol(176 + len, mid)[1].toFixed(1)}" x2="${ex.toFixed(1)}" y2="${ey.toFixed(1)}" stroke="${color}" stroke-width="1" opacity=".38"/>`;
      s += `<text x="${lx.toFixed(1)}" y="${(ly - 6).toFixed(1)}" fill="${PAL.bone}" text-anchor="middle" paint-order="stroke" stroke="#040308" stroke-width="4" stroke-linejoin="round"><tspan x="${lx.toFixed(1)}" font-size="15">${esc(kind)}</tspan><tspan x="${lx.toFixed(1)}" dy="17" font-size="13" fill="#c6bed1">${((n / total) * 100).toFixed(1)}%</tspan></text>`;
    });
    s += `<g class="noise-jitter-set">`;
    for (let i = 0; i < 108; i++) {
      const a = -Math.PI / 2 + (i / 108) * TAU;
      const r = 118 + ((i * 37) % 19);
      const len = 4 + ((i * 13) % 13);
      const [x1, y1] = pol(r, a);
      const [x2, y2] = pol(r + len, a);
      s += `<line class="noise-jitter" x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="${i % 3 ? PAL.amb : PAL.vio}" stroke-width=".8" opacity=".28"/>`;
    }
    s += `</g>`;
    s += `<line class="radar-sweep" x1="500" y1="180" x2="500" y2="440" stroke="${PAL.amb}" stroke-width="1" opacity=".2"/>`;
    s += `</g>`;
    return s;
  };

  const huntLayer = () => {
    let s = `<g class="layer" data-layer="hunt">`;
    D.families.forEach((f, i) => {
      const a = -Math.PI / 2 + (i / D.families.length) * TAU;
      const [x1, y1] = pol(158, a);
      const [x2, y2] = pol(402, a);
      s += `<line class="spoke" data-family="${esc(f.family)}" x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="${i === 0 ? PAL.mag : PAL.dim}" stroke-width="${i === 0 ? 3 : 2}" opacity="${i === 0 ? 0.95 : 0.55}"/>`;
      s += `<circle class="hit" cx="${x2.toFixed(1)}" cy="${y2.toFixed(1)}" r="20" fill="transparent" data-family="${esc(f.family)}" data-tip="${esc(f.title)}" data-tip2="${f.rules.length} rules · ${f.findings} findings"/>`;
      s += `<circle class="fam-dot" cx="${x2.toFixed(1)}" cy="${y2.toFixed(1)}" r="7" fill="${i === 0 ? PAL.mag : PAL.dim}" opacity=".9"/>`;
      const [lx, ly] = pol(414, a);
      s += `<text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" fill="${PAL.bone}" font-size="15" text-anchor="middle">${esc(f.family).toUpperCase()}</text>`;
    });
    D.families.forEach((f, i) => {
      const a = -Math.PI / 2 + (i / D.families.length) * TAU;
      const [x1, y1] = pol(142, a);
      const [x2, y2] = pol(168, a);
      const [x3, y3] = pol(150, a + 0.08);
      s += `<path class="hunt-chevron" d="M${x1.toFixed(1)} ${y1.toFixed(1)} L${x2.toFixed(1)} ${y2.toFixed(1)} L${x3.toFixed(1)} ${y3.toFixed(1)}" fill="none" stroke="${i === 0 ? PAL.mag : PAL.amb}" stroke-width="1.5" opacity=".55"/>`;
    });
    s += `</g>`;
    return s;
  };

  const rulesLayer = () => {
    let s = `<g class="layer" data-layer="rules">`;
    const span = TAU / D.families.length;
    D.families.forEach((f, fi) => {
      const start = -Math.PI / 2 + fi * span;
      f.rules.forEach((id, i) => {
        const t = 0.2 + (0.6 * i) / Math.max(1, f.rules.length - 1);
        const a = start + span * t;
        const r = 220 + (i % 3) * 52;
        const [x, y] = pol(r, a);
        const [cx1, cy1] = pol(158, a);
        s += `<line x1="${cx1.toFixed(1)}" y1="${cy1.toFixed(1)}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}" stroke="${PAL.dim}" stroke-width="1" opacity=".35"/>`;
        s += `<g class="rule-node" data-rule="${esc(id)}"><circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="10" fill="${fi === 0 ? PAL.mag : PAL.dim}" opacity=".92"/><circle class="hit" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="18" fill="transparent" data-rule="${esc(id)}" data-tip="${esc(id)}" data-tip2="${esc((D.rules.find((q) => q.id === id) || {}).title || "")}"/></g>`;
      });
      const mid = start + span / 2;
      const [lx, ly] = pol(414, mid);
      s += `<text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" fill="${PAL.mute}" font-size="15" text-anchor="middle">${esc(f.family).toUpperCase()}</text>`;
    });
    s += `<g class="rules-inner-set">`;
    for (let i = 0; i < 12; i++) {
      const a = -Math.PI / 2 + (i / 12) * TAU;
      const r = 132 + (i % 3) * 9;
      const [x, y] = pol(r, a);
      s += `<circle class="rules-inner" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${2 + (i % 2)}" fill="${i % 3 ? PAL.vio : PAL.bone}" opacity=".55"/>`;
    }
    s += `</g>`;
    s += `</g>`;
    return s;
  };

  const flowLayer = () => {
    const ds = D.flows.map((p) => Math.log10(Math.max(0.0001, p.duration)));
    const x0 = Math.min(...ds);
    const x1 = Math.max(...ds);
    const y1 = Math.max(1, Math.log10(Math.max(...D.flows.map((p) => p.bytes))));
    let s = `<g class="layer" data-layer="flow">`;
    for (const p of D.flows) {
      const t = (Math.log10(Math.max(0.0001, p.duration)) - x0) / Math.max(0.001, x1 - x0);
      const a = -Math.PI / 2 + t * TAU;
      const r = 192 + (Math.log10(Math.max(1, p.bytes)) / y1) * 232;
      const [x, y] = pol(r, a);
      const alarm = p.label === "malicious";
      s += `<g data-verdict="${p.label}"><circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3.4" fill="${alarm ? PAL.mag : PAL.cyan}" opacity="${alarm ? 0.8 : 0.65}"/><circle class="hit" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="8" fill="transparent" data-flow="${esc(p.id)}" data-tip="${esc(p.id)}" data-tip2="${esc(p.capture)} · ${esc(p.label)} · ${fmtBytes(p.bytes)}"/></g>`;
    }
    s += `<g class="flow-inner-set">`;
    for (let i = 0; i < 170; i++) {
      const a = i * 2.39996;
      const r = 62 + (i % 72);
      const [x, y] = pol(r, a);
      s += `<circle class="flow-inner" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${i % 7 === 0 ? 1.8 : 0.8}" fill="${i % 4 ? PAL.cyan : PAL.mag}" opacity="${0.12 + (i % 5) * 0.04}"/>`;
    }
    s += `</g>`;
    s += `<g class="flow-orbit"><circle cx="${C}" cy="${C - 148}" r="2.6" fill="${PAL.cyan}" opacity=".7"/><circle cx="${C}" cy="${C + 122}" r="1.6" fill="${PAL.mag}" opacity=".45"/></g>`;
    s += `<circle id="flow-pin" cx="0" cy="0" r="11" fill="none" stroke="${PAL.bone}" stroke-width="1.4" opacity="0"/>`;
    s += `</g>`;
    return s;
  };

  const timeLayer = () => {
    let s = `<g class="layer" data-layer="time">`;
    D.captures.forEach((cap, i) => {
      const base = 178 + i * 7;
      const max = Math.max(...cap.bins.map((b) => b.n), 1);
      const pts = cap.bins.map((b, j) => {
        const a = -Math.PI / 2 + (j / 24) * TAU;
        const r = base + (b.n / max) * 15;
        return pol(r, a);
      });
      const d = pts.map((p, j) => `${j ? "L" : "M"}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(" ") + " Z";
      s += `<path d="${d}" fill="none" stroke="${cap.label === "malicious" ? PAL.mag : PAL.cyan}" stroke-width="1.7" opacity=".78"/>`;
      (cap.findings || []).forEach((f) => {
        if (!cap.first || !cap.last) return;
        const from = Date.parse(cap.first);
        const to = Date.parse(cap.last);
        const mid = Date.parse(f.window && f.window.from ? f.window.from : cap.first);
        const t = clamp((mid - from) / Math.max(1, to - from), 0, 1);
        const a = -Math.PI / 2 + t * TAU;
        const [x, y] = pol(base, a);
        s += `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.4" fill="${PAL.amb}"><title>${esc(f.rule)} · ${esc(f.target)}</title></circle>`;
      });
    });
    s += `<g class="time-inner-set">`;
    for (let i = 0; i < 24; i++) {
      const a = -Math.PI / 2 + (i / 24) * TAU;
      const [x1, y1] = pol(i % 6 === 0 ? 120 : 128, a);
      const [x2, y2] = pol(142, a);
      s += `<line class="time-inner-tick" x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="${i % 6 === 0 ? PAL.bone : PAL.amb}" stroke-width="${i % 6 === 0 ? 1.4 : 0.8}" opacity="${i % 6 === 0 ? 0.55 : 0.25}"/>`;
    }
    s += `</g>`;
    s += `<g class="time-orbit"><circle cx="${C}" cy="${C - 150}" r="2.2" fill="${PAL.amb}" opacity=".65"/></g>`;
    const [x1, y1] = pol(160, -Math.PI / 2);
    const [x2, y2] = pol(438, -Math.PI / 2);
    s += `<line id="time-cursor" x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="${PAL.bone}" stroke-width="1.4" opacity=".85"/>`;
    s += `<circle id="time-cursor-dot" cx="${x2.toFixed(1)}" cy="${y2.toFixed(1)}" r="4" fill="${PAL.bone}"/>`;
    s += `<circle class="hit" cx="${C}" cy="${C}" r="438" fill="transparent" data-time-ring="true"/>`;
    s += `</g>`;
    return s;
  };

  const argumentLayer = () => {
    let s = `<g class="layer" data-layer="argument">`;
    D.reports.forEach((rep, i) => {
      const r = 250 + i * 78;
      const start = -Math.PI / 2;
      const len = Math.PI * 1.6;
      s += `<path d="${arcPath(r, start, start + len)}" fill="none" stroke="${PAL.dim}" stroke-width="12" opacity=".24"/>`;
      s += `<path d="${arcPath(r, start, start + len)}" fill="none" stroke="${i === 0 ? PAL.mag : i === 1 ? PAL.vio : PAL.bone}" stroke-width="1.7" opacity=".9"/>`;
      for (let k = 0; k < 95; k++) {
        const a = start + (k / 95) * len;
        const h = 2 + (Math.sin(k * 0.72 + i * 2.1) + 1) * 3.6 + (k % 9 === 0 ? 3.5 : 0);
        const [ax, ay] = pol(r - h, a);
        const [bx, by] = pol(r + h, a);
        s += `<line x1="${ax.toFixed(1)}" y1="${ay.toFixed(1)}" x2="${bx.toFixed(1)}" y2="${by.toFixed(1)}" stroke="${i === 0 ? PAL.mag : i === 1 ? PAL.vio : PAL.bone}" stroke-width="1" opacity=".55"/>`;
      }
      const [lx, ly] = pol(r + 18, start + 0.035);
      const [tx1, ty1] = pol(r - 8, start);
      const [tx2, ty2] = pol(r + 12, start);
      const shortName = i === 0 ? "HUNT 01" : i === 1 ? "HUNT 02" : "WALK";
      s += `<line x1="${tx1.toFixed(1)}" y1="${ty1.toFixed(1)}" x2="${tx2.toFixed(1)}" y2="${ty2.toFixed(1)}" stroke="${PAL.bone}" stroke-width="1.2" opacity=".55"/>`;
      s += `<text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" fill="${PAL.bone}" font-size="14" text-anchor="start" dominant-baseline="middle" paint-order="stroke" stroke="#040308" stroke-width="4" stroke-linejoin="round">CH 0${i + 1} · ${shortName}</text>`;
      s += `<path class="hit" d="${arcPath(r, start, start + len)}" fill="none" stroke="transparent" stroke-width="24" data-report="${esc(rep.out)}"/>`;
    });
    s += `<g class="arg-inner-set">`;
    [0, 1, 2].forEach((i) => {
      s += `<path class="arg-inner" d="${ringPath(112 + i * 10, 4 + i * 2, 5 + i, i * 1.7, 120, 1.5)}" fill="none" stroke="${i === 0 ? PAL.mag : i === 1 ? PAL.vio : PAL.bone}" stroke-width="1" opacity=".35"/>`;
    });
    s += `</g>`;
    s += `</g>`;
    return s;
  };

  const contractLayer = () => {
    let s = `<g class="layer" data-layer="contract">`;
    const edges = [
      ["host", "capture", "capture"],
      ["host", "c2", "e0"],
      ["host", "dns", "e1"],
      ["dns", "ids", "ids"],
    ];
    const nodes = {
      host: { a: -Math.PI / 2, r: 150, label: "192.168.1.115", name: "HOST" },
      capture: { a: Math.PI * 1.12, r: 310, label: "ctu6-malware-1", name: "CAP" },
      c2: { a: Math.PI * 0.12, r: 390, label: "41.108.179.197", name: "C2" },
      dns: { a: Math.PI * 0.78, r: 390, label: "ddns.net:53", name: "DNS" },
      ids: { a: Math.PI * 1.42, r: 330, label: "1 alert", name: "IDS" },
    };
    edges.forEach(([a, b, edge]) => {
      const [x1, y1] = pol(nodes[a].r, nodes[a].a);
      const [x2, y2] = pol(nodes[b].r, nodes[b].a);
      const mx = (x1 + x2) / 2 + 20;
      const my = (y1 + y2) / 2 - 20;
      s += `<path class="edge" data-edge="${edge}" d="M${x1.toFixed(1)} ${y1.toFixed(1)} Q${mx.toFixed(1)} ${my.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}" fill="none" stroke="${edge === "e0" ? PAL.mag : edge === "e1" ? PAL.amb : edge === "ids" ? PAL.cyan : PAL.dim}" stroke-width="1.4" opacity=".7"/>`;
    });
    Object.entries(nodes).forEach(([id, n]) => {
      const [x, y] = pol(n.r, n.a);
      const labelY = id === "host" ? y - 22 : y + 25;
      s += `<g class="contract-node" data-node="${id}"><circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="10" fill="${id === "host" ? PAL.cyan : PAL.dim}" opacity=".95"/><circle class="hit" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="20" fill="transparent" data-node="${id}" data-tip="${esc(n.label)}" data-tip2="${esc(n.name)}"/><text x="${x.toFixed(1)}" y="${labelY.toFixed(1)}" fill="${PAL.bone}" font-size="15" text-anchor="middle">${esc(n.label)}</text></g>`;
    });
    D.handoff.events.forEach((e, i) => {
      const a = -Math.PI / 2 + (i / D.handoff.events.length) * TAU;
      const [x1, y1] = pol(424, a);
      const [x2, y2] = pol(448, a);
      const color = e.group === "e0" ? PAL.mag : e.group === "e1" ? PAL.amb : PAL.cyan;
      s += `<line class="event-tick" data-event="${esc(e.id)}" x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="${color}" stroke-width="2" opacity=".82"/>`;
      s += `<circle class="hit" cx="${x2.toFixed(1)}" cy="${y2.toFixed(1)}" r="8" fill="transparent" data-event="${esc(e.id)}" data-tip="${esc(e.id)}" data-tip2="${esc(e.group)} · ${esc(e.kind)}"/>`;
    });
    s += `<g class="contract-inner-set">`;
    s += `<path class="contract-inner" d="${arcPath(132, -Math.PI * 0.9, -Math.PI * 0.15)}" fill="none" stroke="${PAL.mag}" stroke-width="1.2" opacity=".4" stroke-dasharray="4 6"/>`;
    s += `<path class="contract-inner" d="${arcPath(148, -Math.PI * 0.05, Math.PI * 0.7)}" fill="none" stroke="${PAL.amb}" stroke-width="1.2" opacity=".4" stroke-dasharray="4 6"/>`;
    [0, 1, 2].forEach((i) => {
      const a = -Math.PI / 2 + (i / 3) * TAU;
      const [x, y] = pol(140, a);
      s += `<circle class="contract-inner" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3" fill="${PAL.bone}" opacity=".65"/>`;
    });
    s += `</g>`;
    s += `</g>`;
    return s;
  };

  radial.innerHTML = `${frameLayer()}${signalLayer()}${capturesLayer()}${noiseLayer()}${huntLayer()}${rulesLayer()}${flowLayer()}${timeLayer()}${argumentLayer()}${contractLayer()}`;
  const layers = new Map(MODES.map((m) => [m.id, $(`[data-layer="${m.id}"]`, radial)]));

  /* ---------- details ---------- */

  const detailSignal = $("#detail-signal");
  const detailCaptures = $("#detail-captures");
  const detailNoise = $("#detail-noise");
  const detailHunt = $("#detail-hunt");
  const detailRules = $("#detail-rules");
  const detailFlow = $("#detail-flow");
  const detailTime = $("#detail-time");
  const detailArgument = $("#detail-argument");
  const detailContract = $("#detail-contract");

  const kinds = Object.entries(D.totals.kinds).sort((a, b) => b[1] - a[1]);
  const kindsTotal = kinds.reduce((sum, [, n]) => sum + n, 0);

  const pct = (n, total) => (total ? (n / total) * 100 : 0);
  const barRow = (label, n, max, color, right) => `<div class="fig-row"><b>${esc(label)}</b><span class="fig-bar"><i style="width:${clamp((n / Math.max(1, max)) * 100, 1, 100).toFixed(1)}%;background:${color}"></i></span><span>${right}</span></div>`;
  const sparkSvg = (vals, color, label) => {
    const w = 240;
    const h = 46;
    const max = Math.max(...vals, 1);
    const step = w / Math.max(1, vals.length - 1);
    const pts = vals.map((v, i) => `${(i * step).toFixed(1)},${(h - 3 - (v / max) * (h - 7)).toFixed(1)}`).join(" ");
    return `<svg viewBox="0 0 ${w} ${h}" role="img" aria-label="${esc(label)}"><polyline points="${pts}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round"/><line x1="0" y1="${h - 1}" x2="${w}" y2="${h - 1}" stroke="rgba(242,237,228,.15)" stroke-width="1"/></svg>`;
  };
  const unescape = (v) => {
    const el = document.createElement("textarea");
    el.innerHTML = String(v || "");
    return el.value;
  };

  const renderSignalDetail = () => {
    const labelTotal = D.totals.labels.malicious + D.totals.labels.benign;
    const maxKind = Math.max(...kinds.map(([, n]) => n), 1);
    const rhythm = Array.from({ length: 24 }, (_, b) => D.captures.reduce((sum, c) => sum + ((c.bins[b] || {}).n || 0), 0));
    const familyMax = Math.max(...D.families.map((f) => f.findings), 1);
    const familyColor = [PAL.mag, PAL.vio, PAL.amb, PAL.cyan, PAL.bone];
    detailSignal.innerHTML = `<p class="accent">CORPUS COMPOSITION</p>
      <div class="fig"><div class="fig-head"><span>EVENT KINDS</span><span>${fmt(kindsTotal)} EVENTS</span></div>${kinds.map(([kind, n]) => barRow(kind, n, maxKind, KIND_COLORS[kind], `${pct(n, kindsTotal).toFixed(1)}%`)).join("")}</div>
      <div class="fig"><div class="fig-head"><span>VERDICT SPLIT</span><span>${fmt(D.totals.events)} TOTAL</span></div><span class="fig-bar" style="height:9px"><i style="width:${pct(D.totals.labels.malicious, labelTotal).toFixed(1)}%;background:${PAL.mag}"></i></span><div class="fig-legend"><span><i style="background:${PAL.mag}"></i>MALICIOUS ${fmt(D.totals.labels.malicious)}</span><span><i style="background:${PAL.cyan}"></i>BENIGN ${fmt(D.totals.labels.benign)}</span></div></div>
      <div class="fig"><div class="fig-head"><span>CORPUS RHYTHM</span><span>24 NORMALIZED BINS</span></div>${sparkSvg(rhythm, PAL.amb, "Total corpus events across 24 normalized time bins")}</div>
      <div class="fig"><div class="fig-head"><span>DETECTION COVERAGE</span><span>${D.families.length} FAMILIES</span></div>${D.families.map((f, i) => barRow(f.family, f.findings, familyMax, familyColor[i % familyColor.length], `${f.rules.length} RULES`)).join("")}</div>
      <p>${D.totals.captures} CAPTURES · ${D.totals.scenarios} SCENARIOS · ${D.totals.techniques} TECHNIQUES</p>
      <p>${D.totals.findings} FINDINGS · ${D.totals.families} HUNT FAMILIES · 840 NORMALIZED BINS</p>`;
  };

  let selectedCapture = D.captures[0].id;
  const renderCaptureDetail = (id) => {
    const c = D.captures.find((x) => x.id === id);
    if (!c) return;
    const share = pct(c.events, D.totals.events).toFixed(1);
    const findings = c.findings || [];
    const bins = (c.bins || []).map((b) => b.n);
    const lic = c.license || {};
    const sensor = c.sensor || {};
    const parser = c.parser || {};
    const win = c.window || {};
    const provBits = [
      c.publisher || c.source ? `<b>SOURCE</b> ${esc(c.publisher || c.source)}` : "",
      lic.spdx ? `<b>LICENCE</b> ${esc(lic.name || lic.spdx)} (${esc(lic.spdx)})` : "",
      win.from ? `<b>WINDOW</b> ${esc(shortTime(win.from))} → ${esc(shortTime(win.to))}` : "",
      sensor.zeek ? `<b>SENSORS</b> Zeek ${esc(sensor.zeek)} · Suricata ${esc(sensor.suricata)}` : "",
      c.retention ? `<b>RETENTION</b> ${esc(c.retention)}` : "",
    ].filter(Boolean).join("<br>");
    const sourceShort = String(c.source || "").split("/")[0].trim() || "public capture";
    detailCaptures.innerHTML = `<p class="code">${esc(c.id)}</p><h3>${esc(c.title)}</h3>
      <p><span class="tag">${esc(c.label)}</span><span class="tag">${esc(sourceShort)}</span></p>
      <dl class="kv"><dt>events</dt><dd>${fmt(c.events)} · ${share}%</dd><dt>findings</dt><dd>${findings.length}</dd><dt>bytes</dt><dd>${fmtBytes(c.bytes)}</dd><dt>span</dt><dd>${esc(shortTime(c.first))}<br>${esc(shortTime(c.last))}</dd></dl>
      <div class="fig"><div class="fig-head"><span>EVENT VOLUME</span><span>24 NORMALIZED BINS</span></div>${sparkSvg(bins, c.label === "malicious" ? PAL.mag : PAL.cyan, `Event volume for ${c.id} across 24 bins`)}</div>
      <p class="prov">${provBits}</p>
      <details><summary>HASH / PARSER / NOTES</summary><p class="prov"><b>SHA256</b> ${esc(c.sha256 || "—")}<br><b>PARSER</b> ${esc(parser.name || "—")} ${esc(parser.version || "")}${parser.config_sha256 ? `<br><b>CONFIG</b> ${esc(parser.config_sha256)}` : ""}${c.notes ? `<br><b>NOTES</b> ${esc(c.notes)}` : ""}</p></details>
      <div class="fig"><div class="fig-head"><span>FINDINGS ON THIS CAPTURE</span><span>${findings.length}</span></div>${findings.length ? `<ul class="finding-list">${findings.slice(0, 4).map((f) => `<li><button class="pivot" type="button" data-pivot-rule="${esc(f.rule)}" title="Open ${esc(f.rule)}"><b>${esc(f.rule)}</b> · ${esc(f.target)}<br><span>${esc(f.verdict)} · ${esc(f.confidence)} · ${esc(shortTime((f.window || {}).from))}</span></button></li>`).join("")}</ul>` : `<p class="prov">No rule fired here. This is the benign side of the control.</p>`}</div>`;
    $$("[data-bar]", radial).forEach((bar) => bar.classList.toggle("sel", bar.dataset.bar === id));
  };
  const selectCapture = (id) => {
    selectedCapture = id;
    renderCaptureDetail(id);
  };

  let activeKind = "flow";
  const renderNoiseDetail = (kind = activeKind) => {
    activeKind = D.totals.kinds[kind] ? kind : "flow";
    const total = kindsTotal;
    const n = D.totals.kinds[activeKind];
    const maxKind = Math.max(...kinds.map(([, v]) => v), 1);
    const maxTalker = Math.max(...D.survey.talkers.map(([, v]) => v), 1);
    const maxPort = Math.max(...D.survey.ports.map(([, v]) => v), 1);
    const labelTotal = D.totals.labels.malicious + D.totals.labels.benign;
    detailNoise.innerHTML = `<p class="accent">${esc(activeKind.toUpperCase())} · ${fmt(n)} EVENTS · ${pct(n, total).toFixed(1)}%</p>
      <div class="fig"><div class="fig-head"><span>KIND SHARE</span><span>${fmt(total)} EVENTS</span></div>${kinds.map(([k, v]) => barRow(k, v, maxKind, KIND_COLORS[k], `${pct(v, total).toFixed(1)}%`)).join("")}</div>
      <div class="fig"><div class="fig-head"><span>VERDICT SPLIT</span><span>${fmt(labelTotal)} EVENTS</span></div>${barRow("malicious", D.totals.labels.malicious, labelTotal, PAL.mag, `${pct(D.totals.labels.malicious, labelTotal).toFixed(1)}%`)}${barRow("benign", D.totals.labels.benign, labelTotal, PAL.cyan, `${pct(D.totals.labels.benign, labelTotal).toFixed(1)}%`)}</div>
      <div class="fig"><div class="fig-head"><span>TOP TALKERS</span><span>EVENTS</span></div>${D.survey.talkers.slice(0, 3).map(([addr, v]) => barRow(addr, v, maxTalker, PAL.amb, fmt(v))).join("")}</div>
      <div class="fig"><div class="fig-head"><span>TOP PORTS</span><span>FLOWS</span></div>${D.survey.ports.slice(0, 4).map(([port, v]) => barRow(String(port), v, maxPort, PAL.vio, fmt(v))).join("")}</div>
      <p>6 KINDS · ${fmt(total)} EVENTS · ${D.survey.talkers.length} TALKERS · ${D.survey.ports.length} PORTS</p>`;
  };

  let activeFamily = D.families[0].family;
  const renderHuntDetail = (familyId) => {
    const f = D.families.find((x) => x.family === familyId);
    if (!f) return;
    const joined = D.findings.filter((x) => x.family === familyId);
    const c2 = joined.find((x) => x.metrics && x.rule === "C2-001");
    const metrics = c2 && c2.metrics
      ? `MEDIAN ${c2.metrics.median_interval}s · CV ${c2.metrics.cv} · ${fmt(c2.metrics.flows || 0)} FLOWS`
      : `${f.rules.length} RULES · ${f.findings} FINDINGS`;
    const captureCounts = Object.entries(joined.reduce((acc, x) => {
      acc[x.capture] = (acc[x.capture] || 0) + 1;
      return acc;
    }, {})).sort((a, b) => b[1] - a[1]);
    const spreadMax = Math.max(1, ...captureCounts.map(([, n]) => n));
    const spread = `<div class="fig"><div class="fig-head"><span>EVIDENCE SPREAD</span><span>${captureCounts.length} CAPTURES</span></div>${captureCounts.slice(0, 5).map(([capture, n]) => barRow(capture, n, spreadMax, PAL.mag, String(n))).join("") || `<p class="prov">No findings survived the controls.</p>`}</div>`;
    const figure = c2 && c2.metrics
      ? `<div class="fig"><div class="fig-head"><span>PERIODICITY / CV GATE</span><span>${fmt(c2.metrics.flows)} FLOWS</span></div>
          ${barRow("CV", Number(c2.metrics.cv), 0.35, PAL.amb, `${c2.metrics.cv} / 0.35`)}
          ${barRow("MEDIAN", Number(c2.metrics.median_interval), 600, PAL.mag, `${c2.metrics.median_interval}s`)}
          <p class="prov">The beacon clears the 0.35 coefficient-of-variation gate and the 5–600 s interval band.</p></div>`
      : `<div class="fig"><div class="fig-head"><span>FINDINGS BY RULE</span><span>${joined.length}</span></div>${f.rules.map((id) => { const n = joined.filter((x) => x.rule === id).length; return barRow(id, n, Math.max(1, ...f.rules.map((r) => joined.filter((x) => x.rule === r).length)), PAL.vio, String(n)); }).join("")}</div>`;
    detailHunt.innerHTML = `<p class="code">${esc(f.title)}</p><p>${esc(f.question)}</p>
      <div class="fig"><div class="fig-head"><span>HUNT QUERY</span><span>${f.rules.length} RULES</span></div><pre class="query">${esc(f.query || "")}</pre></div>
      <p class="accent">${metrics}</p>
      ${figure}
      ${spread}
      <div class="fig"><div class="fig-head"><span>FINDINGS</span><span>${joined.length} TOTAL</span></div>${joined.length ? `<ul class="finding-list">${joined.slice(0, 4).map((x) => `<li><button class="pivot" type="button" data-pivot-capture="${esc(x.capture)}" title="Open ${esc(x.capture)}"><b>${esc(x.rule)}</b> · ${esc(x.target)}<br><span>${esc(x.summary)}</span></button></li>`).join("")}</ul>` : `<p class="prov">No finding survived the controls in this family.</p>`}</div>
      <p>${esc(f.rules.join(" · "))} · BENIGN CONTROL INCLUDED</p>`;
    $$("[data-family]", radial).forEach((el) => el.classList.toggle("sel", el.dataset.family === familyId));
  };
  const setHunt = (id) => {
    activeFamily = id;
    renderHuntDetail(id);
  };

  let activeRule = D.rules[0].id;
  const renderRuleDetail = (id) => {
    const r = D.rules.find((x) => x.id === id);
    if (!r) return;
    const joined = D.findings.filter((x) => x.rule === id);
    const captureCounts = Object.entries(joined.reduce((acc, x) => {
      acc[x.capture] = (acc[x.capture] || 0) + 1;
      return acc;
    }, {})).sort((a, b) => b[1] - a[1]);
    const spreadMax = Math.max(1, ...captureCounts.map(([, n]) => n));
    detailRules.innerHTML = `<p class="code">${esc(r.id)}</p><h3>${esc(r.title)}</h3>
      <p><span class="tag">${esc(r.technique)}</span><span class="tag">${esc(r.severity)}</span><span class="tag">${esc(r.family)}</span></p>
      <p>${esc(r.description)}</p>
      <dl class="kv"><dt>logic</dt><dd>${esc(r.logic)}</dd><dt>params</dt><dd>${esc(r.params || "—")}</dd><dt>control</dt><dd>${esc(r.control || "—")}</dd></dl>
      <div class="fig"><div class="fig-head"><span>HAVING</span><span>SQL</span></div><pre class="query">${esc(r.having || "")}</pre></div>
      <div class="fig"><div class="fig-head"><span>FINDING SPREAD</span><span>${joined.length} FINDINGS</span></div>${captureCounts.slice(0, 4).map(([capture, n]) => barRow(capture, n, spreadMax, PAL.vio, String(n))).join("") || `<p class="prov">No finding on this rule in the current corpus.</p>`}</div>
      <div class="fig"><div class="fig-head"><span>MATCHED EVENTS</span><span>${joined.length} FINDINGS</span></div>${joined.length ? `<ul class="finding-list">${joined.slice(0, 4).map((x) => `<li><button class="pivot" type="button" data-pivot-capture="${esc(x.capture)}" title="Open ${esc(x.capture)}"><b>${esc(x.capture)}</b> · ${esc(x.target)}<br><span>${esc(x.summary)}</span></button></li>`).join("")}</ul>` : `<p class="prov">No finding on this rule in the current corpus.</p>`}</div>`;
    $$("[data-rule]", radial).forEach((el) => el.classList.toggle("sel", el.dataset.rule === id));
  };
  const setRule = (id) => {
    activeRule = id;
    renderRuleDetail(id);
  };

  let flowFilter = "all";
  let flowPinned = null;
  const renderFlowDetail = () => {
    const mal = D.flows.filter((p) => p.label === "malicious").length;
    const ben = D.flows.length - mal;
    const durations = D.flows.map((p) => Number(p.duration) || 0).sort((a, b) => a - b);
    const volumes = D.flows.map((p) => Number(p.bytes) || 0).sort((a, b) => a - b);
    const q = (arr, p) => arr[Math.min(arr.length - 1, Math.floor(arr.length * p))] || 0;
    const maxDur = Math.max(1, ...durations);
    const maxVol = Math.max(1, ...volumes);
    const captureCount = new Set(D.flows.map((p) => p.capture)).size;
    detailFlow.innerHTML = `<div class="filters"><button class="textbtn" type="button" data-flow-filter="all">ALL</button><button class="textbtn" type="button" data-flow-filter="malicious">MALICIOUS</button><button class="textbtn" type="button" data-flow-filter="benign">BENIGN</button><button class="textbtn export" type="button" id="flow-export">EXPORT CSV</button></div><p><span class="accent" id="flow-count">${D.flows.length}</span> sampled particles · 1,906 review rows</p>
      <div class="fig"><div class="fig-head"><span>VERDICT MIX</span><span>${D.flows.length} SAMPLED</span></div>${barRow("malicious", mal, Math.max(mal, ben), PAL.mag, fmt(mal))}${barRow("benign", ben, Math.max(mal, ben), PAL.cyan, fmt(ben))}</div>
      <div class="fig"><div class="fig-head"><span>SAMPLE PROFILE</span><span>${captureCount} CAPTURES</span></div>
        ${barRow("p50 duration", q(durations, 0.5), maxDur, PAL.cyan, `${q(durations, 0.5).toFixed(2)} s`)}
        ${barRow("p90 duration", q(durations, 0.9), maxDur, PAL.vio, `${q(durations, 0.9).toFixed(2)} s`)}
        ${barRow("p50 bytes", q(volumes, 0.5), maxVol, PAL.amb, fmtBytes(q(volumes, 0.5)))}
        ${barRow("p90 bytes", q(volumes, 0.9), maxVol, PAL.mag, fmtBytes(q(volumes, 0.9)))}
      </div>
      <div id="flow-inspector"></div>`;
    $$("[data-flow-filter]", detailFlow).forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.flowFilter === flowFilter);
      btn.addEventListener("click", () => {
        flowFilter = btn.dataset.flowFilter;
        $$("[data-flow-filter]", detailFlow).forEach((b) => b.classList.toggle("is-active", b === btn));
        applyFlowFilter();
      });
    });
    $("#flow-export", detailFlow).addEventListener("click", exportFlows);
    applyFlowFilter();
    renderFlowInspector();
  };
  const csvCell = (value) => `"${String(value == null ? "" : value).replace(/"/g, '""')}"`;
  const exportFlows = () => {
    const rows = D.flows.filter((p) => flowFilter === "all" || p.label === flowFilter);
    const header = ["id", "capture", "verdict", "actor", "target", "proto", "duration_s", "bytes", "rule"];
    const csv = [header.join(",")]
      .concat(rows.map((p) => [p.id, p.capture, p.label, p.actor, p.target, p.proto, p.duration, p.bytes, p.rule].map(csvCell).join(",")))
      .join("\n");
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `limen-flow-${flowFilter}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };
  const applyFlowFilter = () => {
    let count = 0;
    $$("[data-verdict]", radial).forEach((g) => {
      const show = flowFilter === "all" || g.dataset.verdict === flowFilter;
      g.classList.toggle("is-dim", !show);
      if (show) count += 1;
    });
    const el = $("#flow-count", detailFlow);
    if (el) el.textContent = fmt(count);
  };
  const renderFlowInspector = () => {
    const box = $("#flow-inspector", detailFlow);
    if (!box) return;
    if (!flowPinned) {
      box.innerHTML = `<p class="prov">Choose a particle to inspect the flow and any rule that fired on its capture.</p>`;
      return;
    }
    const p = flowPinned;
    const related = D.findings.filter((f) => f.capture === p.capture);
    box.innerHTML = `<p class="code">${esc(p.id)}</p><dl class="kv"><dt>capture</dt><dd>${esc(p.capture)}</dd><dt>verdict</dt><dd>${esc(p.label)}</dd><dt>duration</dt><dd>${Number(p.duration).toFixed(3)} s</dd><dt>bytes</dt><dd>${fmtBytes(Number(p.bytes))}</dd><dt>pair</dt><dd>${esc(p.actor)} → ${esc(p.target)}</dd><dt>proto</dt><dd>${esc(p.proto || "—")}</dd></dl>
      <div class="fig"><div class="fig-head"><span>RELATED FINDINGS</span><span>${related.length}</span></div>${related.length ? `<ul class="finding-list">${related.slice(0, 4).map((f) => `<li><button class="pivot" type="button" data-pivot-rule="${esc(f.rule)}" title="Open ${esc(f.rule)}"><b>${esc(f.rule)}</b> · ${esc(f.target)}<br><span>${esc(f.confidence)} confidence · ${esc(shortTime((f.window || {}).from))}</span></button></li>`).join("")}</ul>` : `<p class="prov">No rule fired on this capture. The flow sits in the benign control set.</p>`}</div>`;
  };
  const pinFlow = (id) => {
    const p = D.flows.find((x) => x.id === id);
    if (!p) return;
    flowPinned = p;
    const pin = $("#flow-pin", radial);
    const a = (() => {
      const ds = D.flows.map((x) => Math.log10(Math.max(0.0001, x.duration)));
      const x0 = Math.min(...ds);
      const x1 = Math.max(...ds);
      return -Math.PI / 2 + ((Math.log10(Math.max(0.0001, p.duration)) - x0) / Math.max(0.001, x1 - x0)) * TAU;
    })();
    const r = 192 + (Math.log10(Math.max(1, p.bytes)) / Math.max(1, Math.log10(Math.max(...D.flows.map((x) => x.bytes))))) * 232;
    const [x, y] = pol(r, a);
    if (pin) {
      pin.setAttribute("cx", x.toFixed(1));
      pin.setAttribute("cy", y.toFixed(1));
      pin.setAttribute("opacity", ".9");
    }
    renderFlowInspector();
  };

  let timePhase = 0;
  let timeRaf = 0;
  let timePlaying = false;
  const timeX = (p) => -Math.PI / 2 + p * TAU;
  const setTimePhase = (p) => {
    timePhase = clamp(p, 0, 1);
    const a = timeX(timePhase);
    const [x1, y1] = pol(160, a);
    const [x2, y2] = pol(438, a);
    const line = $("#time-cursor", radial);
    const dot = $("#time-cursor-dot", radial);
    if (line) {
      line.setAttribute("x1", x1.toFixed(1));
      line.setAttribute("y1", y1.toFixed(1));
      line.setAttribute("x2", x2.toFixed(1));
      line.setAttribute("y2", y2.toFixed(1));
    }
    if (dot) {
      dot.setAttribute("cx", x2.toFixed(1));
      dot.setAttribute("cy", y2.toFixed(1));
    }
    const phaseEl = $("#time-phase", detailTime);
    if (phaseEl) phaseEl.textContent = `${Math.round(timePhase * 100)}%`;
    const bin = clamp(Math.floor(timePhase * 24), 0, 23);
    const total = D.captures.reduce((sum, c) => sum + (c.bins[bin] ? c.bins[bin].n : 0), 0);
    const ev = $("#time-events", detailTime);
    if (ev) ev.textContent = `${fmt(total)} events`;
    const binEl = $("#time-bin", detailTime);
    if (binEl) binEl.textContent = `${pad(bin + 1)} / 24`;
    const ranked = D.captures
      .map((c) => ({ id: c.id, n: (c.bins[bin] || {}).n || 0, label: c.label }))
      .sort((x, y) => y.n - x.n)
      .slice(0, 3);
    const topEl = $("#time-top", detailTime);
    if (topEl) topEl.innerHTML = ranked.map((c) => `<li><button class="pivot pivot-row" type="button" data-pivot-capture="${esc(c.id)}" title="Open ${esc(c.id)}"><b>${esc(c.id)}</b><span>${fmt(c.n)} · ${esc(c.label)}</span></button></li>`).join("");
    const active = [];
    D.captures.forEach((c) => {
      const from = Date.parse(c.first);
      const to = Date.parse(c.last);
      if (!Number.isFinite(from) || !Number.isFinite(to) || to <= from) return;
      (c.findings || []).forEach((f) => {
        const mid = Date.parse((f.window || {}).from || c.first);
        if (!Number.isFinite(mid)) return;
        const b = clamp(Math.floor(((mid - from) / (to - from)) * 24), 0, 23);
        if (b === bin) active.push({ rule: f.rule, target: f.target, capture: c.id });
      });
    });
    const findEl = $("#time-findings", detailTime);
    if (findEl) findEl.innerHTML = active.length
      ? active.slice(0, 3).map((f) => `<li><button class="pivot" type="button" data-pivot-rule="${esc(f.rule)}" title="Open ${esc(f.rule)}"><b>${esc(f.rule)}</b> · ${esc(f.target)}<br><span>${esc(f.capture)}</span></button></li>`).join("")
      : `<li class="is-empty"><span>No finding marker in this bin.</span></li>`;
  };
  const stopTime = () => {
    timePlaying = false;
    if (timeRaf) cancelAnimationFrame(timeRaf);
    timeRaf = 0;
    const btn = $("#time-play", detailTime);
    if (btn) btn.innerHTML = "▶ SWEEP NORMALIZED TIME";
  };
  const playTime = () => {
    if (RM) return;
    if (timePlaying) {
      stopTime();
      return;
    }
    timePlaying = true;
    const btn = $("#time-play", detailTime);
    if (btn) btn.innerHTML = "■ STOP SWEEP";
    const start = performance.now();
    const duration = 13000;
    const step = (now) => {
      setTimePhase(((now - start) % duration) / duration);
      if (timePlaying) timeRaf = requestAnimationFrame(step);
    };
    timeRaf = requestAnimationFrame(step);
  };
  const renderTimeDetail = () => {
    const totals = Array.from({ length: 24 }, (_, b) => D.captures.reduce((sum, c) => sum + ((c.bins[b] || {}).n || 0), 0));
    detailTime.innerHTML = `<button class="textbtn" type="button" id="time-play">▶ SWEEP NORMALIZED TIME</button>
      <div class="fig"><div class="fig-head"><span>EVENT VOLUME</span><span>24 BINS</span></div>${sparkSvg(totals, PAL.amb, "Total events across 24 normalized time bins")}</div>
      <p><span class="accent" id="time-phase">0%</span> · <span id="time-events">0 events</span> · BIN <span class="accent" id="time-bin">01 / 24</span></p>
      <div class="fig"><div class="fig-head"><span>TOP CAPTURES IN BIN</span><span>EVENTS</span></div><ul class="list" id="time-top"></ul></div>
      <div class="fig"><div class="fig-head"><span>FINDINGS IN BIN</span><span>MARKERS</span></div><ul class="finding-list" id="time-findings"></ul></div>
      <p>35 RIBBONS · 840 BINS</p>`;
    $("#time-play", detailTime).addEventListener("click", playTime);
    if (RM) {
      $("#time-play", detailTime).disabled = true;
      $("#time-play", detailTime).title = "Reduced motion: the sweep is disabled";
      setTimePhase(0.5);
    } else setTimePhase(0);
  };

  const sanitizeReport = (html) => {
    const doc = new DOMParser().parseFromString(`<div>${html || ""}</div>`, "text/html");
    const root = doc.body.firstElementChild;
    if (!root) return "";
    root.querySelectorAll("script,style,iframe,object,embed,form,input,button,img,link,meta").forEach((el) => el.remove());
    root.querySelectorAll("a").forEach((a) => {
      const span = doc.createElement("span");
      while (a.firstChild) span.appendChild(a.firstChild);
      a.replaceWith(span);
    });
    root.querySelectorAll("*").forEach((el) => {
      Array.from(el.attributes).forEach((attr) => {
        if (/^(href|src|srcset|target|rel|on)/i.test(attr.name)) el.removeAttribute(attr.name);
      });
    });
    const walker = doc.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const node = walker.currentNode;
      node.nodeValue = node.nodeValue.replace(/https?:\/\/\S+/g, "source record");
    }
    return root.innerHTML;
  };

  const reader = $("#reader");
  const readerTitle = $("#reader-title");
  const readerKicker = $("#reader-kicker");
  const readerToc = $("#reader-toc");
  const readerDoc = $("#reader-doc");
  const readerClose = $("#reader-close");
  let readerFocus = null;

  const openReport = (out) => {
    const index = D.reports.findIndex((r) => r.out === out || String(r.out).endsWith(out) || out.endsWith(String(r.out)));
    const report = D.reports[index >= 0 ? index : 0];
    if (!report) return;
    readerFocus = document.activeElement;
    readerTitle.textContent = report.title.replace(" - ", " – ");
    readerKicker.textContent = `TRANSMISSION ${pad(index + 1)} / ${pad(D.reports.length)} · IN-CONSOLE EDITION`;
    readerToc.innerHTML = (report.toc || []).map((t) => `<a href="#" data-toc="${esc(t.id)}">${esc(unescape(t.text))}</a>`).join("");
    readerDoc.innerHTML = sanitizeReport(report.html);
    reader.hidden = false;
    document.body.classList.add("reader-open");
    readerClose.focus();
  };
  const closeReport = () => {
    if (reader.hidden) return;
    reader.hidden = true;
    document.body.classList.remove("reader-open");
    if (readerFocus && typeof readerFocus.focus === "function") readerFocus.focus();
  };
  readerClose.addEventListener("click", closeReport);
  $(".reader-scrim", reader).addEventListener("click", closeReport);
  readerToc.addEventListener("click", (e) => {
    const link = e.target.closest("[data-toc]");
    if (!link) return;
    e.preventDefault();
    const target = readerDoc.querySelector(`[id="${link.dataset.toc.replace(/"/g, '\\"')}"]`);
    if (target) target.scrollIntoView({ block: "start", behavior: RM ? "auto" : "smooth" });
  });
  document.addEventListener("keydown", (e) => {
    if (reader.hidden) return;
    if (e.key === "Escape") {
      e.preventDefault();
      closeReport();
      return;
    }
    if (e.key !== "Tab") return;
    const items = $$("button, [href], [tabindex]:not([tabindex='-1'])", reader).filter((el) => !el.disabled && el.offsetParent !== null);
    if (!items.length) return;
    const first = items[0];
    const last = items[items.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  });

  /* ---------- command deck ---------- */

  const palette = $("#palette");
  const paletteInput = $("#palette-input");
  const paletteResults = $("#palette-results");
  const paletteCount = $("#palette-count");
  const paletteOpen = $("#cmd-open");
  const commandItems = [];
  let paletteMatches = [];
  let paletteIndex = 0;
  let paletteReturn = null;

  const renderPalette = (query = "") => {
    const needle = query.trim().toLowerCase();
    const allMatches = commandItems.filter((item) => !needle || `${item.kind} ${item.label} ${item.sub}`.toLowerCase().includes(needle));
    paletteMatches = allMatches.slice(0, 28);
    paletteIndex = 0;
    paletteCount.textContent = allMatches.length > 28
      ? `${allMatches.length} matches · 28 shown`
      : `${allMatches.length} ${allMatches.length === 1 ? "result" : "results"}`;
    if (!paletteMatches.length) {
      paletteResults.innerHTML = `<p class="palette-empty">No mode, capture, rule, hunt, report, or event matches “${esc(query)}”.</p>`;
      return;
    }
    paletteResults.innerHTML = paletteMatches.map((item, i) => `<button class="palette-row${i === 0 ? " is-on" : ""}" type="button" role="option" aria-selected="${i === 0}" data-palette-index="${i}"><span class="palette-kind">${esc(item.kind)}</span><span class="palette-label">${esc(item.label)}<span class="palette-sub">${esc(item.sub)}</span></span><span class="palette-go">OPEN</span></button>`).join("");
    const active = $(".palette-row.is-on", paletteResults);
    if (active) active.scrollIntoView({ block: "nearest" });
  };
  const setPaletteIndex = (next) => {
    if (!paletteMatches.length) return;
    paletteIndex = (next + paletteMatches.length) % paletteMatches.length;
    $$(".palette-row", paletteResults).forEach((row, i) => {
      const on = i === paletteIndex;
      row.classList.toggle("is-on", on);
      row.setAttribute("aria-selected", String(on));
      if (on) row.scrollIntoView({ block: "nearest" });
    });
  };
  const runPaletteItem = (item) => {
    if (!item) return;
    closePalette(false);
    item.run();
  };
  const openPalette = () => {
    if (!palette.hidden) return;
    paletteReturn = document.activeElement;
    palette.hidden = false;
    document.body.classList.add("palette-open");
    paletteInput.value = "";
    renderPalette("");
    paletteInput.focus();
  };
  const closePalette = (restore = true) => {
    if (palette.hidden) return;
    palette.hidden = true;
    document.body.classList.remove("palette-open");
    if (restore && paletteReturn && typeof paletteReturn.focus === "function") paletteReturn.focus();
  };
  const buildCommandDeck = () => {
    commandItems.length = 0;
    MODES.forEach((m, i) => commandItems.push({ kind: "Mode", label: `${pad(i + 1)} ${m.name}`, sub: `${m.freq} · ${m.label}`, run: () => setMode(i, { focus: true }) }));
    D.families.forEach((f) => commandItems.push({ kind: "Hunt", label: f.title, sub: `${f.rules.length} rules · ${f.findings} findings`, run: () => { setMode(3, { focus: true }); setHunt(f.family); } }));
    D.captures.forEach((c) => commandItems.push({ kind: "Capture", label: c.id, sub: `${c.label} · ${fmt(c.events)} events`, run: () => { setMode(1, { focus: true }); selectCapture(c.id); } }));
    D.rules.forEach((r) => commandItems.push({ kind: "Rule", label: `${r.id} · ${r.title}`, sub: `${r.technique} · ${r.family}`, run: () => { setMode(4, { focus: true }); setRule(r.id); } }));
    D.reports.forEach((r) => commandItems.push({ kind: "Report", label: r.title.replace(" - ", " – "), sub: (r.toc || []).map((t) => unescape(t.text)).join(" / "), run: () => { setMode(7, { focus: true }); openReport(r.out); } }));
    D.handoff.events.forEach((e) => commandItems.push({ kind: "Event", label: e.id, sub: `${e.group_label} · ${e.kind} · ${e.target}`, run: () => { setMode(8, { focus: true }); selectContractEvent(e.id); } }));
  };
  paletteOpen.addEventListener("click", openPalette);
  $(".palette-scrim", palette).addEventListener("click", () => closePalette());
  paletteInput.addEventListener("input", () => renderPalette(paletteInput.value));
  paletteInput.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setPaletteIndex(paletteIndex + 1);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setPaletteIndex(paletteIndex - 1);
    } else if (e.key === "Enter") {
      e.preventDefault();
      runPaletteItem(paletteMatches[paletteIndex]);
    } else if (e.key === "Escape") {
      e.preventDefault();
      closePalette();
    }
  });
  paletteResults.addEventListener("click", (e) => {
    const row = e.target.closest("[data-palette-index]");
    if (row) runPaletteItem(paletteMatches[Number(row.dataset.paletteIndex)]);
  });
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && String(e.key).toLowerCase() === "k") {
      e.preventDefault();
      if (palette.hidden) openPalette();
      else closePalette();
    }
  });

  /* ---------- watch floor queue ---------- */

  const queue = $("#queue");
  const queueOpen = $("#queue-open");
  const queueClose = $("#queue-close");
  const queueSearch = $("#queue-search");
  const queueList = $("#queue-list");
  const queueCount = $("#queue-count");
  const queueState = { sev: "all", sort: "severity", query: "" };
  let queueReturn = null;
  const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
  const findingDate = (f) => Date.parse((f.window || {}).from || "") || 0;

  const renderQueue = () => {
    const needle = queueState.query.trim().toLowerCase();
    let rows = D.findings.filter((f) => {
      if (queueState.sev !== "all" && String(f.severity || "").toLowerCase() !== queueState.sev) return false;
      if (!needle) return true;
      return `${f.rule} ${f.target} ${f.capture} ${f.summary} ${f.family}`.toLowerCase().includes(needle);
    });
    rows = rows.sort((a, b) => {
      if (queueState.sort === "newest") return findingDate(b) - findingDate(a);
      if (queueState.sort === "capture") return String(a.capture).localeCompare(String(b.capture));
      return (SEV_RANK[String(b.severity || "").toLowerCase()] || 0) - (SEV_RANK[String(a.severity || "").toLowerCase()] || 0);
    });
    queueCount.textContent = `${rows.length} OF ${D.findings.length} FINDINGS`;
    queueList.innerHTML = rows.length
      ? rows.map((f) => `<button class="queue-row" type="button" data-queue-finding="${esc(f.id)}"><span><span class="q-rule">${esc(f.rule)}</span> <span class="q-title">${esc(f.target)}</span></span><span class="q-sev ${esc(String(f.severity || "").toLowerCase())}">${esc(f.severity || "—")}</span><span class="q-meta">${esc(f.capture)} · ${esc(f.summary)}</span></button>`).join("")
      : `<p class="queue-empty">No finding matches the current filter.</p>`;
  };
  const openQueue = () => {
    if (!queue.hidden) return;
    queueReturn = document.activeElement;
    queue.hidden = false;
    document.body.classList.add("queue-open");
    renderQueue();
    queueSearch.focus();
  };
  const closeQueue = (restore = true) => {
    if (queue.hidden) return;
    queue.hidden = true;
    document.body.classList.remove("queue-open");
    if (restore && queueReturn && typeof queueReturn.focus === "function") queueReturn.focus();
  };
  queueOpen.addEventListener("click", openQueue);
  queueClose.addEventListener("click", () => closeQueue());
  $(".queue-scrim", queue).addEventListener("click", () => closeQueue());
  queueSearch.addEventListener("input", () => { queueState.query = queueSearch.value; renderQueue(); });
  $("#queue-filters").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-sev]");
    if (!btn) return;
    queueState.sev = btn.dataset.sev;
    $$("[data-sev]", $("#queue-filters")).forEach((b) => b.classList.toggle("is-active", b === btn));
    renderQueue();
  });
  $("#queue-sort").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-sort]");
    if (!btn) return;
    queueState.sort = btn.dataset.sort;
    $$("[data-sort]", $("#queue-sort")).forEach((b) => b.classList.toggle("is-active", b === btn));
    renderQueue();
  });
  queueList.addEventListener("click", (e) => {
    const row = e.target.closest("[data-queue-finding]");
    if (!row) return;
    const finding = D.findings.find((f) => f.id === row.dataset.queueFinding);
    if (!finding) return;
    closeQueue(false);
    setMode(4, { focus: true });
    setRule(finding.rule);
  });
  document.addEventListener("keydown", (e) => {
    if (queue.hidden) return;
    if (e.key === "Escape") {
      e.preventDefault();
      closeQueue();
    }
  });

  /* ---------- focus mode ---------- */

  const focusToggle = $("#focus-toggle");
  const focusExit = $("#focus-exit");
  let focusMode = false;
  const setFocus = (on) => {
    focusMode = on && window.innerWidth > 1100;
    document.body.classList.toggle("focus-mode", focusMode);
    focusToggle.setAttribute("aria-pressed", String(focusMode));
    layout();
  };
  focusToggle.addEventListener("click", () => setFocus(!focusMode));
  focusExit.addEventListener("click", () => setFocus(false));

  /* ---------- analyst rail ---------- */

  const intelFindings = $("#intel-findings");
  const intelSevLabel = $("#intel-sev-label");
  const intelLabelSplit = $("#intel-label-split");
  const intelSev = $("#intel-sev");
  const intelCoverage = $("#intel-coverage");
  const intelCoverageFoot = $("#intel-coverage-foot");
  const intelRhythm = $("#intel-rhythm");
  const intelRhythmTotal = $("#intel-rhythm-total");
  const intelRhythmPeak = $("#intel-rhythm-peak");
  const probeRule = $("#probe-rule");
  const probeTarget = $("#probe-target");
  const probeMeta = $("#probe-meta");
  const probeSpark = $("#probe-spark");
  const probeFindings = D.findings.filter((f) => String(f.severity || "").toLowerCase() === "high");
  let probeIndex = 0;
  let probeCurrent = probeFindings[0] || D.findings[0];

  const setProbe = (finding) => {
    if (!finding) return;
    probeCurrent = finding;
    probeRule.textContent = finding.rule;
    probeTarget.textContent = finding.target;
    const cap = D.captures.find((c) => c.id === finding.capture);
    probeMeta.textContent = `${finding.capture} · ${finding.confidence} confidence${finding.metrics ? ` · ${fmt(finding.metrics.flows || 0)} flows / CV ${finding.metrics.cv}` : ""}`;
    probeSpark.innerHTML = cap ? sparkSvg(cap.bins.map((b) => b.n), PAL.mag, `Event volume for ${cap.id}`) : "";
  };
  const renderIntelRail = () => {
    const critical = D.findings.filter((f) => String(f.severity || "").toLowerCase() === "critical").length;
    const high = D.findings.filter((f) => String(f.severity || "").toLowerCase() === "high").length;
    const medium = D.findings.filter((f) => String(f.severity || "").toLowerCase() === "medium").length;
    const low = D.findings.filter((f) => String(f.severity || "").toLowerCase() === "low").length;
    intelFindings.textContent = fmt(D.findings.length);
    intelSevLabel.textContent = `${high} high · ${medium} medium${low ? ` · ${low} low` : ""}`;
    intelLabelSplit.textContent = `${D.totals.malicious} malicious · ${D.totals.benign} benign`;
    intelSev.innerHTML = `${critical ? `<i style="width:${(critical / D.findings.length) * 100}%;background:${PAL.vio}"></i>` : ""}<i style="width:${(high / D.findings.length) * 100}%;background:${PAL.mag}"></i><i style="width:${(medium / D.findings.length) * 100}%;background:${PAL.amb}"></i><i style="width:${(low / D.findings.length) * 100}%;background:${PAL.cyan}"></i>`;
    const familyMax = Math.max(...D.families.map((f) => f.findings), 1);
    intelCoverage.innerHTML = D.families.map((f) => `<button class="intel-row" type="button" data-family-jump="${esc(f.family)}"><b>${esc(f.family)}</b><i><em style="width:${((f.findings / familyMax) * 100).toFixed(1)}%"></em></i><span>${f.findings}</span></button>`).join("");
    intelCoverageFoot.textContent = `${D.families.length} FAMILIES · ${D.rules.length} RULES · ${D.findings.length} FINDINGS`;
    const rhythm = Array.from({ length: 24 }, (_, b) => D.captures.reduce((sum, c) => sum + ((c.bins[b] || {}).n || 0), 0));
    const peakIndex = rhythm.indexOf(Math.max(...rhythm));
    intelRhythm.innerHTML = sparkSvg(rhythm, PAL.amb, "Corpus events across 24 normalized bins");
    intelRhythmTotal.textContent = fmt(D.totals.events);
    intelRhythmPeak.textContent = `PEAK BIN ${pad(peakIndex + 1)} · ${fmt(rhythm[peakIndex])}`;
    setProbe(probeFindings[0] || D.findings[0]);
  };
  const startProbe = () => {
    if (!probeFindings.length) return;
    setInterval(() => {
      probeIndex = (probeIndex + 1) % probeFindings.length;
      setProbe(probeFindings[probeIndex]);
    }, 5200);
  };
  $("#probe-card").addEventListener("click", () => {
    if (!probeCurrent) return;
    setMode(4, { focus: true });
    setRule(probeCurrent.rule);
  });
  $("#intel-queue").addEventListener("click", openQueue);
  $("#intel-rhythm-card").addEventListener("click", () => setMode(6, { focus: true }));
  intelCoverage.addEventListener("click", (e) => {
    const row = e.target.closest("[data-family-jump]");
    if (!row) return;
    setMode(3, { focus: true });
    setHunt(row.dataset.familyJump);
  });

  const renderArgumentDetail = () => {
    detailArgument.innerHTML = `${D.reports.map((r, i) => {
      const words = String(r.html || "").replace(/<[^>]*>/g, " ").split(/\s+/).filter(Boolean).length;
      return `<button class="report" type="button" data-report-open="${esc(r.out)}" data-report-row="${esc(r.out)}"><span class="idx">0${i + 1}</span><span><span class="report-title">${esc(r.title.replace(" - ", " – "))}</span><span class="toc">${(r.toc || []).map((t) => esc(unescape(t.text))).join(" / ")}</span><span class="report-meta">${(r.toc || []).length} SECTIONS · ${fmt(words)} WORDS</span></span><span class="cta">READ</span></button>`;
    }).join("")}<p>03 TRANSMISSIONS · FULL TEXT IN CONSOLE</p>`;
  };

  const renderContractDetail = () => {
    const cap = D.handoff.capture;
    const passed = D.handoff.checks.filter(([, status]) => status === "pass").length;
    const edges = D.handoff.edges || [];
    detailContract.innerHTML = `<p class="accent">DELIVERED MANIFEST · VALIDATED</p><p>${passed} / ${D.handoff.checks.length} CHECKS PASS · ${D.handoff.event_count} CITED EVENTS · ${edges.length} EDGES</p>
      <div class="fig"><div class="fig-head"><span>OBSERVED ROUTE</span><span>EVENTS</span></div>${edges.map((e) => barRow(e.id, e.count, Math.max(...edges.map((x) => x.count)), e.id === "e0" ? PAL.mag : PAL.amb, fmt(e.count))).join("")}
        <p class="prov">${edges.map((e) => `<b>${esc(e.id)}</b> ${esc(e.source)} → ${esc(e.target)} · ${esc(e.technique)}<br>${esc(shortTime(e.firstSeen))} → ${esc(shortTime(e.lastSeen))}`).join("<br>")}</p></div>
      <details><summary>MANIFEST / ${D.handoff.event_count} EVENTS</summary><div class="events">${D.handoff.events.map((e) => `<button type="button" data-ev="${esc(e.id)}" aria-pressed="false">${esc(e.id.slice(4, 12))}</button>`).join("")}</div></details>
      <details><summary>VALIDATION CHECKLIST</summary><ul class="checks">${D.handoff.checks.map(([name, status, detail]) => `<li><span class="pass">${esc(status.toUpperCase())}</span><span><b>${esc(name)}.</b> ${esc(detail)}</span></li>`).join("")}</ul></details>
      <details><summary>CAPTURE PROVENANCE / 8 FIELDS</summary><dl class="kv"><dt>capture</dt><dd>${esc(cap.id)}</dd><dt>source</dt><dd>${esc(cap.publisher)}</dd><dt>licence</dt><dd>${esc(cap.license.spdx)}</dd><dt>sha256</dt><dd>${esc(cap.sha256)}</dd><dt>window</dt><dd>${esc(shortTime(cap.window.from))}<br>${esc(shortTime(cap.window.to))}</dd><dt>sensors</dt><dd>Zeek ${esc(cap.sensor.zeek)} · Suricata ${esc(cap.sensor.suricata)}</dd><dt>parser</dt><dd>${esc(cap.parser.name)} ${esc(cap.parser.version)}</dd><dt>retention</dt><dd>${esc(cap.retention || "—")}</dd></dl></details>
      <div id="contract-info"></div>`;
  };

  let selectedEvent = null;
  const contractInfo = () => $("#contract-info", detailContract);
  const selectContractEvent = (id) => {
    const e = D.handoff.events.find((x) => x.id === id);
    if (!e) return;
    selectedEvent = id;
    $$("[data-event]", radial).forEach((el) => el.classList.toggle("sel", el.dataset.event === id));
    $$("[data-ev]", detailContract).forEach((el) => el.setAttribute("aria-pressed", String(el.dataset.ev === id)));
    $$(".edge", radial).forEach((el) => el.classList.toggle("sel", el.dataset.edge === e.group));
    const nodeId = e.group === "e0" ? "c2" : e.group === "e1" ? "dns" : "ids";
    $$("[data-node]", radial).forEach((el) => el.classList.toggle("sel", el.dataset.node === nodeId));
    const box = contractInfo();
    if (box) {
      box.innerHTML = `<p class="code">${esc(e.id)}</p><p class="accent">EDGE ${esc(e.group)} · ${esc(e.kind)}</p><dl class="kv"><dt>time</dt><dd>${esc(shortTime(e.time))}</dd><dt>actor</dt><dd>${esc(e.actor)}</dd><dt>target</dt><dd>${esc(e.target)}</dd><dt>query</dt><dd>${esc(e.query)}</dd></dl>`;
      box.scrollIntoView({ block: "nearest" });
    }
  };
  const selectContractNode = (id) => {
    const map = {
      host: { a: -Math.PI / 2, r: 150, name: "192.168.1.115", sub: "beaconing host", detail: "7,046 SYN-only flows · 9.02 s median interval · CV 0.221" },
      capture: { a: Math.PI * 1.12, r: 310, name: "ctu6-malware-1", sub: "capture", detail: "CC-BY-4.0 · Zeek 9.0.1 / Suricata 8.0.8" },
      c2: { a: Math.PI * 0.12, r: 390, name: "41.108.179.197:1177", sub: "C2", detail: "e0 · T1071.001 · zero payload · S0 · 9.02 s median" },
      dns: { a: Math.PI * 0.78, r: 390, name: "ddns.net:53", sub: "DNS heartbeat", detail: "e1 · T1568.002 · one unique name · parallel heartbeat" },
      ids: { a: Math.PI * 1.42, r: 330, name: "Suricata DYN_DNS", sub: "1 alert", detail: "One corroborating IDS alert; contextual, not the verdict." },
    };
    const n = map[id];
    if (!n) return;
    $$("[data-node]", radial).forEach((el) => el.classList.toggle("sel", el.dataset.node === id));
    $$(".edge", radial).forEach((el) => {
      const edges = { host: ["capture", "e0", "e1"], capture: ["capture"], c2: ["e0"], dns: ["e1", "ids"], ids: ["ids"] };
      el.classList.toggle("sel", (edges[id] || []).includes(el.dataset.edge));
    });
    const box = contractInfo();
    if (box) {
      box.innerHTML = `<p class="code">${esc(n.name)}</p><p class="accent">${esc(n.sub)}</p><p>${esc(n.detail)}</p>`;
      box.scrollIntoView({ block: "nearest" });
    }
  };

  detailArgument.addEventListener("click", (e) => {
    const row = e.target.closest("[data-report-open]");
    if (row) openReport(row.dataset.reportOpen);
  });
  detailContract.addEventListener("click", (e) => {
    const ev = e.target.closest("[data-ev]");
    if (ev) selectContractEvent(ev.dataset.ev);
  });
  document.addEventListener("click", (e) => {
    if (e.target.closest("#reader, #palette")) return;
    const capture = e.target.closest("[data-pivot-capture]");
    if (capture) {
      e.preventDefault();
      setMode(1, { focus: true });
      selectCapture(capture.dataset.pivotCapture);
      return;
    }
    const rule = e.target.closest("[data-pivot-rule]");
    if (rule) {
      e.preventDefault();
      setMode(4, { focus: true });
      setRule(rule.dataset.pivotRule);
    }
  });

  /* ---------- navigation ---------- */

  const scenes = $$(".scene");
  const gatesEl = $("#gates");
  const bandsEl = $("#bands");
  const modeCode = $("#mode-code");
  const coreValue = $("#core-value");
  const coreLabel = $("#core-label");
  const coreFreq = $("#core-freq");
  const stageGhost = $("#stage-ghost");
  let active = 0;

  const buildNav = () => {
    gatesEl.innerHTML = MODES.map((m, i) => `<button class="gate ${i === 0 ? "is-active" : ""}" type="button" data-index="${i}" aria-label="${esc(m.name)} ${esc(m.freq)}" title="${esc(m.name)} / ${esc(m.freq)}">${pad(i + 1)}</button>`).join("");
    bandsEl.innerHTML = MODES.map((m, i) => `<button class="band ${i === 0 ? "is-active" : ""}" type="button" data-index="${i}" aria-current="${i === 0}"><b>${pad(i + 1)}</b><span>${esc(m.name)}</span></button>`).join("");
    $$(".gate", gatesEl).forEach((b) => b.addEventListener("click", () => setMode(Number(b.dataset.index), { focus: true })));
    $$(".band", bandsEl).forEach((b) => b.addEventListener("click", () => setMode(Number(b.dataset.index), { focus: true })));
    $$("[data-stage-mode]").forEach((b) => b.addEventListener("click", () => setMode(Number(b.dataset.stageMode), { focus: true })));
  };

  const layout = () => {
    const w = window.innerWidth;
    const h = window.innerHeight;
    let size;
    let cx;
    let cy;
    if (focusMode) {
      size = Math.min(w * 0.92, h * 0.88, 1100);
      cx = w * 0.5;
      cy = h * 0.5;
    } else if ((w >= 1440 && h >= 850) || (w >= 1360 && w < 1440 && h >= 700 && h <= 900)) {
      const railW = Math.min(260, Math.max(210, w * 0.13));
      const railLeft = w - w * 0.025 - railW;
      const leftEnd = Math.min(w * 0.28 + w * 0.05, 475);
      size = Math.min(railLeft - leftEnd - 32, h * (h >= 900 ? 0.80 : 0.77), 900);
      cx = (leftEnd + railLeft) / 2;
      cy = h * 0.48;
    } else if (w > 1100) {
      size = Math.min(w * 0.60, h * (h >= 900 ? 0.80 : h <= 700 ? 0.70 : 0.74), 900);
      cx = w * 0.68;
      cy = h * (h <= 700 ? 0.49 : 0.48);
    } else {
      const scene = $(".scene.is-active");
      const brief = scene ? $(".scene-brief", scene) : null;
      const detail = scene ? $(".detail", scene) : null;
      const briefBottom = brief ? brief.getBoundingClientRect().bottom : h * 0.23;
      const detailTop = detail ? detail.getBoundingClientRect().top : h * 0.62;
      const room = Math.max(120, detailTop - briefBottom - 24);
      size = Math.max(120, Math.min(w * 0.80, h * 0.32, room));
      cx = w * 0.5;
      cy = briefBottom + 12 + size / 2;
    }
    document.documentElement.style.setProperty("--ss", `${size.toFixed(1)}px`);
    document.documentElement.style.setProperty("--sx", `${cx.toFixed(1)}px`);
    document.documentElement.style.setProperty("--sy", `${cy.toFixed(1)}px`);
    tunnel.setFrame(cx, cy, size * 0.5);
    const r = size * 0.482;
    $$(".gate", gatesEl).forEach((g, i) => {
      const a = -Math.PI / 2 + (i / MODES.length) * TAU;
      g.style.left = `${size / 2 + Math.cos(a) * r}px`;
      g.style.top = `${size / 2 + Math.sin(a) * r}px`;
    });
  };

  const setMode = (index, opts = {}) => {
    const next = clamp(index, 0, MODES.length - 1);
    const mode = MODES[next];
    active = next;
    scenes.forEach((scene, i) => {
      const on = i === next;
      scene.classList.toggle("is-active", on);
      scene.hidden = !on;
    });
    layers.forEach((layer, id) => layer.classList.toggle("is-on", id === mode.id));
    $$(".gate", gatesEl).forEach((g, i) => g.classList.toggle("is-active", i === next));
    $$(".band", bandsEl).forEach((b, i) => {
      const on = i === next;
      b.classList.toggle("is-active", on);
      if (on) b.setAttribute("aria-current", "true");
      else b.removeAttribute("aria-current");
    });
    if (window.innerWidth <= 1100) {
      const band = bandsEl.children[next];
      if (band) bandsEl.scrollTo({ left: band.offsetLeft - (bandsEl.clientWidth - band.offsetWidth) / 2, behavior: RM ? "auto" : "smooth" });
    }
    document.body.dataset.mode = mode.id;
    modeCode.textContent = `MODE ${pad(next + 1)} / 09 · ${mode.freq}`;
    coreValue.textContent = mode.value;
    coreValue.classList.remove("is-changing");
    void coreValue.offsetWidth;
    coreValue.classList.add("is-changing");
    coreLabel.textContent = mode.label;
    coreFreq.textContent = mode.freq;
    stageGhost.textContent = mode.name;
    stageGhost.classList.remove("is-swap");
    void stageGhost.offsetWidth;
    stageGhost.classList.add("is-swap");
    tunnel.setMode(mode);
    layout();
    renderScope(next);
    if (mode.id !== "time") stopTime();
    try { history.replaceState(null, "", `#${mode.id}`); } catch (_) { /* file:// */ }
    if (opts.focus) {
      const title = $(".scene.is-active .scene-title");
      if (title) {
        title.setAttribute("tabindex", "-1");
        title.focus({ preventScroll: true });
      }
    }
  };

  /* ---------- scope ---------- */

  const scope = $("#scope-svg");
  const renderScope = (index) => {
    const W = 1600;
    const H = 64;
    const id = MODES[index].id;
    const maxCapture = Math.max(...D.captures.map((c) => c.events), 1);
    const trace = (x) => {
      if (id === "captures") {
        const i = Math.min(D.captures.length - 1, Math.floor((x / W) * D.captures.length));
        return (D.captures[i].events / maxCapture) * 24 - 12;
      }
      if (id === "noise") return Math.sin(x * 0.29 + index) * 8 + Math.sin(x * 0.71) * 4 + Math.sin(x * 0.11) * 3;
      if (id === "hunt") {
        const phase = (x / W) * 5;
        return Math.exp(-Math.pow(phase - Math.round(phase), 2) * 60) * 22 - 8;
      }
      if (id === "rules") {
        const phase = (x / W) * 12;
        return Math.exp(-Math.pow(phase - Math.round(phase), 2) * 80) * 18 - 6;
      }
      if (id === "flow") return Math.sin(x * 0.42) * 7 + Math.sin(x * 0.19) * 5 + (x % 37 === 0 ? 8 : 0);
      if (id === "time") return ((x % 67) / 67) * 28 - 14;
      if (id === "argument") return Math.sin(x * 0.008) * 15 + Math.sin(x * 0.021) * 7;
      if (id === "contract") {
        const nodes = [0.1, 0.28, 0.5, 0.72, 0.9];
        return nodes.reduce((v, n) => v + Math.exp(-Math.pow(x / W - n, 2) * 900) * 18, -10);
      }
      return Math.sin(x * 0.017 + index * 1.7) * 7 + Math.sin(x * 0.061 + index * 0.9) * 3 + Math.sin(x * 0.13 + index) * 1.4;
    };
    const path = [];
    const ghost = [];
    for (let x = 0; x <= W; x += 4) {
      const y = H / 2 + trace(x);
      path.push(`${x === 0 ? "M" : "L"}${x} ${y.toFixed(1)}`);
      ghost.push(`${x === 0 ? "M" : "L"}${x} ${(H / 2 + trace(x) * 0.45 + 4).toFixed(1)}`);
    }
    const segW = W / 9;
    const x0 = index * segW;
    const focusPath = path.slice(Math.floor(x0 / 4), Math.floor((x0 + segW) / 4)).join(" ").replace(/^L/, "M");
    scope.innerHTML = `<path d="${ghost.join(" ")}" fill="none" stroke="${PAL.vio}" stroke-width="1" opacity=".2"/><path d="${path.join(" ")}" fill="none" stroke="${PAL.mag}" stroke-width="1" opacity=".32"/><path d="${focusPath}" fill="none" stroke="${PAL.bone}" stroke-width="1.5" opacity=".85"/><line x1="${x0}" y1="0" x2="${x0}" y2="${H}" stroke="${PAL.mag}" stroke-width="1" opacity=".45"/><line x1="${x0 + segW}" y1="0" x2="${x0 + segW}" y2="${H}" stroke="${PAL.mag}" stroke-width="1" opacity=".22"/>`;
    const cursor = $("#scope-cursor");
    if (cursor) cursor.style.left = `${(x0 / W) * 100}%`;
  };

  /* ---------- radial interaction ---------- */

  radial.addEventListener("pointerover", (e) => {
    const hit = e.target.closest("[data-tip]");
    if (!hit) return;
    showTip(hit.dataset.tip, hit.dataset.tip2, e.clientX, e.clientY);
  });
  radial.addEventListener("pointermove", (e) => {
    const hit = e.target.closest("[data-tip]");
    if (!hit) return;
    showTip(hit.dataset.tip, hit.dataset.tip2, e.clientX, e.clientY);
  });
  radial.addEventListener("pointerout", hideTip);

  radial.addEventListener("click", (e) => {
    const kind = e.target.closest("[data-kind]");
    if (kind) {
      renderNoiseDetail(kind.dataset.kind);
      return;
    }
    const capture = e.target.closest("[data-capture]");
    if (capture) {
      if (MODES[active].id === "signal") setMode(1);
      selectCapture(capture.dataset.capture);
      return;
    }
    const family = e.target.closest("[data-family]");
    if (family) {
      setHunt(family.dataset.family);
      return;
    }
    const rule = e.target.closest("[data-rule]");
    if (rule) {
      setRule(rule.dataset.rule);
      return;
    }
    const flow = e.target.closest("[data-flow]");
    if (flow) {
      pinFlow(flow.dataset.flow);
      return;
    }
    const event = e.target.closest("[data-event]");
    if (event) {
      selectContractEvent(event.dataset.event);
      return;
    }
    const node = e.target.closest("[data-node]");
    if (node) {
      selectContractNode(node.dataset.node);
      return;
    }
    const timeRing = e.target.closest("[data-time-ring]");
    if (timeRing) {
      const rect = radial.getBoundingClientRect();
      const x = (e.clientX - rect.left) / rect.width * 1000 - C;
      const y = (e.clientY - rect.top) / rect.height * 1000 - C;
      const a = Math.atan2(y, x);
      let phase = ((a + Math.PI / 2 + TAU) % TAU) / TAU;
      if (phase > 0.995) phase = 0;
      setTimePhase(phase);
      return;
    }
    const report = e.target.closest("[data-report]");
    if (report) {
      openReport(report.dataset.report);
      return;
    }
  });

  radial.addEventListener("pointerover", (e) => {
    const report = e.target.closest("[data-report]");
    if (!report) return;
    const row = $(`[data-report-row="${report.dataset.report}"]`, detailArgument);
    if (row) row.classList.add("is-hot");
  });
  radial.addEventListener("pointerout", (e) => {
    const report = e.target.closest("[data-report]");
    if (!report) return;
    const row = $(`[data-report-row="${report.dataset.report}"]`, detailArgument);
    if (row) row.classList.remove("is-hot");
  });

  /* ---------- keyboard / hash / clock ---------- */

  document.addEventListener("keydown", (e) => {
    if (!reader.hidden) return;
    if (!palette.hidden) return;
    if (!queue.hidden) return;
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.key === "Escape" && focusMode) {
      e.preventDefault();
      setFocus(false);
      return;
    }
    if (String(e.key).toLowerCase() === "q") {
      e.preventDefault();
      openQueue();
      return;
    }
    if (String(e.key).toLowerCase() === "f") {
      e.preventDefault();
      setFocus(!focusMode);
      return;
    }
    if (/^[1-9]$/.test(e.key)) {
      e.preventDefault();
      setMode(Number(e.key) - 1, { focus: true });
      return;
    }
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    const tag = (e.target.tagName || "").toUpperCase();
    if (["BUTTON", "A", "INPUT", "TEXTAREA", "SELECT"].includes(tag)) return;
    const dir = e.key === "ArrowRight" ? 1 : -1;
    const mode = MODES[active].id;
    const step = (list, current, setter) => {
      const i = list.findIndex((item) => item === current);
      setter(list[(i + dir + list.length) % list.length]);
    };
    if (mode === "captures") {
      step(D.captures.map((c) => c.id), selectedCapture, selectCapture);
    } else if (mode === "hunt") {
      step(D.families.map((f) => f.family), activeFamily, setHunt);
    } else if (mode === "rules") {
      step(D.rules.map((r) => r.id), activeRule, setRule);
    } else if (mode === "flow") {
      const visible = D.flows.filter((p) => flowFilter === "all" || p.label === flowFilter);
      step(visible.map((p) => p.id), flowPinned ? flowPinned.id : null, pinFlow);
    } else if (mode === "time") {
      setTimePhase((timePhase + dir * 0.05 + 1) % 1);
    } else if (mode === "contract") {
      const ids = D.handoff.events.map((x) => x.id);
      step(ids, selectedEvent, selectContractEvent);
    } else return;
    e.preventDefault();
  });

  window.addEventListener("hashchange", () => {
    const id = location.hash.replace("#", "");
    const idx = MODES.findIndex((m) => m.id === id);
    if (idx >= 0) setMode(idx);
  });
  window.addEventListener("resize", () => {
    if (focusMode && window.innerWidth <= 1100) setFocus(false);
    tunnel.resize();
    layout();
    if (flowPinned) pinFlow(flowPinned.id);
  });

  const clock = $("#utc");
  const tickClock = () => {
    const d = new Date();
    clock.textContent = `${d.toISOString().slice(11, 19)} UTC`;
  };
  setInterval(tickClock, 1000);
  tickClock();

  /* ---------- boot ---------- */

  const boot = () => {
    $$(".detail").forEach((el) => el.setAttribute("aria-live", "polite"));
    renderSignalDetail();
    renderCaptureDetail(selectedCapture);
    renderNoiseDetail();
    renderHuntDetail(activeFamily);
    renderRuleDetail(activeRule);
    renderFlowDetail();
    renderTimeDetail();
    renderArgumentDetail();
    renderContractDetail();
    buildNav();
    buildCommandDeck();
    renderIntelRail();
    startProbe();
    $("#queue-badge").textContent = fmt(D.findings.length);
    const initial = Math.max(0, MODES.findIndex((m) => m.id === location.hash.replace("#", "")));
    setMode(initial);
    const mal = D.flows.filter((p) => p.label === "malicious");
    const seed = mal.reduce((best, p) => (p.bytes > best.bytes ? p : best), mal[0] || D.flows[0]);
    if (seed) pinFlow(seed.id);
    selectContractNode("host");
    tunnel.start();
    setTimeout(layout, 120);
  };

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
