/* Limen v3 - Event Horizon / Materia
   Prototype interactions. Dependency-free. */
(() => {
  "use strict";

  const D = window.LIMEN_DATA;
  if (!D) return;

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const RM = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const fmt = (n) => new Intl.NumberFormat("en-US").format(n);
  const esc = (value) => String(value).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
  const clamp = (value, lo, hi) => Math.min(hi, Math.max(lo, value));
  const pad = (n) => String(n).padStart(2, "0");

  const fmtBytes = (n) => {
    if (!n) return "0 B";
    if (n >= 1e9) return (n / 1e9).toFixed(2) + " GB";
    if (n >= 1e6) return (n / 1e6).toFixed(1) + " MB";
    if (n >= 1e3) return (n / 1e3).toFixed(1) + " kB";
    return n + " B";
  };
  const shortTime = (iso) => (iso || "").replace("T", " ").replace(/\.\d+Z$/, "Z");

  const STATIONS = [
    { id: "signal", name: "Signal", accent: "cyan", rgb: [89, 242, 227], jp: "信号", en: "SIGNAL", cx: 0.73, cy: 0.42, scale: 1.0, spin: 1, intensity: 1.0, opacity: 1 },
    { id: "captures", name: "Captures", accent: "violet", rgb: [139, 92, 246], jp: "捕獲", en: "CAPTURES", cx: 0.8, cy: 0.33, scale: 0.84, spin: -0.8, intensity: 0.8, opacity: 0.5 },
    { id: "noise", name: "Noise", accent: "amber", rgb: [245, 185, 74], jp: "雑音", en: "NOISE", cx: 0.82, cy: 0.5, scale: 1.14, spin: 0.6, intensity: 0.9, opacity: 0.42 },
    { id: "hunt", name: "Hunt", accent: "cyan", rgb: [89, 242, 227], jp: "追跡", en: "HUNT", cx: 0.78, cy: 0.36, scale: 0.9, spin: -0.7, intensity: 0.85, opacity: 0.45 },
    { id: "rules", name: "Rules", accent: "violet", rgb: [139, 92, 246], jp: "規則", en: "RULES", cx: 0.76, cy: 0.44, scale: 1.0, spin: 0.8, intensity: 0.9, opacity: 0.5 },
    { id: "flow", name: "Flow", accent: "cyan", rgb: [89, 242, 227], jp: "流量", en: "FLOW", cx: 0.8, cy: 0.42, scale: 1.05, spin: -0.6, intensity: 0.95, opacity: 0.36 },
    { id: "time", name: "Time", accent: "amber", rgb: [245, 185, 74], jp: "時間", en: "TIME", cx: 0.78, cy: 0.4, scale: 0.95, spin: 0.5, intensity: 0.8, opacity: 0.4 },
    { id: "argument", name: "Argument", accent: "bone", rgb: [241, 237, 227], jp: "論証", en: "ARGUMENT", cx: 0.8, cy: 0.36, scale: 0.85, spin: -0.5, intensity: 0.65, opacity: 0.36 },
    { id: "contract", name: "Contract", accent: "cyan", rgb: [89, 242, 227], jp: "契約", en: "CONTRACT", cx: 0.76, cy: 0.4, scale: 0.9, spin: 0.7, intensity: 0.9, opacity: 0.44 },
  ];

  const capturesById = new Map(D.captures.map((c) => [c.id, c]));
  const rulesById = new Map(D.rules.map((r) => [r.id, r]));
  const stationIndex = new Map(STATIONS.map((s, i) => [s.id, i]));

  /* ---------- tooltip ---------- */

  const tip = $("#tip");
  const showTip = (html, x, y) => {
    tip.innerHTML = html;
    tip.style.left = `${Math.round(x)}px`;
    tip.style.top = `${Math.round(y - 12)}px`;
    tip.classList.add("is-on");
  };
  const hideTip = () => tip.classList.remove("is-on");

  /* ---------- vortex ---------- */

  const vortex = (() => {
    const canvas = $("#vortex");
    const ctx = canvas.getContext("2d");
    const COUNT = 210;
    let W = 0;
    let H = 0;
    let dpr = 1;
    let raf = 0;
    let last = 0;
    let parts = [];
    let cur = { cx: 0.73, cy: 0.42, scale: 1, spin: 1, intensity: 1 };
    let tgt = { ...cur };
    let curRgb = [89, 242, 227];
    let tgtRgb = [89, 242, 227];

    const seed = () => {
      parts = Array.from({ length: COUNT }, () => ({
        a: Math.random() * Math.PI * 2,
        r: 0.05 + Math.random() * 0.95,
        speed: 0.25 + Math.random() * 0.9,
        width: 0.2 + Math.random() * 0.7,
        alpha: 0.12 + Math.random() * 0.5,
        bone: Math.random() < 0.08,
      }));
    };

    const resize = () => {
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      W = window.innerWidth;
      H = window.innerHeight;
      canvas.width = Math.floor(W * dpr);
      canvas.height = Math.floor(H * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      if (RM) drawStatic();
    };

    const paintParticles = (motion) => {
      const cx = cur.cx * W;
      const cy = cur.cy * H;
      const R = Math.min(W, H) * 0.62 * cur.scale;
      const rgb = curRgb.map((v) => Math.round(v)).join(",");
      ctx.globalCompositeOperation = "lighter";
      for (const p of parts) {
        if (motion) {
          p.a += (0.00008 + 0.00045 * p.speed) * cur.spin;
          p.r -= 0.000055 * p.speed * cur.intensity;
          if (p.r < 0.035) {
            p.r = 1.02;
            p.a = Math.random() * Math.PI * 2;
          }
        }
        const x = cx + Math.cos(p.a) * p.r * R;
        const y = cy + Math.sin(p.a) * p.r * R * 0.8;
        const back = p.r + 0.022;
        const x2 = cx + Math.cos(p.a - 0.055 * cur.spin) * back * R;
        const y2 = cy + Math.sin(p.a - 0.055 * cur.spin) * back * R * 0.8;
        ctx.beginPath();
        ctx.moveTo(x2, y2);
        ctx.lineTo(x, y);
        ctx.strokeStyle = p.bone
          ? `rgba(241,237,227,${(p.alpha * 0.55).toFixed(3)})`
          : `rgba(${rgb},${(p.alpha * 0.5).toFixed(3)})`;
        ctx.lineWidth = p.width;
        ctx.stroke();
        if (p.bone) {
          ctx.beginPath();
          ctx.arc(x, y, 0.9, 0, Math.PI * 2);
          ctx.fillStyle = `rgba(241,237,227,${(p.alpha * 0.8).toFixed(3)})`;
          ctx.fill();
        }
      }
      ctx.globalCompositeOperation = "source-over";
      const core = ctx.createRadialGradient(cx, cy, 0, cx, cy, R * 0.38);
      core.addColorStop(0, "rgba(5,6,10,1)");
      core.addColorStop(0.55, "rgba(5,6,10,0.94)");
      core.addColorStop(1, "rgba(5,6,10,0)");
      ctx.fillStyle = core;
      ctx.beginPath();
      ctx.arc(cx, cy, R * 0.38, 0, Math.PI * 2);
      ctx.fill();
      ctx.beginPath();
      ctx.ellipse(cx, cy, R * 0.23, R * 0.184, 0, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(${rgb},0.2)`;
      ctx.lineWidth = 1;
      ctx.stroke();
    };

    const drawStatic = () => {
      ctx.globalCompositeOperation = "source-over";
      ctx.fillStyle = "#05060a";
      ctx.fillRect(0, 0, W, H);
      paintParticles(false);
    };

    const frame = (time) => {
      raf = 0;
      const dt = Math.min(48, time - last || 16);
      last = time;
      const ease = clamp(dt / 900, 0.012, 0.05) * 3.2;
      cur.cx += (tgt.cx - cur.cx) * ease;
      cur.cy += (tgt.cy - cur.cy) * ease;
      cur.scale += (tgt.scale - cur.scale) * ease;
      cur.spin += (tgt.spin - cur.spin) * ease;
      cur.intensity += (tgt.intensity - cur.intensity) * ease;
      curRgb = curRgb.map((v, i) => v + (tgtRgb[i] - v) * ease);
      ctx.globalCompositeOperation = "source-over";
      ctx.fillStyle = "rgba(5,6,10,0.16)";
      ctx.fillRect(0, 0, W, H);
      paintParticles(true);
      raf = requestAnimationFrame(frame);
    };

    const start = () => {
      if (RM || raf) return;
      last = performance.now();
      raf = requestAnimationFrame(frame);
    };
    const stop = () => {
      if (raf) cancelAnimationFrame(raf);
      raf = 0;
    };

    const setStation = (station) => {
      tgt = { cx: station.cx, cy: station.cy, scale: station.scale, spin: station.spin, intensity: station.intensity };
      tgtRgb = station.rgb;
      canvas.style.opacity = String(station.opacity);
      if (RM) {
        cur = { ...tgt };
        curRgb = [...tgtRgb];
        drawStatic();
      }
      document.body.style.setProperty("--ax", `${Math.round(station.cx * 100)}%`);
      document.body.style.setProperty("--ay", `${Math.round(station.cy * 100)}%`);
    };

    seed();
    resize();
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) stop();
      else start();
    });
    return { setStation, start, resize, stop };
  })();

  /* ---------- signal ---------- */

  const signalSpectrum = $("#signal-spectrum");
  const signalMix = $("#signal-mix");
  const signalMixbar = $("#signal-mixbar");

  const barHeight = (events, max) => (6 + Math.sqrt(events / max) * 94).toFixed(1);

  const renderSignal = () => {
    const max = Math.max(...D.captures.map((c) => c.events));
    signalSpectrum.innerHTML = D.captures.map((c) => {
      const cls = c.label === "malicious" ? "is-malicious" : "is-benign";
      return `<button class="cap-bar ${cls}" type="button" style="--h:${barHeight(c.events, max)}%" data-cap="${esc(c.id)}" aria-label="${esc(c.id)}, ${c.label}, ${fmt(c.events)} events"></button>`;
    }).join("");

    signalSpectrum.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-cap]");
      if (!btn) return;
      goTo(1, { focus: false });
      selectCapture(btn.dataset.cap);
    });
    signalSpectrum.addEventListener("pointerover", (event) => {
      const btn = event.target.closest("[data-cap]");
      if (!btn) return;
      const c = capturesById.get(btn.dataset.cap);
      if (!c) return;
      showTip(`<b>${esc(c.id)}</b><span>${esc(c.label)} · ${fmt(c.events)} events</span><span>${esc(c.title)}</span>`, event.clientX, event.clientY);
    });
    signalSpectrum.addEventListener("pointermove", (event) => {
      if (event.target.closest("[data-cap]")) {
        const c = capturesById.get(event.target.closest("[data-cap]").dataset.cap);
        if (c) showTip(`<b>${esc(c.id)}</b><span>${esc(c.label)} · ${fmt(c.events)} events</span><span>${esc(c.title)}</span>`, event.clientX, event.clientY);
      }
    });
    signalSpectrum.addEventListener("pointerout", hideTip);

    const kinds = Object.entries(D.totals.kinds);
    const total = kinds.reduce((sum, [, value]) => sum + value, 0);
    signalMixbar.innerHTML = kinds.map(([key, value]) => `<i style="flex:${value}" title="${esc(key)}: ${fmt(value)}"></i>`).join("");
    signalMix.innerHTML = kinds.map(([key, value]) => {
      const share = ((value / total) * 100).toFixed(1);
      return `<li><span class="name"><i></i>${esc(key)}</span><span class="share">${share}%</span><span class="count">${fmt(value)}</span></li>`;
    }).join("");
  };

  /* ---------- captures ---------- */

  const capLadder = $("#cap-ladder");
  const capMini = $("#cap-mini");
  const capDetail = $("#cap-detail");
  let selectedCapture = D.captures[0] ? D.captures[0].id : null;

  const sparkSvg = (binList) => {
    const w = 320;
    const h = 58;
    const max = Math.max(...binList.map((b) => b.n), 1);
    const step = w / Math.max(1, binList.length - 1);
    const pts = binList.map((b, i) => [i * step, h - 3 - (b.n / max) * (h - 8)]);
    const line = pts.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(" ");
    const area = `${line} L ${w} ${h} L 0 ${h} Z`;
    return `<svg class="spark" viewBox="0 0 ${w} ${h}" aria-hidden="true" preserveAspectRatio="none"><path d="${area}" fill="rgba(var(--accent-rgb),.12)"></path><path d="${line}" fill="none" stroke="var(--accent)" stroke-width="1.4"></path></svg>`;
  };

  const renderCapDetail = (id) => {
    const c = capturesById.get(id);
    if (!c) return;
    const findings = Array.isArray(c.findings) ? c.findings : [];
    const share = ((c.events / D.totals.events) * 100).toFixed(1);
    capDetail.innerHTML = `
      <p class="instrument-label">Selected capture</p>
      <p class="detail-id">${esc(c.id)}</p>
      <p class="detail-title">${esc(c.title)}</p>
      ${sparkSvg(c.bins)}
      <dl>
        <dt>Label</dt><dd>${esc(c.label)}</dd>
        <dt>Events</dt><dd>${fmt(c.events)}</dd>
        <dt>Share</dt><dd>${share}% of corpus</dd>
        <dt>Findings</dt><dd>${findings.length}</dd>
        <dt>Bytes</dt><dd>${fmtBytes(c.bytes)}</dd>
        <dt>Bins</dt><dd>24 normalized</dd>
      </dl>
      <a class="more" href="https://meruyert5.github.io/limen/captures.html" target="_blank" rel="noopener">Open capture ledger ↗</a>`;
  };

  const selectCapture = (id) => {
    if (!capturesById.has(id)) return;
    selectedCapture = id;
    $$("[data-cap]", capLadder).forEach((row) => row.classList.toggle("is-selected", row.dataset.cap === id));
    $$("[data-cap]", capMini).forEach((bar) => bar.classList.toggle("is-selected", bar.dataset.cap === id));
    renderCapDetail(id);
  };

  const renderCaptures = () => {
    const top = D.captures.slice(0, 8);
    capLadder.innerHTML = top.map((c, i) => `
      <button class="cap-row ${c.label === "benign" ? "is-benign" : "is-malicious"}" type="button" data-cap="${esc(c.id)}" aria-label="${esc(c.id)}, ${esc(c.title)}, ${fmt(c.events)} events">
        <span class="n">${pad(i + 1)}</span>
        <span class="id">${esc(c.id)}</span>
        <span class="events">${fmt(c.events)}</span>
        <span class="dot" aria-hidden="true"></span>
      </button>`).join("");

    const max = Math.max(...D.captures.map((c) => c.events));
    capMini.innerHTML = D.captures.map((c) => {
      const cls = c.label === "malicious" ? "is-malicious" : "is-benign";
      return `<button class="cap-bar ${cls}" type="button" style="--h:${barHeight(c.events, max)}%" data-cap="${esc(c.id)}" aria-label="${esc(c.id)}, ${c.label}, ${fmt(c.events)} events"></button>`;
    }).join("");

    capLadder.addEventListener("click", (event) => {
      const row = event.target.closest("[data-cap]");
      if (row) selectCapture(row.dataset.cap);
    });
    capMini.addEventListener("click", (event) => {
      const bar = event.target.closest("[data-cap]");
      if (bar) selectCapture(bar.dataset.cap);
    });
    selectCapture(selectedCapture);
  };

  /* ---------- noise ---------- */

  const noiseRing = $("#noise-ring");
  const noiseTalkers = $("#noise-talkers");
  const noisePorts = $("#noise-ports");
  const KIND_COLORS = {
    flow: "#59f2e3",
    dns: "#8b5cf6",
    ids: "#f5b94a",
    tls: "#f1ede3",
    http: "#ff5a3c",
    smb: "#56555a",
  };

  const renderNoise = () => {
    const kinds = Object.entries(D.totals.kinds).sort((a, b) => b[1] - a[1]);
    const total = kinds.reduce((sum, [, value]) => sum + value, 0);
    const maxLog = Math.log10(Math.max(...kinds.map(([, value]) => value)));
    const cx = 310;
    const cy = 210;
    const start = -Math.PI / 2;
    const sweep = Math.PI * 1.62;
    const radii = [50, 78, 106, 134, 162, 190];
    const parts = [
      `<circle class="core" cx="${cx}" cy="${cy}" r="46" fill="rgba(89,242,227,.05)"></circle>`,
      `<text x="${cx}" y="${cy + 2}" text-anchor="middle" font-family="Instrument Serif, Georgia, serif" font-size="27" fill="#f1ede3">493,620</text>`,
      `<text x="${cx}" y="${cy + 17}" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="7.5" letter-spacing="1.6" fill="#827f78">EVENTS</text>`,
    ];

    kinds.forEach(([kind, count], index) => {
      const radius = radii[index];
      const share = (count / total) * 100;
      const length = Math.max(0.04, (Math.log10(count) / maxLog) * sweep);
      const end = start + length;
      const large = length > Math.PI ? 1 : 0;
      const [x1, y1] = polar(cx, cy, radius, start);
      const [x2, y2] = polar(cx, cy, radius, end);
      parts.push(`<circle class="track" cx="${cx}" cy="${cy}" r="${radius}"></circle>`);
      parts.push(`<path class="arc" d="M${x1.toFixed(1)} ${y1.toFixed(1)} A${radius} ${radius} 0 ${large} 1 ${x2.toFixed(1)} ${y2.toFixed(1)}" stroke="${KIND_COLORS[kind] || "#827f78"}" data-kind="${esc(kind)}" data-count="${count}" data-share="${share.toFixed(1)}"><title>${esc(kind)} · ${fmt(count)} events · ${share.toFixed(1)}%</title></path>`);
    });

    const svg = `<svg viewBox="0 0 620 420" role="img" aria-labelledby="noise-ring-title"><title id="noise-ring-title">Protocol composition: six concentric arcs, log-scaled by event count</title>${parts.join("")}</svg>`;
    const legend = `<ul class="noise-legend">${kinds.map(([kind, count]) => `
      <li><i style="background:${KIND_COLORS[kind] || "#827f78"}"></i><span class="k">${esc(kind)}</span><b>${fmt(count)}</b><span class="s">${((count / total) * 100).toFixed(1)}%</span></li>`).join("")}</ul>`;
    noiseRing.innerHTML = svg + legend;

    noiseRing.addEventListener("pointerover", (event) => {
      const arc = event.target.closest("[data-kind]");
      if (!arc) return;
      showTip(`<b>${esc(arc.dataset.kind)}</b><span>${fmt(Number(arc.dataset.count))} events · ${arc.dataset.share}%</span><span>arc length = log₁₀ events</span>`, event.clientX, event.clientY);
    });
    noiseRing.addEventListener("pointermove", (event) => {
      const arc = event.target.closest("[data-kind]");
      if (!arc) return;
      showTip(`<b>${esc(arc.dataset.kind)}</b><span>${fmt(Number(arc.dataset.count))} events · ${arc.dataset.share}%</span><span>arc length = log₁₀ events</span>`, event.clientX, event.clientY);
    });
    noiseRing.addEventListener("pointerout", hideTip);

    const talkerMax = Math.max(...D.survey.talkers.map((t) => t[1]));
    noiseTalkers.innerHTML = D.survey.talkers.slice(0, 6).map(([addr, count]) => `
      <div class="talker"><span class="addr">${esc(addr)}</span><span class="count">${fmt(count)}</span><span class="bar" style="--w:${((count / talkerMax) * 100).toFixed(1)}%"></span></div>`).join("");

    noisePorts.innerHTML = D.survey.ports.slice(0, 8).map(([port, count]) => `<span class="port">${esc(port)} <b>${fmt(count)}</b></span>`).join("");
  };

  /* ---------- hunts ---------- */

  const huntList = $("#hunt-list");

  const renderHunts = () => {
    let open = null;
    huntList.innerHTML = D.families.map((fam, i) => {
      const c2 = fam.family === "c2" ? D.findings.find((f) => f.rule === "C2-001" && f.target.startsWith("41.108.179.197")) : null;
      const findings = D.findings.filter((f) => f.family === fam.family).slice(0, 3);
      const metrics = c2 && c2.metrics
        ? `<span><b>${c2.metrics.median_interval}s</b> median</span><span><b>${c2.metrics.cv}</b> CV</span><span><b>${fmt(c2.metrics.flows || 0)}</b> flows</span>`
        : `<span><b>${fam.rules.length}</b> rules</span><span><b>${fam.findings}</b> findings</span>`;
      return `
        <article class="hunt" data-family="${esc(fam.family)}">
          <h3 class="hunt-h"><button class="hunt-row" type="button" aria-expanded="false" aria-controls="hunt-panel-${esc(fam.family)}">
            <span class="n">${pad(i + 1)}</span>
            <span><span class="hunt-title">${esc(fam.title)}</span><span class="hunt-q">${esc(fam.question)}</span></span>
            <span class="hunt-meta"><span><b>${fam.rules.length}</b>rules</span><span><b>${fam.findings}</b>findings</span></span>
            <span class="hunt-toggle" aria-hidden="true">+</span>
          </button></h3>
          <div class="hunt-detail" id="hunt-panel-${esc(fam.family)}" hidden>
            <div>
              <div class="rule-chips">${fam.rules.map((id) => `<span class="rule-chip">${esc(id)}</span>`).join("")}</div>
              <pre class="query">${esc(fam.query)}</pre>
              <div class="metric-line">${metrics}</div>
              <a class="more" href="https://meruyert5.github.io/limen/hunts.html" target="_blank" rel="noopener">Open the hunt ↗</a>
            </div>
            <div>
              <ul class="hunt-findings">
                ${findings.map((f) => `<li><span class="rid">${esc(f.rule)}</span><span class="tgt">${esc(f.target)}</span><span class="conf">${esc(f.confidence)}</span></li>`).join("")}
              </ul>
              <p class="query" style="margin-top:10px">${fam.findings} finding${fam.findings === 1 ? "" : "s"} across the corpus. Controls: ${fam.rules.length} documented benign control${fam.rules.length === 1 ? "" : "s"}.</p>
            </div>
          </div>
        </article>`;
    }).join("");

    huntList.addEventListener("click", (event) => {
      const row = event.target.closest(".hunt-row");
      if (!row) return;
      const article = row.closest(".hunt");
      const panel = $(".hunt-detail", article);
      const wasOpen = article.classList.contains("is-open");
      $$(".hunt", huntList).forEach((item) => {
        item.classList.remove("is-open");
        $(".hunt-row", item).setAttribute("aria-expanded", "false");
        $(".hunt-detail", item).hidden = true;
      });
      if (!wasOpen) {
        article.classList.add("is-open");
        row.setAttribute("aria-expanded", "true");
        panel.hidden = false;
      }
    });
  };

  /* ---------- rules ---------- */

  const rulesMap = $("#rules-map");
  const ruleDetail = $("#rule-detail");
  let selectedRule = D.rules[0] ? D.rules[0].id : null;

  const polar = (cx, cy, radius, angle) => [cx + Math.cos(angle) * radius, cy + Math.sin(angle) * radius];

  const renderRuleDetail = (id) => {
    const rule = rulesById.get(id);
    if (!rule) return;
    const count = D.findings.filter((f) => f.rule === rule.id).length;
    ruleDetail.innerHTML = `
      <p class="rule-code">${esc(rule.id)}</p>
      <h3>${esc(rule.title)}</h3>
      <div class="rule-tags"><span class="tag">${esc(rule.technique)}</span><span class="tag">${esc(rule.severity)}</span><span class="tag dot">${esc(rule.family)}</span></div>
      <p class="desc">${esc(rule.description)}</p>
      <dl>
        <dt>Logic</dt><dd>${esc(rule.logic)}</dd>
        <dt>Params</dt><dd>${esc(rule.params || "—")}</dd>
        <dt>Findings</dt><dd>${count}</dd>
        <dt>Control</dt><dd>${esc(rule.control || "—")}</dd>
      </dl>
      <a class="more" href="https://meruyert5.github.io/limen/detections.html" target="_blank" rel="noopener" style="display:inline-block;margin-top:16px;font-family:var(--mono);font-size:10.5px;letter-spacing:.12em;text-transform:uppercase;color:var(--accent);border-bottom:1px solid rgba(var(--accent-rgb),.4);padding-bottom:2px">Open detection ledger ↗</a>`;
  };

  const selectRule = (id) => {
    if (!rulesById.has(id)) return;
    selectedRule = id;
    $$(".rnode", rulesMap).forEach((node) => node.classList.toggle("is-selected", node.dataset.rule === id));
    renderRuleDetail(id);
  };

  const renderRules = () => {
    const cx = 310;
    const cy = 232;
    const span = (Math.PI * 2) / D.families.length;
    const parts = [];

    parts.push(`<circle class="core" cx="${cx}" cy="${cy}" r="58"></circle>`);
    parts.push(`<text x="${cx}" y="${cy - 2}" text-anchor="middle" font-family="Instrument Serif, Georgia, serif" font-size="26" fill="#f1ede3">12</text>`);
    parts.push(`<text x="${cx}" y="${cy + 16}" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="8" letter-spacing="2" fill="#827f78">RULES</text>`);

    D.families.forEach((fam, index) => {
      const start = -Math.PI / 2 + index * span;
      const end = start + span;
      const a = start + 0.08;
      const b = end - 0.08;
      const [x1, y1] = polar(cx, cy, 198, a);
      const [x2, y2] = polar(cx, cy, 198, b);
      const large = b - a > Math.PI ? 1 : 0;
      parts.push(`<path class="fam-arc" d="M${x1.toFixed(1)} ${y1.toFixed(1)} A198 198 0 ${large} 1 ${x2.toFixed(1)} ${y2.toFixed(1)}"></path>`);
      const [sx, sy] = polar(cx, cy, 58, start);
      const [ex, ey] = polar(cx, cy, 198, start);
      parts.push(`<line class="spoke" x1="${sx.toFixed(1)}" y1="${sy.toFixed(1)}" x2="${ex.toFixed(1)}" y2="${ey.toFixed(1)}"></line>`);

      const mid = start + span / 2;
      const [lx, ly] = polar(cx, cy, 220, mid);
      parts.push(`<text class="fam-label" x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" text-anchor="middle">${esc(fam.family)}</text>`);

      const ids = fam.rules;
      ids.forEach((id, i) => {
        const t = ids.length === 1 ? 0.5 : 0.22 + (0.56 * i) / (ids.length - 1);
        const angle = start + span * t;
        const [nx, ny] = polar(cx, cy, 150, angle);
        parts.push(`<g class="rnode" data-rule="${esc(id)}" tabindex="0" role="button" aria-label="${esc(id)}, ${esc((rulesById.get(id) || {}).title || "")}"><circle cx="${nx.toFixed(1)}" cy="${ny.toFixed(1)}" r="16"></circle><text x="${nx.toFixed(1)}" y="${(ny + 3).toFixed(1)}">${esc(id)}</text></g>`);
      });
    });

    rulesMap.innerHTML = parts.join("");

    rulesMap.addEventListener("click", (event) => {
      const node = event.target.closest(".rnode");
      if (node) selectRule(node.dataset.rule);
    });
    rulesMap.addEventListener("keydown", (event) => {
      const node = event.target.closest(".rnode");
      if (!node) return;
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        selectRule(node.dataset.rule);
      }
    });
    selectRule(selectedRule);
  };

  /* ---------- flow ---------- */

  const flowCanvas = $("#flow-canvas");
  const flowReadout = $("#flow-readout");
  const flowCount = $("#flow-count");
  let flowFilter = "all";
  let flowPinned = null;
  let flowHover = null;
  let flowPoints = [];
  let flowBounds = null;

  const flowVisible = () => (flowFilter === "all" ? D.flows : D.flows.filter((p) => p.label === flowFilter));

  const computeFlowBounds = () => {
    const data = D.flows;
    const ds = data.map((p) => Math.max(0.0001, p.duration));
    const bs = data.map((p) => Math.max(1, p.bytes));
    flowBounds = {
      x0: Math.floor(Math.log10(Math.max(0.0001, Math.min(...ds)))),
      x1: Math.ceil(Math.log10(Math.max(10, Math.max(...ds)))),
      y1: Math.max(3, Math.ceil(Math.log10(Math.max(1, Math.max(...bs)) + 1))),
    };
  };

  const flowXY = (p, w, h) => {
    const padL = 12;
    const padR = 12;
    const padT = 12;
    const padB = 12;
    const b = flowBounds;
    const x = padL + ((Math.log10(Math.max(0.0001, p.duration)) - b.x0) / (b.x1 - b.x0)) * (w - padL - padR);
    const y = padT + (1 - Math.log10(Math.max(1, p.bytes) + 1) / b.y1) * (h - padT - padB);
    return [x, y];
  };

  const drawFlow = () => {
    if (!flowCanvas || flowCanvas.clientWidth === 0) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = flowCanvas.clientWidth;
    const h = flowCanvas.clientHeight;
    if (flowCanvas.width !== Math.floor(w * dpr) || flowCanvas.height !== Math.floor(h * dpr)) {
      flowCanvas.width = Math.floor(w * dpr);
      flowCanvas.height = Math.floor(h * dpr);
    }
    const ctx = flowCanvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);

    if (!flowBounds) computeFlowBounds();

    ctx.strokeStyle = "rgba(241,237,227,0.055)";
    ctx.lineWidth = 1;
    for (let d = flowBounds.x0; d <= flowBounds.x1; d += 1) {
      const x = flowXY({ duration: 10 ** d, bytes: 1 }, w, h)[0];
      ctx.beginPath();
      ctx.moveTo(x, 8);
      ctx.lineTo(x, h - 8);
      ctx.stroke();
    }
    for (let v = 0; v <= flowBounds.y1; v += 1) {
      const y = flowXY({ duration: 1, bytes: 10 ** v }, w, h)[1];
      ctx.beginPath();
      ctx.moveTo(8, y);
      ctx.lineTo(w - 8, y);
      ctx.stroke();
    }

    const data = flowVisible();
    flowPoints = [];
    ctx.globalCompositeOperation = "lighter";
    for (const p of data) {
      const [x, y] = flowXY(p, w, h);
      flowPoints.push({ p, x, y });
      const isPinned = flowPinned && flowPinned.id === p.id;
      const isHover = flowHover && flowHover.id === p.id;
      const base = 1.5 + Math.min(1.5, Math.log10(Math.max(1, p.bytes)) / 8 * 1.8);
      const r = isPinned ? base + 2.4 : isHover ? base + 1.7 : base;
      const alarm = p.label === "malicious";
      ctx.beginPath();
      ctx.arc(x, y, r * 2.6, 0, Math.PI * 2);
      ctx.fillStyle = alarm ? "rgba(255,90,60,0.03)" : "rgba(89,242,227,0.027)";
      ctx.fill();
      ctx.beginPath();
      ctx.arc(x, y, r, 0, Math.PI * 2);
      ctx.fillStyle = alarm
        ? `rgba(255,90,60,${isPinned || isHover ? 0.98 : 0.7})`
        : `rgba(89,242,227,${isPinned || isHover ? 0.95 : 0.6})`;
      ctx.fill();
      if (isPinned) {
        ctx.beginPath();
        ctx.arc(x, y, r + 3.6, 0, Math.PI * 2);
        ctx.strokeStyle = "rgba(241,237,227,0.75)";
        ctx.lineWidth = 1;
        ctx.stroke();
      }
    }
    ctx.globalCompositeOperation = "source-over";
    flowCount.textContent = fmt(data.length);
  };

  const flowInspector = (p) => {
    if (!p) {
      flowReadout.innerHTML = `<p class="instrument-label">Inspector</p><p class="sel-id">no particle selected</p><p class="hint">Point to read a flow. Click to pin it. The field is a sample; the production explorer carries all 1,906 review rows.</p>`;
      return;
    }
    flowReadout.innerHTML = `
      <p class="instrument-label">Inspector / flow particle</p>
      <p class="sel-id">${esc(p.id)}</p>
      <dl>
        <dt>Capture</dt><dd>${esc(p.capture)}</dd>
        <dt>Kind</dt><dd>${esc(p.kind)}</dd>
        <dt>Verdict</dt><dd>${esc(p.label)}</dd>
        <dt>Path</dt><dd>${esc(p.actor)} → ${esc(p.target)}</dd>
        <dt>Duration</dt><dd>${Number(p.duration).toFixed(3)} s</dd>
        <dt>Bytes</dt><dd>${fmtBytes(Number(p.bytes))}</dd>
        ${p.rule ? `<dt>Rule</dt><dd>${esc(p.rule)}</dd>` : ""}
      </dl>
      <p class="hint">Pinned particle. Arrow keys step through the visible field; click empty space to release.</p>`;
  };

  const pointAt = (event) => {
    const rect = flowCanvas.getBoundingClientRect();
    const x = event.clientX - rect.left;
    const y = event.clientY - rect.top;
    let best = null;
    let bestD = 64;
    for (const item of flowPoints) {
      const d = (item.x - x) ** 2 + (item.y - y) ** 2;
      if (d < bestD) {
        bestD = d;
        best = item;
      }
    }
    return best;
  };

  const initFlow = () => {
    if (!flowCanvas) return;
    flowCanvas.setAttribute("tabindex", "0");
    flowCanvas.setAttribute("role", "img");
    flowCanvas.setAttribute("aria-label", "Flow particle field. Use the left and right arrow keys to step through visible flows.");
    $$(".fbtn").forEach((btn) => {
      btn.addEventListener("click", () => {
        flowFilter = btn.dataset.filter;
        $$(".fbtn").forEach((b) => b.classList.toggle("is-active", b === btn));
        flowHover = null;
        drawFlow();
      });
    });
    flowCanvas.addEventListener("pointermove", (event) => {
      const hit = pointAt(event);
      const next = hit ? hit.p : null;
      const changed = (next ? next.id : null) !== (flowHover ? flowHover.id : null);
      flowHover = next;
      flowCanvas.style.cursor = hit ? "pointer" : "crosshair";
      if (hit) {
        showTip(`<b>${esc(hit.p.id)}</b><span>${esc(hit.p.capture)} · ${esc(hit.p.kind)} · ${esc(hit.p.label)}</span><span>${esc(hit.p.actor)} → ${esc(hit.p.target)}</span><span>${Number(hit.p.duration).toFixed(2)} s · ${fmtBytes(Number(hit.p.bytes))}</span>`, event.clientX, event.clientY);
      } else {
        hideTip();
      }
      if (changed) drawFlow();
    });
    flowCanvas.addEventListener("pointerleave", () => {
      flowHover = null;
      hideTip();
      drawFlow();
    });
    flowCanvas.addEventListener("click", (event) => {
      const hit = pointAt(event);
      flowPinned = hit ? hit.p : null;
      flowInspector(flowPinned);
      drawFlow();
    });
    flowCanvas.addEventListener("keydown", (event) => {
      const data = flowVisible();
      if (!data.length) return;
      const keys = ["ArrowRight", "ArrowLeft", "Home", "End"];
      if (!keys.includes(event.key)) return;
      event.preventDefault();
      let index = flowPinned ? data.findIndex((p) => p.id === flowPinned.id) : -1;
      if (event.key === "Home") index = 0;
      else if (event.key === "End") index = data.length - 1;
      else if (event.key === "ArrowRight") index = (index + 1 + data.length) % data.length;
      else index = (index - 1 + data.length) % data.length;
      flowPinned = data[index];
      flowInspector(flowPinned);
      drawFlow();
    });
    const maliciousFlows = D.flows.filter((item) => item.label === "malicious");
    flowPinned = maliciousFlows.reduce((best, item) => (item.bytes > best.bytes ? item : best), maliciousFlows[0] || D.flows[0]);
    flowInspector(flowPinned);
    drawFlow();
  };

  /* ---------- time ---------- */

  const timeWrap = $("#time-wrap");
  const timePhaseEl = $("#time-phase");
  const timeEventsEl = $("#time-events");
  const timePlay = $("#time-play");
  let timePhase = 0;
  let timePlaying = false;
  let timeRaf = 0;
  const TIME = { w: 1000, left: 158, right: 22, top: 12, row: 17, bottom: 10 };

  const timeX = (phase) => TIME.left + phase * (TIME.w - TIME.left - TIME.right);
  const timeBin = (phase) => clamp(Math.floor(phase * 24), 0, 23);

  const setTimePhase = (phase) => {
    timePhase = clamp(phase, 0, 1);
    const line = $("#time-cursor");
    const head = $("#time-cursor-head");
    if (line && head) {
      const x = timeX(timePhase);
      line.setAttribute("x1", x);
      line.setAttribute("x2", x);
      head.setAttribute("cx", x);
    }
    timePhaseEl.textContent = `${Math.round(timePhase * 100)}%`;
    const bin = timeBin(timePhase);
    const sum = D.captures.reduce((total, c) => total + (c.bins[bin] ? c.bins[bin].n : 0), 0);
    timeEventsEl.textContent = `${fmt(sum)} events`;
  };

  const stopTime = () => {
    timePlaying = false;
    if (timeRaf) cancelAnimationFrame(timeRaf);
    timeRaf = 0;
    if (timePlay) {
      timePlay.innerHTML = `<span class="glyph">▶</span> sweep`;
      timePlay.setAttribute("aria-pressed", "false");
    }
  };

  const playTime = () => {
    if (RM) return;
    if (timePlaying) {
      stopTime();
      return;
    }
    timePlaying = true;
    timePlay.innerHTML = `<span class="glyph">■</span> stop`;
    timePlay.setAttribute("aria-pressed", "true");
    const start = performance.now();
    const duration = 13000;
    const step = (now) => {
      const progress = ((now - start) % duration) / duration;
      setTimePhase(progress);
      if (timePlaying) timeRaf = requestAnimationFrame(step);
    };
    timeRaf = requestAnimationFrame(step);
  };

  const renderTime = () => {
    const captures = D.captures;
    const rowH = TIME.row;
    const height = TIME.top + captures.length * rowH + TIME.bottom;
    const plotW = TIME.w - TIME.left - TIME.right;
    const step = plotW / 23;
    const parts = [];
    captures.forEach((c, index) => {
      const max = Math.max(...c.bins.map((b) => b.n), 1);
      const base = TIME.top + index * rowH + 14;
      const pts = c.bins.map((b, i) => [TIME.left + i * step, base - (b.n / max) * 11]);
      const line = pts.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(" ");
      const area = `${line} L ${(TIME.left + plotW).toFixed(1)} ${base} L ${TIME.left} ${base} Z`;
      const markers = (c.findings || []).map((f) => {
        if (!c.first || !c.last) return "";
        const from = Date.parse(c.first);
        const to = Date.parse(c.last);
        const mid = Date.parse(f.window && f.window.from ? f.window.from : c.first);
        const t = clamp((mid - from) / Math.max(1, to - from), 0, 1);
        const x = TIME.left + t * plotW;
        return `<circle class="marker" cx="${x.toFixed(1)}" cy="${(base - 13).toFixed(1)}" r="1.9"><title>${esc(f.rule)} · ${esc(f.target)} · ${esc(f.confidence)}</title></circle>`;
      }).join("");
      parts.push(`<g class="time-row ${c.label === "malicious" ? "is-malicious" : "is-benign"}" data-cap="${esc(c.id)}">
        <title>${esc(c.id)} · ${fmt(c.events)} events · ${(c.findings || []).length} findings</title>
        <line class="base" x1="${TIME.left}" y1="${base}" x2="${TIME.left + plotW}" y2="${base}"></line>
        <path class="fill" d="${area}"></path>
        <path class="line" d="${line}"></path>
        ${markers}
        <text class="label" x="0" y="${base + 3}">${esc(c.id)}</text>
      </g>`);
    });
    const x = timeX(0);
    parts.push(`<line class="time-cursor" id="time-cursor" x1="${x}" y1="${TIME.top}" x2="${x}" y2="${TIME.top + captures.length * rowH}"></line>`);
    parts.push(`<circle class="time-cursor-head" id="time-cursor-head" cx="${x}" cy="${TIME.top - 3}" r="2.6"></circle>`);
    timeWrap.innerHTML = `<svg class="time-svg" viewBox="0 0 ${TIME.w} ${height}" role="img" aria-label="Thirty-five capture ribbons over normalized capture time, with finding markers">${parts.join("")}</svg>`;
    setTimePhase(0);
    timePlay.addEventListener("click", playTime);
    if (RM) {
      timePlay.setAttribute("title", "Reduced motion: the sweep is disabled");
      timePlay.disabled = true;
      setTimePhase(0.5);
    }
  };

  /* ---------- argument ---------- */

  const renderArgument = () => {
    $("#arg-list").innerHTML = D.reports.map((r, i) => `
      <a class="arg-row" href="https://meruyert5.github.io/limen/${esc(r.out)}" target="_blank" rel="noopener">
        <span class="arg-index">${pad(i + 1)}</span>
        <span class="arg-body">
          <h3>${esc(r.title.replace(" - ", " – "))}</h3>
          <p>${esc(r.description)}</p>
          <span class="arg-toc">${r.toc.map((t) => `<span>${esc(t)}</span>`).join("")}</span>
        </span>
        <span class="arg-cta">Read ↗</span>
      </a>`).join("");
  };

  /* ---------- contract ---------- */

  const contractReadout = $("#contract-readout");
  const eventGroups = $("#event-groups");
  const contractMap = $("#contract-map");
  const contractList = $("#contract-list");
  const NODE_EDGES = { capture: ["capture"], host: ["e0", "e1"], c2: ["e0"], dns: ["e1", "ids"], ids: ["ids"] };
  const EDGE_NODES = { capture: ["capture", "host"], e0: ["host", "c2"], e1: ["host", "dns"], ids: ["dns", "ids"] };

  const clearContract = () => {
    $$(".cnode", contractMap).forEach((n) => n.classList.remove("is-selected"));
    $$(".edge", contractMap).forEach((e) => e.classList.remove("is-selected"));
    $$(".event-chip", eventGroups).forEach((b) => b.setAttribute("aria-pressed", "false"));
    $$(".cline, .cedge", contractList).forEach((item) => item.classList.remove("is-selected"));
  };

  const contractRead = (html) => { contractReadout.innerHTML = html; };

  const selectNode = (node) => {
    clearContract();
    node.classList.add("is-selected");
    const listNode = $(`.cline[data-mnode="${node.dataset.node}"]`, contractList);
    if (listNode) listNode.classList.add("is-selected");
    const edges = NODE_EDGES[node.dataset.node] || [];
    edges.forEach((id) => {
      const edge = $(`.edge[data-edge="${id}"]`, contractMap);
      if (edge) edge.classList.add("is-selected");
      const listEdge = $(`.cedge[data-medge="${id}"]`, contractList);
      if (listEdge) listEdge.classList.add("is-selected");
    });
    contractRead(`<p class="sel"><b>${esc(node.dataset.title)}</b> · ${esc(node.dataset.sub || "node")}</p><p class="detail">${esc(node.dataset.detail || "")}</p><dl><dt>Edges</dt><dd>${edges.join(", ") || "—"}</dd></dl>`);
  };

  const selectEdge = (edge) => {
    clearContract();
    edge.classList.add("is-selected");
    const listEdge = $(`.cedge[data-medge="${edge.dataset.edge}"]`, contractList);
    if (listEdge) listEdge.classList.add("is-selected");
    const nodes = EDGE_NODES[edge.dataset.edge] || [];
    nodes.forEach((id) => {
      const node = $(`.cnode[data-node="${id}"]`, contractMap);
      if (node) node.classList.add("is-selected");
      const listNode = $(`.cline[data-mnode="${id}"]`, contractList);
      if (listNode) listNode.classList.add("is-selected");
    });
    contractRead(`<p class="sel"><b>${esc(edge.dataset.title)}</b> · edge ${esc(edge.dataset.edge)}</p><p class="detail">${esc(edge.dataset.detail || "")}</p><dl><dt>Nodes</dt><dd>${nodes.join(", ") || "—"}</dd></dl>`);
  };

  const selectEvent = (button) => {
    clearContract();
    button.setAttribute("aria-pressed", "true");
    const edgeId = button.dataset.edge;
    const edge = $(`.edge[data-edge="${edgeId}"]`, contractMap);
    if (edge) edge.classList.add("is-selected");
    const listEdge = $(`.cedge[data-medge="${edgeId}"]`, contractList);
    if (listEdge) listEdge.classList.add("is-selected");
    const nodeId = edgeId === "e0" ? "c2" : edgeId === "e1" ? "dns" : "ids";
    const node = $(`.cnode[data-node="${nodeId}"]`, contractMap);
    if (node) node.classList.add("is-selected");
    const listNode = $(`.cline[data-mnode="${nodeId}"]`, contractList);
    if (listNode) listNode.classList.add("is-selected");
    contractRead(`<p class="sel"><b>${esc(button.dataset.event)}</b> · ${esc(button.dataset.kind || "event")}</p>
      <dl>
        <dt>Edge</dt><dd>${esc(edgeId)}</dd>
        <dt>Time</dt><dd>${esc(shortTime(button.dataset.time))}</dd>
        <dt>Actor</dt><dd>${esc(button.dataset.actor)}</dd>
        <dt>Target</dt><dd>${esc(button.dataset.target)}</dd>
        <dt>Query</dt><dd>${esc(button.dataset.query)}</dd>
        <dt>Parser</dt><dd>${esc(button.dataset.parser)}</dd>
      </dl>`);
  };

  const renderContract = () => {
    $("#contract-checks").innerHTML = D.handoff.checks.map(([name, status, detail]) => `<li><span class="pass">${esc(status.toUpperCase())}</span><span><b>${esc(name)}.</b> ${esc(detail)}</span></li>`).join("");

    const cap = D.handoff.capture;
    $("#contract-prov").innerHTML = `
      <dt>capture</dt><dd>${esc(cap.id)}</dd>
      <dt>source</dt><dd>${esc(cap.publisher)}</dd>
      <dt>licence</dt><dd>${esc(cap.license.spdx)}</dd>
      <dt>sha256</dt><dd>${esc(cap.sha256)}</dd>
      <dt>window</dt><dd>${esc(cap.window.from)}<br>${esc(cap.window.to)}</dd>
      <dt>sensors</dt><dd>Zeek ${esc(cap.sensor.zeek)} · Suricata ${esc(cap.sensor.suricata)}</dd>
      <dt>parser</dt><dd>${esc(cap.parser.name)} ${esc(cap.parser.version)}</dd>
      <dt>retention</dt><dd>${esc(cap.retention)}</dd>`;

    contractList.innerHTML = `
      <button class="cline" type="button" data-mnode="capture"><span class="ck">CAPTURE</span><span><b>${esc(cap.id)}</b><small>${D.handoff.event_count} cited events</small></span></button>
      <button class="cedge" type="button" data-medge="capture">capture → host</button>
      <button class="cline" type="button" data-mnode="host"><span class="ck">HOST</span><span><b>${esc(D.handoff.flow.src_ip)}</b><small>beaconing host</small></span></button>
      <div class="cbranches">
        <div>
          <button class="cedge" type="button" data-medge="e0">e0 · C2 carrier</button>
          <button class="cline" type="button" data-mnode="c2"><span class="ck">C2</span><span><b>${esc(D.handoff.flow.dst_ip)}:${esc(D.handoff.flow.dst_port)}</b><small>${fmt(D.handoff.flow.flows)} flows</small></span></button>
        </div>
        <div>
          <button class="cedge" type="button" data-medge="e1">e1 · DNS heartbeat</button>
          <button class="cline" type="button" data-mnode="dns"><span class="ck">DNS</span><span><b>ddns.net:53</b><small>7,342 queries</small></span></button>
          <button class="cedge" type="button" data-medge="ids">ids · corroboration</button>
          <button class="cline" type="button" data-mnode="ids"><span class="ck">IDS</span><span><b>Suricata DYN_DNS</b><small>one alert</small></span></button>
        </div>
      </div>`;

    contractList.addEventListener("click", (event) => {
      const mnode = event.target.closest("[data-mnode]");
      if (mnode) {
        const source = $(`.cnode[data-node="${mnode.dataset.mnode}"]`, contractMap);
        if (source) selectNode(source);
        return;
      }
      const medge = event.target.closest("[data-medge]");
      if (medge) {
        const source = $(`.edge[data-edge="${medge.dataset.medge}"]`, contractMap);
        if (source) selectEdge(source);
      }
    });

    const groups = [
      { id: "e0", label: "C2 carrier" },
      { id: "e1", label: "DNS heartbeat" },
      { id: "ids", label: "IDS corroboration" },
    ];
    eventGroups.innerHTML = `
      <div class="event-tabs" role="tablist" aria-label="Cited event groups">
        ${groups.map((group, i) => {
          const count = D.handoff.events.filter((e) => e.group === group.id).length;
          return `<button class="etab" type="button" role="tab" aria-selected="${i === 0}" aria-controls="eg-${group.id}" data-group="${group.id}">${esc(group.id)} · ${esc(group.label)} <b>${count}</b></button>`;
        }).join("")}
      </div>
      ${groups.map((group, i) => {
        const items = D.handoff.events.filter((e) => e.group === group.id);
        return `<div class="event-panel" id="eg-${group.id}" role="tabpanel" ${i === 0 ? "" : "hidden"}>
          <div class="event-chips">${items.map((e) => `<button class="event-chip" type="button" aria-pressed="false" data-edge="${esc(e.group)}" data-event="${esc(e.id)}" data-kind="${esc(e.kind)}" data-time="${esc(e.time)}" data-actor="${esc(e.actor)}" data-target="${esc(e.target)}" data-query="${esc(e.query)}" data-parser="${esc(e.parser)}">${esc(e.id)}</button>`).join("")}</div>
        </div>`;
      }).join("")}`;

    $$(".cnode", contractMap).forEach((node) => {
      node.addEventListener("click", () => selectNode(node));
      node.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          selectNode(node);
        }
      });
    });
    $$(".edge", contractMap).forEach((edge) => {
      edge.setAttribute("tabindex", "0");
      edge.setAttribute("role", "button");
      edge.setAttribute("aria-label", edge.dataset.title || "Observed edge");
      edge.addEventListener("click", () => selectEdge(edge));
      edge.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          selectEdge(edge);
        }
      });
    });
    eventGroups.addEventListener("click", (event) => {
      const tab = event.target.closest(".etab");
      if (tab) {
        $$(".etab", eventGroups).forEach((item) => item.setAttribute("aria-selected", String(item === tab)));
        $$(".event-panel", eventGroups).forEach((panel) => { panel.hidden = panel.id !== `eg-${tab.dataset.group}`; });
        return;
      }
      const chip = event.target.closest(".event-chip");
      if (chip) selectEvent(chip);
    });

    const host = $('.cnode[data-node="host"]', contractMap);
    if (host) selectNode(host);
  };

  /* ---------- navigation ---------- */

  const scenes = $$(".scene");
  const stations = $$(".station");
  const live = $("#live");
  const mastNum = $("#mast-num");
  const verticalJp = $("#vertical-jp");
  const verticalEn = $("#vertical-en");
  let active = 0;

  const goTo = (index, opts = {}) => {
    const next = clamp(index, 0, STATIONS.length - 1);
    const station = STATIONS[next];
    const scene = scenes[next];
    if (!scene) return;

    active = next;
    stations.forEach((btn, i) => {
      const on = i === next;
      btn.classList.toggle("is-active", on);
      if (on) btn.setAttribute("aria-current", "true");
      else btn.removeAttribute("aria-current");
    });
    scenes.forEach((item, i) => {
      const on = i === next;
      item.hidden = !on;
      item.classList.toggle("is-active", on);
      item.setAttribute("aria-hidden", String(!on));
    });

    document.body.dataset.accent = station.accent;
    mastNum.textContent = pad(next + 1);
    verticalJp.textContent = station.jp;
    verticalEn.textContent = station.en;
    live.textContent = `${station.name} station, ${next + 1} of 9.`;

    vortex.setStation(station);
    window.scrollTo({ top: 0, left: 0, behavior: "instant" });
    requestAnimationFrame(() => window.scrollTo({ top: 0, left: 0, behavior: "instant" }));
    setTimeout(() => window.scrollTo({ top: 0, left: 0, behavior: "instant" }), 60);

    if (next === 5) requestAnimationFrame(() => { if (flowCanvas) drawFlow(); });

    try {
      history.replaceState(null, "", `#${station.id}`);
    } catch (_) {
      /* file:// in some browsers refuses history; routing still works. */
    }

    if (opts.focus) {
      const heading = $("h1, h2", scene);
      if (heading) {
        heading.setAttribute("tabindex", "-1");
        heading.focus({ preventScroll: true });
      }
    }

    if (window.innerWidth <= 760) {
      const btn = stations[next];
      const ol = btn.closest("ol");
      if (ol && ol.scrollWidth > ol.clientWidth) {
        ol.scrollTo({ left: btn.offsetLeft - ol.clientWidth / 2 + btn.offsetWidth / 2, behavior: RM ? "auto" : "smooth" });
      }
    }
  };

  const initNav = () => {
    stations.forEach((btn, i) => {
      btn.addEventListener("click", () => goTo(i));
      btn.addEventListener("keydown", (event) => {
        let next = null;
        if (event.key === "ArrowRight" || event.key === "ArrowDown") next = (i + 1) % stations.length;
        if (event.key === "ArrowLeft" || event.key === "ArrowUp") next = (i + stations.length - 1) % stations.length;
        if (event.key === "Home") next = 0;
        if (event.key === "End") next = stations.length - 1;
        if (next !== null) {
          event.preventDefault();
          stations[next].focus();
          goTo(next);
        }
      });
    });

    document.addEventListener("keydown", (event) => {
      if (event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey) return;
      const tag = (event.target.tagName || "").toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select") return;
      if (/^[1-9]$/.test(event.key)) {
        event.preventDefault();
        goTo(Number(event.key) - 1, { focus: true });
      }
    });

    window.addEventListener("hashchange", () => {
      const id = location.hash.replace("#", "");
      if (stationIndex.has(id)) goTo(stationIndex.get(id));
    });

    window.addEventListener("resize", () => {
      vortex.resize();
      if (flowCanvas) drawFlow();
    });
  };

  /* ---------- pointer atmosphere ---------- */

  const initCursor = () => {
    const cursor = $("#cursor");
    if (!cursor || window.matchMedia("(pointer: coarse)").matches) return;
    window.addEventListener("pointermove", (event) => {
      cursor.style.transform = `translate3d(${event.clientX}px, ${event.clientY}px, 0) translate(-50%, -50%)`;
    }, { passive: true });
  };

  /* ---------- boot ---------- */

  const boot = () => {
    renderSignal();
    renderCaptures();
    renderNoise();
    renderHunts();
    renderRules();
    initFlow();
    renderTime();
    renderArgument();
    renderContract();
    initNav();
    initCursor();

    const id = location.hash.replace("#", "");
    const initial = stationIndex.has(id) ? stationIndex.get(id) : 0;
    goTo(initial);
    vortex.start();
  };

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
