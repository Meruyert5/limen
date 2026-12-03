/* Limen — A Field Guide to the Edge
   v4 prototype interactions. Dependency-free. */
(() => {
  "use strict";

  const D = window.LIMEN_DATA;
  if (!D) return;

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));
  const RM = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const fmt = (n) => new Intl.NumberFormat("en-US").format(n);
  const esc = (value) => String(value).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]));
  const pad = (n) => String(n).padStart(2, "0");
  const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
  const fmtBytes = (n) => {
    if (!n) return "0 B";
    if (n >= 1e9) return (n / 1e9).toFixed(2) + " GB";
    if (n >= 1e6) return (n / 1e6).toFixed(1) + " MB";
    if (n >= 1e3) return (n / 1e3).toFixed(1) + " kB";
    return n + " B";
  };
  const shortTime = (iso) => (iso || "").replace("T", " ").replace(/\.\d+Z$/, "Z");

  const KIND_COLORS = {
    flow: "#59f2e3",
    dns: "#8b5cf6",
    ids: "#e8b44a",
    tls: "#efe9dc",
    http: "#e8452a",
    smb: "#8d887d",
  };

  const tip = $("#tip");
  const showTip = (html, x, y) => {
    tip.innerHTML = html;
    tip.style.left = `${Math.round(x)}px`;
    tip.style.top = `${Math.round(y - 10)}px`;
    tip.classList.add("is-on");
  };
  const hideTip = () => tip.classList.remove("is-on");

  /* ---------- scroll / plates ---------- */

  const plates = $$(".plate");
  const spineLinks = $$(".spine a");
  const readoutNum = $("#readout-num");
  const readoutName = $("#readout-name");
  const readoutFreq = $("#readout-freq");
  const progressFill = $("#progress-fill");
  let activePlate = -1;
  let ticking = false;

  const updateScroll = () => {
    ticking = false;
    const max = document.documentElement.scrollHeight - window.innerHeight;
    progressFill.style.width = `${max > 0 ? clamp((window.scrollY / max) * 100, 0, 100) : 0}%`;
    const mid = window.innerHeight * 0.42;
    let index = 0;
    plates.forEach((plate, i) => {
      if (plate.getBoundingClientRect().top <= mid) index = i;
    });
    if (index === activePlate) return;
    activePlate = index;
    const plate = plates[index];
    document.body.dataset.plate = plate.id;
    readoutNum.textContent = `${pad(index + 1)} / 09`;
    readoutName.textContent = plate.dataset.name || "";
    readoutFreq.textContent = plate.dataset.freq || "";
    spineLinks.forEach((link) => {
      if (link.dataset.target === plate.id) link.setAttribute("aria-current", "true");
      else link.removeAttribute("aria-current");
    });
    const atEnd = window.scrollY + window.innerHeight > document.documentElement.scrollHeight - 180;
    document.body.classList.toggle("at-end", atEnd);
  };

  const onScroll = () => {
    if (ticking) return;
    ticking = true;
    requestAnimationFrame(updateScroll);
  };

  window.addEventListener("scroll", onScroll, { passive: true });
  window.addEventListener("resize", onScroll);

  /* ---------- reveal ---------- */

  const reveal = () => {
    const items = $$(".reveal");
    if (RM || !("IntersectionObserver" in window)) {
      items.forEach((el) => el.classList.add("is-in"));
      return;
    }
    const io = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-in");
          io.unobserve(entry.target);
        }
      });
    }, { rootMargin: "0px 0px -10% 0px", threshold: 0.06 });
    items.forEach((el) => io.observe(el));
  };

  /* ---------- signal ---------- */

  const signalSpectrum = $("#signal-spectrum");

  const renderSignal = () => {
    const W = 1400;
    const H = 300;
    const base = H - 26;
    const max = Math.max(...D.captures.flatMap((c) => c.bins.map((b) => b.n)), 1);
    const groups = D.captures.map((c, index) => {
      const gw = W / D.captures.length;
      const x0 = index * gw + 3;
      const inner = gw - 7;
      const bw = inner / 24;
      const lines = c.bins.map((b, j) => {
        const h = Math.max(1, Math.pow(b.n / max, 0.55) * (H - 62));
        const x = x0 + j * bw + bw / 2;
        return `<line class="cap-line" x1="${x.toFixed(1)}" y1="${base}" x2="${x.toFixed(1)}" y2="${(base - h).toFixed(1)}" vector-effect="non-scaling-stroke"/>`;
      }).join("");
      return `<g class="cap ${c.label}" data-cap="${esc(c.id)}" tabindex="0" role="button" aria-label="${esc(c.id)}, ${esc(c.label)}, ${fmt(c.events)} events">
        <title>${esc(c.id)} · ${esc(c.label)} · ${fmt(c.events)} events</title>
        <line class="base" x1="${x0.toFixed(1)}" y1="${base}" x2="${(x0 + inner).toFixed(1)}" y2="${base}" vector-effect="non-scaling-stroke"/>
        ${lines}
      </g>`;
    }).join("");
    signalSpectrum.innerHTML = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Event volume for each capture, 24 normalized bins each">${groups}</svg>`;

    signalSpectrum.addEventListener("pointerover", (event) => {
      const group = event.target.closest(".cap");
      if (!group) return;
      const c = D.captures.find((item) => item.id === group.dataset.cap);
      if (!c) return;
      showTip(`<b>${esc(c.id)}</b><span>${esc(c.label)} · ${fmt(c.events)} events</span><span>${esc(c.title)}</span>`, event.clientX, event.clientY);
    });
    signalSpectrum.addEventListener("pointermove", (event) => {
      const group = event.target.closest(".cap");
      if (!group) return;
      const c = D.captures.find((item) => item.id === group.dataset.cap);
      if (!c) return;
      showTip(`<b>${esc(c.id)}</b><span>${esc(c.label)} · ${fmt(c.events)} events</span><span>${esc(c.title)}</span>`, event.clientX, event.clientY);
    });
    signalSpectrum.addEventListener("pointerout", hideTip);
    signalSpectrum.addEventListener("click", (event) => {
      const group = event.target.closest(".cap");
      if (!group) return;
      document.getElementById("captures").scrollIntoView({ behavior: RM ? "auto" : "smooth" });
      selectCapture(group.dataset.cap);
    });
    signalSpectrum.addEventListener("keydown", (event) => {
      const group = event.target.closest(".cap");
      if (!group || (event.key !== "Enter" && event.key !== " ")) return;
      event.preventDefault();
      document.getElementById("captures").scrollIntoView({ behavior: RM ? "auto" : "smooth" });
      selectCapture(group.dataset.cap);
    });

    const kinds = Object.entries(D.totals.kinds).sort((a, b) => b[1] - a[1]);
    const total = kinds.reduce((sum, [, n]) => sum + n, 0);
    $("#signal-mixbar").innerHTML = kinds.map(([kind, n]) => `<i style="flex:${n};background:${KIND_COLORS[kind] || "#8d887d"}"></i>`).join("");
    $("#signal-mix").innerHTML = kinds.map(([kind, n]) => {
      const share = ((n / total) * 100).toFixed(1);
      return `<li><i style="background:${KIND_COLORS[kind] || "#8d887d"}"></i><span>${esc(kind)}</span><b>${share}% · ${fmt(n)}</b></li>`;
    }).join("");
    $("#signal-count").textContent = `${fmt(D.totals.events)} events · ${D.totals.captures} captures`;
  };

  /* ---------- captures ---------- */

  const capLedger = $("#cap-ledger");
  const capDetail = $("#cap-detail");
  const capMini = $("#cap-spectrum");
  let selectedCapture = D.captures[0] ? D.captures[0].id : null;

  const sparkSvg = (bins) => {
    const w = 320;
    const h = 64;
    const max = Math.max(...bins.map((b) => b.n), 1);
    const step = w / Math.max(1, bins.length - 1);
    const pts = bins.map((b, i) => [i * step, h - 3 - (b.n / max) * (h - 9)]);
    const line = pts.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(" ");
    const area = `${line} L ${w} ${h} L 0 ${h} Z`;
    return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true"><path d="${area}" fill="var(--accent2)" opacity=".1"></path><path d="${line}" fill="none" stroke="var(--accent2)" stroke-width="1" vector-effect="non-scaling-stroke"></path></svg>`;
  };

  const renderCapDetail = (id) => {
    const c = D.captures.find((item) => item.id === id);
    if (!c) return;
    const findings = Array.isArray(c.findings) ? c.findings.length : 0;
    const share = ((c.events / D.totals.events) * 100).toFixed(1);
    capDetail.innerHTML = `
      <p class="detail-id">${esc(c.id)}</p>
      <h3>${esc(c.title)}</h3>
      ${sparkSvg(c.bins)}
      <dl>
        <dt>Label</dt><dd>${esc(c.label)}</dd>
        <dt>Events</dt><dd>${fmt(c.events)} · ${share}% of corpus</dd>
        <dt>Findings</dt><dd>${findings}</dd>
        <dt>Bytes</dt><dd>${fmtBytes(c.bytes)}</dd>
        <dt>Window</dt><dd>${esc(shortTime(c.first))}<br>${esc(shortTime(c.last))}</dd>
      </dl>
      <a class="more" href="https://meruyert5.github.io/limen/captures.html" target="_blank" rel="noopener">Open the capture ledger ↗</a>`;
  };

  const selectCapture = (id) => {
    if (!D.captures.some((c) => c.id === id)) return;
    selectedCapture = id;
    $$("[data-cap]", capLedger).forEach((row) => row.classList.toggle("is-selected", row.dataset.cap === id));
    $$("[data-cap]", capMini).forEach((bar) => bar.classList.toggle("is-selected", bar.dataset.cap === id));
    renderCapDetail(id);
  };

  const renderCaptures = () => {
    const max = Math.max(...D.captures.map((c) => c.events));
    capLedger.innerHTML = D.captures.slice(0, 10).map((c, i) => `
      <button class="ledger-row ${c.label === "benign" ? "is-benign" : ""}" type="button" data-cap="${esc(c.id)}" aria-label="${esc(c.id)}, ${esc(c.title)}, ${fmt(c.events)} events">
        <span class="idx">${pad(i + 1)}</span>
        <span class="id">${esc(c.id)}</span>
        <span class="ev">${fmt(c.events)}</span>
        <span class="vol"><i style="width:${((c.events / max) * 100).toFixed(1)}%"></i></span>
      </button>`).join("");

    capMini.innerHTML = D.captures.map((c) => `
      <button class="${c.label === "benign" ? "benign" : ""}" type="button" style="--h:${(4 + Math.sqrt(c.events / max) * 96).toFixed(1)}%" data-cap="${esc(c.id)}" aria-label="${esc(c.id)}, ${esc(c.label)}, ${fmt(c.events)} events"></button>`).join("");

    capLedger.addEventListener("click", (event) => {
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

  const renderNoise = () => {
    const kinds = Object.entries(D.totals.kinds).sort((a, b) => b[1] - a[1]);
    const total = kinds.reduce((sum, [, n]) => sum + n, 0);
    const maxLog = Math.log10(Math.max(...kinds.map(([, n]) => n)));
    const cx = 380;
    const cy = 380;
    const start = -Math.PI / 2;
    const sweep = Math.PI * 1.62;
    const radii = [258, 226, 194, 162, 130, 98];
    const parts = [];

    for (let i = 0; i < 72; i++) {
      const a = (Math.PI * 2 * i) / 72;
      const r1 = i % 6 === 0 ? 306 : 312;
      parts.push(`<line class="tick" x1="${(cx + Math.cos(a) * r1).toFixed(1)}" y1="${(cy + Math.sin(a) * r1).toFixed(1)}" x2="${(cx + Math.cos(a) * 320).toFixed(1)}" y2="${(cy + Math.sin(a) * 320).toFixed(1)}"></line>`);
    }

    kinds.forEach(([kind, count], index) => {
      const radius = radii[index];
      const share = (count / total) * 100;
      const length = Math.max(0.06, (Math.log10(count) / maxLog) * sweep);
      const end = start + length;
      const color = KIND_COLORS[kind] || "#8d887d";
      const [x1, y1] = [cx + Math.cos(start) * radius, cy + Math.sin(start) * radius];
      const [x2, y2] = [cx + Math.cos(end) * radius, cy + Math.sin(end) * radius];
      const large = length > Math.PI ? 1 : 0;
      parts.push(`<circle class="track" cx="${cx}" cy="${cy}" r="${radius}" opacity=".55"></circle>`);
      parts.push(`<path class="arc" d="M${x1.toFixed(1)} ${y1.toFixed(1)} A${radius} ${radius} 0 ${large} 1 ${x2.toFixed(1)} ${y2.toFixed(1)}" stroke="${color}" data-kind="${esc(kind)}" data-count="${count}" data-share="${share.toFixed(1)}"><title>${esc(kind)} · ${fmt(count)} events · ${share.toFixed(1)}%</title></path>`);

    });

    parts.push(`<circle cx="${cx}" cy="${cy}" r="56" fill="#12100e"></circle>`);
    parts.push(`<text x="${cx}" y="${cy + 2}" text-anchor="middle" font-family="Bodoni Moda, Georgia, serif" font-size="26" fill="#efe9dc">493,620</text>`);
    parts.push(`<text x="${cx}" y="${cy + 17}" text-anchor="middle" font-family="IBM Plex Mono, monospace" font-size="7.5" letter-spacing="2" fill="#8d887d">EVENTS</text>`);

    const rosette = $("#noise-rosette");
    rosette.innerHTML = `<svg viewBox="0 0 760 760" role="img" aria-labelledby="rosette-title"><title id="rosette-title">Protocol composition: six logarithmic arcs, exact counts</title>${parts.join("")}</svg>`;

    rosette.addEventListener("pointerover", (event) => {
      const arc = event.target.closest("[data-kind]");
      if (!arc) return;
      showTip(`<b>${esc(arc.dataset.kind)}</b><span>${fmt(Number(arc.dataset.count))} events · ${arc.dataset.share}%</span><span>arc = log₁₀ events</span>`, event.clientX, event.clientY);
    });
    rosette.addEventListener("pointermove", (event) => {
      const arc = event.target.closest("[data-kind]");
      if (!arc) return;
      showTip(`<b>${esc(arc.dataset.kind)}</b><span>${fmt(Number(arc.dataset.count))} events · ${arc.dataset.share}%</span><span>arc = log₁₀ events</span>`, event.clientX, event.clientY);
    });
    rosette.addEventListener("pointerout", hideTip);

    $("#noise-legend").innerHTML = kinds.map(([kind, count]) => {
      const share = ((count / total) * 100).toFixed(1);
      return `<li><i style="background:${KIND_COLORS[kind] || "#8d887d"}"></i><span>${esc(kind)}</span><b>${fmt(count)}</b><span class="s">${share}%</span></li>`;
    }).join("");
    $("#noise-key").innerHTML = kinds.map(([kind]) => `<span><i style="background:${KIND_COLORS[kind] || "#8d887d"}"></i>${esc(kind)}</span>`).join("");

    const talkerMax = Math.max(...D.survey.talkers.map((t) => t[1]));
    $("#noise-talkers").innerHTML = D.survey.talkers.slice(0, 8).map(([addr, count]) => `
      <div class="talker"><span class="addr">${esc(addr)}</span><span class="count">${fmt(count)}</span><span class="bar"><i style="--w:${((count / talkerMax) * 100).toFixed(1)}%"></i></span></div>`).join("");

    $("#noise-ports").innerHTML = D.survey.ports.slice(0, 8).map(([port, count]) => `<span>${esc(port)} <b>${fmt(count)}</b></span>`).join("");
  };

  /* ---------- hunts ---------- */

  const renderHuntDetail = (family) => {
    const c2 = family.family === "c2" ? D.findings.find((f) => f.rule === "C2-001" && f.target.startsWith("41.108.179.197")) : null;
    const findings = D.findings.filter((f) => f.family === family.family).slice(0, 5);
    const metrics = c2 && c2.metrics
      ? `<span><b>${c2.metrics.median_interval}s</b> median interval</span><span><b>${c2.metrics.cv}</b> coefficient of variation</span><span><b>${fmt(c2.metrics.flows || 0)}</b> flows</span>`
      : `<span><b>${family.rules.length}</b> rules</span><span><b>${family.findings}</b> findings</span><span><b>${family.rules.length}</b> benign controls</span>`;
    $("#hunt-detail").innerHTML = `
      <div>
        <div class="rules">${family.rules.map((id) => `<span>${esc(id)}</span>`).join("<span>·</span>")}</div>
        <pre class="query">${esc(family.query)}</pre>
        <div class="metrics">${metrics}</div>
        <a class="more" href="https://meruyert5.github.io/limen/hunts.html" target="_blank" rel="noopener">Open the hunt ↗</a>
      </div>
      <div>
        <p class="label">Representative findings</p>
        <ul class="findings-list">
          ${findings.map((f) => `<li><span class="rid">${esc(f.rule)}</span><span class="tgt">${esc(f.target)}</span><span>${esc(f.confidence)}</span></li>`).join("")}
        </ul>
        <p class="caption" style="margin-top:12px">${family.findings} findings · ${family.rules.length} documented benign controls.</p>
      </div>`;
  };

  const renderHunts = () => {
    const grid = $("#hunt-grid");
    grid.innerHTML = D.families.map((family, i) => `
      <button class="hunt-col ${i === 0 ? "is-active" : ""}" type="button" data-family="${esc(family.family)}" aria-pressed="${i === 0}">
        <span class="n">${pad(i + 1)}</span>
        <span class="h3">${esc(family.title)}</span>
        <span class="q">${esc(family.question)}</span>
        <span class="open">Read the instrument →</span>
        <span class="counts"><span><b>${family.rules.length}</b>rules</span><span><b>${family.findings}</b>findings</span></span>
      </button>`).join("");

    grid.addEventListener("click", (event) => {
      const col = event.target.closest(".hunt-col");
      if (!col) return;
      const family = D.families.find((item) => item.family === col.dataset.family);
      if (!family) return;
      $$(".hunt-col", grid).forEach((item) => {
        const on = item === col;
        item.classList.toggle("is-active", on);
        item.setAttribute("aria-pressed", String(on));
      });
      renderHuntDetail(family);
    });
    renderHuntDetail(D.families[0]);
  };

  /* ---------- rules ---------- */

  const rulesChart = $("#rules-chart");
  let selectedRule = D.rules[0] ? D.rules[0].id : null;

  const renderRuleDetail = (id) => {
    const rule = D.rules.find((item) => item.id === id);
    if (!rule) return;
    const count = D.findings.filter((f) => f.rule === rule.id).length;
    $("#rule-detail").innerHTML = `
      <p class="code">${esc(rule.id)}</p>
      <h3>${esc(rule.title)}</h3>
      <div class="tags"><span>${esc(rule.technique)}</span><span>${esc(rule.severity)}</span><span>${esc(rule.family)}</span></div>
      <p>${esc(rule.description)}</p>
      <dl>
        <dt>Logic</dt><dd>${esc(rule.logic)}</dd>
        <dt>Params</dt><dd>${esc(rule.params || "—")}</dd>
        <dt>Findings</dt><dd>${count}</dd>
        <dt>Control</dt><dd>${esc(rule.control || "—")}</dd>
      </dl>
      <a class="more" href="https://meruyert5.github.io/limen/detections.html" target="_blank" rel="noopener">Open the detection ledger ↗</a>`;
  };

  const selectRule = (id) => {
    if (!D.rules.some((r) => r.id === id)) return;
    selectedRule = id;
    $$(".node", rulesChart).forEach((node) => node.classList.toggle("is-selected", node.dataset.rule === id));
    renderRuleDetail(id);
  };

  const renderRules = () => {
    const cx = 450;
    const cy = 300;
    const span = (Math.PI * 2) / D.families.length;
    const parts = [];
    parts.push(`<circle class="outer" cx="${cx}" cy="${cy}" r="250"></circle>`);
    for (let i = 0; i < 72; i++) {
      const a = (Math.PI * 2 * i) / 72;
      const r1 = i % 6 === 0 ? 240 : 246;
      parts.push(`<line class="tick" x1="${(cx + Math.cos(a) * r1).toFixed(1)}" y1="${(cy + Math.sin(a) * r1).toFixed(1)}" x2="${(cx + Math.cos(a) * 252).toFixed(1)}" y2="${(cy + Math.sin(a) * 252).toFixed(1)}"></line>`);
    }
    parts.push(`<circle class="core" cx="${cx}" cy="${cy}" r="68"></circle>`);
    parts.push(`<text class="core-num" x="${cx}" y="${cy + 2}">12</text>`);
    parts.push(`<text class="core-lbl" x="${cx}" y="${cy + 18}">RULES</text>`);

    D.families.forEach((family, index) => {
      const start = -Math.PI / 2 + index * span;
      const end = start + span;
      const a = start + 0.08;
      const b = end - 0.08;
      const [x1, y1] = [cx + Math.cos(a) * 232, cy + Math.sin(a) * 232];
      const [x2, y2] = [cx + Math.cos(b) * 232, cy + Math.sin(b) * 232];
      const large = b - a > Math.PI ? 1 : 0;
      parts.push(`<path class="arc" d="M${x1.toFixed(1)} ${y1.toFixed(1)} A232 232 0 ${large} 1 ${x2.toFixed(1)} ${y2.toFixed(1)}"></path>`);
      parts.push(`<line class="spoke" x1="${(cx + Math.cos(start) * 68).toFixed(1)}" y1="${(cy + Math.sin(start) * 68).toFixed(1)}" x2="${(cx + Math.cos(start) * 232).toFixed(1)}" y2="${(cy + Math.sin(start) * 232).toFixed(1)}"></line>`);

      const mid = start + span / 2;
      const lx = cx + Math.cos(mid) * 264;
      const ly = cy + Math.sin(mid) * 264;
      const anchor = Math.cos(mid) > 0.2 ? "start" : Math.cos(mid) < -0.2 ? "end" : "middle";
      parts.push(`<text class="fam" x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" text-anchor="${anchor}">${esc(family.family)}</text>`);

      family.rules.forEach((id, i) => {
        const t = family.rules.length === 1 ? 0.5 : 0.22 + (0.56 * i) / (family.rules.length - 1);
        const angle = start + span * t;
        const nx = cx + Math.cos(angle) * 170;
        const ny = cy + Math.sin(angle) * 170;
        const rule = D.rules.find((item) => item.id === id) || {};
        parts.push(`<g class="node" data-rule="${esc(id)}" tabindex="0" role="button" aria-label="${esc(id)}, ${esc(rule.title || "")}"><circle cx="${nx.toFixed(1)}" cy="${ny.toFixed(1)}" r="18"></circle><text x="${nx.toFixed(1)}" y="${(ny + 3).toFixed(1)}">${esc(id)}</text></g>`);
      });
    });

    rulesChart.innerHTML = `<svg viewBox="50 5 680 610" role="group" aria-label="Twelve detection rules arranged in five family sectors">${parts.join("")}</svg>`;
    $("#rules-key").innerHTML = D.families.map((f) => `<span><i></i>${esc(f.family)} / ${f.rules.length}</span>`).join("");

    rulesChart.addEventListener("click", (event) => {
      const node = event.target.closest(".node");
      if (node) selectRule(node.dataset.rule);
    });
    rulesChart.addEventListener("keydown", (event) => {
      const node = event.target.closest(".node");
      if (!node || (event.key !== "Enter" && event.key !== " ")) return;
      event.preventDefault();
      selectRule(node.dataset.rule);
    });
    selectRule(selectedRule);
  };

  /* ---------- flow ---------- */

  const flowCanvas = $("#flow-canvas");
  const flowReadout = $("#flow-readout");
  let flowFilter = "all";
  let flowPinned = null;
  let flowHover = null;
  let flowPoints = [];
  let flowBounds = null;

  const flowVisible = () => (flowFilter === "all" ? D.flows : D.flows.filter((p) => p.label === flowFilter));

  const computeBounds = () => {
    const ds = D.flows.map((p) => Math.max(0.0001, p.duration));
    const bs = D.flows.map((p) => Math.max(1, p.bytes));
    flowBounds = {
      x0: Math.floor(Math.log10(Math.max(0.0001, Math.min(...ds)))),
      x1: Math.ceil(Math.log10(Math.max(10, Math.max(...ds)))),
      y1: Math.max(3, Math.ceil(Math.log10(Math.max(1, Math.max(...bs)) + 1))),
    };
  };

  const flowXY = (p, w, h) => {
    const pad = 12;
    const b = flowBounds;
    return [
      pad + ((Math.log10(Math.max(0.0001, p.duration)) - b.x0) / (b.x1 - b.x0)) * (w - pad * 2),
      pad + (1 - Math.log10(Math.max(1, p.bytes) + 1) / b.y1) * (h - pad * 2),
    ];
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
    if (!flowBounds) computeBounds();

    ctx.font = "10px 'IBM Plex Mono', monospace";
    ctx.fillStyle = "rgba(141,136,125,.65)";
    ctx.strokeStyle = "rgba(239,233,220,.06)";
    ctx.lineWidth = 1;
    for (let d = flowBounds.x0; d <= flowBounds.x1; d++) {
      const x = flowXY({ duration: 10 ** d, bytes: 1 }, w, h)[0];
      ctx.beginPath();
      ctx.moveTo(x, 8);
      ctx.lineTo(x, h - 8);
      ctx.stroke();
      if (d % 2 === 0) ctx.fillText(d < 0 ? `${(10 ** d).toFixed(2)}s` : d === 0 ? "1s" : `${10 ** d}s`, x + 3, h - 3);
    }
    for (let v = 0; v <= flowBounds.y1; v++) {
      const y = flowXY({ duration: 1, bytes: 10 ** v }, w, h)[1];
      ctx.beginPath();
      ctx.moveTo(8, y);
      ctx.lineTo(w - 8, y);
      ctx.stroke();
      if (v % 2 === 0) ctx.fillText(fmtBytes(10 ** v), 6, y - 4);
    }

    const data = flowVisible();
    flowPoints = [];
    ctx.globalCompositeOperation = "lighter";
    for (const p of data) {
      const [x, y] = flowXY(p, w, h);
      flowPoints.push({ p, x, y });
      const isPinned = flowPinned && flowPinned.id === p.id;
      const isHover = flowHover && flowHover.id === p.id;
      const r = 1.4 + Math.min(1.6, Math.log10(Math.max(1, p.bytes)) / 8 * 1.8) + (isPinned ? 2 : isHover ? 1.2 : 0);
      const alarm = p.label === "malicious";
      ctx.beginPath();
      ctx.arc(x, y, r * 2.8, 0, Math.PI * 2);
      ctx.fillStyle = alarm ? "rgba(232,69,42,.035)" : "rgba(89,242,227,.03)";
      ctx.fill();
      ctx.beginPath();
      ctx.arc(x, y, r, 0, Math.PI * 2);
      ctx.fillStyle = alarm
        ? `rgba(232,69,42,${isPinned || isHover ? .98 : .72})`
        : `rgba(89,242,227,${isPinned || isHover ? .95 : .58})`;
      ctx.fill();
      if (isPinned) {
        ctx.beginPath();
        ctx.arc(x, y, r + 4, 0, Math.PI * 2);
        ctx.strokeStyle = "rgba(239,233,220,.8)";
        ctx.lineWidth = 1;
        ctx.stroke();
      }
    }
    ctx.globalCompositeOperation = "source-over";
    $("#flow-count").textContent = `${fmt(data.length)} particles`;
  };

  const flowInspector = (p) => {
    if (!p) {
      flowReadout.innerHTML = `<p class="label">Inspector</p><p class="sel">no particle selected</p><p class="note">Point to read a flow, or tab to the field and use the arrow keys. Click to pin. The field is a sample; the production explorer carries all 1,906 review rows.</p>`;
      return;
    }
    flowReadout.innerHTML = `
      <p class="label">Inspector / flow particle</p>
      <p class="sel">${esc(p.id)}</p>
      <dl>
        <dt>Capture</dt><dd>${esc(p.capture)}</dd>
        <dt>Kind</dt><dd>${esc(p.kind)}</dd>
        <dt>Verdict</dt><dd>${esc(p.label)}</dd>
        <dt>Path</dt><dd>${esc(p.actor)} → ${esc(p.target)}</dd>
        <dt>Duration</dt><dd>${Number(p.duration).toFixed(3)} s</dd>
        <dt>Bytes</dt><dd>${fmtBytes(Number(p.bytes))}</dd>
        ${p.rule ? `<dt>Rule</dt><dd>${esc(p.rule)}</dd>` : ""}
      </dl>
      <p class="note">Pinned particle. Arrow keys step through the visible field; click empty space to release.</p>`;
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
    computeBounds();
    $$(".flow-filters .textbtn").forEach((btn) => {
      btn.addEventListener("click", () => {
        flowFilter = btn.dataset.filter;
        $$(".flow-filters .textbtn").forEach((b) => b.classList.toggle("is-active", b === btn));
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
      } else hideTip();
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

    const malicious = D.flows.filter((p) => p.label === "malicious");
    flowPinned = malicious.reduce((best, item) => (item.bytes > best.bytes ? item : best), malicious[0] || D.flows[0]);
    flowInspector(flowPinned);
    requestAnimationFrame(drawFlow);
  };

  /* ---------- time ---------- */

  const TIME = { w: 1200, left: 152, right: 20, top: 12, row: 17, bottom: 8 };
  let timePhase = 0;
  let timePlaying = false;
  let timeRaf = 0;
  let timeElapsed = 0;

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
    $("#time-phase").textContent = `${Math.round(timePhase * 100)}%`;
    const bin = timeBin(timePhase);
    const total = D.captures.reduce((sum, c) => sum + (c.bins[bin] ? c.bins[bin].n : 0), 0);
    $("#time-events").textContent = `${fmt(total)} events`;
  };

  const stopTime = () => {
    timePlaying = false;
    if (timeRaf) cancelAnimationFrame(timeRaf);
    timeRaf = 0;
    $("#time-play").innerHTML = "<span>▶</span> sweep normalized time";
    $("#time-play").setAttribute("aria-pressed", "false");
  };

  const playTime = () => {
    if (RM) return;
    if (timePlaying) {
      stopTime();
      return;
    }
    timePlaying = true;
    $("#time-play").innerHTML = "<span>■</span> stop sweep";
    $("#time-play").setAttribute("aria-pressed", "true");
    const start = performance.now() - timeElapsed;
    const duration = 14000;
    const step = (now) => {
      timeElapsed = now - start;
      setTimePhase((timeElapsed % duration) / duration);
      if (timePlaying) timeRaf = requestAnimationFrame(step);
    };
    timeRaf = requestAnimationFrame(step);
  };

  const renderTime = () => {
    const height = TIME.top + D.captures.length * TIME.row + TIME.bottom;
    const plotW = TIME.w - TIME.left - TIME.right;
    const step = plotW / 23;
    const parts = [];
    D.captures.forEach((c, index) => {
      const max = Math.max(...c.bins.map((b) => b.n), 1);
      const base = TIME.top + index * TIME.row + 14;
      const pts = c.bins.map((b, i) => [TIME.left + i * step, base - (b.n / max) * 11]);
      const line = pts.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(" ");
      const area = `${line} L ${(TIME.left + plotW).toFixed(1)} ${base} L ${TIME.left} ${base} Z`;
      const markers = (c.findings || []).map((f) => {
        if (!c.first || !c.last) return "";
        const from = Date.parse(c.first);
        const to = Date.parse(c.last);
        const mid = Date.parse(f.window && f.window.from ? f.window.from : c.first);
        const t = clamp((mid - from) / Math.max(1, to - from), 0, 1);
        return `<circle class="marker" cx="${(TIME.left + t * plotW).toFixed(1)}" cy="${(base - 13).toFixed(1)}" r="1.9"><title>${esc(f.rule)} · ${esc(f.target)} · ${esc(f.confidence)}</title></circle>`;
      }).join("");
      parts.push(`<g class="time-row ${c.label === "malicious" ? "is-malicious" : "is-benign"}">
        <title>${esc(c.id)} · ${fmt(c.events)} events · ${(c.findings || []).length} findings</title>
        <line class="base" x1="${TIME.left}" y1="${base}" x2="${TIME.left + plotW}" y2="${base}"></line>
        <path class="fill" d="${area}"></path>
        <path class="line" d="${line}" fill="none" stroke-width="1.1"></path>
        ${markers}
        <text class="label" x="0" y="${base + 3}">${esc(c.id)}</text>
      </g>`);
    });
    const x = timeX(0);
    parts.push(`<line class="time-cursor" id="time-cursor" x1="${x}" y1="${TIME.top}" x2="${x}" y2="${TIME.top + D.captures.length * TIME.row}"></line>`);
    parts.push(`<circle class="time-cursor-head" id="time-cursor-head" cx="${x}" cy="${TIME.top - 3}" r="2.6" fill="currentColor"></circle>`);
    $("#time-wrap").innerHTML = `<svg viewBox="0 0 ${TIME.w} ${height}" role="img" aria-label="Thirty-five capture ribbons over normalized time, with finding markers">${parts.join("")}</svg>`;
    setTimePhase(0);
    $("#time-play").addEventListener("click", playTime);
    if (RM) {
      $("#time-play").disabled = true;
      $("#time-play").title = "Reduced motion: the sweep is disabled";
      setTimePhase(0.5);
    }
  };

  /* ---------- argument ---------- */

  const renderArgument = () => {
    $("#argument-list").innerHTML = D.reports.map((r, i) => `
      <a class="arg-row" href="https://meruyert5.github.io/limen/${esc(r.out)}" target="_blank" rel="noopener">
        <span class="idx">${pad(i + 1)}</span>
        <span>
          <h3>${esc(r.title.replace(" - ", " – "))}</h3>
          <p>${esc(r.description)}</p>
          <span class="toc">${r.toc.map((t) => esc(t)).join(" / ")}</span>
        </span>
        <span class="cta">Read ↗</span>
      </a>`).join("");
  };

  /* ---------- contract ---------- */

  const contractMap = $("#contract-map");
  const contractList = $("#contract-list");
  const contractEvents = $("#contract-events");
  const contractReadout = $("#contract-readout");
  const NODE_EDGES = { capture: ["capture"], host: ["e0", "e1"], c2: ["e0"], dns: ["e1", "ids"], ids: ["ids"] };
  const EDGE_NODES = { capture: ["capture", "host"], e0: ["host", "c2"], e1: ["host", "dns"], ids: ["dns", "ids"] };

  const clearContract = () => {
    $$(".node", contractMap).forEach((n) => n.classList.remove("is-selected"));
    $$(".edge", contractMap).forEach((e) => e.classList.remove("is-selected"));
    $$(".event-col button", contractEvents).forEach((b) => b.setAttribute("aria-pressed", "false"));
    $$(".cl, .ce", contractList).forEach((item) => item.classList.remove("is-selected"));
  };

  const selectNode = (node) => {
    clearContract();
    node.classList.add("is-selected");
    const listNode = $(`.cl[data-node="${node.dataset.node}"]`, contractList);
    if (listNode) listNode.classList.add("is-selected");
    const edges = NODE_EDGES[node.dataset.node] || [];
    edges.forEach((id) => {
      const edge = $(`.edge[data-edge="${id}"]`, contractMap);
      if (edge) edge.classList.add("is-selected");
      const listEdge = $(`.ce[data-edge="${id}"]`, contractList);
      if (listEdge) listEdge.classList.add("is-selected");
    });
    contractReadout.innerHTML = `<p class="sel"><b>${esc(node.dataset.title)}</b> · ${esc(node.dataset.sub || "node")}</p><p>${esc(node.dataset.detail || "")}</p><dl><dt>Edges</dt><dd>${edges.join(", ") || "—"}</dd></dl>`;
  };

  const selectEdge = (edge) => {
    clearContract();
    edge.classList.add("is-selected");
    const listEdge = $(`.ce[data-edge="${edge.dataset.edge}"]`, contractList);
    if (listEdge) listEdge.classList.add("is-selected");
    const nodes = EDGE_NODES[edge.dataset.edge] || [];
    nodes.forEach((id) => {
      const node = $(`.node[data-node="${id}"]`, contractMap);
      if (node) node.classList.add("is-selected");
      const listNode = $(`.cl[data-node="${id}"]`, contractList);
      if (listNode) listNode.classList.add("is-selected");
    });
    contractReadout.innerHTML = `<p class="sel"><b>${esc(edge.dataset.title)}</b> · edge ${esc(edge.dataset.edge)}</p><p>${esc(edge.dataset.detail || "")}</p><dl><dt>Nodes</dt><dd>${nodes.join(", ") || "—"}</dd></dl>`;
  };

  const selectEvent = (button) => {
    clearContract();
    button.setAttribute("aria-pressed", "true");
    const edgeId = button.dataset.edge;
    const edge = $(`.edge[data-edge="${edgeId}"]`, contractMap);
    if (edge) edge.classList.add("is-selected");
    const listEdge = $(`.ce[data-edge="${edgeId}"]`, contractList);
    if (listEdge) listEdge.classList.add("is-selected");
    const nodeId = edgeId === "e0" ? "c2" : edgeId === "e1" ? "dns" : "ids";
    const node = $(`.node[data-node="${nodeId}"]`, contractMap);
    if (node) node.classList.add("is-selected");
    const listNode = $(`.cl[data-node="${nodeId}"]`, contractList);
    if (listNode) listNode.classList.add("is-selected");
    contractReadout.innerHTML = `<p class="sel"><b>${esc(button.dataset.event)}</b> · ${esc(button.dataset.kind || "event")}</p>
      <dl>
        <dt>Edge</dt><dd>${esc(edgeId)}</dd>
        <dt>Time</dt><dd>${esc(shortTime(button.dataset.time))}</dd>
        <dt>Actor</dt><dd>${esc(button.dataset.actor)}</dd>
        <dt>Target</dt><dd>${esc(button.dataset.target)}</dd>
        <dt>Query</dt><dd>${esc(button.dataset.query)}</dd>
        <dt>Parser</dt><dd>${esc(button.dataset.parser)}</dd>
      </dl>`;
  };

  const renderContract = () => {
    const parts = [];
    parts.push(`<ellipse class="halo" cx="450" cy="280" rx="300" ry="210"></ellipse>`);
    parts.push(`<path class="edge capture" data-edge="capture" data-title="Capture provenance" data-detail="The capture block carries source, licence, SHA-256, window, sensors, parser, and retention." d="M185 450 C270 450 310 370 390 312"></path>`);
    parts.push(`<path class="edge e0" data-edge="e0" data-title="e0 · periodic beacon" data-detail="7,046 SYN-only flows to 41.108.179.197:1177 at a 9.02 s median, CV 0.221." d="M495 246 C570 200 630 155 680 132"></path>`);
    parts.push(`<path class="edge e1" data-edge="e1" data-title="e1 · DNS heartbeat" data-detail="7,342 queries to ddns.net with one unique name; a parallel resolution channel." d="M495 314 C570 360 630 400 680 428"></path>`);
    parts.push(`<path class="edge ids" data-edge="ids" data-title="IDS corroboration" data-detail="One Suricata DYN_DNS alert in the same capture; contextual, not the verdict." d="M656 410 C624 366 600 328 580 312"></path>`);
    parts.push(`<text class="elabel" x="250" y="408">capture → host</text>`);
    parts.push(`<text class="elabel" x="545" y="180">e0 · T1071.001</text>`);
    parts.push(`<text class="elabel" x="545" y="368">e1 · T1568.002</text>`);

    const nodes = [
      { id: "capture", x: 150, y: 450, r: 28, glyph: "CAP", name: "ctu6-malware-1", sub: "capture", title: "ctu6-malware-1", detail: "CC-BY-4.0 · Zeek 9.0.1 / Suricata 8.0.8" },
      { id: "host", x: 450, y: 280, r: 40, glyph: "HOST", name: "192.168.1.115", sub: "beaconing host", title: "192.168.1.115", detail: "7,046 SYN-only flows · 9.02 s median interval · CV 0.221" },
      { id: "c2", x: 720, y: 120, r: 28, glyph: "C2", name: "41.108.179.197:1177", sub: "7,046 flows", title: "41.108.179.197:1177", detail: "e0 · T1071.001 · zero payload · S0 · 9.02 s median" },
      { id: "dns", x: 720, y: 440, r: 28, glyph: "DNS", name: "ddns.net:53", sub: "7,342 queries", title: "ddns.net:53", detail: "e1 · T1568.002 · one unique name · parallel heartbeat" },
      { id: "ids", x: 610, y: 300, r: 22, glyph: "IDS", name: "1 alert", sub: "corroboration", title: "Suricata DYN_DNS", detail: "One corroborating IDS alert in the same capture; contextual, not the verdict." },
    ];
    nodes.forEach((n) => {
      parts.push(`<g class="node" data-node="${n.id}" tabindex="0" role="button" data-title="${esc(n.title)}" data-sub="${esc(n.sub)}" data-detail="${esc(n.detail)}" aria-label="${esc(n.title)}">
        <circle class="ring" cx="${n.x}" cy="${n.y}" r="${n.r + 14}"></circle>
        <circle class="core" cx="${n.x}" cy="${n.y}" r="${n.r}"></circle>
        <text class="glyph" x="${n.x}" y="${n.y + 4}">${n.glyph}</text>
        <text class="name" x="${n.x}" y="${n.y + n.r + 20}" text-anchor="middle">${esc(n.name)}</text>
        <text class="sub" x="${n.x}" y="${n.y + n.r + 33}" text-anchor="middle">${esc(n.sub)}</text>
      </g>`);
    });
    parts.push(`<circle class="jump" cx="450" cy="232" r="3.2"></circle>`);
    contractMap.innerHTML = `<svg viewBox="0 0 900 560" role="img" aria-labelledby="contract-title-svg"><title id="contract-title-svg">Convergence of capture, host, C2, DNS heartbeat, and one corroborating IDS alert</title>${parts.join("")}</svg>`;

    contractList.innerHTML = `
      <button class="cl" type="button" data-node="capture"><span>CAPTURE</span><span><b>ctu6-malware-1</b><small>26 cited events</small></span></button>
      <button class="ce" type="button" data-edge="capture">capture → host</button>
      <button class="cl" type="button" data-node="host"><span>HOST</span><span><b>192.168.1.115</b><small>beaconing host</small></span></button>
      <div class="cbranch">
        <div>
          <button class="ce" type="button" data-edge="e0">e0 · C2 carrier</button>
          <button class="cl" type="button" data-node="c2"><span>C2</span><span><b>41.108.179.197:1177</b><small>7,046 flows</small></span></button>
        </div>
        <div>
          <button class="ce" type="button" data-edge="e1">e1 · DNS heartbeat</button>
          <button class="cl" type="button" data-node="dns"><span>DNS</span><span><b>ddns.net:53</b><small>7,342 queries</small></span></button>
          <button class="ce" type="button" data-edge="ids">ids · corroboration</button>
          <button class="cl" type="button" data-node="ids"><span>IDS</span><span><b>Suricata DYN_DNS</b><small>one alert</small></span></button>
        </div>
      </div>`;

    contractList.addEventListener("click", (event) => {
      const mnode = event.target.closest("[data-node]");
      if (mnode) {
        const source = $(`.node[data-node="${mnode.dataset.node}"]`, contractMap);
        if (source) selectNode(source);
        return;
      }
      const medge = event.target.closest("[data-edge]");
      if (medge) {
        const source = $(`.edge[data-edge="${medge.dataset.edge}"]`, contractMap);
        if (source) selectEdge(source);
      }
    });

    const groups = [
      { id: "e0", label: "e0 · C2 carrier", items: D.handoff.events.filter((e) => e.group === "e0") },
      { id: "e1", label: "e1 · DNS heartbeat", items: D.handoff.events.filter((e) => e.group === "e1") },
      { id: "ids", label: "ids · IDS", items: D.handoff.events.filter((e) => e.group === "ids") },
    ];
    const firstHalf = groups[0].items.slice(0, 10);
    const secondHalf = groups[0].items.slice(10);
    const columns = [
      { label: "e0 · C2 carrier / 01–10", edge: "e0", items: firstHalf },
      { label: "e0 · C2 carrier / 11–20", edge: "e0", items: secondHalf },
      { label: "e1 · DNS heartbeat", edge: "e1", items: groups[1].items },
      { label: "ids · corroboration", edge: "ids", items: groups[2].items },
    ];
    contractEvents.innerHTML = columns.map((col) => `
      <div class="event-col">
        <p class="label">${esc(col.label)}</p>
        ${col.items.map((e) => `<button type="button" aria-pressed="false" data-edge="${esc(e.group)}" data-event="${esc(e.id)}" data-kind="${esc(e.kind)}" data-time="${esc(e.time)}" data-actor="${esc(e.actor)}" data-target="${esc(e.target)}" data-query="${esc(e.query)}" data-parser="${esc(e.parser)}">${esc(e.id)}</button>`).join("")}
      </div>`).join("");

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

    $$(".node", contractMap).forEach((node) => {
      node.addEventListener("click", () => selectNode(node));
      node.addEventListener("keydown", (event) => {
        if (event.key !== "Enter" && event.key !== " ") return;
        event.preventDefault();
        selectNode(node);
      });
    });
    $$(".edge", contractMap).forEach((edge) => {
      edge.setAttribute("tabindex", "0");
      edge.setAttribute("role", "button");
      edge.setAttribute("aria-label", edge.dataset.title || "Observed edge");
      edge.addEventListener("click", () => selectEdge(edge));
      edge.addEventListener("keydown", (event) => {
        if (event.key !== "Enter" && event.key !== " ") return;
        event.preventDefault();
        selectEdge(edge);
      });
    });
    contractEvents.addEventListener("click", (event) => {
      const button = event.target.closest("button[data-event]");
      if (button) selectEvent(button);
    });

    selectNode($('.node[data-node="host"]', contractMap));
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
    reveal();
    updateScroll();
    window.addEventListener("resize", () => {
      if (flowCanvas) drawFlow();
    });
    setTimeout(updateScroll, 80);
    setTimeout(() => {
      $$(".reveal").forEach((el) => {
        if (el.getBoundingClientRect().top < window.innerHeight * 1.05) el.classList.add("is-in");
      });
    }, 120);
  };

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
