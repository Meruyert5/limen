/* Limen dashboard: small, dependency-free enhancements. */
(() => {
  "use strict";
  document.documentElement.classList.add("js");

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  function initCaptureFilter() {
    const search = $("#capture-search");
    const label = $("#capture-label");
    const license = $("#capture-license");
    const count = $("#capture-count");
    if (!search || !label || !license) return;
    const rows = $$("#capture-table tbody tr");
    const apply = () => {
      const q = search.value.trim().toLowerCase();
      let shown = 0;
      rows.forEach((row) => {
        const text = (row.dataset.text || "").toLowerCase();
        const match = (!q || text.includes(q)) &&
          (!label.value || row.dataset.label === label.value) &&
          (!license.value || row.dataset.license === license.value);
        row.hidden = !match;
        if (match) shown += 1;
      });
      count.textContent = `${shown} capture${shown === 1 ? "" : "s"}`;
    };
    [search, label, license].forEach((el) => el.addEventListener("input", apply));
    apply();
  }

  function initFindingFilter() {
    const family = $("#finding-family");
    const verdict = $("#finding-verdict");
    const search = $("#finding-search");
    const count = $("#finding-count");
    const empty = $("#finding-empty");
    if (!family || !verdict || !search) return;
    const cards = $$("#findings .finding");
    const apply = () => {
      const q = search.value.trim().toLowerCase();
      let shown = 0;
      cards.forEach((card) => {
        const text = (card.dataset.text || "").toLowerCase();
        const match = (!q || text.includes(q)) &&
          (!family.value || card.dataset.family === family.value) &&
          (!verdict.value || card.dataset.verdict === verdict.value);
        card.hidden = !match;
        if (match) shown += 1;
      });
      count.textContent = `${shown} finding${shown === 1 ? "" : "s"}`;
      if (empty) empty.hidden = shown !== 0;
    };
    [family, verdict, search].forEach((el) => el.addEventListener("input", apply));
    apply();
  }

  function initCopyButtons() {
    $$(".report-body pre, .json-block, .handoff pre").forEach((pre) => {
      if (pre.parentElement && pre.parentElement.classList.contains("pre-wrap")) return;
      const wrap = document.createElement("div");
      wrap.className = "pre-wrap";
      pre.parentNode.insertBefore(wrap, pre);
      wrap.appendChild(pre);
      const button = document.createElement("button");
      button.type = "button";
      button.className = "copy-btn";
      button.textContent = "Copy";
      button.setAttribute("aria-label", "Copy code block");
      button.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(pre.textContent || "");
          button.textContent = "Copied";
          setTimeout(() => { button.textContent = "Copy"; }, 1200);
        } catch (_) {
          button.textContent = "Select";
        }
      });
      wrap.appendChild(button);
    });
  }

  function initFlowExplorer() {
    const table = $("#flow-table");
    const body = $("#flow-body");
    const inspector = $("#inspector");
    const inspectorBody = $("#inspector-body");
    const inspectorId = $("#inspector-id");
    if (!table || !body || !inspector) return;
    const search = $("#flow-search");
    const capture = $("#flow-capture");
    const kind = $("#flow-kind");
    const label = $("#flow-label");
    const count = $("#flow-count");
    const serverRows = Array.from(body.querySelectorAll("tr"));
    let events = [];
    let filtered = [];
    let selected = null;

    const cell = (text, className) => {
      const td = document.createElement("td");
      if (className) td.className = className;
      td.textContent = text == null ? "" : String(text);
      return td;
    };

    const render = (rows) => {
      body.textContent = "";
      const fragment = document.createDocumentFragment();
      const limit = 1200;
      rows.slice(0, limit).forEach((event) => {
        const tr = document.createElement("tr");
        tr.dataset.event = event.id;
        if (event.id === selected) tr.classList.add("selected");
        const first = document.createElement("td");
        const button = document.createElement("button");
        button.type = "button";
        button.className = "row-link";
        button.dataset.eventId = event.id;
        button.textContent = event.id;
        first.appendChild(button);
        if (event.rule) {
          const sub = document.createElement("span");
          sub.className = "sub";
          sub.textContent = event.rule;
          first.appendChild(sub);
        }
        tr.appendChild(first);
        tr.appendChild(cell(event.time, "mono"));
        tr.appendChild(cell(event.capture));
        const kindCell = document.createElement("td");
        const chip = document.createElement("span");
        chip.className = "chip ghost";
        chip.textContent = event.kind;
        kindCell.appendChild(chip);
        tr.appendChild(kindCell);
        tr.appendChild(cell(event.actor, "mono"));
        tr.appendChild(cell(event.target, "mono"));
        const labelCell = document.createElement("td");
        const labelChip = document.createElement("span");
        labelChip.className = "chip " + (event.label === "malicious" ? "alarm" : "signal");
        labelChip.textContent = event.label;
        labelCell.appendChild(labelChip);
        tr.appendChild(labelCell);
        fragment.appendChild(tr);
      });
      body.appendChild(fragment);
      const suffix = rows.length > limit ? ` (showing first ${limit})` : "";
      count.textContent = `${rows.length} row${rows.length === 1 ? "" : "s"}${suffix}`;
    };

    const describe = (event) => {
      const rows = [
        ["Event", event.id], ["Time", event.time], ["Capture", event.capture],
        ["Sensor", event.sensor || ""], ["Parser", event.parser || ""],
        ["Kind", event.kind], ["Label", event.label], ["Rule", event.rule || "—"],
        ["Actor", event.actor], ["Target", event.target], ["Source IP", event.src_ip],
        ["Destination", event.dst_ip], ["Destination port", event.dst_port],
        ["Proto", event.proto], ["Bytes out", event.bytes_out], ["Bytes in", event.bytes_in],
        ["Duration", event.duration], ["Service", event.service || "—"],
      ];
      if (event.kind === "dns") {
        rows.push(["DNS query", event.dns_query], ["Query length", event.dns_query_len], ["Query type", event.qtype]);
      }
      if (event.kind === "http") {
        rows.push(["Method", event.method], ["Host", event.host], ["URI", event.uri], ["Query keys", event.query_keys || "—"]);
      }
      if (event.kind === "tls") {
        rows.push(["JA3", event.ja3 || "—"], ["SNI", event.sni || "—"]);
      }
      if (event.kind === "smb") {
        rows.push(["Share", event.share || "—"], ["Path", event.path || "—"], ["SMB action", event.smb_action || "—"], ["Size", event.size || 0]);
      }
      if (event.kind === "ids") {
        rows.push(["Signature", event.signature || "—"], ["Signature id", event.signature_id || ""], ["Category", event.category || ""], ["Severity", event.severity || ""]);
      }
      inspectorBody.textContent = "";
      const dl = document.createElement("dl");
      rows.forEach(([key, value]) => {
        if (value === undefined || value === null || value === "") return;
        const dt = document.createElement("dt");
        dt.textContent = key;
        const dd = document.createElement("dd");
        dd.textContent = String(value);
        dl.appendChild(dt);
        dl.appendChild(dd);
      });
      inspectorBody.appendChild(dl);
      inspectorId.textContent = event.id;
    };

    const select = (eventId, scroll = false) => {
      const event = events.find((item) => item.id === eventId) || null;
      selected = eventId;
      $$("#flow-body tr").forEach((row) => row.classList.toggle("selected", row.dataset.event === eventId));
      if (event) describe(event);
      else {
        inspectorId.textContent = eventId || "none";
        inspectorBody.innerHTML = '<p class="empty-state">This event is not in the review sample. Open the full NDJSON corpus or query the event id with the CLI.</p>';
      }
      if (scroll && inspector) inspector.scrollIntoView({ block: "nearest", behavior: "smooth" });
    };

    const apply = () => {
      const q = (search ? search.value : "").trim().toLowerCase();
      filtered = events.filter((event) => {
        const haystack = [event.id, event.actor, event.target, event.dns_query, event.host, event.uri, event.signature, event.capture].join(" ").toLowerCase();
        return (!q || haystack.includes(q)) &&
          (!capture.value || event.capture === capture.value) &&
          (!kind.value || event.kind === kind.value) &&
          (!label.value || event.label === label.value);
      });
      render(filtered);
    };

    body.addEventListener("click", (event) => {
      const button = event.target.closest("button[data-event-id]");
      if (button) select(button.dataset.eventId, true);
    });

    [search, capture, kind, label].forEach((el) => el && el.addEventListener("input", apply));

    const param = new URLSearchParams(window.location.search).get("event");
    if (param) {
      if (search) search.value = param;
      select(param);
    }

    fetch("assets/data/flows.json")
      .then((response) => {
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        return response.json();
      })
      .then((payload) => {
        events = payload;
        apply();
        if (param) select(param);
      })
      .catch(() => {
        if (count) count.textContent = `${serverRows.length} static rows`;
      });
  }

  function initHandoff() {
    const map = $("#handoff-map");
    if (!map) return;
    const root = map.closest(".handoff-main");
    const readout = $("#handoff-readout");
    const nodes = $$(".handoff-node", root);
    const edges = $$(".handoff-edge", root);
    const events = $$(".handoff-event", root);
    const tabs = $$("[data-handoff-tab]");
    const panes = $$("[data-handoff-pane]");

    const nodeEdges = { capture: ["capture"], host: ["e0", "e1"], c2: ["e0"], dns: ["e1"], ids: ["ids"] };
    const edgeNodes = { capture: ["capture", "host"], e0: ["host", "c2"], e1: ["host", "dns"], ids: ["dns", "ids"] };

    const clear = () => {
      nodes.forEach((n) => n.classList.remove("sel"));
      edges.forEach((e) => e.classList.remove("sel"));
      events.forEach((b) => b.setAttribute("aria-pressed", "false"));
    };

    const render = (title, subtitle, rows) => {
      readout.replaceChildren();
      const micro = document.createElement("p");
      micro.className = "micro";
      micro.textContent = "selection";
      const head = document.createElement("p");
      head.className = "handoff-readout-title";
      const strong = document.createElement("b");
      strong.textContent = title;
      head.appendChild(strong);
      if (subtitle) {
        const span = document.createElement("span");
        span.textContent = ` · ${subtitle}`;
        head.appendChild(span);
      }
      const dl = document.createElement("dl");
      rows.forEach(([key, value]) => {
        const dt = document.createElement("dt");
        dt.textContent = key;
        const dd = document.createElement("dd");
        dd.textContent = value || "—";
        dl.append(dt, dd);
      });
      readout.append(micro, head, dl);
    };

    const selectNode = (node) => {
      clear();
      node.classList.add("sel");
      const connected = nodeEdges[node.dataset.node] || [];
      connected.forEach((id) => {
        const edge = edges.find((e) => e.dataset.edge === id);
        if (edge) edge.classList.add("sel");
      });
      render(node.dataset.title, node.dataset.sub, [
        ["kind", "node"],
        ["detail", node.dataset.detail],
        ["edges", connected.join(", ")],
      ]);
    };

    const selectEdge = (edge) => {
      clear();
      edge.classList.add("sel");
      const connected = edgeNodes[edge.dataset.edge] || [];
      connected.forEach((id) => {
        const node = nodes.find((n) => n.dataset.node === id);
        if (node) node.classList.add("sel");
      });
      render(edge.dataset.title, "edge", [
        ["edge", edge.dataset.edge],
        ["detail", edge.dataset.detail],
        ["nodes", connected.join(", ")],
      ]);
    };

    const selectEvent = (button) => {
      clear();
      button.setAttribute("aria-pressed", "true");
      const edgeId = button.dataset.edge;
      const edge = edges.find((e) => e.dataset.edge === edgeId);
      if (edge) edge.classList.add("sel");
      const nodeId = edgeId === "e0" ? "c2" : edgeId === "e1" ? "dns" : "ids";
      const node = nodes.find((n) => n.dataset.node === nodeId);
      if (node) node.classList.add("sel");
      render(button.dataset.event, button.dataset.kind, [
        ["edge", edgeId],
        ["time", button.dataset.time],
        ["actor", button.dataset.actor],
        ["target", button.dataset.target],
        ["query", button.dataset.query],
        ["parser", button.dataset.parser],
      ]);
    };

    const activate = (el, fn) => {
      el.addEventListener("click", fn);
      el.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          fn();
        }
      });
    };

    nodes.forEach((node) => activate(node, () => selectNode(node)));
    edges.forEach((edge) => {
      edge.setAttribute("tabindex", "0");
      edge.setAttribute("role", "button");
      edge.setAttribute("aria-label", edge.dataset.title || "Observed edge");
      activate(edge, () => selectEdge(edge));
    });
    events.forEach((button) => activate(button, () => selectEvent(button)));

    tabs.forEach((tab) => {
      tab.addEventListener("click", () => {
        tabs.forEach((t) => t.setAttribute("aria-selected", String(t === tab)));
        panes.forEach((pane) => { pane.hidden = pane.dataset.handoffPane !== tab.dataset.handoffTab; });
      });
    });

    const copyText = async (text, button) => {
      try {
        await navigator.clipboard.writeText(text);
      } catch (_) {
        const area = document.createElement("textarea");
        area.value = text;
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        try { document.execCommand("copy"); } catch (__) { /* no-op */ }
        area.remove();
      }
      const old = button.textContent;
      button.textContent = "Copied";
      setTimeout(() => { button.textContent = old; }, 1200);
    };

    $$("[data-handoff-copy]").forEach((button) => {
      button.addEventListener("click", () => copyText(button.dataset.handoffCopy || "", button));
    });

    const copyJson = $("#handoff-copy-json");
    if (copyJson) {
      copyJson.addEventListener("click", () => {
        const visible = panes.find((pane) => !pane.hidden);
        if (visible) copyText(visible.textContent || "", copyJson);
      });
    }

    const compare = $("#handoff-compare");
    const regression = $("#handoff-regression");
    if (compare && regression) {
      compare.addEventListener("change", () => { regression.hidden = !compare.checked; });
    }

    const host = nodes.find((n) => n.dataset.node === "host");
    if (host) selectNode(host);
  }

  const ready = () => {
    initCaptureFilter();
    initFindingFilter();
    initFlowExplorer();
    initCopyButtons();
    initHandoff();
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", ready);
  else ready();
})();
