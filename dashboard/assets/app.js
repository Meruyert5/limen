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

  const ready = () => {
    initCaptureFilter();
    initFindingFilter();
    initFlowExplorer();
    initCopyButtons();
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", ready);
  else ready();
})();
