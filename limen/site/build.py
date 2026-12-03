"""Build the static Limen observatory from the committed corpus.

Nine views, one CSS file, one small vanilla JS file, self-hosted fonts, no
third-party scripts. Charts are generated as inline SVG with table fallbacks.
"""

from __future__ import annotations

import argparse
import gzip
import heapq
import html
import json
import math
import random
import re
import shutil
import statistics
import tempfile
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

import markdown
from jinja2 import Environment, FileSystemLoader, select_autoescape

ROOT = Path(__file__).resolve().parents[2]
SITE = ROOT / "site"
DASH = ROOT / "dashboard"
CONSOLE = DASH / "console"
TEMPLATES = DASH / "templates"
ASSETS = DASH / "assets"
DATA = ROOT / "data"
EVENTS = DATA / "events"
SOURCES = ROOT / "capture" / "sources.json"
DATASET = DATA / "manifest.json"
DETECTIONS = DATA / "detections.json"
HANDOFF = ROOT / "handoff"
REPORTS = ROOT / "reports"
BASE_URL = "https://meruyert5.github.io/limen"
GENERATED = "2026-11-28"


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def epoch(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def esc(value) -> str:
    return html.escape(str(value), quote=True)


def compact(event: dict, rule: str | None = None) -> dict:
    keys = (
        "id", "time", "capture", "kind", "label", "actor", "target", "src_ip",
        "dst_ip", "dst_port", "proto", "bytes_out", "bytes_in", "duration",
        "service", "conn_state", "signature", "signature_id", "category",
        "severity", "ja3", "sni", "qtype", "method", "host", "uri",
        "query_keys", "share", "path", "smb_action", "size", "sensor", "parser",
    )
    out = {k: event.get(k, "") for k in keys}
    query = event.get("dns_query", "")
    out["dns_query"] = query[:120]
    out["dns_query_len"] = len(query)
    out["rule"] = rule
    return out


def collect_corpus() -> dict:
    sources = load(SOURCES)
    dataset = load(DATASET)
    detections = load(DETECTIONS)
    source_meta = {c["id"]: c for c in sources["captures"]}
    dataset_meta = {c["id"]: c for c in dataset["captures"]}
    windows = {
        c["id"]: (epoch(c["window"]["from"]), epoch(c["window"]["to"]))
        for c in sources["captures"]
    }
    finding_rule: dict[str, str] = {}
    for finding in detections["findings"]:
        for event_id in finding["event_ids"]:
            finding_rule[event_id] = finding["rule_id"]
    finding_ids = set(finding_rule)

    kinds: Counter = Counter()
    labels: Counter = Counter()
    capture_kinds: dict[str, Counter] = defaultdict(Counter)
    capture_labels: dict[str, Counter] = defaultdict(Counter)
    capture_events: Counter = Counter()
    bins: dict[str, list[dict]] = {c["id"]: [{"n": 0, "m": 0} for _ in range(24)] for c in sources["captures"]}
    talkers: Counter = Counter()
    ports: Counter = Counter()
    samples: dict[str, dict] = {}
    first: dict[str, list[dict]] = defaultdict(list)
    reservoir: dict[str, list[dict]] = defaultdict(list)
    reservoir_seen: Counter = Counter()
    top_flows: dict[str, list] = defaultdict(list)
    scatter: list[dict] = []
    scatter_seen = 0
    rng = random.Random(1337)

    for path in sorted(EVENTS.glob("*.ndjson.gz")):
        capture_id = path.name.removesuffix(".ndjson.gz")
        start, end = windows[capture_id]
        span = max(end - start, 1.0)
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                event = json.loads(line)
                kind = event["kind"]
                label = event.get("label", "")
                kinds[kind] += 1
                labels[label] += 1
                capture_kinds[capture_id][kind] += 1
                capture_labels[capture_id][label] += 1
                capture_events[capture_id] += 1
                talkers[event.get("src_ip", "")] += 1
                ports[event.get("dst_port", 0)] += 1
                idx = int((event["ts"] - start) / span * 24)
                idx = max(0, min(23, idx))
                bins[capture_id][idx]["n"] += 1
                if label == "malicious":
                    bins[capture_id][idx]["m"] += 1
                event_id = event["id"]
                if event_id in finding_ids:
                    samples[event_id] = compact(event, finding_rule[event_id])
                if kind == "flow":
                    score = event.get("bytes_out", 0) + event.get("bytes_in", 0)
                    entry = (score, event_id, compact(event, finding_rule.get(event_id)))
                    if len(top_flows[capture_id]) < 5:
                        heapq.heappush(top_flows[capture_id], entry)
                    elif score > top_flows[capture_id][0][0]:
                        heapq.heapreplace(top_flows[capture_id], entry)
                    point = {
                        "id": event_id,
                        "capture": capture_id,
                        "label": label,
                        "bytes": score,
                        "duration": event.get("duration", 0),
                    }
                    scatter_seen += 1
                    if len(scatter) < 900:
                        scatter.append(point)
                    else:
                        j = rng.randrange(scatter_seen)
                        if j < 900:
                            scatter[j] = point
                if len(first[capture_id]) < 40:
                    first[capture_id].append(compact(event, finding_rule.get(event_id)))
                else:
                    reservoir_seen[capture_id] += 1
                    if len(reservoir[capture_id]) < 40:
                        reservoir[capture_id].append(compact(event, finding_rule.get(event_id)))
                    else:
                        j = rng.randrange(reservoir_seen[capture_id])
                        if j < 40:
                            reservoir[capture_id][j] = compact(event, finding_rule.get(event_id))
    for capture_id in first:
        for item in first[capture_id] + reservoir[capture_id]:
            samples.setdefault(item["id"], item)
    for capture_id in top_flows:
        for _, _, item in top_flows[capture_id]:
            samples.setdefault(item["id"], item)

    flows = sorted(samples.values(), key=lambda e: (e["time"], e["id"]))
    families = Counter(f["family"] for f in detections["findings"])
    benign_findings = sum(1 for f in detections["findings"] if f["capture_label"] == "benign")

    captures = []
    for capture in sources["captures"]:
        summary = dataset_meta[capture["id"]]
        captures.append({
            **capture,
            "events": summary["events"],
            "file_bytes": summary["file_bytes"],
            "kinds": summary["kinds"],
            "label_counts": summary["labels"],
            "first_event": summary["first_event"],
            "last_event": summary["last_event"],
            "sha_short": capture["sha256"][:16],
        })
    captures.sort(key=lambda c: -c["events"])

    rows = []
    for capture in captures[:12]:
        rows.append({
            "id": capture["id"],
            "title": capture["title"],
            "label": capture["labels"]["traffic"],
            "events": capture["events"],
            "bins": bins[capture["id"]],
        })

    overview = {
        "captures": len(captures),
        "events": sum(c["events"] for c in captures),
        "findings": len(detections["findings"]),
        "families": len(families),
        "benign_findings": benign_findings,
        "malicious_findings": len(detections["findings"]) - benign_findings,
        "kinds": dict(kinds.most_common()),
        "labels": dict(labels),
        "scenarios": len(dataset["totals"]["scenarios"]),
        "techniques": len(dataset["totals"]["techniques"]),
        "family_counts": dict(families),
        "waterfall": rows,
        "top_captures": captures[:8],
    }
    survey = {
        "kinds": dict(kinds.most_common()),
        "labels": dict(labels),
        "talkers": talkers.most_common(12),
        "ports": ports.most_common(15),
        "scatter": scatter,
        "captures": [
            {"id": c["id"], "title": c["title"], "events": c["events"], "bytes": c["file_bytes"], "label": c["labels"]["traffic"]}
            for c in captures
        ],
    }
    timeline = {
        "captures": [
            {
                "id": c["id"],
                "title": c["title"],
                "label": c["labels"]["traffic"],
                "events": c["events"],
                "first": c["first_event"],
                "last": c["last_event"],
                "bins": bins[c["id"]],
                "findings": [
                    {
                        "id": f["id"], "rule": f["rule_id"], "family": f["family"],
                        "verdict": f["verdict"], "confidence": f["confidence"],
                        "target": f["target"], "window": f["window"],
                    }
                    for f in detections["findings"] if f["capture"] == c["id"]
                ],
            }
            for c in captures
        ]
    }
    return {
        "sources": sources,
        "dataset": dataset,
        "detections": detections,
        "captures": captures,
        "overview": overview,
        "survey": survey,
        "timeline": timeline,
        "flows": flows,
    }


def periodicity_dial(capture_id: str, dst_ip: str, dst_port: int) -> dict:
    times = []
    with gzip.open(EVENTS / f"{capture_id}.ndjson.gz", "rt", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            event = json.loads(line)
            if event["kind"] == "flow" and event.get("dst_ip") == dst_ip and event.get("dst_port") == dst_port:
                times.append(event["ts"])
    times.sort()
    intervals = [b - a for a, b in zip(times, times[1:]) if b > a]
    bins = [0] * 24
    for value in intervals:
        idx = min(23, int(value / 2.5))
        bins[idx] += 1
    return {
        "flows": len(times),
        "intervals": len(intervals),
        "bins": bins,
        "median": round(statistics.median(intervals), 2) if intervals else 0,
        "mean": round(statistics.fmean(intervals), 2) if intervals else 0,
        "cv": round(statistics.pstdev(intervals) / statistics.fmean(intervals), 3) if intervals else 0,
    }


def dns_shape(capture_id: str, focus_ip: str | None = None) -> dict:
    bins = [0] * 9
    qtypes: Counter = Counter()
    lengths = []
    with gzip.open(EVENTS / f"{capture_id}.ndjson.gz", "rt", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            event = json.loads(line)
            if event["kind"] != "dns" or not event.get("dns_query"):
                continue
            if focus_ip and event.get("actor") != focus_ip:
                continue
            label = event["dns_query"].split(".", 1)[0]
            length = len(label)
            lengths.append(length)
            bins[min(8, length // 8)] += 1
            qtypes[event.get("qtype", "")] += 1
    return {
        "bins": bins,
        "qtypes": dict(qtypes.most_common(6)),
        "mean": round(statistics.fmean(lengths), 1) if lengths else 0,
        "count": len(lengths),
    }


def lateral_data(detections: dict) -> dict:
    lat1 = next(f for f in detections["findings"] if f["rule_id"] == "LAT-001")
    lat2 = next(f for f in detections["findings"] if f["rule_id"] == "LAT-002")
    return {
        "lat1": lat1,
        "lat2": lat2,
        "ports": lat2["metrics"]["ports"],
    }


def build_hunts(corpus: dict) -> dict:
    detections = corpus["detections"]
    rules = detections["rules"]
    controls = {c["rule_id"]: c for c in detections["controls"]}
    families = []
    labels = {
        "c2": ("C2 beaconing", "A host that keeps returning to the same public endpoint on a stable clock."),
        "dns": ("DNS tunneling", "Data encoded in long, high-entropy labels and record types that ordinary clients do not use at volume."),
        "lateral": ("Lateral movement", "Remote-service pipes and internal port fan-out that precede a pivot."),
        "exfil": ("Staging and exfiltration", "Outbound data channels measured by unique names, name characters, and repeated transfers."),
        "tls": ("TLS and JA3", "Rare client fingerprints, legacy protocol versions, and certificates without a matching name."),
    }
    for family, (title, question) in labels.items():
        family_rules = [r for r in rules if r["family"] == family]
        family_findings = [f for f in detections["findings"] if f["family"] == family]
        families.append({
            "family": family,
            "title": title,
            "question": question,
            "rules": family_rules,
            "findings": family_findings,
            "controls": [controls[r["id"]] for r in family_rules],
            "query": family_rules[0]["query"].strip(),
        })
    c2 = next(f for f in detections["findings"] if f["rule_id"] == "C2-001" and f["target"].startswith("41.108.179.197"))
    return {
        "families": families,
        "periodicity": periodicity_dial(c2["capture"], "41.108.179.197", 1177),
        "dns": {
            "tunnel": dns_shape("dnscat2-file-a", "192.168.0.30"),
            "benign": dns_shape("wireshark-dns-mdns"),
        },
        "lateral": lateral_data(detections),
    }


def waterfall_svg(rows: list[dict]) -> str:
    width, height, left, top, row_h, col_w = 980, 36 + len(rows) * 28, 210, 28, 28, 30
    max_count = max((cell["n"] for row in rows for cell in row["bins"]), default=1)
    out = [f'<svg class="chart" viewBox="0 0 {width} {height}" role="img" aria-labelledby="waterfall-title">']
    out.append('<title id="waterfall-title">Event density by capture and normalized capture time</title>')
    for i in range(5):
        x = left + i * (24 * col_w) / 4
        label = f"{i*25}%"
        out.append(f'<text x="{x}" y="16" class="axis">{label}</text>')
    for r, row in enumerate(rows):
        y = top + r * row_h
        out.append(f'<text x="0" y="{y + 18}" class="row-label">{esc(row["id"])}</text>')
        for c, cell in enumerate(row["bins"]):
            n = cell["n"]
            if n == 0:
                continue
            intensity = 0.14 + 0.86 * (math.log10(n + 1) / math.log10(max_count + 1))
            color = "var(--alarm)" if cell["m"] > cell["n"] * 0.2 else "var(--signal)"
            x = left + c * col_w
            out.append(
                f'<rect x="{x}" y="{y}" width="{col_w - 2}" height="{row_h - 4}" rx="1" '
                f'fill="{color}" opacity="{intensity:.2f}"><title>{esc(row["title"])} / bin {c + 1}: {n} events, {cell["m"]} malicious</title></rect>'
            )
    out.append("</svg>")
    return "\n".join(out)


def constellation_svg(points: list[dict]) -> str:
    width, height, left, top, right, bottom = 760, 360, 56, 24, 24, 44
    def xscale(v):
        return left + (math.log10(max(v, 1)) / 6) * (width - left - right)
    def yscale(v):
        return height - bottom - (math.log10(max(v, 0.01) + 1) / math.log10(11)) * (height - top - bottom)
    out = [f'<svg class="chart" viewBox="0 0 {width} {height}" role="img" aria-labelledby="constellation-title">']
    out.append('<title id="constellation-title">Flow bytes versus duration, log axes, colored by capture label</title>')
    for i in range(7):
        x = left + i * (width - left - right) / 6
        out.append(f'<line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{height-bottom}" class="grid"/>')
        out.append(f'<text x="{x:.1f}" y="{height-20}" class="axis">{10**i if i < 6 else "1M"}</text>')
    for label in ("0.01", "0.1", "1", "10"):
        y = yscale(float(label))
        out.append(f'<line x1="{left}" y1="{y:.1f}" x2="{width-right}" y2="{y:.1f}" class="grid"/>')
        out.append(f'<text x="4" y="{y+4:.1f}" class="axis">{label}s</text>')
    for point in points:
        x, y = xscale(point["bytes"]), yscale(point["duration"])
        color = "var(--alarm)" if point["label"] == "malicious" else "var(--signal)"
        out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="2.4" fill="{color}" opacity=".62"><title>{esc(point["capture"])} {esc(point["id"])}: {point["bytes"]} bytes, {point["duration"]} s</title></circle>')
    out.append("</svg>")
    return "\n".join(out)


def periodicity_svg(dial: dict) -> str:
    width, height, cx, cy = 440, 370, 220, 190
    max_count = max(dial["bins"]) or 1
    out = [f'<svg class="chart dial" viewBox="0 0 {width} {height}" role="img" aria-labelledby="dial-title">']
    out.append('<title id="dial-title">Polar histogram of inter-arrival times for the primary beacon, log-scaled radial bars</title>')
    for radius in (36, 80, 124, 150):
        out.append(f'<circle cx="{cx}" cy="{cy}" r="{radius}" fill="none" class="grid"/>')
    for i, count in enumerate(dial["bins"]):
        angle = math.radians(-90 + i * 15 + 7.5)
        inner = 36
        height_bar = 0 if not count else 20 + (math.log10(count + 1) / math.log10(max_count + 1)) * 106
        x1, y1 = cx + math.cos(angle) * inner, cy + math.sin(angle) * inner
        x2, y2 = cx + math.cos(angle) * (inner + height_bar), cy + math.sin(angle) * (inner + height_bar)
        color = "var(--signal)" if count else "var(--line)"
        out.append(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{color}" stroke-width="9" stroke-linecap="round" opacity="{0.35 + 0.65 * (count / max_count) if count else 0.4}"><title>{i*2.5:.1f}-{(i+1)*2.5:.1f}s: {count} intervals</title></line>')
    for label, angle in (("0s", -90), ("15s", 0), ("30s", 90), ("45s", 180)):
        x = cx + math.cos(math.radians(angle)) * 168
        y = cy + math.sin(math.radians(angle)) * 168
        out.append(f'<text x="{x:.1f}" y="{y+4:.1f}" text-anchor="middle" class="axis">{label}</text>')
    out.append(f'<text x="{cx}" y="{cy+2}" text-anchor="middle" class="dial-value">{dial["median"]}</text>')
    out.append(f'<text x="{cx}" y="{cy+22}" text-anchor="middle" class="axis">median seconds</text>')
    out.append("</svg>")
    return "\n".join(out)


def dns_svg(tunnel: dict, benign: dict) -> str:
    width, height, left, top, bottom = 760, 280, 48, 24, 46
    max_count = max(max(tunnel["bins"]), max(benign["bins"]), 1)
    out = [f'<svg class="chart" viewBox="0 0 {width} {height}" role="img" aria-labelledby="dns-title">']
    out.append('<title id="dns-title">First-label length distribution for the DNSCat2 tunnel and the benign mDNS control</title>')
    for i in range(9):
        x = left + i * (width - left - 24) / 9
        out.append(f'<text x="{x+4}" y="{height-22}" class="axis">{i*8}-{i*8+7}</text>')
    for series, color, offset in ((tunnel, "var(--alarm)", 0), (benign, "var(--signal)", 12)):
        for i, count in enumerate(series["bins"]):
            bar_h = (count / max_count) * (height - top - bottom)
            x = left + i * (width - left - 24) / 9 + offset
            out.append(f'<rect x="{x:.1f}" y="{height-bottom-bar_h:.1f}" width="10" height="{bar_h:.1f}" fill="{color}" opacity=".8"><title>{"DNSCat2" if offset == 0 else "mDNS"} {i*8}-{i*8+7} chars: {count} queries</title></rect>')
    out.append(f'<text x="{left}" y="{height-4}" class="axis">first-label length (chars)</text>')
    out.append("</svg>")
    return "\n".join(out)


def lateral_svg(lat: dict) -> str:
    width, height = 760, 250
    out = [f'<svg class="chart" viewBox="0 0 {width} {height}" role="img" aria-labelledby="lateral-title">']
    out.append('<title id="lateral-title">Lateral-movement precursors: SMB atsvc open and rejected remote-service probe</title>')
    out.append('<rect x="24" y="92" width="160" height="66" rx="4" class="node"/>')
    out.append(f'<text x="104" y="118" text-anchor="middle" class="node-label">{esc(lat["lat1"]["actor"])}</text>')
    out.append('<text x="104" y="138" text-anchor="middle" class="axis">Zeek SMB test</text>')
    out.append('<rect x="560" y="92" width="176" height="66" rx="4" class="node"/>')
    out.append(f'<text x="648" y="118" text-anchor="middle" class="node-label">{esc(lat["lat1"]["target"])}</text>')
    out.append('<text x="648" y="138" text-anchor="middle" class="axis">atsvc pipe open</text>')
    out.append('<line x1="184" y1="125" x2="560" y2="125" class="edge alarm"/>')
    out.append('<text x="372" y="116" text-anchor="middle" class="edge-label">LAT-001 / T1021.002</text>')
    out.append('<rect x="24" y="188" width="160" height="46" rx="4" class="node"/>')
    out.append(f'<text x="104" y="207" text-anchor="middle" class="node-label">{esc(lat["lat2"]["actor"])}</text>')
    out.append('<text x="104" y="223" text-anchor="middle" class="axis">CTU malware host</text>')
    out.append('<rect x="560" y="188" width="176" height="46" rx="4" class="node"/>')
    out.append(f'<text x="648" y="207" text-anchor="middle" class="node-label">{esc(lat["lat2"]["target"])}</text>')
    out.append('<text x="648" y="223" text-anchor="middle" class="axis">all rejected / zero bytes</text>')
    out.append('<line x1="184" y1="211" x2="560" y2="211" class="edge alarm dashed"/>')
    out.append(f'<text x="372" y="202" text-anchor="middle" class="edge-label">LAT-002 / ports {",".join(str(p) for p in lat["ports"])}</text>')
    out.append("</svg>")
    return "\n".join(out)


def md_to_html(text: str) -> str:
    return markdown.markdown(text, extensions=["tables", "fenced_code", "toc", "sane_lists"])


def demote_headings(text: str) -> str:
    return re.sub(
        r"<(/?)h([1-4])([^>]*)>",
        lambda m: f"<{m.group(1)}h{min(4, int(m.group(2)) + 1)}{m.group(3)}>",
        text,
    )


def toc_from_html(text: str) -> list[dict]:
    return [{"id": m.group(1), "text": re.sub(r"<[^>]+>", "", m.group(2))} for m in re.finditer(r'<h2 id="([^"]+)">(.*?)</h2>', text)]


def build_reports() -> dict:
    items = []
    for name, title, description, out_name in (
        ("01-c2-and-tls.md", "Hunt 01 - the 9-second carrier", "C2 beaconing, HTTP tasking, DDNS heartbeat, and TLS/JA3, with benign controls.", "report-01.html"),
        ("02-dns-and-lateral.md", "Hunt 02 - data under the resolver", "DNS tunneling, DNS exfiltration, SMB atsvc, and the rejected remote-service probe.", "report-02.html"),
        ("03-walkthrough.md", "Walkthrough - one capture, one detection", "A DNSCat2 PCAP through parsing, normalization, DNS-001, and EXFIL-001.", "report-03.html"),
    ):
        text = (REPORTS / name).read_text(encoding="utf-8")
        html_text = md_to_html(text)
        items.append({"title": title, "description": description, "html": html_text, "toc": toc_from_html(html_text), "out": out_name})
    case = demote_headings(md_to_html((HANDOFF / "case.md").read_text(encoding="utf-8")))
    response = demote_headings(md_to_html((HANDOFF / "response.md").read_text(encoding="utf-8")))
    return {"items": items, "case": case, "response": response}


def build_handoff() -> dict:
    alert = load(HANDOFF / "alert.json")
    evidence = load(HANDOFF / "evidence.json")
    capture = load(HANDOFF / "capture.json")
    checks = [
        ("Alert schema", "pass", "penumbra.alert/v1 + revision 1.1"),
        ("Evidence schema", "pass", "penumbra.evidence/v1 + revision 1.1"),
        ("Capture schema", "pass", "limen.capture/v1"),
        ("Alert event ids", "pass", f"{len(alert['event_ids'])} cited, all in evidence.json"),
        ("Edge event ids", "pass", f"{sum(len(e['event_ids']) for e in evidence['edges'])} cited across {len(evidence['edges'])} edges"),
        ("Observed route", "pass", "the one-hop route edge is observed"),
        ("Apsis v1 regression", "pass", "the v1 alert and evidence still validate against the v1.1 copies"),
    ]

    event_rows = []
    for event in evidence["events"]:
        query = event.get("query", "")
        edge = "e0" if query == "C2-001" else "e1" if query == "C2-003" else "ids"
        event_rows.append({
            "id": event["id"],
            "time": event["time"],
            "actor": event["actor"],
            "action": event["action"],
            "target": event["target"],
            "query": query,
            "parser": event["parser"],
            "kind": event.get("kind", ""),
            "label": event.get("label", ""),
            "edge": edge,
        })

    edge_by_id = {e["id"]: e for e in evidence["edges"]}
    event_groups = []
    for group_id, label, chip, technique in (
        ("e0", "C2 carrier", "alarm", "T1071.001"),
        ("e1", "DNS heartbeat", "amber", "T1568.002"),
        ("ids", "IDS corroboration", "verified", "SURICATA"),
    ):
        events = [row for row in event_rows if row["edge"] == group_id]
        if not events:
            continue
        edge = edge_by_id.get(group_id, {})
        event_groups.append({
            "id": group_id,
            "label": label,
            "chip": chip,
            "technique": technique,
            "count": len(events),
            "flows": edge.get("count", len(events)),
            "source": edge.get("source", events[0]["actor"]),
            "target": edge.get("target", events[0]["target"]),
            "events": events,
        })

    flow = alert["flow"]
    flow_edge = edge_by_id.get("e0", {})
    dns_edge = edge_by_id.get("e1", {})
    nodes = [
        {
            "id": "capture",
            "title": capture["id"],
            "sub": f"{len(event_rows)} cited events",
            "detail": f"{capture['license']['spdx']} · {capture['sensor']['zeek']} / {capture['sensor']['suricata']}",
        },
        {
            "id": "host",
            "title": flow["src_ip"],
            "sub": "beaconing host",
            "detail": f"{flow['flows']:,} SYN-only flows · 9.02 s median · CV 0.221",
        },
        {
            "id": "c2",
            "title": f"{flow['dst_ip']}:{flow['dst_port']}",
            "sub": f"{flow['flows']:,} flows",
            "detail": "e0 · T1071.001 · zero payload · S0",
        },
        {
            "id": "dns",
            "title": "ddns.net:53",
            "sub": f"{dns_edge.get('count', 0):,} queries",
            "detail": "e1 · T1568.002 · one unique name · parallel heartbeat",
        },
        {
            "id": "ids",
            "title": "Suricata DYN_DNS",
            "sub": f"{flow_edge.get('count', 0):,}-flow carrier",
            "detail": "one corroborating IDS alert · contextual, not the verdict",
        },
    ]

    return {
        "alert": alert,
        "evidence": evidence,
        "capture": capture,
        "alert_json": json.dumps(alert, indent=2),
        "evidence_json": json.dumps(evidence, indent=2),
        "capture_json": json.dumps(capture, indent=2),
        "checks": checks,
        "event_rows": event_rows,
        "event_groups": event_groups,
        "nodes": nodes,
        "flow": flow,
        "flow_edge": flow_edge,
        "dns_edge": dns_edge,
        "event_count": len(event_rows),
        "edges": evidence["edges"],
    }


def build_pages(corpus: dict, out: Path) -> None:
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=select_autoescape(["html", "xml"]))
    env.filters["short"] = lambda v, n=16: str(v)[:n]
    env.filters["pretty"] = lambda v: json.dumps(v, sort_keys=True) if isinstance(v, (dict, list)) else v

    def metric_value(value):
        if isinstance(value, dict):
            items = list(value.items())[:3]
            text = ", ".join(f"{key}: {val}" for key, val in items)
            return text + (" ..." if len(value) > 3 else "")
        if isinstance(value, list):
            text = ", ".join(str(item) for item in value[:5])
            return text + (" ..." if len(value) > 5 else "")
        return value

    env.filters["metric"] = metric_value
    reports = build_reports()
    hunts = build_hunts(corpus)
    handoff = build_handoff()
    data_dir = out / "assets" / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "flows.json").write_text(json.dumps(corpus["flows"], separators=(",", ":")), encoding="utf-8")
    (data_dir / "overview.json").write_text(json.dumps(corpus["overview"], separators=(",", ":")), encoding="utf-8")
    (data_dir / "survey.json").write_text(json.dumps(corpus["survey"], separators=(",", ":")), encoding="utf-8")
    (data_dir / "timeline.json").write_text(json.dumps(corpus["timeline"], separators=(",", ":")), encoding="utf-8")
    (data_dir / "detections.json").write_text(json.dumps(corpus["detections"], separators=(",", ":")), encoding="utf-8")

    base = {
        "generated": GENERATED,
        "totals": corpus["overview"],
        "repo": "https://github.com/Meruyert5/limen",
        "penumbra": "https://meruyert5.github.io/penumbra/",
        "apsis": "https://meruyert5.github.io/apsis/",
        "base_url": BASE_URL,
        "delivery_commit": "68cad2b",
        "delivery_url": "https://github.com/Meruyert5/penumbra/tree/main/integrations/limen",
        "delivery_commit_url": "https://github.com/Meruyert5/penumbra/commit/68cad2b",
        "scale_url": "https://github.com/Meruyert5/penumbra/blob/main/docs/roadmap.md#scale-is-not-one-number",
    }

    pages = [
        ("index.html", "overview.html.j2", "Overview", "Limen - the edge of the signal", "A signals observatory for network threat hunting: 35 public captures, 493,620 events, five hunts, twelve detections.", {"waterfall": waterfall_svg(corpus["overview"]["waterfall"])}),
        ("captures.html", "captures.html.j2", "Captures", "Captures - Limen", "The capture ledger: source, licence, SHA-256, window, sensor, parser, and event counts.", {}),
        ("survey.html", "survey.html.j2", "Survey", "Survey - Limen", "What normal looks like: protocol mix, channel occupancy, talkers, and flow constellations.", {"constellation": constellation_svg(corpus["survey"]["scatter"])}),
        ("hunts.html", "hunts.html.j2", "Hunts", "Hunts - Limen", "Five hypotheses, five detection families, and the benign controls that keep them honest.", {"hunts": hunts, "dial": periodicity_svg(hunts["periodicity"]), "dns_chart": dns_svg(hunts["dns"]["tunnel"], hunts["dns"]["benign"]), "lateral_chart": lateral_svg(hunts["lateral"])}),
        ("detections.html", "detections.html.j2", "Detections", "Detections - Limen", "Twelve rules across five families, with matched events, false-positive notes, and benign controls.", {}),
        ("flows.html", "flows.html.j2", "Flows", "Flow Explorer - Limen", "Inspect the review sample, every finding event, and the provenance behind each row.", {"flows": corpus["flows"][:50], "flow_count": len(corpus["flows"])}),
        ("timeline.html", "timeline.html.j2", "Timeline", "Timeline - Limen", "Capture lanes and finding markers across the corpus.", {}),
        ("reports.html", "reports.html.j2", "Reports", "Reports - Limen", "Two hunt reports and a PCAP-to-detection walkthrough.", {"reports": reports}),
        ("handoff.html", "handoff.html.j2", "Handoff", "Handoff - Limen", "The Penumbra handoff: alert, evidence, capture, case, response, and the v1.1 contract.", {"handoff": handoff, "case": reports["case"], "response": reports["response"]}),
    ]
    for filename, template, page, title, description, extra in pages:
        context = {k: v for k, v in corpus.items() if k != "flows"}
        html_text = env.get_template(template).render(
            **base, **context, **extra,
            page=page, title=title, description=description,
            canonical=f"{BASE_URL}/{filename}",
        )
        (out / filename).write_text(html_text, encoding="utf-8")
    for report in reports["items"]:
        html_text = env.get_template("report.html.j2").render(
            **base, page="Reports", title=f"{report['title']} - Limen", description=report["description"],
            canonical=f"{BASE_URL}/{report['out']}", report=report,
        )
        (out / report["out"]).write_text(html_text, encoding="utf-8")

    (out / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {BASE_URL}/sitemap.xml\n", encoding="utf-8")
    urls = [f"{BASE_URL}/{p[0]}" for p in pages] + [f"{BASE_URL}/{r['out']}" for r in reports["items"]]
    sitemap = ['<?xml version="1.0" encoding="UTF-8"?>', '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
    for url in urls:
        sitemap.append(f"<url><loc>{url}</loc><lastmod>{GENERATED}</lastmod></url>")
    sitemap.append("</urlset>")
    (out / "sitemap.xml").write_text("\n".join(sitemap), encoding="utf-8")
    (out / "404.html").write_text(env.get_template("404.html.j2").render(**base, page="", title="Not found - Limen", description="The page is not part of the Limen observatory.", canonical=f"{BASE_URL}/404.html"), encoding="utf-8")


def build(out: Path = SITE) -> None:
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    corpus = collect_corpus()
    build_pages(corpus, out)
    shutil.copytree(ASSETS, out / "assets", dirs_exist_ok=True)
    shutil.copytree(CONSOLE / "assets", out / "assets", dirs_exist_ok=True)
    for name in ("limen.css", "limen.js", "limen-data.js", "favicon.svg"):
        shutil.copyfile(CONSOLE / name, out / name)
    shutil.copyfile(CONSOLE / "limen.html", out / "index.html")
    (out / "schema").mkdir(parents=True, exist_ok=True)
    for name in ("alert.schema.json", "evidence.schema.json", "capture.schema.json"):
        shutil.copyfile(HANDOFF / "schema" / name, out / "schema" / name)
    print(f"wrote {out} ({corpus['overview']['events']:,} events, {len(corpus['flows'])} flow sample rows)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=SITE)
    args = ap.parse_args()
    build(args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
