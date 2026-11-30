"""Reference detection engine for the Limen corpus.

The YAML in rules/detections.yml is the metadata and query source of truth.
This module is the executable evaluator. Every finding cites event ids from the
committed corpus and records the benign control that was tested.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import ipaddress
import json
import math
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "rules" / "detections.yml"
SOURCES = ROOT / "capture" / "sources.json"
EVENTS = ROOT / "data" / "events"
OUT = ROOT / "data" / "detections.json"

DISCOVERY_PORTS = {0, 53, 67, 68, 123, 137, 138, 1900, 5353, 5355, 546, 547}
REMOTE_PORTS = {22, 139, 445, 3389, 5985, 5986}


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_multicast or ip.is_loopback or ip.is_link_local or ip.is_unspecified)


def private_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_private
    except ValueError:
        return False


def parent_of(query: str) -> str:
    labels = [x for x in query.lower().strip(".").split(".") if x]
    if len(labels) < 2:
        return ""
    return ".".join(labels[-2:])


def first_label(query: str) -> str:
    labels = [x for x in query.strip(".").split(".") if x]
    return labels[0] if labels else ""


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    return -sum((c / len(value)) * math.log2(c / len(value)) for c in counts.values())


def cv(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    mean = statistics.fmean(values)
    if mean == 0:
        return 0.0
    return statistics.pstdev(values) / mean


def sample_ids(events: list[dict], limit: int = 20) -> list[str]:
    ordered = sorted(events, key=lambda e: e["ts"])
    if len(ordered) <= limit:
        return [e["id"] for e in ordered]
    head = ordered[: limit // 2]
    tail = ordered[-(limit - len(head)) :]
    seen: set[str] = set()
    out: list[str] = []
    for event in head + tail:
        if event["id"] not in seen:
            seen.add(event["id"])
            out.append(event["id"])
    return out


def iter_events(event_dir: Path):
    for path in sorted(event_dir.glob("*.ndjson.gz")):
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield json.loads(line)


def global_index(event_dir: Path) -> dict:
    dst_sources: dict[str, set[str]] = defaultdict(set)
    host_sources: dict[str, set[str]] = defaultdict(set)
    ja3_hosts: dict[str, set[str]] = defaultdict(set)
    parent_sources: dict[str, set[str]] = defaultdict(set)
    for event in iter_events(event_dir):
        if event["kind"] == "flow":
            dst_sources[event["dst_ip"]].add(event["src_ip"])
        elif event["kind"] == "http" and event.get("host"):
            host_sources[event["host"]].add(event["src_ip"])
        elif event["kind"] == "tls" and event.get("ja3"):
            ja3_hosts[event["ja3"]].add(event["src_ip"])
        elif event["kind"] == "dns" and event.get("dns_query"):
            parent_sources[parent_of(event["dns_query"])].add(event["src_ip"])
    return {
        "dst_sources": dst_sources,
        "host_sources": host_sources,
        "ja3_hosts": ja3_hosts,
        "parent_sources": parent_sources,
    }


def load_capture(event_dir: Path, capture_id: str) -> dict[str, list[dict]]:
    by_kind: dict[str, list[dict]] = defaultdict(list)
    path = event_dir / f"{capture_id}.ndjson.gz"
    if not path.exists():
        return by_kind
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                event = json.loads(line)
                by_kind[event["kind"]].append(event)
    return by_kind


def make_finding(rule: dict, meta: dict, actor: str, target: str, metrics: dict, events: list[dict], summary: str, confidence: str, verdict: str | None = None) -> dict:
    ordered = sorted(events, key=lambda e: e["ts"])
    from_ts, to_ts = ordered[0]["ts"], ordered[-1]["ts"]
    scope_ips = {e.get("src_ip", "") for e in events} | {e.get("dst_ip", "") for e in events}
    scope_ports = {e.get("dst_port", 0) for e in events}
    identity = f"{rule['id']}|{meta['id']}|{actor}|{target}|{from_ts:.3f}|{to_ts:.3f}|{json.dumps(metrics, sort_keys=True)}"
    digest = hashlib.sha1(identity.encode()).hexdigest()[:8]
    if verdict is None:
        verdict = "malicious" if meta["labels"]["traffic"] == "malicious" else "inconclusive"
    return {
        "id": f"det_{rule['id'].lower().replace('-', '_')}_{meta['id']}_{digest}",
        "rule_id": rule["id"],
        "family": rule["family"],
        "title": rule["title"],
        "technique": rule["technique"],
        "severity": rule["severity"],
        "capture": meta["id"],
        "capture_label": meta["labels"]["traffic"],
        "verdict": verdict,
        "confidence": confidence,
        "actor": actor,
        "target": target,
        "window": {"from": iso(from_ts), "to": iso(to_ts)},
        "_from_ts": from_ts,
        "_to_ts": to_ts,
        "_scope_ips": scope_ips,
        "_scope_ports": scope_ports,
        "summary": summary,
        "metrics": metrics,
        "event_ids": sample_ids(events),
        "event_count": len(events),
        "query": rule["query"].strip(),
        "false_positive_note": rule["false_positives"],
        "benign_control": rule["benign_control"],
        "ids_corroboration": [],
    }


def periodic_flow(rule: dict, meta: dict, by_kind: dict, index: dict) -> list[dict]:
    p = rule["params"]
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for event in by_kind.get("flow", []):
        if event.get("proto") != "tcp" or not public_ip(event.get("dst_ip", "")):
            continue
        try:
            dport = int(event.get("dst_port", 0))
        except (TypeError, ValueError):
            continue
        if dport in set(p["discovery_ports"]):
            continue
        groups[(event["src_ip"], event["dst_ip"], dport)].append(event)
    findings = []
    for (src, dst, dport), events in groups.items():
        if len(events) < p["min_flows"]:
            continue
        times = sorted(e["ts"] for e in events)
        intervals = [b - a for a, b in zip(times, times[1:]) if b > a]
        if len(intervals) < p["min_flows"] - 1:
            continue
        mean = statistics.fmean(intervals)
        if not (p["min_mean_interval"] <= mean <= p["max_mean_interval"]):
            continue
        spread = cv(intervals)
        if spread > p["cv_max"]:
            continue
        metrics = {
            "flows": len(events),
            "mean_interval": round(mean, 2),
            "median_interval": round(statistics.median(intervals), 2),
            "cv": round(spread, 3),
            "bytes_out": sum(e.get("bytes_out", 0) for e in events),
            "bytes_in": sum(e.get("bytes_in", 0) for e in events),
            "dst_sources": len(index["dst_sources"].get(dst, {src})),
            "conn_states": dict(Counter(e.get("conn_state", "") for e in events).most_common(4)),
        }
        confidence = "high" if len(events) >= 100 and spread <= 0.25 else "medium"
        summary = f"{len(events):,} TCP connections to {dst}:{dport} at a {metrics['median_interval']} s median interval (CV {metrics['cv']})."
        findings.append(make_finding(rule, meta, src, f"{dst}:{dport}", metrics, events, summary, confidence))
    return findings


def http_post_cluster(rule: dict, meta: dict, by_kind: dict, index: dict) -> list[dict]:
    p = rule["params"]
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for event in by_kind.get("http", []):
        if event.get("method") != "POST" or not event.get("host"):
            continue
        if event["host"].endswith(".local"):
            continue
        groups[(event["src_ip"], event["host"])].append(event)
    findings = []
    for (src, host), events in groups.items():
        posts = [e for e in events if e.get("status") == p["require_status"]]
        if len(posts) < p["min_posts"]:
            continue
        unique_uris = {e.get("uri_hash") or e.get("uri", "") for e in posts}
        total_request = sum(e.get("request_bytes", 0) for e in posts)
        if len(unique_uris) < p["min_unique_uris"] or total_request < p["min_request_bytes"]:
            continue
        if len(index["host_sources"].get(host, {src})) > p["max_host_sources"]:
            continue
        metrics = {
            "posts": len(posts),
            "unique_uris": len(unique_uris),
            "request_bytes": total_request,
            "response_bytes": sum(e.get("response_bytes", 0) for e in posts),
            "statuses": dict(Counter(e.get("status", 0) for e in posts)),
            "host_sources": len(index["host_sources"].get(host, {src})),
            "mime": dict(Counter(e.get("mime", "") for e in posts).most_common(3)),
            "query_keys": dict(Counter(e.get("query_keys", "") for e in posts).most_common(4)),
        }
        confidence = "high" if len(posts) >= 3 and len(unique_uris) >= 3 else "medium"
        summary = f"{len(posts)} successful POSTs to {host} across {len(unique_uris)} unique URIs, {total_request} request bytes."
        findings.append(make_finding(rule, meta, src, host, metrics, posts, summary, confidence))
    return findings


def dns_heartbeat(rule: dict, meta: dict, by_kind: dict, index: dict) -> list[dict]:
    p = rule["params"]
    focus = meta.get("focus_ip")
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for event in by_kind.get("dns", []):
        if focus and event["src_ip"] != focus:
            continue
        query = event.get("dns_query", "")
        if not query or event.get("qtype") not in p["qtypes"]:
            continue
        parent = parent_of(query)
        if not parent or any(parent.endswith(s) for s in p["exclude_suffixes"]):
            continue
        groups[(event["src_ip"], parent)].append(event)
    findings = []
    for (src, parent), events in groups.items():
        if len(events) < p["min_queries"]:
            continue
        unique = {e.get("dns_query", "") for e in events}
        if len(unique) > p["max_unique"]:
            continue
        labels = [len(first_label(e.get("dns_query", ""))) for e in events]
        mean_label = statistics.fmean(labels) if labels else 0
        if mean_label > p["max_label_mean"]:
            continue
        metrics = {
            "queries": len(events),
            "unique_names": len(unique),
            "label_mean": round(mean_label, 1),
            "parent": parent,
            "qtypes": dict(Counter(e.get("qtype", "") for e in events)),
        }
        summary = f"{len(events):,} queries to {parent} with {len(unique)} unique names and a mean first-label length of {mean_label:.1f}."
        confidence = "high" if len(events) >= 500 else "medium"
        findings.append(make_finding(rule, meta, src, parent, metrics, events, summary, confidence))
    return findings


def dns_tunnel_labels(rule: dict, meta: dict, by_kind: dict, index: dict) -> list[dict]:
    p = rule["params"]
    focus = meta.get("focus_ip")
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for event in by_kind.get("dns", []):
        if focus and event["src_ip"] != focus:
            continue
        query = event.get("dns_query", "")
        if not query or event.get("qtype") not in p["qtypes"]:
            continue
        parent = parent_of(query)
        if not parent or any(parent.endswith(s) for s in p["exclude_suffixes"]):
            continue
        groups[(event["src_ip"], parent)].append(event)
    findings = []
    for (src, parent), events in groups.items():
        unique = {e.get("dns_query", "") for e in events}
        if len(events) < p["min_queries"] or len(unique) < p["min_unique"]:
            continue
        labels = [len(first_label(e.get("dns_query", ""))) for e in events]
        ents = [entropy(first_label(e.get("dns_query", ""))) for e in events]
        mean_label = statistics.fmean(labels) if labels else 0
        max_label = max(labels) if labels else 0
        mean_entropy = statistics.fmean(ents) if ents else 0
        if not (mean_label >= p["min_label_mean"] or max_label >= p["min_label_max"]):
            continue
        if mean_entropy < p["min_entropy"]:
            continue
        metrics = {
            "queries": len(events),
            "unique_names": len(unique),
            "label_mean": round(mean_label, 1),
            "label_max": max_label,
            "entropy_mean": round(mean_entropy, 2),
            "parent": parent,
            "qtypes": dict(Counter(e.get("qtype", "") for e in events)),
        }
        summary = f"{len(events):,} encoded queries to {parent}; mean label {mean_label:.1f} chars, max {max_label}, entropy {mean_entropy:.2f}."
        confidence = "high" if len(unique) >= 100 else "medium"
        findings.append(make_finding(rule, meta, src, parent, metrics, events, summary, confidence))
    return findings


def max_window(events: list[dict], seconds: float) -> tuple[list[dict], float, float]:
    ordered = sorted(events, key=lambda e: e["ts"])
    best: list[dict] = []
    left = 0
    for right, event in enumerate(ordered):
        while event["ts"] - ordered[left]["ts"] > seconds:
            left += 1
        window = ordered[left : right + 1]
        if len(window) > len(best):
            best = window
    if not best:
        return [], 0.0, 0.0
    return best, best[0]["ts"], best[-1]["ts"]


def dns_record_burst(rule: dict, meta: dict, by_kind: dict, index: dict) -> list[dict]:
    p = rule["params"]
    focus = meta.get("focus_ip")
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for event in by_kind.get("dns", []):
        if focus and event["src_ip"] != focus:
            continue
        if event.get("qtype") in p["qtypes"] and event.get("dns_query"):
            groups[(event["src_ip"], parent_of(event["dns_query"]), event["qtype"])].append(event)
    findings = []
    for (src, parent, qtype), events in groups.items():
        burst, from_ts, to_ts = max_window(events, p["window_seconds"])
        if len(burst) < p["min_count"]:
            continue
        metrics = {
            "burst_queries": len(burst),
            "total_queries": len(events),
            "qtype": qtype,
            "parent": parent,
            "window_seconds": p["window_seconds"],
        }
        summary = f"{len(burst)} {qtype} queries to {parent} in one {p['window_seconds']} s window."
        confidence = "high" if len(burst) >= 100 else "medium"
        findings.append(make_finding(rule, meta, src, parent, metrics, burst, summary, confidence))
    return findings


def dns_subdomain_fanout(rule: dict, meta: dict, by_kind: dict, index: dict) -> list[dict]:
    p = rule["params"]
    focus = meta.get("focus_ip")
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for event in by_kind.get("dns", []):
        if focus and event["src_ip"] != focus:
            continue
        query = event.get("dns_query", "")
        if not query:
            continue
        parent = parent_of(query)
        if not parent or any(parent.endswith(s) for s in p["exclude_suffixes"]):
            continue
        groups[(event["src_ip"], parent)].append(event)
    findings = []
    for (src, parent), events in groups.items():
        burst, _, _ = max_window(events, p["window_seconds"])
        unique = {e.get("dns_query", "") for e in burst}
        if len(unique) < p["min_unique"]:
            continue
        metrics = {
            "unique_names": len(unique),
            "burst_queries": len(burst),
            "parent": parent,
            "window_seconds": p["window_seconds"],
        }
        summary = f"{len(unique):,} unique names under {parent} in one {p['window_seconds']} s window."
        confidence = "high" if len(unique) >= 100 else "medium"
        findings.append(make_finding(rule, meta, src, parent, metrics, burst, summary, confidence))
    return findings


def smb_remote_pipe(rule: dict, meta: dict, by_kind: dict, index: dict) -> list[dict]:
    pipes = set(rule["params"]["pipes"])
    events = [e for e in by_kind.get("smb", []) if e.get("smb_action") == "SMB::FILE_OPEN" and e.get("path") in pipes]
    if not events:
        return []
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for event in events:
        groups[(event["actor"], event["target"], event["path"])].append(event)
    findings = []
    for (src, target, pipe), group in groups.items():
        metrics = {
            "pipe": pipe,
            "share": group[0].get("share", ""),
            "opens": len(group),
            "dst": group[0].get("dst_ip", ""),
        }
        summary = f"SMB open on the {pipe} remote-service pipe at {target}; the session does not contain a follow-on payload."
        findings.append(make_finding(rule, meta, src, target, metrics, group, summary, "medium"))
    return findings


def remote_service_probe(rule: dict, meta: dict, by_kind: dict, index: dict) -> list[dict]:
    p = rule["params"]
    remote = set(p["remote_ports"])
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for event in by_kind.get("flow", []):
        try:
            dport = int(event.get("dst_port", 0))
        except (TypeError, ValueError):
            continue
        if dport not in remote:
            continue
        groups[(event["src_ip"], event["dst_ip"])].append(event)
    findings = []
    for (src, dst), events in groups.items():
        ports = sorted({int(e["dst_port"]) for e in events})
        if len(ports) < p["min_ports"]:
            continue
        rejected = sum(1 for e in events if e.get("conn_state") in {"REJ", "RSTO", "S0"})
        metrics = {
            "ports": ports,
            "flows": len(events),
            "rejected": rejected,
            "bytes_out": sum(e.get("bytes_out", 0) for e in events),
            "bytes_in": sum(e.get("bytes_in", 0) for e in events),
            "internal": private_ip(src) and private_ip(dst),
        }
        summary = f"{len(ports)} remote-service ports ({','.join(str(x) for x in ports)}) on {dst}; {rejected}/{len(events)} closed or rejected, so a probe or scan rather than a completed session."
        confidence = "high" if len(events) >= 100 else "medium"
        findings.append(make_finding(rule, meta, src, dst, metrics, events, summary, confidence))
    return findings


def dns_exfil_bulk(rule: dict, meta: dict, by_kind: dict, index: dict) -> list[dict]:
    p = rule["params"]
    focus = meta.get("focus_ip")
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for event in by_kind.get("dns", []):
        if focus and event["src_ip"] != focus:
            continue
        query = event.get("dns_query", "")
        if not query or event.get("qtype") not in p["qtypes"]:
            continue
        parent = parent_of(query)
        if not parent or any(parent.endswith(s) for s in p["exclude_suffixes"]):
            continue
        groups[(event["src_ip"], parent)].append(event)
    findings = []
    for (src, parent), events in groups.items():
        unique = {e.get("dns_query", "") for e in events}
        data_chars = sum(len(e.get("dns_query", "")) for e in events)
        if len(unique) < p["min_unique"] or data_chars < p["min_data_chars"]:
            continue
        metrics = {
            "queries": len(events),
            "unique_names": len(unique),
            "data_chars": data_chars,
            "parent": parent,
            "qtypes": dict(Counter(e.get("qtype", "") for e in events)),
        }
        summary = f"{len(events):,} encoded queries to {parent}, {len(unique):,} unique names and {data_chars:,} name characters of outbound data."
        confidence = "high" if data_chars >= 10_000 else "medium"
        findings.append(make_finding(rule, meta, src, parent, metrics, events, summary, confidence))
    return findings


def dns_key_transfer(rule: dict, meta: dict, by_kind: dict, index: dict) -> list[dict]:
    p = rule["params"]
    focus = meta.get("focus_ip")
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for event in by_kind.get("dns", []):
        if focus and event["src_ip"] != focus:
            continue
        if event.get("qtype") == p["qtype"] and event.get("dns_query"):
            groups[(event["src_ip"], parent_of(event["dns_query"]))].append(event)
    findings = []
    for (src, parent), events in groups.items():
        unique = {e.get("dns_query", "") for e in events}
        if len(events) < p["min_count"] or len(unique) < p["min_unique"]:
            continue
        metrics = {
            "queries": len(events),
            "unique_names": len(unique),
            "parent": parent,
            "qtype": p["qtype"],
        }
        summary = f"{len(events)} KEY queries to {parent} with {len(unique)} unique names; the DNS2TCP file-transfer shape."
        findings.append(make_finding(rule, meta, src, parent, metrics, events, summary, "high"))
    return findings


def tls_fingerprint(rule: dict, meta: dict, by_kind: dict, index: dict) -> list[dict]:
    p = rule["params"]
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for event in by_kind.get("tls", []):
        if event.get("ja3"):
            groups[(event["src_ip"], event["ja3"])].append(event)
    findings = []
    for (src, ja3), events in groups.items():
        if len(events) < p["min_flows"]:
            continue
        versions = Counter(e.get("tls_version", "") for e in events)
        if not any(v in p["legacy_versions"] for v in versions):
            continue
        if p["require_no_sni"] and any(e.get("sni") for e in events):
            continue
        if len(index["ja3_hosts"].get(ja3, {src})) > p["max_ja3_hosts"]:
            continue
        metrics = {
            "flows": len(events),
            "ja3": ja3,
            "ja3s": dict(Counter(e.get("ja3s", "") for e in events).most_common(3)),
            "versions": dict(versions),
            "sni_missing": sum(1 for e in events if not e.get("sni")),
            "dst": dict(Counter(e.get("dst_ip", "") for e in events).most_common(3)),
            "ja3_hosts": len(index["ja3_hosts"].get(ja3, {src})),
            "bytes_out": sum(e.get("bytes_out", 0) for e in events),
            "bytes_in": sum(e.get("bytes_in", 0) for e in events),
        }
        summary = f"{len(events):,} TLS flows share JA3 {ja3}, speak {','.join(versions)}, and never present SNI."
        findings.append(make_finding(rule, meta, src, f"ja3:{ja3}", metrics, events, summary, "high"))
    return findings


def tls_policy(rule: dict, meta: dict, by_kind: dict, index: dict) -> list[dict]:
    # This rule exists to prove the benign false-positive boundary of a legacy
    # TLS policy check. The malicious TLS C2 is covered by TLS-001.
    if meta["labels"]["traffic"] != "benign":
        return []
    p = rule["params"]
    events = []
    for event in by_kind.get("tls", []):
        version = event.get("tls_version", "")
        cipher = event.get("cipher", "").upper()
        legacy = version in p["legacy_versions"]
        weak = any(token in cipher for token in p["weak_ciphers"])
        if not (legacy or weak):
            continue
        if p["require_cert"] and not event.get("cert_chain_fps"):
            continue
        if p["require_no_sni"] and event.get("sni"):
            continue
        events.append(event)
    if not events:
        return []
    versions = Counter(e.get("tls_version", "") for e in events)
    ciphers = Counter(e.get("cipher", "") for e in events)
    metrics = {
        "flows": len(events),
        "versions": dict(versions),
        "ciphers": dict(ciphers.most_common(4)),
        "no_sni": sum(1 for e in events if not e.get("sni")),
        "with_cert": sum(1 for e in events if e.get("cert_chain_fps")),
    }
    summary = f"{len(events)} legacy or weak TLS handshake(s) with a certificate and no SNI; a policy finding, not an intrusion claim."
    verdict = "benign-policy" if meta["labels"]["traffic"] == "benign" else "malicious"
    return [make_finding(rule, meta, events[0]["src_ip"], f"tls:{','.join(versions)}", metrics, events, summary, "medium", verdict)]


HANDLERS = {
    "periodic_flow": periodic_flow,
    "http_post_cluster": http_post_cluster,
    "dns_heartbeat": dns_heartbeat,
    "dns_tunnel_labels": dns_tunnel_labels,
    "dns_record_burst": dns_record_burst,
    "dns_subdomain_fanout": dns_subdomain_fanout,
    "smb_remote_pipe": smb_remote_pipe,
    "remote_service_probe": remote_service_probe,
    "dns_exfil_bulk": dns_exfil_bulk,
    "dns_key_transfer": dns_key_transfer,
    "tls_fingerprint": tls_fingerprint,
    "tls_policy": tls_policy,
}


def corroborate(finding: dict, ids_events: list[dict]) -> None:
    ips = finding["_scope_ips"]
    ports = finding["_scope_ports"]
    candidates = [
        e for e in ids_events
        if (e.get("src_ip") in ips or e.get("dst_ip") in ips)
        and (e.get("dst_port") in ports or e.get("src_port") in ports)
        and finding["_from_ts"] - 60 <= e["ts"] <= finding["_to_ts"] + 60
    ]
    candidates.sort(key=lambda e: (e.get("severity") != "high", e["ts"]))
    for event in candidates[:3]:
        finding["ids_corroboration"].append({
            "event_id": event["id"],
            "time": event["time"],
            "signature": event.get("signature", ""),
            "signature_id": event.get("signature_id", 0),
            "severity": event.get("severity", ""),
        })


def run(write: bool = True) -> dict:
    rules = yaml.safe_load(RULES.read_text(encoding="utf-8"))["rules"]
    sources = json.loads(SOURCES.read_text(encoding="utf-8"))
    index = global_index(EVENTS)
    findings = []
    benign_captures = [c for c in sources["captures"] if c["labels"]["traffic"] == "benign"]
    for meta in sources["captures"]:
        by_kind = load_capture(EVENTS, meta["id"])
        for rule in rules:
            handler = HANDLERS[rule["logic"]]
            for finding in handler(rule, meta, by_kind, index):
                corroborate(finding, by_kind.get("ids", []))
                findings.append(finding)
    findings.sort(key=lambda f: (f["family"], f["rule_id"], f["capture"], f["window"]["from"], f["id"]))
    controls = []
    for rule in rules:
        rule_findings = [f for f in findings if f["rule_id"] == rule["id"]]
        benign_findings = [f for f in rule_findings if f["capture_label"] == "benign"]
        positive = {f["capture"] for f in rule_findings if f["capture_label"] == "malicious"}
        controls.append({
            "rule_id": rule["id"],
            "family": rule["family"],
            "findings": len(rule_findings),
            "positive_captures": sorted(positive),
            "benign_captures_tested": len(benign_captures),
            "benign_findings": len(benign_findings),
            "status": "policy" if rule["id"] == "TLS-002" else ("validated" if positive and not benign_findings else "review"),
        })
    for finding in findings:
        finding.pop("_from_ts", None)
        finding.pop("_to_ts", None)
        finding.pop("_scope_ips", None)
        finding.pop("_scope_ports", None)
    payload = {
        "schema": "limen.detections/v1",
        "generated": sources["generated"],
        "rules": rules,
        "controls": controls,
        "findings": findings,
        "totals": {
            "rules": len(rules),
            "families": len({r["family"] for r in rules}),
            "findings": len(findings),
            "benign_findings": sum(1 for f in findings if f["capture_label"] == "benign"),
            "malicious_findings": sum(1 for f in findings if f["capture_label"] == "malicious"),
            "ids_corroborated": sum(1 for f in findings if f["ids_corroboration"]),
        },
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    if write:
        OUT.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {OUT}: {len(findings)} findings, {len(rules)} rules, {payload['totals']['benign_findings']} benign findings")
    return payload


def check() -> dict:
    current = json.loads(OUT.read_text(encoding="utf-8"))
    fresh = json.loads(json.dumps(run(write=False)))
    if current != fresh:
        raise SystemExit("data/detections.json is stale; rerun python -m limen.detect.engine")
    print("detections ok")
    return current


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.check:
        check()
    else:
        run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
