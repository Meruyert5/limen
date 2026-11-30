"""Suricata eve.json alert reader."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

PARSER = "suricata/8.0.8"
RETENTION = (
    "Derived alert metadata only. Raw PCAP is not committed. Event provenance "
    "is the capture hash, the Suricata parser version, and the flow id."
)
SEVERITY = {1: "high", 2: "medium", 3: "low", 4: "low"}


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_ts(value: str) -> float:
    value = value.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()


def event_id(capture: str, seq: int, flow_id: str, signature_id: int, timestamp: str, src: str, dst: str) -> str:
    payload = f"{capture}|suricata|{seq}|{flow_id}|{signature_id}|{timestamp}|{src}|{dst}"
    return "evt_" + hashlib.sha256(payload.encode()).hexdigest()[:16]


def alerts(meta: dict, eve_path: Path):
    if not eve_path.exists():
        return
    with eve_path.open(encoding="utf-8", errors="replace") as fh:
        for seq, line in enumerate(fh):
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("event_type") != "alert":
                continue
            alert = record.get("alert", {})
            flow = record.get("flow", {})
            src = record.get("src_ip", "")
            dst = record.get("dest_ip", "")
            sport = record.get("src_port", 0)
            dport = record.get("dest_port", 0)
            timestamp = record.get("timestamp", "")
            try:
                ts = parse_ts(timestamp)
            except (ValueError, TypeError):
                continue
            flow_id = str(record.get("flow_id", ""))
            signature_id = int(alert.get("signature_id", 0) or 0)
            severity = SEVERITY.get(int(alert.get("severity", 3) or 3), "low")
            yield {
                "schema": "limen.event/v1",
                "id": event_id(meta["id"], seq, flow_id, signature_id, timestamp, src, dst),
                "ts": ts + meta["offset_seconds"],
                "time": iso(ts + meta["offset_seconds"]),
                "capture": meta["id"],
                "sensor": "suricata",
                "source": "suricata",
                "kind": "ids",
                "actor": src or "unknown",
                "action": "alert",
                "target": f"{dst}:{dport}" if dst and dport else (dst or "unknown"),
                "ip": src or "unknown",
                "src_ip": src,
                "src_port": int(sport or 0),
                "dst_ip": dst,
                "dst_port": int(dport or 0),
                "proto": str(record.get("proto", "")).lower(),
                "service": record.get("app_proto", "") or "",
                "duration": float(flow.get("age", 0) or 0),
                "bytes_out": int(flow.get("bytes_toserver", 0) or 0),
                "bytes_in": int(flow.get("bytes_toclient", 0) or 0),
                "packets_out": int(flow.get("pkts_toserver", 0) or 0),
                "packets_in": int(flow.get("pkts_toclient", 0) or 0),
                "signature": alert.get("signature", ""),
                "signature_id": signature_id,
                "category": alert.get("category", ""),
                "severity": severity,
                "ids_action": alert.get("action", ""),
                "flow_id": flow_id,
                "uid": flow_id,
                "label": meta["labels"]["traffic"],
                "scenario": meta["scenarios"][0] if meta["scenarios"] else "",
                "parser": PARSER,
                "retention": RETENTION,
            }
