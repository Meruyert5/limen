"""Zeek log reader and normalizer.

Every event keeps the fields the Penumbra contract needs: time, actor, action,
target, source and ip. The raw log line is never copied; only the normalized
metadata is written.
"""

from __future__ import annotations

import csv
import hashlib
from datetime import UTC, datetime
from pathlib import Path

PARSER = "zeek/9.0.1"
RETENTION = (
    "Derived metadata only. Raw PCAP is not committed. Event provenance is the "
    "capture hash, the Zeek parser version, and the log uid."
)

LOG_KINDS = {
    "conn": "flow",
    "dns": "dns",
    "http": "http",
    "ssl": "tls",
    "smb_files": "smb",
    "smb_mapping": "smb",
    "ssh": "ssh",
    "kerberos": "kerberos",
}


def clean(value: str | None) -> str:
    if value in (None, "-"):
        return ""
    return value


def to_int(value: str | None) -> int:
    if value in (None, "", "-"):
        return 0
    try:
        return int(value)
    except ValueError:
        try:
            return int(float(value))
        except ValueError:
            return 0


def to_float(value: str | None) -> float:
    if value in (None, "", "-"):
        return 0.0
    try:
        return float(value)
    except ValueError:
        return 0.0


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def read_log(path: Path):
    fields: list[str] = []
    with path.open(encoding="utf-8", errors="replace", newline="") as fh:
        for raw_line in fh:
            line = raw_line.rstrip("\r\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#") or not line:
                continue
            row = next(csv.reader([line], delimiter="\t"))
            if len(row) == len(fields):
                yield dict(zip(fields, row, strict=False))


def conn_index(path: Path) -> dict[str, dict]:
    index: dict[str, dict] = {}
    if not path.exists():
        return index
    for row in read_log(path):
        uid = row.get("uid", "")
        if not uid:
            continue
        index[uid] = {
            "duration": to_float(row.get("duration")),
            "bytes_out": to_int(row.get("orig_bytes")),
            "bytes_in": to_int(row.get("resp_bytes")),
            "packets_out": to_int(row.get("orig_pkts")),
            "packets_in": to_int(row.get("resp_pkts")),
            "service": clean(row.get("service")),
            "conn_state": clean(row.get("conn_state")),
        }
    return index


def event_id(capture: str, sensor: str, logname: str, seq: int, uid: str, ts: float, src: str, sport: str, dst: str, dport: str) -> str:
    payload = f"{capture}|{sensor}|{logname}|{seq}|{uid}|{ts:.6f}|{src}|{sport}|{dst}|{dport}"
    return "evt_" + hashlib.sha256(payload.encode()).hexdigest()[:16]


def common_event(
    meta: dict,
    kind: str,
    logname: str,
    seq: int,
    row: dict,
    conn: dict[str, dict],
) -> dict:
    ts = to_float(row.get("ts"))
    src = clean(row.get("id.orig_h"))
    sport = clean(row.get("id.orig_p"))
    dst = clean(row.get("id.resp_h"))
    dport = clean(row.get("id.resp_p"))
    uid = clean(row.get("uid"))
    c = conn.get(uid, {})
    target = f"{dst}:{dport}" if dst and dport else (dst or "unknown")
    return {
        "schema": "limen.event/v1",
        "id": event_id(meta["id"], "zeek", logname, seq, uid, ts, src, sport, dst, dport),
        "ts": ts + meta["offset_seconds"],
        "time": iso(ts + meta["offset_seconds"]),
        "capture": meta["id"],
        "sensor": "zeek",
        "source": "zeek",
        "kind": kind,
        "actor": src or "unknown",
        "action": kind,
        "target": target,
        "ip": src or "unknown",
        "src_ip": src,
        "src_port": to_int(sport),
        "dst_ip": dst,
        "dst_port": to_int(dport),
        "proto": clean(row.get("proto")),
        "service": clean(row.get("service")) or c.get("service", ""),
        "duration": to_float(row.get("duration")) if logname == "conn" else c.get("duration", 0.0),
        "bytes_out": to_int(row.get("orig_bytes")) if logname == "conn" else c.get("bytes_out", 0),
        "bytes_in": to_int(row.get("resp_bytes")) if logname == "conn" else c.get("bytes_in", 0),
        "packets_out": to_int(row.get("orig_pkts")) if logname == "conn" else c.get("packets_out", 0),
        "packets_in": to_int(row.get("resp_pkts")) if logname == "conn" else c.get("packets_in", 0),
        "conn_state": clean(row.get("conn_state")) or c.get("conn_state", ""),
        "uid": uid,
        "label": meta["labels"]["traffic"],
        "scenario": meta["scenarios"][0] if meta["scenarios"] else "",
        "parser": PARSER,
        "retention": RETENTION,
    }


def flow_event(meta: dict, seq: int, row: dict, conn: dict[str, dict]) -> dict:
    return common_event(meta, "flow", "conn", seq, row, conn)


def dns_event(meta: dict, seq: int, row: dict, conn: dict[str, dict]) -> dict:
    ev = common_event(meta, "dns", "dns", seq, row, conn)
    answers = clean(row.get("answers"))
    ev.update({
        "dns_query": clean(row.get("query")),
        "qtype": clean(row.get("qtype_name")),
        "rcode": clean(row.get("rcode")),
        "answers": 0 if not answers else len([a for a in answers.split(",") if a and a != "-"]),
    })
    return ev


def http_event(meta: dict, seq: int, row: dict, conn: dict[str, dict]) -> dict:
    ev = common_event(meta, "http", "http", seq, row, conn)
    host = clean(row.get("host"))
    raw_uri = clean(row.get("uri"))
    path, _, query = raw_uri.partition("?")
    query = query.split("#", 1)[0]
    query_keys = ",".join(sorted({part.split("=", 1)[0] for part in query.split("&") if part}))
    ev.update({
        "method": clean(row.get("method")),
        "host": host,
        "uri": path.split("#", 1)[0],
        "query_keys": query_keys,
        "uri_hash": hashlib.sha256(raw_uri.encode()).hexdigest()[:16],
        "status": to_int(row.get("status_code")),
        "request_bytes": to_int(row.get("request_body_len")),
        "response_bytes": to_int(row.get("response_body_len")),
        "mime": clean(row.get("resp_mime_types")),
        "user_agent": clean(row.get("user_agent")),
    })
    if host:
        ev["target"] = host
    return ev


def tls_event(meta: dict, seq: int, row: dict, conn: dict[str, dict]) -> dict:
    ev = common_event(meta, "tls", "ssl", seq, row, conn)
    ev.update({
        "tls_version": clean(row.get("version")),
        "cipher": clean(row.get("cipher")),
        "sni": clean(row.get("server_name")),
        "ja3": clean(row.get("ja3")),
        "ja3s": clean(row.get("ja3s")),
        "subject": clean(row.get("subject")),
        "issuer": clean(row.get("issuer")),
        "validation_status": clean(row.get("validation_status")),
        "cert_chain_fps": clean(row.get("cert_chain_fps")),
        "sni_matches_cert": clean(row.get("sni_matches_cert")),
    })
    return ev


def smb_event(meta: dict, seq: int, logname: str, row: dict, conn: dict[str, dict]) -> dict:
    ev = common_event(meta, "smb", logname, seq, row, conn)
    if logname == "smb_mapping":
        path = clean(row.get("path"))
        ev.update({
            "share": path,
            "path": path,
            "smb_action": "tree_connect",
            "size": 0,
        })
    else:
        name = clean(row.get("name"))
        path = clean(row.get("path"))
        ev.update({
            "share": clean(row.get("share")),
            "path": name or path,
            "smb_action": clean(row.get("action")),
            "size": to_int(row.get("size")),
        })
    ev["target"] = f"{ev['dst_ip']}:445" if ev["dst_ip"] else "unknown"
    return ev


def events_from_log(meta: dict, log_path: Path, conn: dict[str, dict]):
    logname = log_path.stem
    kind = LOG_KINDS.get(logname)
    if not kind:
        return
    for seq, row in enumerate(read_log(log_path)):
        if logname == "conn":
            yield flow_event(meta, seq, row, conn)
        elif logname == "dns":
            yield dns_event(meta, seq, row, conn)
        elif logname == "http":
            yield http_event(meta, seq, row, conn)
        elif logname == "ssl":
            yield tls_event(meta, seq, row, conn)
        elif logname in ("smb_files", "smb_mapping"):
            yield smb_event(meta, seq, logname, row, conn)
