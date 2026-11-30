"""Turn one capture's Zeek and Suricata output into committed events."""

from __future__ import annotations

import gzip
import hashlib
import json
from collections import Counter
from pathlib import Path

from .suricata import alerts
from .zeek import conn_index, events_from_log

LOG_ORDER = ["conn", "dns", "http", "ssl", "smb_files", "smb_mapping"]


def normalize_capture(meta: dict, zeek_dir: Path, suricata_dir: Path, out_dir: Path) -> dict:
    conn = conn_index(zeek_dir / "conn.log")
    events: list[dict] = []
    for logname in LOG_ORDER:
        path = zeek_dir / f"{logname}.log"
        if path.exists():
            events.extend(events_from_log(meta, path, conn))
    events.extend(alerts(meta, suricata_dir / "eve.json"))
    events.sort(key=lambda e: (e["time"], e["id"]))

    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{meta['id']}.ndjson.gz"
    digest = hashlib.sha256()
    kinds: Counter = Counter()
    labels: Counter = Counter()
    first = None
    last = None
    with gzip.GzipFile(filename=str(out), mode="wb", mtime=0, compresslevel=6) as gz:
        for event in events:
            line = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            payload = (line + "\n").encode("utf-8")
            digest.update(payload)
            gz.write(payload)
            kinds[event["kind"]] += 1
            labels[event.get("label", "")] += 1
            first = event["time"] if first is None or event["time"] < first else first
            last = event["time"] if last is None or event["time"] > last else last

    return {
        "events": len(events),
        "events_sha256": digest.hexdigest(),
        "file_bytes": out.stat().st_size,
        "kinds": dict(sorted(kinds.items())),
        "labels": dict(sorted(labels.items())),
        "first_event": first,
        "last_event": last,
    }


def read_events(path: Path):
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                yield json.loads(line)
