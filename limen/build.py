"""Build and verify the committed event corpus."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from .parse.normalize import normalize_capture, read_events

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "capture" / "sources.json"
ZEEK = ROOT / "capture" / "derived" / "zeek"
SURICATA = ROOT / "capture" / "derived" / "suricata"
EVENTS = ROOT / "data" / "events"
MANIFEST = ROOT / "data" / "manifest.json"


def epoch(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()

REQUIRED = ("id", "time", "capture", "sensor", "source", "kind", "actor", "action", "target", "ip", "parser", "retention")
CAPTURE_KEYS = (
    "id", "title", "source", "publisher", "url", "doi", "commit", "retrieved",
    "raw_file", "license", "sha256", "bytes", "window", "source_window",
    "time_basis", "offset_seconds", "sensor", "parser", "retention",
    "redistribution", "scenarios", "labels", "techniques", "notes", "focus_ip",
)


def load_sources() -> dict:
    return json.loads(SOURCES.read_text(encoding="utf-8"))


def write_corpus() -> dict:
    sources = load_sources()
    summaries = []
    total_kinds: Counter = Counter()
    total_labels: Counter = Counter()
    for meta in sources["captures"]:
        zeek_dir = ZEEK / meta["id"]
        if not (zeek_dir / "conn.log").exists():
            raise FileNotFoundError(f"{zeek_dir}/conn.log missing; run capture/sensors.py first")
        summary = normalize_capture(meta, zeek_dir, SURICATA / meta["id"], EVENTS)
        capture = {k: meta[k] for k in CAPTURE_KEYS if k in meta}
        capture.update(summary)
        summaries.append(capture)
        total_kinds.update(summary["kinds"])
        total_labels.update(summary["labels"])
        print(f"{meta['id']}: {summary['events']:,} events -> {summary['file_bytes']:,} bytes")
    manifest = {
        "schema": "limen.dataset/v1",
        "generated": sources["generated"],
        "sensor_config_sha256": sources["sensor_config_sha256"],
        "captures": summaries,
        "totals": {
            "captures": len(summaries),
            "events": sum(s["events"] for s in summaries),
            "kinds": dict(sorted(total_kinds.items())),
            "labels": dict(sorted(total_labels.items())),
            "scenarios": sorted({x for s in summaries for x in s["scenarios"]}),
            "techniques": sorted({x for s in summaries for x in s["techniques"]}),
            "raw_bytes": sum(s["bytes"] for s in summaries),
            "event_bytes": sum(s["file_bytes"] for s in summaries),
        },
    }
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {MANIFEST} ({manifest['totals']['events']:,} events)")
    return manifest


def check_corpus() -> dict:
    sources = load_sources()
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if manifest.get("schema") != "limen.dataset/v1":
        raise SystemExit("data/manifest.json has the wrong schema")
    if manifest.get("sensor_config_sha256") != sources.get("sensor_config_sha256"):
        raise SystemExit("sensor config hash drift")
    by_id = {c["id"]: c for c in manifest["captures"]}
    if len(by_id) != len(manifest["captures"]):
        raise SystemExit("duplicate capture ids in data/manifest.json")
    if set(by_id) != {c["id"] for c in sources["captures"]}:
        raise SystemExit("capture set differs from capture/sources.json")

    total_kinds: Counter = Counter()
    total_labels: Counter = Counter()
    total_events = 0
    for meta in sources["captures"]:
        summary = by_id[meta["id"]]
        for key in ("sha256", "bytes", "window", "source_window", "time_basis", "offset_seconds", "sensor", "parser", "license"):
            if summary.get(key) != meta.get(key):
                raise SystemExit(f"{meta['id']}: {key} drift")
        path = EVENTS / f"{meta['id']}.ndjson.gz"
        if not path.exists():
            raise SystemExit(f"{path} missing")
        digest = hashlib.sha256()
        count = 0
        kinds: Counter = Counter()
        labels: Counter = Counter()
        seen: set[str] = set()
        first = None
        last = None
        with gzip.open(path, "rb") as fh:
            for line in fh:
                if not line.strip():
                    continue
                digest.update(line)
                event = json.loads(line)
                for key in REQUIRED:
                    if key not in event or event[key] in ("", None):
                        raise SystemExit(f"{path}: event missing {key}")
                if event["capture"] != meta["id"]:
                    raise SystemExit(f"{path}: event capture mismatch")
                if event["id"] in seen:
                    raise SystemExit(f"{path}: duplicate event id {event['id']}")
                seen.add(event["id"])
                if not (epoch(meta["window"]["from"]) - 2 <= epoch(event["time"]) <= epoch(meta["window"]["to"]) + 2):
                    raise SystemExit(f"{path}: event outside window: {event['time']}")
                kinds[event["kind"]] += 1
                labels[event.get("label", "")] += 1
                first = event["time"] if first is None or event["time"] < first else first
                last = event["time"] if last is None or event["time"] > last else last
                count += 1
        if digest.hexdigest() != summary["events_sha256"]:
            raise SystemExit(f"{path}: uncompressed hash drift")
        if count != summary["events"]:
            raise SystemExit(f"{path}: event count {count} != {summary['events']}")
        if dict(sorted(kinds.items())) != summary["kinds"]:
            raise SystemExit(f"{path}: kind counts drift")
        if dict(sorted(labels.items())) != summary["labels"]:
            raise SystemExit(f"{path}: label counts drift")
        if first != summary["first_event"] or last != summary["last_event"]:
            raise SystemExit(f"{path}: event window drift")
        total_events += count
        total_kinds.update(kinds)
        total_labels.update(labels)

    totals = manifest["totals"]
    if totals["events"] != total_events:
        raise SystemExit("total event count drift")
    if totals["kinds"] != dict(sorted(total_kinds.items())):
        raise SystemExit("total kind counts drift")
    if totals["labels"] != dict(sorted(total_labels.items())):
        raise SystemExit("total label counts drift")
    print(f"corpus ok: {len(by_id)} captures, {total_events:,} events")
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.write:
        write_corpus()
    elif args.check:
        check_corpus()
    else:
        ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
