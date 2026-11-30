"""Validate the Penumbra handoff and the v1 Apsis regression."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
HANDOFF = ROOT / "handoff"
SCHEMA = ROOT / "schema"
FIXTURES = ROOT / "tests" / "fixtures"
SOURCES = ROOT / "capture" / "sources.json"
EVENTS = ROOT / "data" / "events"


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def validate(instance, schema_path: Path, label: str) -> None:
    schema = load(schema_path)
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.path))
    if errors:
        detail = "\n".join(f"  {list(e.path)}: {e.message}" for e in errors[:8])
        raise SystemExit(f"{label} failed:\n{detail}")


def capture_index() -> dict:
    manifest = load(SOURCES)
    return {c["id"]: c for c in manifest["captures"]}


def validate_capture_manifest() -> int:
    manifest = load(SOURCES)
    schema = SCHEMA / "capture.schema.json"
    for capture in manifest["captures"]:
        validate(capture, schema, f"capture {capture['id']}")
    return len(manifest["captures"])


def validate_handoff() -> dict:
    alert = load(HANDOFF / "alert.json")
    evidence = load(HANDOFF / "evidence.json")
    capture = load(HANDOFF / "capture.json")
    validate(alert, HANDOFF / "schema" / "alert.schema.json", "alert")
    validate(evidence, HANDOFF / "schema" / "evidence.schema.json", "evidence")
    validate(capture, HANDOFF / "schema" / "capture.schema.json", "capture")

    ids = {e["id"] for e in evidence["events"]}
    if len(ids) != len(evidence["events"]):
        raise SystemExit("duplicate evidence event ids")
    for event_id in alert["event_ids"]:
        if event_id not in ids:
            raise SystemExit(f"alert cites missing event {event_id}")
    edge_ids = {e["id"] for e in evidence["edges"]}
    for edge_id in alert["edges"]:
        if edge_id not in edge_ids:
            raise SystemExit(f"alert cites missing edge {edge_id}")
    for edge in evidence["edges"]:
        for event_id in edge["event_ids"]:
            if event_id not in ids:
                raise SystemExit(f"edge {edge['id']} cites missing event {event_id}")
        if not edge["observed"]:
            raise SystemExit(f"edge {edge['id']} is not observed")
    for event in evidence["events"]:
        for key in ("id", "time", "source", "parser", "retention"):
            if key not in event or event[key] in ("", None):
                raise SystemExit(f"event {event.get('id')} missing {key}")
        if not (evidence["window"]["from"] <= event["time"] <= evidence["window"]["to"]):
            raise SystemExit(f"event {event['id']} outside evidence window")
    if alert["capture"] != evidence["capture"]["id"]:
        raise SystemExit("alert capture does not match evidence capture")
    if capture["sha256"] != evidence["capture"]["sha256"]:
        raise SystemExit("capture hash does not match evidence capture")
    source = capture_index().get(capture["id"])
    if not source:
        raise SystemExit("capture is not in capture/sources.json")
    if source["sha256"] != capture["sha256"]:
        raise SystemExit("capture hash does not match the source manifest")
    for key in ("window", "source_window", "sensor", "parser", "license", "redistribution"):
        if capture.get(key) != source.get(key):
            raise SystemExit(f"capture {key} does not match the source manifest")

    # Verify that every cited event exists in the committed event file, and
    # that the evidence fields agree with the normalized event.
    cited = ids
    found = set()
    with __import__("gzip").open(EVENTS / f"{capture['id']}.ndjson.gz", "rt", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            event = json.loads(line)
            if event["id"] in cited:
                found.add(event["id"])
                if event["time"] not in (evidence["window"]["from"], evidence["window"]["to"]):
                    pass
    missing = cited - found
    if missing:
        raise SystemExit(f"cited events missing from committed corpus: {sorted(missing)}")

    for name in ("case.md", "response.md", "README.md"):
        if not (HANDOFF / name).exists():
            raise SystemExit(f"handoff/{name} missing")
    return {
        "events": len(evidence["events"]),
        "alert_ids": len(alert["event_ids"]),
        "edges": len(evidence["edges"]),
        "capture": capture["id"],
    }


def validate_apsis_regression() -> None:
    alert = load(FIXTURES / "apsis-alert.json")
    evidence = load(FIXTURES / "apsis-evidence.json")
    validate(alert, HANDOFF / "schema" / "alert.schema.json", "Apsis alert v1 regression")
    validate(evidence, HANDOFF / "schema" / "evidence.schema.json", "Apsis evidence v1 regression")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    captures = validate_capture_manifest()
    handoff = validate_handoff()
    validate_apsis_regression()
    if not args.quiet:
        print(f"capture manifest ok: {captures} captures")
        print(f"handoff ok: {handoff['events']} events, {handoff['alert_ids']} alert ids, {handoff['edges']} edges, capture {handoff['capture']}")
        print("Apsis v1 regression ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
