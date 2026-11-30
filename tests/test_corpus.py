from __future__ import annotations

import gzip
import json
from datetime import datetime

import pytest
from jsonschema import Draft202012Validator


def parse_time(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def test_dataset_schema(dataset):
    assert dataset["schema"] == "limen.dataset/v1"
    assert dataset["captures"]
    assert dataset["totals"]["captures"] == len(dataset["captures"])


def test_event_count_over_10k(dataset):
    assert dataset["totals"]["events"] >= 10_000


def test_capture_count(dataset):
    assert dataset["totals"]["captures"] >= 8


def test_kind_coverage(dataset):
    kinds = set(dataset["totals"]["kinds"])
    assert {"flow", "dns", "http", "tls", "ids"}.issubset(kinds)


def test_label_coverage(dataset):
    labels = dataset["totals"]["labels"]
    assert labels.get("benign", 0) > 0
    assert labels.get("malicious", 0) > 0


def test_scenario_coverage(dataset):
    assert len(dataset["totals"]["scenarios"]) >= 6


def test_technique_coverage(dataset):
    assert len(dataset["totals"]["techniques"]) >= 5


def test_event_files_exist(root, dataset):
    for capture in dataset["captures"]:
        path = root / "data" / "events" / f"{capture['id']}.ndjson.gz"
        assert path.exists()
        assert path.stat().st_size > 0


def test_counts_match(dataset):
    assert dataset["totals"]["events"] == sum(c["events"] for c in dataset["captures"])
    assert dataset["totals"]["event_bytes"] == sum(c["file_bytes"] for c in dataset["captures"])
    assert dataset["totals"]["raw_bytes"] == sum(c["bytes"] for c in dataset["captures"])


def test_capture_event_counts_match_kinds(dataset):
    for capture in dataset["captures"]:
        assert sum(capture["kinds"].values()) == capture["events"]


def test_kind_totals_match(dataset):
    totals = {}
    for capture in dataset["captures"]:
        for kind, count in capture["kinds"].items():
            totals[kind] = totals.get(kind, 0) + count
    assert totals == dataset["totals"]["kinds"]


def test_event_sample_schema(root, dataset):
    schema = json.loads((root / "schema" / "event.schema.json").read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    checked = 0
    for capture in dataset["captures"]:
        path = root / "data" / "events" / f"{capture['id']}.ndjson.gz"
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            lines = [line for line in fh if line.strip()]
        for line in (lines[0], lines[-1]):
            event = json.loads(line)
            validator.validate(event)
            checked += 1
    assert checked == 2 * len(dataset["captures"])


def test_http_redaction(root, dataset):
    for capture in dataset["captures"]:
        if capture["kinds"].get("http", 0) == 0:
            continue
        path = root / "data" / "events" / f"{capture['id']}.ndjson.gz"
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            for line in fh:
                event = json.loads(line)
                if event["kind"] != "http":
                    continue
                assert "?" not in event["uri"]
                assert event["uri_hash"]
                assert "password" not in event
                assert "authorization" not in event
                assert "cookie" not in event


def test_ts_and_time_agree(root, dataset):
    for capture in dataset["captures"]:
        if capture["kinds"].get("flow", 0) == 0:
            continue
        path = root / "data" / "events" / f"{capture['id']}.ndjson.gz"
        with gzip.open(path, "rt", encoding="utf-8") as fh:
            for line in fh:
                event = json.loads(line)
                assert abs(parse_time(event["time"]) - event["ts"]) < 2.0


def test_capture_windows_are_ordered(dataset):
    for capture in dataset["captures"]:
        assert capture["window"]["from"] < capture["window"]["to"]
        assert capture["first_event"] <= capture["last_event"]


def test_parser_versions(dataset):
    for capture in dataset["captures"]:
        assert capture["parser"]["name"] == "limen-parse"
        assert capture["parser"]["version"] == "0.1.0"
        assert capture["sensor"]["zeek"] == "9.0.1"
        assert capture["sensor"]["suricata"] == "8.0.8"


def test_raw_capture_hashes_if_present(root, dataset):
    for capture in dataset["captures"]:
        raw = root / "capture" / "raw" / capture["raw_file"]
        if not raw.exists():
            continue
        import hashlib

        digest = hashlib.sha256(raw.read_bytes()).hexdigest()
        assert digest == capture["sha256"]


@pytest.mark.slow
def test_corpus_integrity():
    from limen.build import check_corpus

    check_corpus()
