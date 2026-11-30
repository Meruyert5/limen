from __future__ import annotations

import json

import pytest
from jsonschema import Draft202012Validator


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_alert_schema(alert, root):
    Draft202012Validator(load(root / "handoff" / "schema" / "alert.schema.json")).validate(alert)


def test_evidence_schema(evidence, root):
    Draft202012Validator(load(root / "handoff" / "schema" / "evidence.schema.json")).validate(evidence)


def test_capture_schema(capture_record, root):
    Draft202012Validator(load(root / "handoff" / "schema" / "capture.schema.json")).validate(capture_record)


def test_alert_event_ids_exist(alert, evidence):
    ids = {e["id"] for e in evidence["events"]}
    assert set(alert["event_ids"]).issubset(ids)


def test_alert_edges_exist(alert, evidence):
    ids = {e["id"] for e in evidence["edges"]}
    assert set(alert["edges"]).issubset(ids)


def test_edges_are_observed(alert, evidence):
    for edge in evidence["edges"]:
        assert edge["observed"] is True
        assert edge["event_ids"]


def test_edge_event_ids_exist(evidence):
    ids = {e["id"] for e in evidence["events"]}
    for edge in evidence["edges"]:
        assert set(edge["event_ids"]).issubset(ids)


def test_capture_matches_source(capture_record, sources):
    source = next(c for c in sources["captures"] if c["id"] == capture_record["id"])
    for key in ("sha256", "window", "source_window", "license", "sensor", "parser", "redistribution"):
        assert capture_record[key] == source[key]


def test_capture_hash_is_cc_by(capture_record):
    assert capture_record["license"]["spdx"] == "CC-BY-4.0"
    assert capture_record["redistribution"] is True


def test_alert_capture_matches_evidence(alert, evidence):
    assert alert["capture"] == evidence["capture"]["id"]


def test_alert_account_is_null(alert):
    assert alert["account"] is None


def test_alert_kind(alert):
    assert alert["kind"] == "flow.suspicious"
    assert alert["revision"] == "1.1"


def test_alert_route(alert):
    assert alert["route"] == ["192.168.1.115", "41.108.179.197:1177"]
    assert alert["edges"] == ["e0"]
    assert alert["observed"] is True


def test_alert_flow(alert):
    assert alert["flow"]["src_ip"] == "192.168.1.115"
    assert alert["flow"]["dst_ip"] == "41.108.179.197"
    assert alert["flow"]["dst_port"] == 1177
    assert alert["flow"]["proto"] == "tcp"
    assert alert["flow"]["flows"] == 7046
    assert alert["flow"]["bytes_out"] == 0


def test_evidence_window_contains_events(evidence):
    for event in evidence["events"]:
        assert evidence["window"]["from"] <= event["time"] <= evidence["window"]["to"]


def test_evidence_has_supporting_dns(evidence):
    assert any(e["kind"] == "dns" and e["query"] == "C2-003" for e in evidence["events"])


def test_evidence_has_supporting_ids(evidence):
    assert any(e["kind"] == "ids" for e in evidence["events"])


def test_every_event_has_provenance(evidence):
    for event in evidence["events"]:
        for key in ("id", "time", "actor", "action", "source", "parser", "retention"):
            assert key in event and event[key] not in ("", None)


def test_case_exists(root):
    text = (root / "handoff" / "case.md").read_text(encoding="utf-8")
    assert "9-second carrier" in text
    assert "malicious" in text.lower()
    assert "benign" in text.lower()


def test_case_cites_evidence(root, evidence):
    text = (root / "handoff" / "case.md").read_text(encoding="utf-8")
    cited = sum(1 for e in evidence["events"] if e["id"] in text)
    assert cited >= 5


def test_response_exists(root):
    text = (root / "handoff" / "response.md").read_text(encoding="utf-8")
    assert "192.168.1.115" in text
    assert "41.108.179.197" in text
    assert "ddns.net" in text
    assert "rollback" in text.lower()


def test_readme_exists(root):
    text = (root / "handoff" / "README.md").read_text(encoding="utf-8")
    assert "flow.suspicious" in text
    assert "revision" in text
    assert "Apsis" in text


def test_copied_schemas_match(root):
    for name in ("alert.schema.json", "evidence.schema.json", "capture.schema.json"):
        assert load(root / "schema" / name) == load(root / "handoff" / "schema" / name)


def test_apsis_regression(root):
    alert = load(root / "tests" / "fixtures" / "apsis-alert.json")
    evidence = load(root / "tests" / "fixtures" / "apsis-evidence.json")
    Draft202012Validator(load(root / "handoff" / "schema" / "alert.schema.json")).validate(alert)
    Draft202012Validator(load(root / "handoff" / "schema" / "evidence.schema.json")).validate(evidence)


def test_handoff_check():
    from limen.handoff import check

    check()
