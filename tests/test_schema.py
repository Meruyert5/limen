from __future__ import annotations

import copy
import json

import pytest
from jsonschema import Draft202012Validator, ValidationError


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def validator(schema):
    return Draft202012Validator(schema)


def test_alert_valid(alert, root):
    validator(load(root / "schema" / "alert.schema.json")).validate(alert)


def test_evidence_valid(evidence, root):
    validator(load(root / "schema" / "evidence.schema.json")).validate(evidence)


def test_capture_valid(capture_record, root):
    validator(load(root / "schema" / "capture.schema.json")).validate(capture_record)


def test_alert_revision(alert):
    assert alert["schema"] == "penumbra.alert/v1"
    assert alert["revision"] == "1.1"
    assert alert["kind"] == "flow.suspicious"


def test_evidence_revision(evidence):
    assert evidence["schema"] == "penumbra.evidence/v1"
    assert evidence["revision"] == "1.1"
    assert evidence["capture"]["id"] == "ctu6-malware-1"


def test_alert_account_null(alert):
    assert alert["account"] is None


def test_alert_flow_missing_capture_fails(alert, root):
    bad = copy.deepcopy(alert)
    del bad["capture"]
    with pytest.raises(ValidationError):
        validator(load(root / "schema" / "alert.schema.json")).validate(bad)


def test_alert_bad_event_id_fails(alert, root):
    bad = copy.deepcopy(alert)
    bad["event_ids"] = ["not-an-event"]
    with pytest.raises(ValidationError):
        validator(load(root / "schema" / "alert.schema.json")).validate(bad)


def test_alert_path_requires_route(alert, root):
    bad = copy.deepcopy(alert)
    bad["kind"] = "path.opened"
    bad["source"] = "apsis"
    del bad["route"]
    with pytest.raises(ValidationError):
        validator(load(root / "schema" / "alert.schema.json")).validate(bad)


def test_evidence_missing_parser_fails(evidence, root):
    bad = copy.deepcopy(evidence)
    del bad["events"][0]["parser"]
    with pytest.raises(ValidationError):
        validator(load(root / "schema" / "evidence.schema.json")).validate(bad)


def test_evidence_missing_capture_fails(evidence, root):
    bad = copy.deepcopy(evidence)
    del bad["capture"]
    with pytest.raises(ValidationError):
        validator(load(root / "schema" / "evidence.schema.json")).validate(bad)


def test_evidence_edge_requires_event_ids(evidence, root):
    bad = copy.deepcopy(evidence)
    del bad["edges"][0]["event_ids"]
    with pytest.raises(ValidationError):
        validator(load(root / "schema" / "evidence.schema.json")).validate(bad)


def test_capture_bad_hash_fails(capture_record, root):
    bad = copy.deepcopy(capture_record)
    bad["sha256"] = "abc"
    with pytest.raises(ValidationError):
        validator(load(root / "schema" / "capture.schema.json")).validate(bad)


def test_event_bad_kind_fails(alert, root):
    # A minimal event with an unknown kind.
    event = {
        "schema": "limen.event/v1",
        "id": "evt_0123456789abcdef",
        "ts": 1.0,
        "time": "1970-01-01T00:00:01.000Z",
        "capture": "x",
        "sensor": "zeek",
        "source": "zeek",
        "kind": "unknown",
        "actor": "a",
        "action": "a",
        "target": "b",
        "ip": "a",
        "parser": "zeek/9.0.1",
        "retention": "r",
    }
    with pytest.raises(ValidationError):
        validator(load(root / "schema" / "event.schema.json")).validate(event)


def test_event_missing_ts_fails(root):
    event = {
        "schema": "limen.event/v1",
        "id": "evt_0123456789abcdef",
        "time": "1970-01-01T00:00:01.000Z",
        "capture": "x",
        "sensor": "zeek",
        "source": "zeek",
        "kind": "flow",
        "actor": "a",
        "action": "msg",
        "target": "b",
        "ip": "a",
        "parser": "zeek/9.0.1",
        "retention": "r",
    }
    with pytest.raises(ValidationError):
        validator(load(root / "schema" / "event.schema.json")).validate(event)


def test_schema_ids_are_absolute(root):
    for name in ("alert.schema.json", "evidence.schema.json", "capture.schema.json", "event.schema.json"):
        schema = load(root / "schema" / name)
        assert schema["$id"].startswith("https://")


def test_alert_kind_includes_flow(root):
    schema = load(root / "schema" / "alert.schema.json")
    assert "flow.suspicious" in schema["properties"]["kind"]["enum"]


def test_alert_revision_is_optional(alert, root):
    allowed = copy.deepcopy(alert)
    del allowed["revision"]
    # A flow alert still needs the rest of the flow fields; the schema does not require revision for non-flow.
    allowed["kind"] = "path.opened"
    allowed["account"] = "555566667777"
    allowed["route"] = ["a"]
    allowed["edges"] = []
    allowed["observed"] = True
    validator(load(root / "schema" / "alert.schema.json")).validate(allowed)


def test_apsis_alert_regression(root):
    alert = load(root / "tests" / "fixtures" / "apsis-alert.json")
    validator(load(root / "schema" / "alert.schema.json")).validate(alert)


def test_apsis_evidence_regression(root):
    evidence = load(root / "tests" / "fixtures" / "apsis-evidence.json")
    validator(load(root / "schema" / "evidence.schema.json")).validate(evidence)


def test_copied_schemas_match(root):
    for name in ("alert.schema.json", "evidence.schema.json", "capture.schema.json"):
        assert load(root / "schema" / name) == load(root / "handoff" / "schema" / name)


def test_alert_technique_format(alert):
    assert alert["technique"].startswith("T")


def test_alert_route_is_observed(alert, evidence):
    edge_ids = {e["id"] for e in evidence["edges"]}
    assert set(alert["edges"]).issubset(edge_ids)
    assert all(e["observed"] for e in evidence["edges"] if e["id"] in alert["edges"])
