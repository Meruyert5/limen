from __future__ import annotations

import json

import pytest
from jsonschema import Draft202012Validator

from limen.parse.suricata import alerts, parse_ts


@pytest.fixture
def meta():
    return {
        "id": "unit-capture",
        "offset_seconds": 100.0,
        "labels": {"traffic": "malicious"},
        "scenarios": ["unit"],
    }


def write_eve(path, records):
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")


def alert_record(severity=2, signature_id=2000001):
    return {
        "timestamp": "1970-01-01T00:00:01.500000+0000",
        "event_type": "alert",
        "src_ip": "10.0.0.1",
        "src_port": 5555,
        "dest_ip": "10.0.0.2",
        "dest_port": 80,
        "proto": "TCP",
        "flow_id": 12345,
        "app_proto": "http",
        "flow": {"bytes_toserver": 100, "bytes_toclient": 200, "pkts_toserver": 2, "pkts_toclient": 3, "age": 1.5},
        "alert": {
            "action": "allowed",
            "signature": "ET TEST signature",
            "signature_id": signature_id,
            "category": "Potentially Bad Traffic",
            "severity": severity,
        },
    }


def test_parse_ts_offset():
    assert parse_ts("1970-01-01T00:00:01.500000+0000") == 1.5


def test_parse_ts_z():
    assert parse_ts("1970-01-01T00:00:01.500Z") == 1.5


@pytest.mark.parametrize("severity,expected", [(1, "high"), (2, "medium"), (3, "low"), (4, "low")])
def test_severity_mapping(tmp_path, meta, severity, expected):
    write_eve(tmp_path / "eve.json", [alert_record(severity=severity)])
    event = next(alerts(meta, tmp_path / "eve.json"))
    assert event["severity"] == expected


def test_alert_fields(tmp_path, meta):
    write_eve(tmp_path / "eve.json", [alert_record()])
    event = next(alerts(meta, tmp_path / "eve.json"))
    assert event["actor"] == "10.0.0.1"
    assert event["action"] == "alert"
    assert event["target"] == "10.0.0.2:80"
    assert event["source"] == "suricata"
    assert event["sensor"] == "suricata"
    assert event["kind"] == "ids"
    assert event["signature"] == "ET TEST signature"
    assert event["signature_id"] == 2000001
    assert event["category"] == "Potentially Bad Traffic"
    assert event["ids_action"] == "allowed"


def test_alert_offset(tmp_path, meta):
    write_eve(tmp_path / "eve.json", [alert_record()])
    event = next(alerts(meta, tmp_path / "eve.json"))
    assert event["ts"] == 101.5
    assert event["time"].startswith("1970-01-01T00:01:41")


def test_alert_bytes(tmp_path, meta):
    write_eve(tmp_path / "eve.json", [alert_record()])
    event = next(alerts(meta, tmp_path / "eve.json"))
    assert event["bytes_out"] == 100
    assert event["bytes_in"] == 200
    assert event["packets_out"] == 2
    assert event["packets_in"] == 3
    assert event["duration"] == 1.5


def test_alert_id_stable(tmp_path, meta):
    write_eve(tmp_path / "eve.json", [alert_record()])
    one = next(alerts(meta, tmp_path / "eve.json"))
    two = next(alerts(meta, tmp_path / "eve.json"))
    assert one["id"] == two["id"]
    assert one["id"].startswith("evt_")


def test_alert_skips_non_alert(tmp_path, meta):
    record = {"timestamp": "1970-01-01T00:00:01.000Z", "event_type": "flow", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2"}
    write_eve(tmp_path / "eve.json", [record, alert_record()])
    events = list(alerts(meta, tmp_path / "eve.json"))
    assert len(events) == 1


def test_alert_skips_malformed(tmp_path, meta):
    path = tmp_path / "eve.json"
    path.write_text("{not json}\n" + json.dumps(alert_record()) + "\n", encoding="utf-8")
    events = list(alerts(meta, path))
    assert len(events) == 1


def test_missing_eve_returns_nothing(tmp_path, meta):
    assert list(alerts(meta, tmp_path / "missing.json")) == []


def test_alert_schema(tmp_path, meta, root):
    write_eve(tmp_path / "eve.json", [alert_record()])
    event = next(alerts(meta, tmp_path / "eve.json"))
    schema = json.loads((root / "schema" / "event.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(event)
