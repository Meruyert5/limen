from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator


def test_capture_schema(root, sources):
    schema = json.loads((root / "schema" / "capture.schema.json").read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    for capture in sources["captures"]:
        validator.validate(capture)


def test_manifest_schema(root, sources):
    assert sources["schema"] == "limen.manifest/v1"
    assert sources["generated"].endswith("Z")
    assert len(sources["captures"]) >= 8


@pytest.mark.parametrize("field", ["id", "title", "source", "url", "license", "sha256", "window", "sensor", "parser", "retention", "redistribution"])
def test_every_capture_has_field(sources, field):
    for capture in sources["captures"]:
        assert field in capture and capture[field] not in ("", None)


def test_capture_ids_unique(sources):
    ids = [c["id"] for c in sources["captures"]]
    assert len(ids) == len(set(ids))


def test_hashes_are_sha256(sources):
    for capture in sources["captures"]:
        assert re.fullmatch(r"[a-f0-9]{64}", capture["sha256"])


def test_windows_are_ordered(sources):
    for capture in sources["captures"]:
        assert capture["window"]["from"] < capture["window"]["to"]
        assert capture["source_window"]["from"] < capture["source_window"]["to"]


def test_relative_captures_are_rebased(sources):
    for capture in sources["captures"]:
        if capture["time_basis"] == "relative-rebased":
            assert capture["offset_seconds"] > 0
            assert capture["window"]["from"].startswith("2026-11-")
        else:
            assert capture["offset_seconds"] == 0
            assert capture["window"] == capture["source_window"]


def test_expected_relative_captures(sources):
    relative = {c["id"] for c in sources["captures"] if c["time_basis"] == "relative-rebased"}
    assert relative == {
        "ctu6-benign-user", "ctu6-malware-1", "ctu6-malware-2",
        "ctu6-portscan-1", "ctu6-portscan-2", "ctu6-portscan-3",
    }


def test_licenses_are_recorded(sources):
    licenses = {c["license"]["spdx"] for c in sources["captures"]}
    assert "CC-BY-4.0" in licenses
    assert "MIT" in licenses
    assert "BSD-3-Clause" in licenses
    assert "GPL-2.0" in licenses


def test_chrissanders_not_redistributed(sources):
    for capture in sources["captures"]:
        if capture["source"].startswith("chrissanders"):
            assert capture["license"]["redistribution"] is False


def test_sensor_config_hash_is_consistent(sources):
    hashes = {c["sensor"]["config_sha256"] for c in sources["captures"]}
    assert hashes == {sources["sensor_config_sha256"]}


def test_sensor_versions_are_pinned(sources):
    for capture in sources["captures"]:
        assert capture["sensor"]["zeek"] == "9.0.1"
        assert capture["sensor"]["suricata"] == "8.0.8"
        assert re.fullmatch(r"[a-f0-9]{64}", capture["sensor"]["config_sha256"])


def test_focus_ip_is_a_real_actor(sources, events_by_id):
    focused = [c for c in sources["captures"] if c.get("focus_ip")]
    assert focused
    for capture in focused:
        events = events_by_id(capture["id"])
        assert any(e["actor"] == capture["focus_ip"] for e in events.values())


def test_no_raw_pcap_is_committed(root):
    ignore = (root / ".gitignore").read_text(encoding="utf-8")
    assert "capture/raw/" in ignore
    assert "capture/derived/" in ignore


def test_techniques_are_attack_ids(sources):
    for capture in sources["captures"]:
        for technique in capture["techniques"]:
            assert re.fullmatch(r"T[0-9]{4}(\.[0-9]{3})?", technique)


def test_scenarios_are_non_empty(sources):
    for capture in sources["captures"]:
        assert capture["scenarios"]
        assert all(isinstance(x, str) and x for x in capture["scenarios"])


def test_capture_titles_are_specific(sources):
    for capture in sources["captures"]:
        assert len(capture["title"]) >= 5
        assert capture["title"] != capture["id"]


def test_source_urls_are_https(sources):
    for capture in sources["captures"]:
        assert capture["url"].startswith("https://")


def test_fetch_rules_exist(root, sources):
    import capture.fetch as fetch

    for capture in sources["captures"]:
        assert (
            capture["id"] in fetch.CTU_MEMBER
            or capture["id"] in fetch.DNS_TAR
            or capture["id"] in fetch.DIRECT
        ), capture["id"]
