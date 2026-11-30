from __future__ import annotations

import json
from collections import Counter

import pytest
import yaml


@pytest.fixture(scope="session")
def rules(root):
    return yaml.safe_load((root / "rules" / "detections.yml").read_text(encoding="utf-8"))["rules"]


def by_rule(detections, rule_id):
    return [f for f in detections["findings"] if f["rule_id"] == rule_id]


def test_rules_load(rules):
    assert len(rules) == 12


def test_rule_ids_unique(rules):
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids))


def test_five_families(rules):
    assert {r["family"] for r in rules} == {"c2", "dns", "lateral", "exfil", "tls"}


def test_every_family_has_a_rule(rules):
    counts = Counter(r["family"] for r in rules)
    assert all(counts[f] >= 2 for f in ("c2", "dns", "lateral", "exfil", "tls"))


def test_every_rule_has_query_and_fp_note(rules):
    for rule in rules:
        assert rule["query"].strip()
        assert rule["false_positives"]
        assert rule["benign_control"]
        assert rule["technique"].startswith("T")


def test_every_rule_has_a_finding(detections, rules):
    found = {f["rule_id"] for f in detections["findings"]}
    assert {r["id"] for r in rules} == found


def test_benign_findings_are_only_policy(detections):
    benign = [f for f in detections["findings"] if f["capture_label"] == "benign"]
    assert benign
    assert all(f["rule_id"] == "TLS-002" and f["verdict"] == "benign-policy" for f in benign)


def test_no_benign_threat_findings(detections):
    for finding in detections["findings"]:
        if finding["capture_label"] == "benign":
            assert finding["verdict"] == "benign-policy"


def test_c2_001_metrics(detections):
    findings = by_rule(detections, "C2-001")
    primary = next(f for f in findings if f["target"] == "41.108.179.197:1177")
    assert primary["metrics"]["flows"] == 7046
    assert primary["metrics"]["median_interval"] == 9.02
    assert primary["metrics"]["cv"] == 0.221
    assert primary["verdict"] == "malicious"
    assert primary["confidence"] == "high"


def test_c2_001_has_three_destinations(detections):
    findings = by_rule(detections, "C2-001")
    assert {f["target"] for f in findings} == {
        "41.108.179.197:1177",
        "41.108.189.58:1177",
        "41.104.122.61:1177",
    }


def test_c2_001_has_no_benign_findings(detections):
    assert all(f["capture_label"] == "malicious" for f in by_rule(detections, "C2-001"))


def test_c2_002_cryptowall(detections):
    findings = by_rule(detections, "C2-002")
    assert any(f["capture"] == "chr-cryptowall4-c2" and f["target"] == "homealldaylong.com" for f in findings)
    assert all(f["metrics"]["posts"] == 3 for f in findings)


def test_c2_003_ddns(detections):
    finding = by_rule(detections, "C2-003")[0]
    assert finding["target"] == "ddns.net"
    assert finding["metrics"]["queries"] == 7342
    assert finding["metrics"]["unique_names"] == 1


def test_dns_001_dnscat2(detections):
    findings = by_rule(detections, "DNS-001")
    assert {f["capture"] for f in findings} == {"dnscat2-file-a", "dnscat2-file-b"}
    assert all(f["metrics"]["entropy_mean"] >= 3.0 for f in findings)


def test_dns_002_dns2tcp(detections):
    findings = by_rule(detections, "DNS-002")
    assert any(f["capture"] == "dns2tcp-c2-a" for f in findings)
    assert any(f["capture"] == "dns2tcp-c2-b" for f in findings)


def test_dns_003_fanout(detections):
    findings = by_rule(detections, "DNS-003")
    assert all(f["metrics"]["unique_names"] >= 30 for f in findings)
    assert {f["capture"] for f in findings} == {"dns2tcp-c2-a", "dns2tcp-c2-b", "dnscat2-file-a", "dnscat2-file-b"}


def test_exfil_001_dnscat2(detections):
    findings = by_rule(detections, "EXFIL-001")
    assert {f["capture"] for f in findings} == {"dnscat2-file-a", "dnscat2-file-b"}
    assert all(f["metrics"]["data_chars"] >= 2000 for f in findings)


def test_exfil_002_dns2tcp(detections):
    findings = by_rule(detections, "EXFIL-002")
    assert {f["capture"] for f in findings} == {"dns2tcp-c2-a", "dns2tcp-c2-b"}
    assert all(f["metrics"]["qtype"] == "KEY" for f in findings)


def test_lat_001_atsvc(detections):
    finding = by_rule(detections, "LAT-001")[0]
    assert finding["capture"] == "zeek-smb-at-schedule"
    assert finding["metrics"]["pipe"] == "atsvc"
    assert finding["target"] == "192.168.10.30:445"


def test_lat_002_probe(detections):
    finding = next(f for f in by_rule(detections, "LAT-002") if f["capture"] == "ctu6-malware-2")
    assert set(finding["metrics"]["ports"]) == {22, 139, 445, 3389}
    assert finding["metrics"]["rejected"] == 4
    assert finding["metrics"]["internal"] is True


def test_lat_002_scans(detections):
    findings = by_rule(detections, "LAT-002")
    captures = {f["capture"] for f in findings}
    assert {"ctu6-portscan-1", "ctu6-portscan-2", "ctu6-portscan-3"}.issubset(captures)
    assert all(f["metrics"]["internal"] is False for f in findings if f["capture"].startswith("ctu6-portscan"))


def test_tls_001_ja3(detections):
    finding = by_rule(detections, "TLS-001")[0]
    assert finding["metrics"]["ja3"] == "31e9eb1069522058eb96aba87cf5fbc4"
    assert finding["metrics"]["flows"] == 2570
    assert finding["verdict"] == "malicious"


def test_tls_002_benign_policy(detections):
    findings = by_rule(detections, "TLS-002")
    assert len(findings) == 2
    assert {f["capture"] for f in findings} == {"zeek-tls-expired", "zeek-tls12"}
    assert all(f["verdict"] == "benign-policy" for f in findings)


def test_every_finding_has_event_ids(detections):
    for finding in detections["findings"]:
        assert finding["event_ids"]
        assert finding["event_count"] >= len(finding["event_ids"])
        assert len(set(finding["event_ids"])) == len(finding["event_ids"])


def test_every_finding_event_id_exists(detections, events_by_id):
    for finding in detections["findings"]:
        events = events_by_id(finding["capture"])
        for event_id in finding["event_ids"]:
            assert event_id in events, (finding["rule_id"], event_id)


def test_finding_ids_unique(detections):
    ids = [f["id"] for f in detections["findings"]]
    assert len(ids) == len(set(ids))


def test_finding_windows_ordered(detections):
    for finding in detections["findings"]:
        assert finding["window"]["from"] <= finding["window"]["to"]


def test_finding_techniques_are_attack(detections):
    for finding in detections["findings"]:
        assert finding["technique"].startswith("T")


def test_at_least_five_techniques(detections):
    techniques = {f["technique"] for f in detections["findings"]}
    assert len(techniques) >= 5


def test_controls_cover_every_rule(detections, rules):
    controls = {c["rule_id"] for c in detections["controls"]}
    assert controls == {r["id"] for r in rules}


def test_controls_are_validated_or_policy(detections):
    for control in detections["controls"]:
        assert control["status"] in {"validated", "policy", "review"}


def test_totals(detections):
    assert detections["totals"]["rules"] == 12
    assert detections["totals"]["families"] == 5
    assert detections["totals"]["findings"] == len(detections["findings"])
    assert detections["totals"]["benign_findings"] == 2


def test_ids_corroboration_is_scoped(detections):
    for finding in detections["findings"]:
        for alert in finding["ids_corroboration"]:
            assert alert["event_id"].startswith("evt_")
            assert alert["signature"]


@pytest.mark.slow
def test_engine_output_is_current():
    from limen.detect.engine import check

    check()
