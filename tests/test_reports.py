from __future__ import annotations

import re


def read(root, name):
    return (root / "reports" / name).read_text(encoding="utf-8")


def test_reports_exist(root):
    for name in ("README.md", "01-c2-and-tls.md", "02-dns-and-lateral.md", "03-walkthrough.md"):
        assert (root / "reports" / name).exists()


def test_c2_report_numbers(root):
    text = read(root, "01-c2-and-tls.md")
    assert "7,046" in text
    assert "9.02" in text
    assert "0.221" in text
    assert "TLS-001" in text


def test_dns_report_numbers(root):
    text = read(root, "02-dns-and-lateral.md")
    assert "DNS-001" in text
    assert "EXFIL-001" in text
    assert "LAT-001" in text
    assert "atsvc" in text
    assert "rejected" in text.lower()


def test_walkthrough_numbers(root):
    text = read(root, "03-walkthrough.md")
    assert "dnscat2-file-a" in text
    assert "DNS-001" in text
    assert "2,205" in text


def test_reports_cite_existing_events(root, detections):
    known = {event_id for finding in detections["findings"] for event_id in finding["event_ids"]}
    for name in ("01-c2-and-tls.md", "02-dns-and-lateral.md", "03-walkthrough.md"):
        text = read(root, name)
        cited = set(re.findall(r"evt_[a-f0-9]{16}", text))
        assert cited
        assert cited.issubset(known), (name, cited - known)


def test_reports_state_limits(root):
    for name in ("01-c2-and-tls.md", "02-dns-and-lateral.md", "03-walkthrough.md"):
        text = read(root, name).lower()
        assert "limits" in text
        assert "precision" in text


def test_reports_check():
    from limen.reports import check

    check()
