from __future__ import annotations

import json
import re

import pytest

from limen.site.build import build

PAGES = [
    "index.html", "captures.html", "survey.html", "hunts.html",
    "detections.html", "flows.html", "timeline.html", "reports.html",
    "handoff.html", "report-01.html", "report-02.html", "report-03.html",
    "404.html",
]


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    out = tmp_path_factory.mktemp("site")
    build(out)
    return out


def test_pages_exist(site):
    for name in PAGES:
        assert (site / name).exists(), name


def test_single_h1(site):
    for name in PAGES:
        text = (site / name).read_text(encoding="utf-8")
        assert len(re.findall(r"<h1[\s>]", text)) == 1, name


def test_seo_metadata(site):
    for name in PAGES:
        text = (site / name).read_text(encoding="utf-8")
        assert "<title>" in text
        assert 'name="description"' in text
        assert 'rel="canonical"' in text
        assert 'property="og:title"' in text


def test_no_third_party_scripts(site):
    for name in PAGES:
        text = (site / name).read_text(encoding="utf-8")
        scripts = re.findall(r"<script[^>]*>", text)
        if name == "index.html":
            assert any('src="limen-data.js' in script for script in scripts)
            assert any('src="limen.js' in script for script in scripts)
        else:
            assert scripts == ['<script src="assets/app.js" defer>']
        assert "fonts.googleapis" not in text
        assert "googletagmanager" not in text
        assert not re.search(r'<script[^>]+src="https?://', text)
        assert not re.search(r'<link[^>]+rel="stylesheet"[^>]+href="https?://', text)


def test_csp(site):
    for name in PAGES:
        text = (site / name).read_text(encoding="utf-8")
        assert "Content-Security-Policy" in text
        assert "default-src 'self'" in text


def test_local_assets(site):
    for name in PAGES:
        text = (site / name).read_text(encoding="utf-8")
        for link in re.findall(r'(?:href|src)="([^"]+)"', text):
            link = link.split("#", 1)[0].split("?", 1)[0]
            if not link or link.startswith(("http://", "https://", "data:", "mailto:")):
                continue
            assert (site / link).exists(), (name, link)


def test_flow_sample_contains_finding_events(site, root):
    detections = json.loads((root / "data" / "detections.json").read_text(encoding="utf-8"))
    flows = json.loads((site / "assets" / "data" / "flows.json").read_text(encoding="utf-8"))
    ids = {event["id"] for event in flows}
    for finding in detections["findings"]:
        assert set(finding["event_ids"]).issubset(ids), finding["id"]


def test_counts_match(site, root):
    dataset = json.loads((root / "data" / "manifest.json").read_text(encoding="utf-8"))
    detections = json.loads((root / "data" / "detections.json").read_text(encoding="utf-8"))
    overview = json.loads((site / "assets" / "data" / "overview.json").read_text(encoding="utf-8"))
    assert overview["events"] == dataset["totals"]["events"]
    assert overview["captures"] == dataset["totals"]["captures"]
    assert overview["findings"] == len(detections["findings"])
    assert overview["families"] == detections["totals"]["families"]


def test_schema_copies(site, root):
    for name in ("alert.schema.json", "evidence.schema.json", "capture.schema.json"):
        assert (site / "schema" / name).exists()
        assert (site / "schema" / name).read_bytes() == (root / "schema" / name).read_bytes()


def test_robots_and_sitemap(site):
    robots = (site / "robots.txt").read_text(encoding="utf-8")
    sitemap = (site / "sitemap.xml").read_text(encoding="utf-8")
    assert "Sitemap:" in robots
    assert "captures.html" in sitemap
    assert "handoff.html" in sitemap


def test_report_toc(site):
    text = (site / "report-01.html").read_text(encoding="utf-8")
    assert "report-toc" in text
    assert "the 9-second carrier" in text


def test_flow_explorer_markup(site):
    text = (site / "flows.html").read_text(encoding="utf-8")
    assert 'id="inspector"' in text
    assert 'id="flow-body"' in text
    assert "row-link" in text


def test_no_raw_capture_links(site):
    for name in PAGES:
        text = (site / name).read_text(encoding="utf-8")
        for link in re.findall(r'(?:href|src)="([^"]+)"', text):
            assert not link.lower().endswith((".pcap", ".pcapng")), (name, link)


def test_data_json(site):
    for path in (site / "assets" / "data").glob("*.json"):
        json.loads(path.read_text(encoding="utf-8"))


def test_social_metadata(site):
    for name in PAGES:
        text = (site / name).read_text(encoding="utf-8")
        assert 'property="og:image"' in text
        assert 'property="og:image:alt"' in text
        assert 'name="twitter:card" content="summary_large_image"' in text
        assert 'name="twitter:image"' in text
        assert 'rel="manifest"' in text
        assert 'rel="apple-touch-icon"' in text


def test_social_assets(site):
    for name in ("og.png", "favicon.svg", "icon-32.png", "icon-192.png", "apple-touch-icon.png", "site.webmanifest"):
        assert (site / "assets" / name).exists(), name
    manifest = json.loads((site / "assets" / "site.webmanifest").read_text(encoding="utf-8"))
    assert manifest["name"].startswith("Limen")
    assert any(icon["sizes"] == "192x192" for icon in manifest["icons"])


def test_handoff_figure(site):
    text = (site / "handoff.html").read_text(encoding="utf-8")
    assert 'id="handoff-map"' in text
    assert "handoff-node" in text
    assert "handoff-event" in text
    assert 'id="handoff-readout"' in text
    assert 'data-handoff-tab="evidence"' in text
    assert "Delivered to Penumbra" in text
    assert "68cad2b" in text
    assert "integrations/limen" in text
    assert "PCAP volume, not a ranking" in text


def test_delivery_status(root):
    readme = (root / "README.md").read_text(encoding="utf-8")
    handoff = (root / "handoff" / "README.md").read_text(encoding="utf-8")
    for text in (readme, handoff):
        assert "68cad2b" in text
        assert "integrations/limen" in text
        assert "Delivered to Penumbra" in text
