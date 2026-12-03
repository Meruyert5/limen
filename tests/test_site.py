from __future__ import annotations

import json
import re

import pytest

from limen.site.build import build

PAGES = ["index.html"]


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    out = tmp_path_factory.mktemp("site")
    build(out)
    return out


def test_workbench_exists(site):
    for name in (
        "index.html",
        "limen.css",
        "limen.js",
        "limen-data.js",
        "favicon.svg",
        "robots.txt",
        "sitemap.xml",
    ):
        assert (site / name).exists(), name


def test_no_legacy_pages(site):
    for name in (
        "captures.html", "survey.html", "hunts.html", "detections.html",
        "flows.html", "timeline.html", "reports.html", "handoff.html",
        "report-01.html", "report-02.html", "report-03.html",
    ):
        assert not (site / name).exists(), name


def test_single_h1(site):
    text = (site / "index.html").read_text(encoding="utf-8")
    assert len(re.findall(r"<h1[\s>]", text)) == 1


def test_seo_metadata(site):
    text = (site / "index.html").read_text(encoding="utf-8")
    for token in (
        "<title>", 'name="description"', 'rel="canonical"',
        'property="og:title"', 'property="og:image"',
        'name="twitter:card"', 'rel="manifest"', 'rel="apple-touch-icon"',
    ):
        assert token in text, token


def test_csp(site):
    text = (site / "index.html").read_text(encoding="utf-8")
    assert "Content-Security-Policy" in text
    assert "default-src 'self'" in text
    assert "script-src 'self'" in text


def test_no_third_party_scripts(site):
    text = (site / "index.html").read_text(encoding="utf-8")
    scripts = re.findall(r"<script[^>]*>", text)
    assert len(scripts) == 2
    assert any('src="limen-data.js' in script for script in scripts)
    assert any('src="limen.js' in script for script in scripts)
    assert "fonts.googleapis" not in text
    assert "googletagmanager" not in text
    assert not re.search(r'<script[^>]+src="https?://', text)
    assert not re.search(r'<link[^>]+rel="stylesheet"[^>]+href="https?://', text)


def test_local_assets(site):
    text = (site / "index.html").read_text(encoding="utf-8")
    for link in re.findall(r'(?:href|src)="([^"]+)"', text):
        link = link.split("#", 1)[0].split("?", 1)[0]
        if not link or link.startswith(("http://", "https://", "data:", "mailto:")):
            continue
        assert (site / link).exists(), link
    assert (site / "assets" / "v5" / "martian-mono.woff2").exists()


def test_no_raw_capture_links(site):
    text = (site / "index.html").read_text(encoding="utf-8")
    for link in re.findall(r'(?:href|src)="([^"]+)"', text):
        assert not link.lower().endswith((".pcap", ".pcapng")), link


def test_workbench_markup(site):
    html = (site / "index.html").read_text(encoding="utf-8")
    css = (site / "limen.css").read_text(encoding="utf-8")
    js = (site / "limen.js").read_text(encoding="utf-8")
    assert len(re.findall(r'<section class="scene', html)) == 9
    for token in ("intel-rail", "queue", "palette", "focus-toggle", "core-value", "stage-hud"):
        assert token in html, token
    for token in (".intel-rail", ".queue-panel", "body.focus-mode", ".stage-ghost", ".frame-sweep"):
        assert token in css, token
    for token in ("buildCommandDeck", "openQueue", "setFocus", "renderIntelRail", "renderScope"):
        assert token in js, token


def test_console_data_bundle(site, dataset, detections):
    text = (site / "limen-data.js").read_text(encoding="utf-8")
    data = json.loads(text[text.index("{"):text.rindex("}") + 1])
    assert data["totals"]["events"] == dataset["totals"]["events"]
    assert data["totals"]["captures"] == dataset["totals"]["captures"]
    assert data["totals"]["findings"] == len(detections["findings"])
    assert len(data["captures"]) == 35
    assert len(data["flows"]) == 762
    assert len(data["rules"]) == 12
    assert len(data["reports"]) == 3
    assert len(data["handoff"]["events"]) == 26
    assert "http://" not in text and "https://" not in text


def test_schema_copies(site, root):
    for name in ("alert.schema.json", "evidence.schema.json", "capture.schema.json"):
        assert (site / "schema" / name).exists()
        assert (site / "schema" / name).read_bytes() == (root / "schema" / name).read_bytes()


def test_robots_and_sitemap(site):
    robots = (site / "robots.txt").read_text(encoding="utf-8")
    sitemap = (site / "sitemap.xml").read_text(encoding="utf-8")
    assert "Sitemap:" in robots
    assert "https://meruyert5.github.io/limen/" in sitemap
    assert "captures.html" not in sitemap


def test_social_assets(site):
    for name in ("og.png", "favicon.svg", "icon-32.png", "icon-192.png", "icon-512.png", "apple-touch-icon.png", "site.webmanifest"):
        assert (site / "assets" / name).exists(), name
    manifest = json.loads((site / "assets" / "site.webmanifest").read_text(encoding="utf-8"))
    assert manifest["name"].startswith("Limen")
    assert any(icon["sizes"] == "192x192" for icon in manifest["icons"])


def test_no_legacy_design_in_repo(root):
    assert not (root / "docs" / "prototype").exists()
    assert not (root / "dashboard" / "templates").exists()
    assert not (root / "dashboard" / "assets").exists()
    names = [p.name for p in (root / "docs" / "assets").glob("*.png")]
    assert not any(name.startswith("dashboard-") for name in names)
    assert not any("handoff-convergence" in name for name in names)
    for path in (root / "README.md", root / "docs" / "DESIGN.md"):
        text = path.read_text(encoding="utf-8")
        assert "docs/prototype" not in text
        assert "event-horizon" not in text.lower()
        assert "dashboard-overview.png" not in text


def test_delivery_status(root):
    readme = (root / "README.md").read_text(encoding="utf-8")
    handoff = (root / "handoff" / "README.md").read_text(encoding="utf-8")
    for text in (readme, handoff):
        assert "68cad2b" in text
        assert "integrations/limen" in text
        assert "Delivered to Penumbra" in text
