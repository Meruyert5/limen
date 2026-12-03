# Changelog

## Unreleased

- Added the Limen analyst dashboard: command deck (`Ctrl K`), watch floor
  (`Q`), focus mode (`F`), clickable stage telemetry, 36-tick instrument ring,
  mode transition, and Flow CSV export.
- Added the persistent right analyst rail: live probe, watch-floor severity mix,
  family coverage, and corpus rhythm.
- Added a mode-specific spectrum trace and a typographic stage watermark.
- Added per-mode inner signatures, mode-tinted aperture aura, and a reduced title
  scale.
- Cut tunnel draw cost (lower particle/ring counts, 30 fps canvas cap, removed
  full-screen blend/filter compositing) and shortened transitions so the
  instrument no longer trails the interface.
- Added lightweight per-mode motion: capture scan, noise sweep, rule orbit, flow
  orbit, time hand, and animated argument/contract loops.
- Added the 29-finding triage queue with severity filters, search, and
  severity/newest/capture sorting.
- Added corpus rhythm, family coverage, evidence spread, finding spread, and
  p50/p90 flow profile figures; finding rows pivot to their capture or rule.
- Restored the orbital gate ring and 1–9 controls at short desktop heights.
- Replaced the outdated dashboard screenshots and OG image with current Limen workbench captures.
- Pointed the delivered handoff at integrations/limen at 68cad2b.
- Consolidated the public site into one Limen workbench; removed the legacy nine-page
  dashboard, its templates, stylesheet, and the old design prototype.
- Replaced the README gallery with 13 reduced-motion captures under `docs/assets/limen-*.png`.
- Rewrote the site build, tests, and CI around the single workbench. The suite is 185 tests.
- Increased readout type and secondary-text contrast; reworked figure rows so long
  addresses never sit under a bar.

## 0.1.1 - 2026-11-30

- Marked the handoff **delivered to Penumbra** at commit `8066029`, with the
  `integrations/network` link in the README and handoff README.
- Replaced the handoff page's static JSON/text lead with an interactive
  convergence figure: capture, host, C2, DNS heartbeat, IDS corroboration,
  clickable event ids, validation checklist, and capture provenance.
- Added the portfolio scale note and the Penumbra scale-table link.
- Added a 1200×630 OG image, Twitter large card, web manifest, favicon set, and
  Apple touch icon.
- Pinned runtime and dev dependencies, added ruff to CI, and expanded the
  Lighthouse CI job to all nine views plus one report page.

## 0.1.0 - 2026-11-30

Initial public release.

- Capture lab: 35 approved public captures across 7 behaviour groups, 493,620 normalized events.
- Sources: CTU-IDSEVAL-6, IoT-23, Korving-F DNS tunnel, chrissanders/packets, Zeek test traces, Wireshark test captures.
- Parsers: Zeek 9.0.1 with JA3, Suricata 8.0.8 with ET Open.
- Five hunts: C2 beaconing, DNS tunneling, lateral movement, staging/exfiltration, TLS/JA3.
- Twelve rules in five families, with 29 findings and two deliberate benign-policy TLS findings.
- Two hunt reports, a PCAP-to-detection walkthrough, and a validated Penumbra handoff.
- Nine-view static dashboard with self-hosted fonts, no third-party scripts, and Lighthouse 100/100/100 on the audited views.
- 188 tests and CI covering parsers, schemas, detections, evidence, corpus integrity, reports, handoff, and the dashboard.
