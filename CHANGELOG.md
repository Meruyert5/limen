# Changelog

## 0.1.0 - 2026-11-30

Initial public release.

- Capture lab: 35 approved public captures across 7 behaviour groups, 493,620 normalized events.
- Sources: CTU-IDSEVAL-6, IoT-23, Korving-F DNS tunnel, chrissanders/packets, Zeek test traces, Wireshark test captures.
- Parsers: Zeek 9.0.1 with JA3, Suricata 8.0.8 with ET Open.
- Five hunts: C2 beaconing, DNS tunneling, lateral movement, staging/exfiltration, TLS/JA3.
- Twelve rules in five families, with 29 findings and two deliberate benign-policy TLS findings.
- Two hunt reports, a PCAP-to-detection walkthrough, and a validated Penumbra handoff.
- Nine-view static dashboard with self-hosted fonts, no third-party scripts, and Lighthouse 100/100/100 on the audited views.
- 184 tests and CI covering parsers, schemas, detections, evidence, corpus integrity, reports, handoff, and the dashboard.
