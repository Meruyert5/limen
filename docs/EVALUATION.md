# Evaluation and limits

Limen is a portfolio lab, not a production detector. This page states what the committed run measures, what it does not, and why the sample is too small for production claims.

## The run

| Metric | Value |
| --- | --- |
| Captures | 35 |
| Behaviour groups | 7 |
| Scenario tags | 24 |
| Normalized events | 493,620 |
| Flows | 452,360 |
| DNS | 24,726 |
| TLS | 3,191 |
| HTTP | 1,110 |
| IDS alerts | 12,114 |
| SMB | 119 |
| Benign events | 45,296 |
| Malicious events | 448,324 |
| Rules | 12 |
| Families | 5 |
| Findings | 29 |
| Malicious findings | 27 |
| Benign-policy findings | 2 |
| ATT&CK techniques | 12 |
| Tests | 185 |

The event counts come from `data/manifest.json`. The finding counts come from `data/detections.json`. Both are generated from the committed event files and checked by `python -m limen.build --check` and `python -m limen.detect.engine --check`.

## Per-rule evidence

| Rule | Findings | Benign findings | Control | What the finding is |
| --- | --- | --- | --- | --- |
| C2-001 | 3 | 0 | validated | Three destinations at a 9.02 s median, CV 0.221, SYN-only |
| C2-002 | 2 | 0 | validated | Cryptowall POST tasking in two captures (same session) |
| C2-003 | 1 | 0 | validated | 7,342 ddns.net queries, one unique name |
| DNS-001 | 2 | 0 | validated | DNSCat2 long-label tunnel |
| DNS-002 | 4 | 0 | validated | DNSCat2 TXT and DNS2TCP KEY bursts |
| DNS-003 | 4 | 0 | validated | Unique-subdomain fan-out under `example.attack` |
| LAT-001 | 1 | 0 | validated | SMB `atsvc` open |
| LAT-002 | 5 | 0 | validated | 1 internal probe, 1 SYN scan, 3 CTU port scans |
| EXFIL-001 | 2 | 0 | validated | DNSCat2 TXT/CNAME/MX data transfer |
| EXFIL-002 | 2 | 0 | validated | DNS2TCP KEY data transfer |
| TLS-001 | 1 | 0 | validated | Rare JA3, no SNI, TLS 1.0 |
| TLS-002 | 2 | 2 | policy | Benign legacy TLS; deliberate false-positive boundary |

The "validated" status means at least one malicious capture fired and no benign capture fired. It is not a precision or recall measurement.

## What is measured

1. **Capture integrity.** Every capture has a source, licence URL, SHA-256, window, sensor config hash, parser version, and retention note. `capture.fetch --verify` reproduces the hashes.
2. **Normalization integrity.** Every event has a stable id, timestamp, actor, action, target, source, ip, parser, and retention note. The corpus check reads every event, verifies the hash, count, window, kind counts, and duplicate ids.
3. **Detection behaviour.** Every rule fires on at least one malicious capture. Every rule is tested against the benign captures. The controls table is generated from the same run.
4. **Evidence consistency.** Every finding cites event ids that exist in the committed corpus. The handoff cites 26 events, two observed edges, and the same capture hash as the source manifest.
5. **Contract validation.** The alert, evidence, and capture payloads validate against the copied schemas. The Apsis v1 alert and evidence still validate against the v1.1 copies.
6. **Report and workbench consistency.** The reports are generated from the findings; every cited event id exists. The workbench is generated from the same data.

## What is not measured

- **Production precision or recall.** The corpus is small and public. The malicious event count is dominated by the CTU port scans and malware captures; the benign baseline is 45,296 events.
- **Noise tolerance.** The benign controls cover mDNS, DHCPv6, Facebook TLS, modern browser handshakes, ordinary SMB, and one inbound download. They do not model an enterprise.
- **Actor attribution.** No finding names an actor, campaign, or malware family beyond the source dataset's label. The capture is not threat intelligence.
- **Complete ATT&CK coverage.** Twelve techniques are mapped from the findings. The matrix is not a claim of full coverage.
- **Payload truth.** DNS names and HTTP paths are metadata. The project does not decrypt TLS, reconstruct file contents, or inspect payloads.
- **Host truth.** There is no EDR, memory, proxy, or endpoint telemetry. A network verdict is not a host verdict.

## Known gaps

- **SMB fan-out.** The licensed corpus contains one SMB `atsvc` trace and a rejected internal probe. It does not contain a confirmed, licensed SMB fan-out capture. The lateral report records this gap instead of hiding it.
- **SYN-only beacon.** C2-001 is a repeated attempted contact. The capture does not prove a completed C2 session or a successful task.
- **Relative clock.** The CTU-IDSEVAL-6 PCAPs carry a relative clock. Limen rebases them to lab anchors and records both windows; intervals are preserved, but the original wall-clock time is not.
- **Coarse labels.** Labels are capture-level. The CTU-IDSEVAL-6 per-flow labels are available in the source, but the detection engine uses the capture label. A per-flow join would be a stronger ground truth.
- **ET Open is rolling.** The ruleset hash is recorded. The rules file is not committed; a later `suricata-update` can change the alert set. The committed `eve.json` and derived events are the reproducible artifact.
- **Raw PCAPs.** The raw files are not committed. A reviewer who wants to replay must run `capture.fetch` and `capture.sensors`, or use the committed event files.
- **Name collision.** Limen is also a word in other contexts. The repository uses the name as a working portfolio identity, not a trademark claim.

## Why 185 tests

The suite is not a coverage percentage. It is a set of checks that the evidence pipeline still means what it says:

- 29 manifest tests: schema, hashes, windows, licences, focus hosts, fetch rules.
- 20 Zeek parser tests: mapping, timestamps, ids, redaction, schema.
- 14 Suricata tests: alert mapping, severity, ids, schema.
- 23 schema tests: alert, evidence, capture, event, v1 compatibility, invalid cases.
- 34 detection tests: rule counts, metrics, event citations, controls, scans, engine drift.
- 25 handoff tests: schemas, ids, edges, capture hash, case, response, Apsis regression.
- 18 corpus tests: counts, kinds, labels, event samples, redaction, full integrity check.
- 7 report tests: numbers, citations, limits, generated-report drift.
- 18 site tests: nine pages, one h1, SEO and social metadata, CSP, local assets, no third-party scripts, flow-sample coverage, schema copies, report TOC, handoff convergence figure, delivery status, manifest and icons.

## Reproduce the evaluation

```powershell
python -m limen.build --check
python -m limen.detect.engine --check
python -m limen.reports --check
python -m limen.validate
python -m pytest -q
```

A reviewer can replay a capture, open a finding, follow its event ids, read the benign control, and explain why the traffic is malicious or benign. That is the definition of done for this lab. It is not a production benchmark.
