# Limen

**Read the period. Prove the verdict.**

[![CI](https://github.com/Meruyert5/limen/actions/workflows/ci.yml/badge.svg)](https://github.com/Meruyert5/limen/actions/workflows/ci.yml)
[![Pages](https://github.com/Meruyert5/limen/actions/workflows/pages.yml/badge.svg)](https://github.com/Meruyert5/limen/actions/workflows/pages.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-2ea043)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Captures 35](https://img.shields.io/badge/captures-35-6f42c1)](capture/sources.json)
[![Events 493,620](https://img.shields.io/badge/events-493%2C620-6f42c1)](data/manifest.json)
[![Detections 12](https://img.shields.io/badge/detections-12-6f42c1)](rules/detections.yml)
[![Tests 185 passing](https://img.shields.io/badge/tests-185%20passing-2ea043)](tests)
[![Lighthouse 100/100/100](https://img.shields.io/badge/Lighthouse-100%2F100%2F100-2ea043)](docs/DESIGN.md)

[![Limen workbench: the analyst rail with nine modes, orbital gates, a live wormhole figure, and an in-workbench evidence readout](docs/assets/limen-signal.png)](https://meruyert5.github.io/limen/)

Limen is a network threat workbench built from approved public packet captures. It parses the captures with Zeek and Suricata, normalizes 493,620 events, runs five hypotheses and twelve detections, and turns the result into two hunt reports, a PCAP-to-detection walkthrough, a validated Penumbra handoff, and a nine-mode analyst workbench.

The thesis: **find the signal in the noise, then prove why the traffic is benign or malicious.** Every number in the workbench traces to a normalized event; every finding cites event ids that exist in the committed manifest.

> **Project status: portfolio workbench, not a production network detector.** The corpus is public and small, the CTU captures carry a relative clock, and some behaviours are represented by a single trace. The repository demonstrates capture-to-evidence engineering. It does not claim production precision, recall, actor attribution, or complete coverage.

> **Delivered to Penumbra** at commit [`68cad2b`](https://github.com/Meruyert5/penumbra/commit/68cad2b), in [`integrations/limen`](https://github.com/Meruyert5/penumbra/tree/main/integrations/limen). Penumbra ingested the handoff; Limen remains the source of the capture, evidence, and verdict.

**Repository status:** public. The workbench is live at <https://meruyert5.github.io/limen/>. Run the site locally from `site/` after `python -m limen.site.build`.

## Contents

- [Reviewer path](#reviewer-path)
- [What this is, and what it is not](#what-this-is-and-what-it-is-not)
- [At a glance](#at-a-glance)
- [Portfolio scale](#portfolio-scale)
- [Why Limen](#why-limen)
- [The corpus](#the-corpus)
- [Five hunts, twelve detections](#five-hunts-twelve-detections)
- [The workbench](#the-workbench)
- [Workbench screenshots](#workbench-screenshots)
- [Penumbra handoff](#penumbra-handoff)
- [Quickstart](#quickstart)
- [Commands](#commands)
- [Evidence and limits](#evidence-and-limits)
- [Repository map](#repository-map)
- [Tests and CI](#tests-and-ci)
- [Author](#author)
- [License and credits](#license-and-credits)

## Reviewer path

| Time | Open | Why it matters |
| --- | --- | --- |
| 2 minutes | [The live workbench](https://meruyert5.github.io/limen/) | See the corpus, the five hunts, the findings, and the handoff |
| 5 minutes | [`reports/01-c2-and-tls.md`](reports/01-c2-and-tls.md) | Follow the 9-second beacon from capture to verdict, with benign controls |
| 5 minutes | [`reports/02-dns-and-lateral.md`](reports/02-dns-and-lateral.md) | See DNS tunneling, DNS exfiltration, SMB `atsvc`, and the rejected probe |
| 3 minutes | [`reports/03-walkthrough.md`](reports/03-walkthrough.md) | Replay a DNSCat2 PCAP through parsing, normalization, DNS-001, and EXFIL-001 |
| 5 minutes | [`handoff/README.md`](handoff/README.md) | Read the Penumbra v1.1 alert, evidence, case, and response |
| 1 minute | [`integrations/limen`](https://github.com/Meruyert5/penumbra/tree/main/integrations/limen) | See the delivered handoff inside Penumbra at commit `68cad2b` |
| 2 minutes | [`rules/detections.yml`](rules/detections.yml) and [`data/detections.json`](data/detections.json) | Read the rules and the measured findings |
| 2 minutes | [`tests/`](tests) and [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | See detections treated as reviewed software |

## What this is, and what it is not

| This repository is | This repository is not |
| --- | --- |
| A reproducible packet-to-detection lab with public captures and derived telemetry | A production network detection product |
| Five hunts, twelve rules, five families, and thirty-five public captures | A benchmark of vendor detection efficacy |
| Evidence with stable event ids, parser provenance, and a validated handoff | A source of customer traffic, credentials, or personal data |
| A demonstration of time-domain hunting and benign lookalike analysis | A claim of production precision, recall, or actor attribution |

## At a glance

|  |  |
| --- | --- |
| **Captures** | 35 approved public captures across 7 behaviour groups |
| **Telemetry** | 493,620 normalized events: 452,360 flows, 24,726 DNS, 3,191 TLS, 1,110 HTTP, 12,114 IDS alerts, 119 SMB |
| **Hunts** | 5 hypotheses: C2, DNS tunneling, lateral movement, staging/exfiltration, TLS/JA3 |
| **Detections** | 12 rules in 5 families, each with a documented benign control |
| **Findings** | 29: 27 malicious, 2 deliberate benign-policy TLS findings |
| **ATT&CK** | [12 techniques across the corpus, 8 backed by a rule](docs/ATTACK.md) |
| **Capture integrity** | Source, licence, SHA-256, window, sensor config hash, parser version, retention note for every capture |
| **Handoff** | `penumbra.alert/v1` + revision 1.1, `penumbra.evidence/v1` + revision 1.1 |
| **Delivery** | **Delivered to Penumbra** at [`68cad2b`](https://github.com/Meruyert5/penumbra/commit/68cad2b) · [`integrations/limen`](https://github.com/Meruyert5/penumbra/tree/main/integrations/limen) |
| **Tests** | 185 passing: parsers, schemas, detections, evidence, corpus integrity, reports, handoff |
| **Frontend** | One static workbench with nine modes, a 1200×630 OG image, web manifest, favicon set and Apple touch icon, self-hosted fonts, no third-party scripts |
| **Lighthouse** | 100 accessibility / 100 best practices / 100 SEO on the workbench |

## Portfolio scale

**493,620 events is PCAP volume, not a ranking.** Packet captures are high-volume;
the three projects lead with different units, and comparisons should use the unit
each project actually proves.

| Project | Primary scale | Depth |
| --- | --- | --- |
| [Penumbra](https://meruyert5.github.io/penumbra/) | 494,254 total events (494,004 baseline + 250 scenario events); 1,381 real validation events | 50 Sigma rules, 8 correlations, 4 hunts, 3 IR cases, 80 tests |
| [Apsis](https://meruyert5.github.io/apsis/) | 64 accounts / 1,024 identities / 512 routes / 128 cut edges / 500,000 CloudTrail events | 18 escalation primitives, eight-view workbench, full-screen case file, 118 + 19 tests |
| **Limen** | 35 captures / 493,620 normalized events / 12 rules / 185 tests | 5 hunts, 29 findings, nine modes, capture provenance |

The full comparison is the [Penumbra scale table](https://github.com/Meruyert5/penumbra/blob/main/docs/roadmap.md#scale-is-not-one-number). Penumbra's 494,254 events are the total run behind 50 rules and three cases; Apsis's scale is graph reachability; Limen's count is high because packet captures are high-volume.

## Why Limen

**Limen** is Latin for threshold: the point at which a signal becomes perceptible. It is the third project in a detection-engineering portfolio that uses three astronomical axes:

| Project | Axis | Question |
| --- | --- | --- |
| [Penumbra](https://meruyert5.github.io/penumbra/) | Light and shadow | What did the detection reveal? |
| [Apsis](https://meruyert5.github.io/apsis/) | Geometry and path | Which route is real, and how do we sever it? |
| **Limen** | Time and periodicity | Which repeating signal crosses the threshold, and which stays noise? |

The visual language is a radial security instrument: a wormhole aperture, nine orbital modes, a spectrum rail, callout figures, and measured typography. It does not reuse Penumbra's eclipse language or Apsis's orbital page structure.

## The corpus

The raw PCAPs are not committed. `capture/fetch.py` reproduces and verifies them; `capture/sensors.py` reruns Zeek and Suricata. The committed manifest records the hash and the derivations.

| Source | Licence | Captures | Role |
| --- | --- | --- | --- |
| [CTU-IDSEVAL-6](https://zenodo.org/records/21027042) | CC BY 4.0 | 6 | Benign user traffic, two malware C2 captures, three port scans |
| [IoT-23](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/) | CC BY 4.0 | 1 | Torii IoT command-and-control |
| [Korving-F DNS tunnel dataset](https://github.com/Korving-F/dns-tunnel-dataset) | MIT | 4 | DNS2TCP and DNSCat2, C2 and file transfer |
| [chrissanders/packets](https://github.com/chrissanders/packets) | Free to use with citation | 13 | HTTP C2, exploit kit, RAT, scans, benign web/DNS/ICMP |
| [Zeek test traces](https://github.com/zeek/zeek) | BSD-3-Clause | 10 | SMB `atsvc`, SMB baselines, real TLS handshakes |
| [Wireshark test captures](https://github.com/wireshark/wireshark) | GPL-2.0 | 1 | Benign mDNS |

The CTU-IDSEVAL-6 PCAPs carry a relative clock starting at 1970. Limen rebases them to documented lab anchors and records both `window` and `source_window`; intervals are preserved. The other 29 captures keep their absolute dates.

The corpus is attack-heavy by event count (448,324 malicious vs 45,296 benign). That is a property of the public captures, not a claim that the internet is 90% malicious. The benign controls are chosen to test the exact lookalikes: mDNS, DHCPv6, NTP, OCSP, Facebook TLS, modern browser handshakes, ordinary SMB, and a large inbound download.

## Five hunts, twelve detections

| Family | Rules | What it proves | Benign control |
| --- | --- | --- | --- |
| C2 beaconing | C2-001, C2-002, C2-003 | A fixed 9.02 s cadence across three destinations, HTTP tasking, and a DDNS heartbeat | 651 periodic neighbour-discovery groups and ordinary search POSTs do not pass |
| DNS tunneling | DNS-001, DNS-002, DNS-003 | Long high-entropy labels, TXT/KEY bursts, and unique-subdomain fan-out | mDNS has 17 unique names and a mean label of 12.6 |
| Lateral movement | LAT-001, LAT-002 | SMB `atsvc`, rejected internal probe, and scan fan-out | SMB baselines open ordinary files; the benign capture has zero remote-service pairs |
| Staging/exfiltration | EXFIL-001, EXFIL-002 | DNSCat2 TXT/CNAME/MX transfer and DNS2TCP KEY transfer | The benign large download is inbound; no benign KEY queries exist |
| TLS/JA3 | TLS-001, TLS-002 | A rare JA3 with no SNI on TLS 1.0; a deliberate benign-policy legacy TLS boundary | Chrome, OpenJDK, and Facebook present SNI and modern TLS |

Every rule has a query, matched events, a false-positive note, and a control status. The control table is in [`data/detections.json`](data/detections.json). The thresholds were measured against the corpus, not guessed.

## The workbench

The live workbench has nine analyst modes:

| Mode | Question |
| --- | --- |
| Signal | What is in the corpus, and what did the hunts conclude? |
| Captures | Which public captures, under which licence, with which hash and window? |
| Noise | What does normal look like? |
| Hunt | Which hypotheses survived contact with the data? |
| Rules | Which rule fired, on what, and why not more? |
| Flow | Can I inspect a finding event and its provenance? |
| Time | When did the signal appear, per capture? |
| Argument | What is the full argument, with citations? |
| Contract | Does the Penumbra contract validate, and what does it receive? |

Flow mode carries a 1,906-event review sample; every event cited by a finding is
included, the rest is stratified. The full corpus is in `data/events/*.ndjson.gz`.
The site has no analytics, no third-party scripts, and no runtime data fetching
outside its own JSON.

### Workbench screenshots

The live workbench at 1440×1000. Every capture is generated from the same committed corpus.

![Signal: the aperture, corpus composition, rhythm, coverage, and analyst rail](docs/assets/limen-signal.png)

![Captures: provenance, event volume, and findings for the selected capture](docs/assets/limen-captures.png)

![Noise: protocol wedges, kind share, verdict split, talkers, and ports](docs/assets/limen-noise.png)

![Hunt: hypothesis query, CV gate, evidence spread, and findings](docs/assets/limen-hunt.png)

![Rules: rule constellation, parameters, SQL, finding spread, and matched events](docs/assets/limen-rules.png)

![Flow: the particle field, verdict mix, and p50/p90 sample profile](docs/assets/limen-flow.png)

![Time: 35 capture ribbons, bin histogram, top captures, and findings](docs/assets/limen-time.png)

![Argument: three transmissions and full-text reports in the workbench](docs/assets/limen-reports.png)

![Contract: the convergence instrument, route, checks, and provenance](docs/assets/limen-contract.png)

![Watch floor: 29 findings with severity filters, search, and sorting](docs/assets/limen-watch-floor.png)

![Focus mode: the full-viewport aperture](docs/assets/limen-focus.png)

![Report reader: full hunt text inside the workbench](docs/assets/limen-report.png)

![Mobile: the workbench at 390 px](docs/assets/limen-mobile.png)

## Penumbra handoff

**Delivered to Penumbra** at commit [`68cad2b`](https://github.com/Meruyert5/penumbra/commit/68cad2b), in [`integrations/limen`](https://github.com/Meruyert5/penumbra/tree/main/integrations/limen).

The delivered handoff is [`handoff/`](handoff/):

| File | Purpose |
| --- | --- |
| `alert.json` | One `flow.suspicious` finding with the three-destination beacon, route, edge, event ids, technique, confidence, and benign alternative |
| `evidence.json` | The capture block and 26 cited flow, DNS, and Suricata events, with event ids on every edge |
| `capture.json` | Source, licence, SHA-256, capture and source windows, sensor and parser versions, retention, redistribution |
| `case.md` | Capture-to-verdict narrative, including what was benign and why |
| `response.md` | Containment, validation, eradication, guardrails, rollback, and what not to do |
| `schema/` | The alert, evidence, and capture contracts copied into the handoff |
| `README.md` | How to consume it and what changed in v1.1 |

The Contract mode renders the convergence instrument: capture → host → C2 + DNS, with clickable event ids, the validation checklist, and capture provenance. The JSON remains available as a collapsed raw contract.

[![Contract mode: capture, host, C2, DNS heartbeat, IDS corroboration, and clickable event ids](docs/assets/limen-contract.png)](https://meruyert5.github.io/limen/#contract)

The v1.1 revision is additive. It keeps `penumbra.alert/v1` and `penumbra.evidence/v1`, adds `revision: "1.1"`, adds the `flow.suspicious` kind, makes `account` optional for flow findings, and adds the capture block, event ids, parser, and retention. The Apsis v1 alert and evidence are a regression fixture and still validate.

```powershell
python -m limen.validate
```

## Quickstart

### Inspect the committed corpus

Requirements: Python 3.11+.

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m pytest
python -m limen.site.build
python -m http.server 8765 --directory site
```

Open `http://127.0.0.1:8765/`. The workbench works from `site/` without a build step or a network request.

### Rebuild the capture corpus

Requirements: Docker Desktop, about 2 GB free disk for the raw captures and derived logs.

```powershell
python -m capture.fetch --verify
python -m capture.sensors
python -m limen.build --write
python -m limen.detect.engine
python -m limen.reports
python -m limen.handoff --write
python -m limen.validate
python -m limen.site.build
python -m pytest
```

`capture.fetch` downloads the public captures and verifies every SHA-256. `capture.sensors` runs Zeek 9.0.1 and Suricata 8.0.8 in pinned containers. The committed `data/` is enough for review; Docker is only needed for replay.

## Commands

| Command | What it does |
| --- | --- |
| `python -m capture.fetch --verify` | Verify the raw captures against the manifest |
| `python -m capture.fetch` | Download and verify the raw captures |
| `python -m capture.sensors` | Run Zeek and Suricata on the fetched captures |
| `python -m capture.manifest --write` | Regenerate `capture/sources.json` from the source metadata |
| `python -m limen.build --write` | Normalize the sensor logs into `data/events/*.ndjson.gz` |
| `python -m limen.build --check` | Verify every event, hash, count, window, and kind |
| `python -m limen.detect.engine` | Run the twelve rules and write `data/detections.json` |
| `python -m limen.detect.engine --check` | Fail if the committed detections are stale |
| `python -m limen.reports` | Regenerate the two reports and the walkthrough |
| `python -m limen.handoff --write` | Build and validate the Penumbra handoff |
| `python -m limen.validate` | Validate the handoff, the capture manifest, and the Apsis regression |
| `python -m limen.site.build` | Build the static workbench into `site/` |
| `python -m pytest` | Run the test suite |

## Evidence and limits

This is a small, public, labelled lab corpus. The evidence is structural and behavioural, not statistical.

- **What is measured:** 493,620 normalized events, 35 capture hashes, 12 rules, 29 findings, 5 families, 12 techniques, 2 benign-policy findings, and 185 tests. Every finding cites event ids that exist in the committed event files.
- **What is not measured:** production precision, recall, noise tolerance, actor attribution, or complete ATT&CK coverage. The corpus has 45,296 benign events and 448,324 malicious events; the attack-heavy skew is not a production baseline.
- **Clock:** the CTU-IDSEVAL-6 captures carry a relative PCAP clock. Limen rebases them to documented lab anchors and records both windows; intervals are preserved.
- **Beacon limit:** the primary C2 flows are SYN-only. The capture proves repeated attempted contact, not a completed session.
- **Lateral limit:** the SMB evidence is a single `atsvc` trace and a rejected internal probe. The licensed corpus does not contain a confirmed SMB fan-out capture; the report records the gap instead of hiding it.
- **IDS:** Suricata corroborates some findings, not all. The C2-001 beacon is a behavioural finding; Suricata does not alert on the SYN-only carrier.

See [`docs/EVALUATION.md`](docs/EVALUATION.md) for the full boundary.

## Repository map

```text
capture/          source manifest, fetch, sensors, sensor config, Zeek JA3 scripts
data/             committed normalized events, dataset manifest, detections
rules/            twelve detections in YAML
limen/            parsers, detection engine, reports, handoff, validation, site builder
handoff/          alert, evidence, capture, case, response, copied schemas
reports/          two hunt reports and the walkthrough
dashboard/        workbench source: HTML, CSS, vanilla JS, generated data, self-hosted fonts
docs/             method, capture, normalization, contract, console design, evaluation, runbook
tests/            185 tests
site/             generated public site (gitignored; Pages builds it)
```

## Tests and CI

```powershell
python -m pytest -q
```

The 185 tests cover:

- manifest schema, hashes, windows, licences, focus hosts, and fetch rules;
- Zeek and Suricata field mapping, timestamps, event ids, redaction, and schema validation;
- all twelve rules, their metrics, event citations, benign controls, and scan coverage;
- corpus integrity, event counts, window bounds, kind coverage, and the full build check;
- alert, evidence, capture, event schemas, and the Apsis v1 regression;
- handoff consistency, case/response citations, and the validate command;
- report numbers, event citations, and generated-report drift;
- the single static workbench, generated data bundle, schema/service files, and CSP.

CI runs the lint-free test suite, the corpus check, the detection check, the handoff validation, the report check, and the site build. Pages publishes `site/` on every push to `main`.

## Author

Designed and built by **Meruyert Oshayeva**.

## License and credits

The pipeline, rules, parsers, tests, and documentation are MIT-licensed. The captured data keeps its own licences: CC BY 4.0, MIT, BSD-3-Clause, GPL-2.0, and citation-only. See [`NOTICE.md`](NOTICE.md) for the source, dataset, font, and JA3 attributions.

The Limen name, wordmark, visual identity, and screenshots are brand identifiers; the MIT licence does not grant trademark rights. This is an independent portfolio project.
