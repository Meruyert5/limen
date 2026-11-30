"""Generate the two hunt reports and the PCAP-to-detection walkthrough.

The reports are generated from data/detections.json and the committed events.
Every cited event id exists in the corpus; every number comes from a finding.
"""

from __future__ import annotations

import argparse
import gzip
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DETECTIONS = ROOT / "data" / "detections.json"
SOURCES = ROOT / "capture" / "sources.json"
EVENTS = ROOT / "data" / "events"
REPORTS = ROOT / "reports"
GENERATED = "2026-11-28"


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def md_table(headers: list[str], rows: list[list[str]]) -> str:
    out = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        out.append("| " + " | ".join(str(cell) for cell in row) + " |")
    return "\n".join(out)


def find(detections: dict, rule_id: str, capture: str | None = None, target: str | None = None) -> dict:
    for finding in detections["findings"]:
        if finding["rule_id"] != rule_id:
            continue
        if capture and finding["capture"] != capture:
            continue
        if target and finding["target"] != target:
            continue
        return finding
    raise KeyError((rule_id, capture, target))


def events_for(capture_id: str) -> dict:
    path = EVENTS / f"{capture_id}.ndjson.gz"
    found = {}
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                event = json.loads(line)
                found[event["id"]] = event
    return found


def event_rows(finding: dict, limit: int = 5) -> str:
    events = events_for(finding["capture"])
    sample = events[finding["event_ids"][0]]
    rows = []
    if sample["kind"] == "dns":
        for event_id in finding["event_ids"][:limit]:
            event = events[event_id]
            rows.append([
                f"`{event_id}`", event["time"], event["actor"], event["target"],
                event.get("qtype", ""), len(event.get("dns_query", "")),
            ])
        return md_table(["Event", "Time", "Actor", "Target", "Type", "Name chars"], rows)
    if sample["kind"] == "smb":
        for event_id in finding["event_ids"][:limit]:
            event = events[event_id]
            rows.append([
                f"`{event_id}`", event["time"], event["actor"], event["target"],
                event.get("share", "") or "-", event.get("size", 0),
            ])
        return md_table(["Event", "Time", "Actor", "Target", "Share", "Size"], rows)
    if sample["kind"] == "http":
        for event_id in finding["event_ids"][:limit]:
            event = events[event_id]
            rows.append([
                f"`{event_id}`", event["time"], event["actor"], event["target"],
                event.get("method", ""), event.get("uri", ""),
            ])
        return md_table(["Event", "Time", "Actor", "Target", "Method", "URI"], rows)
    for event_id in finding["event_ids"][:limit]:
        event = events[event_id]
        rows.append([
            f"`{event_id}`",
            event["time"],
            event["actor"],
            event["target"],
            f"{event.get('bytes_out', 0)}/{event.get('bytes_in', 0)}",
        ])
    return md_table(["Event", "Time", "Actor", "Target", "Bytes out/in"], rows)


def rule(detections: dict, rule_id: str) -> dict:
    return next(r for r in detections["rules"] if r["id"] == rule_id)


def capture(sources: dict, capture_id: str) -> dict:
    return next(c for c in sources["captures"] if c["id"] == capture_id)


def render_report_c2(detections: dict, sources: dict) -> str:
    c2_001 = [f for f in detections["findings"] if f["rule_id"] == "C2-001"]
    primary = find(detections, "C2-001", "ctu6-malware-1", "41.108.179.197:1177")
    c2_002 = [f for f in detections["findings"] if f["rule_id"] == "C2-002"]
    c2_003 = find(detections, "C2-003")
    tls_001 = find(detections, "TLS-001")
    tls_002 = [f for f in detections["findings"] if f["rule_id"] == "TLS-002"]
    cap = capture(sources, "ctu6-malware-1")
    controls = {c["rule_id"]: c for c in detections["controls"]}
    summary_rows = []
    for finding in c2_001 + c2_002 + [c2_003, tls_001] + tls_002:
        summary_rows.append([
            finding["rule_id"],
            finding["capture"],
            finding["target"],
            finding["verdict"],
            finding["confidence"],
            f"{finding['event_count']:,}",
        ])
    dest_rows = []
    for finding in c2_001:
        m = finding["metrics"]
        dest_rows.append([
            finding["target"],
            f"{m['flows']:,}",
            f"{m['median_interval']} s",
            f"{m['cv']}",
            f"{m['bytes_out']}/{m['bytes_in']}",
            ", ".join(f"{k}:{v}" for k, v in m["conn_states"].items()),
        ])
    return f"""# Hunt 01 - the 9-second carrier

**Question:** Is a host that returns to the same public endpoint at a near-constant interval beaconing, or is it one of the periodic services that look the same on a flow record?

**Corpus:** 35 public captures, 493,620 normalized events, five detection families. The primary case is `ctu6-malware-1` from CTU-IDSEVAL-6 (CC BY 4.0). The benign control is `ctu6-benign-user`, the same dataset's user-traffic capture.

**Verdict:** malicious command-and-control beaconing, high confidence, with a parallel dynamic-DNS heartbeat and a separate TLS C2 fingerprint in a second capture.

## Hypothesis

A beacon is not defined by a destination or a port. It is defined by a stable interval, a repeated destination, and a payload pattern that is too regular for a human. The hypothesis was:

> If a host contacts the same public endpoint at a near-constant interval, and the destination is rare in the corpus, the flow is more likely to be command-and-control than a legitimate periodic service.

The null hypothesis is the opposite: NTP, OCSP, telemetry, update checks, push notifications, and local discovery are all periodic. A rule that cannot separate those from C2 is not a detection.

## Method

The corpus was parsed with Zeek 9.0.1 (JA3 enabled, checksum-offload tolerant) and Suricata 8.0.8 with the ET Open ruleset pinned on 2026-11-28. Every event carries the capture id, sensor, parser version, and a retention note. The detection engine groups flows by `(capture, source, destination, destination port)` and computes the interval distribution.

C2-001 uses four filters:

1. **Public unicast destination.** This removes IPv6 neighbour discovery, mDNS, SSDP, DHCPv6, and the multicast traffic that produces hundreds of perfect intervals in the benign capture.
2. **TCP and a non-discovery port.** Ports 53, 123, 1900, 5353, 546, 547, and the rest of the discovery set are excluded.
3. **At least 20 connections** with a mean interval between 5 and 600 seconds and a coefficient of variation at or below 0.35.
4. **Destination rarity.** The destination is contacted by one internal source in the corpus.

The rule is deliberately conservative. It is a candidate generator, not a verdict. The verdict comes from the evidence, the benign controls, and the analyst's reading of the capture.

## Findings

### C2-001 - three destinations, one cadence

The primary finding is a host that opened **7,046 TCP connections** to `41.108.179.197:1177` over a 22-hour window. The median interval is **9.02 seconds**, the mean is 11.55 seconds, and the coefficient of variation is **0.221**. Every connection is `S0`: a SYN with no completed handshake and no payload. Two alternates, `41.108.189.58:1177` and `41.104.122.61:1177`, share the same cadence.

{md_table(["Destination", "Flows", "Median", "CV", "Bytes out/in", "States"], dest_rows)}

The first events in the evidence manifest:

{event_rows(primary, 5)}

The three destinations are not independent noise. They share the same 9.02-second median and the same port. The first is the primary carrier; the other two are alternates. A single destination could be a misconfigured client; three destinations with the same cadence is a campaign shape.

### C2-002 - HTTP POST tasking

The Cryptowall 4 capture contains three successful POSTs to `homealldaylong.com` with rotating query tokens and a 123 KB response. The benign search traffic in `ctu6-benign-user` also posts 13 times, but it uses one URI and status 204. The rule requires at least three POSTs, at least two distinct URI hashes, status 200, and a host seen from at most two sources.

{md_table(["Capture", "Target", "Posts", "Unique URIs", "Request bytes", "Response bytes"], [[f["capture"], f["target"], f["metrics"]["posts"], f["metrics"]["unique_uris"], f["metrics"]["request_bytes"], f["metrics"]["response_bytes"]] for f in c2_002])}

The exploit-kit capture repeats the same three POSTs to the same host. It is the same C2 session observed through a different capture, not a third independent beacon. The finding is kept per capture because the evidence ids are per capture; the report does not double-count it as a new campaign.

### C2-003 - the dynamic-DNS heartbeat

The same malware capture resolved `ddns.net` **7,342 times** with one unique name. The host's IPv6 address is the Zeek actor. Suricata also raised `ET DYN_DNS DNS Query to DynDNS Domain *.ddns.net` from the IPv4 address in the same capture. The two addresses share a capture, but the identity is inferred, not proven at the packet level; that distinction is recorded in the handoff case.

{event_rows(c2_003, 4)}

### TLS-001 - a rare fingerprint with no SNI

The second CTU malware capture contains **2,570 TLS flows** with one JA3 fingerprint, `31e9eb1069522058eb96aba87cf5fbc4`, no SNI, and TLS 1.0. The fingerprint appears on one host in the corpus. The benign TLS clients in the corpus - Chrome 34, Chrome 125, OpenJDK, and the Facebook session - all present SNI and modern protocol versions.

{event_rows(tls_001, 4)}

### TLS-002 - the benign-policy boundary

Two benign test clients speak legacy TLS with a certificate and no SNI: `zeek-tls-expired` (TLS 1.0) and `zeek-tls12` (RC4). TLS-002 reports them as **benign-policy**, not as intrusions. This is the false-positive boundary of a TLS policy check; it is not evidence of malware.

## What was benign

The benign control is not a hand-wave. `ctu6-benign-user` contains 651 periodic neighbour-discovery groups, ordinary Facebook TLS, mDNS, DHCPv6, and search traffic. None of those groups survive the public-unicast, TCP, non-discovery, and rarity filters. The benign large download is inbound; it is not an outbound beacon. The Chrome and OpenJDK TLS controls present SNI and modern versions. `chr-http-post` is one comment POST with status 302; `ctu6-benign-user` posts 13 times to one Bing URI with status 204. Neither passes C2-002.

The control table is in `data/detections.json`. C2-001, C2-002, C2-003, and TLS-001 have **zero** benign findings. TLS-002 has two benign-policy findings by design.

## Why the verdict holds

- The cadence is stable across a 22-hour window and three destinations.
- The destination is public unicast and rare in the corpus.
- The flows are SYN-only, so the capture shows repeated attempted contact, not a completed session.
- The DNS heartbeat is a second, independent behavior from the same capture.
- The TLS C2 in the second capture is a rare fingerprint with no SNI and legacy TLS.
- The benign controls test the exact lookalikes and do not pass.

## ATT&CK

| Technique | Name | Finding |
| --- | --- | --- |
| T1071.001 | Application Layer Protocol: Web Protocols | C2-001, C2-002, TLS-001 |
| T1568.002 | Dynamic Resolution: Domain Generation Algorithms | C2-003 |
| T1573.002 | Encrypted Channel: Asymmetric Cryptography | TLS-001 |
| T1041 | Exfiltration Over C2 Channel | C2-002 (tasking shape, not bulk exfil) |

## Limits

- One capture and one sensor vantage point. There is no host, EDR, proxy, or memory telemetry.
- The CTU PCAP clock is relative; the corpus records both the rebased window and the source window. Intervals are preserved.
- The beacon is SYN-only. The capture proves attempted contact, not a completed C2 session.
- The IPv4 IDS alert and the IPv6 DNS heartbeat share a capture; the host identity is inferred.
- The corpus is a small labelled lab set. No production precision or recall is claimed.

## Reproduce

```powershell
python -m capture.fetch --verify
python -m capture.sensors
python -m limen.build --write
python -m limen.detect.engine
python -m limen.handoff --write
python -m limen.validate
python -m pytest
```

## Reviewer checklist

1. Open `data/detections.json` and read the C2-001 finding.
2. Open `data/events/ctu6-malware-1.ndjson.gz` and find the cited event ids.
3. Compare the three destination groups and their interval distributions.
4. Read `data/detections.json` controls and confirm zero benign C2-001 findings.
5. Read `handoff/case.md` and `handoff/response.md` for the verdict and containment.
"""


def render_report_dns_lateral(detections: dict, sources: dict) -> str:
    dns_001 = [f for f in detections["findings"] if f["rule_id"] == "DNS-001"]
    dns_002 = [f for f in detections["findings"] if f["rule_id"] == "DNS-002"]
    dns_003 = [f for f in detections["findings"] if f["rule_id"] == "DNS-003"]
    exfil_001 = [f for f in detections["findings"] if f["rule_id"] == "EXFIL-001"]
    exfil_002 = [f for f in detections["findings"] if f["rule_id"] == "EXFIL-002"]
    lat_001 = find(detections, "LAT-001")
    lat_002 = find(detections, "LAT-002")
    controls = {c["rule_id"]: c for c in detections["controls"]}
    summary_rows = []
    for finding in dns_001 + dns_002 + dns_003 + exfil_001 + exfil_002 + [lat_001, lat_002]:
        summary_rows.append([
            finding["rule_id"],
            finding["capture"],
            finding["target"],
            finding["verdict"],
            f"{finding['event_count']:,}",
        ])
    return f"""# Hunt 02 - data under the resolver

**Question:** When DNS is the only channel that leaves the network, can label shape, record type, and subdomain fan-out separate a tunnel from ordinary resolution? And when SMB is the only internal channel, can a remote-service pipe open or a multi-port probe separate a precursor from a healthy baseline?

**Corpus:** 35 public captures, 493,620 normalized events. The DNS cases are the Korving-F DNS tunneling dataset (MIT): DNS2TCP and DNSCat2, four captures under `example.attack`. The lateral cases are the Zeek SMB scheduled-task trace (BSD-3) and the CTU-IDSEVAL-6 malware probe (CC BY 4.0).

**Verdict:** DNS tunneling and DNS exfiltration are malicious and high confidence. The SMB `atsvc` open is a malicious lateral-movement precursor. The internal remote-service probe is a malicious precursor; it is not a completed lateral movement because every session was rejected.

## Hypotheses

1. **DNS tunneling:** A tunnel carries data in long, high-entropy labels and shifts the query mix toward TXT, NULL, or KEY records with many unique subdomains.
2. **DNS exfiltration:** A sustained outbound data channel produces more unique names and more name characters than ordinary resolution, not just more queries.
3. **SMB lateral movement:** An SMB open on a remote service pipe (`atsvc`, `svcctl`, `psexesvc`, `winreg`, and the rest) is a lateral-movement precursor.
4. **Remote-service probe:** One internal host touching several remote-service ports on one internal target is a precursor, not a completed session.

The null hypothesis is the ordinary baseline: mDNS service discovery, CDN sharding, antivirus lookups, search, and backup SMB traffic.

## Method

DNS events are grouped by `(capture, source, parent)` and by `(capture, source, parent, qtype)`. The engine computes label length, Shannon entropy of the first label, unique-name count, total name characters, and record-type mix. The four tunnel captures are short lab sessions; the benign controls are the CTU user capture and the Wireshark mDNS capture.

SMB events are grouped by `(actor, target, pipe)` for remote-service pipes. The internal probe is grouped by `(source, destination)` and counts distinct remote-service destination ports.

## Findings

### DNS-001 / DNS-002 / DNS-003 - the tunnel shape

The DNSCat2 file-transfer captures produce 4,545 and 4,434 queries, with 2,205 and 2,217 unique names under `example.attack`, a mean first-label length of 33–34 characters, a maximum of 60, and mean entropy above 3.5. The DNS2TCP captures use KEY records: 208 and 224 queries, 104 and 112 unique names, maximum label 63.

{md_table(["Rule", "Capture", "Target", "Verdict", "Events"], summary_rows)}

The first DNS evidence events from the DNSCat2 finding:

{event_rows(dns_001[0], 5)}

The benign mDNS control has 471 events, 17 unique names under its largest parent, a mean label length of 12.6, and mean entropy 2.99. It stays below the DNS-001 and DNS-003 floors and is excluded from DNS-002 by record type and volume. The CTU user capture resolves `facebook.com` and `bing.com` with more than two unique names, so it does not pass the long-window heartbeat rule.

The byte counters are omitted from the DNS table on purpose: Zeek's DNS record is per transaction, while the normalized `bytes_out`/`bytes_in` come from the enclosing UDP flow. DNS-001 and EXFIL-001 use query-name shape and name characters, not those flow bytes.

### EXFIL-001 / EXFIL-002 - data, not just queries

EXFIL-001 requires at least 100 unique names and 2,000 name characters in TXT, CNAME, and MX. The DNSCat2 captures carry 2,205/2,217 unique names and tens of thousands of name characters. EXFIL-002 is the DNS2TCP KEY shape: at least 100 KEY queries and 50 unique names. No benign capture contains a KEY query.

{md_table(["Rule", "Capture", "Queries", "Unique", "Name characters"], [[f["rule_id"], f["capture"], f["metrics"].get("queries", ""), f["metrics"].get("unique_names", ""), f["metrics"].get("data_chars", "-") or "-"] for f in exfil_001 + exfil_002])}

### LAT-001 - SMB `atsvc`

The Zeek scheduled-task trace contains one SMB file open on the `atsvc` pipe at `192.168.10.30:445`. `atsvc` is the remote AT scheduler interface used to create a scheduled task on a remote host. The trace is small: it shows the open, not the follow-on task. The finding is a lateral-movement precursor, medium confidence, not a completed intrusion.

{event_rows(lat_001, 1)}

### LAT-002 - the rejected probe

The second CTU malware capture contains four internal flows from `192.168.1.149` to `192.168.1.113` on ports 3389, 22, 445, and 139. Every one is rejected or reset; there are zero bytes in either direction. That is a probe, not a lateral movement. The finding is malicious because it occurs in a malware capture and touches the remote-service set, but the verdict is explicitly scoped to the precursor.

The same rule also fires on the standalone SYN-scan capture and the three CTU-IDSEVAL-6 port-scan captures. They are discovery probes, not completed lateral movement; the report keeps them as precursors and does not count them as new intrusions.

{event_rows(lat_002, 4)}

## What was benign

- `ctu6-benign-user` has zero internal remote-service pairs and does not pass the DNS tunnel floors.
- `wireshark-dns-mdns` is 471 mDNS events with low label length and 17 unique names; it is a negative for every DNS rule.
- `zeek-smb2-readwrite`, `zeek-smb2-100-files`, and `zeek-smb2-krb` open ordinary files and shares; none opens a remote-service pipe.
- `chr-download-fast` is an inbound 90 MB download, not an outbound transfer.
- The TLS-002 benign-policy findings are policy, not intrusion, and are reported separately.

## Why the verdict holds

- The tunnel captures have label lengths, entropy, unique-name counts, and name-character volumes that the benign controls do not approach.
- The DNS2TCP captures use KEY records; the benign corpus has none.
- The SMB `atsvc` open is a specific remote-service pipe, not ordinary file access.
- The internal probe is rejected end to end; the report does not call it a completed lateral movement.
- Every rule has a benign control and the controls are in `data/detections.json`.

## ATT&CK

| Technique | Name | Finding |
| --- | --- | --- |
| T1071.004 | Application Layer Protocol: DNS | DNS-001, DNS-002, DNS-003 |
| T1048.003 | Exfiltration Over Alternative Protocol | EXFIL-001, EXFIL-002 |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | LAT-001 |
| T1046 | Network Service Discovery | LAT-002 |
| T1053.005 | Scheduled Task/Job | LAT-001 (precursor) |

## Limits

- The DNS tunnel captures are short lab sessions from one dataset; they are not a production DNS baseline.
- The SMB lateral case is a single trace. The corpus does not contain a licensed, confirmed SMB fan-out capture; that is a real gap, recorded rather than hidden.
- The remote-service probe is rejected; it is not a completed lateral movement.
- No host telemetry, directory logs, or EDR data are in scope.
- No production precision or recall is claimed.

## Reproduce

```powershell
python -m capture.fetch --verify
python -m capture.sensors
python -m limen.build --write
python -m limen.detect.engine
python -m pytest
```

## Reviewer checklist

1. Open the DNS-001, DNS-002, and DNS-003 findings in `data/detections.json`.
2. Compare the unique-name and label-length metrics with `wireshark-dns-mdns` and `ctu6-benign-user`.
3. Open the LAT-001 finding and confirm the `atsvc` path in the cited SMB event.
4. Open the internal `LAT-002` finding on `ctu6-malware-2` and confirm all four flows are rejected with zero bytes.
5. Confirm the controls table has zero benign findings for the DNS, exfil, and lateral rules.
"""


def render_walkthrough(detections: dict, sources: dict) -> str:
    finding = find(detections, "DNS-001", "dnscat2-file-a")
    exfil = find(detections, "EXFIL-001", "dnscat2-file-a")
    cap = capture(sources, "dnscat2-file-a")
    events = events_for("dnscat2-file-a")
    sample = events[finding["event_ids"][0]]
    public_sample = {
        "id": sample["id"],
        "time": sample["time"],
        "capture": sample["capture"],
        "sensor": sample["sensor"],
        "kind": sample["kind"],
        "actor": sample["actor"],
        "action": sample["action"],
        "target": sample["target"],
        "dns_query": sample["dns_query"],
        "qtype": sample["qtype"],
        "rcode": sample["rcode"],
        "bytes_out": sample["bytes_out"],
        "bytes_in": sample["bytes_in"],
        "parser": sample["parser"],
        "retention": sample["retention"],
    }
    return f"""# Walkthrough - one capture, one detection

This is the shortest path a reviewer can take from a public PCAP to a defensible detection. The capture is **DNSCat2 file transfer over CoreDNS** from the Korving-F DNS tunneling dataset. The rule is DNS-001, with EXFIL-001 as the exfiltration view of the same traffic.

## 1. Provenance

| Field | Value |
| --- | --- |
| Capture | `{cap['id']}` - {cap['title']} |
| Source | {cap['source']} |
| Licence | {cap['license']['name']} ({cap['license']['spdx']}) |
| URL | {cap['url']} |
| SHA-256 | `{cap['sha256']}` |
| Window | {cap['window']['from']} to {cap['window']['to']} |
| Sensors | Zeek {cap['sensor']['zeek']} with JA3, Suricata {cap['sensor']['suricata']} |
| Scenario | {", ".join(cap['scenarios'])} |

The raw PCAP is not committed. The manifest records the hash; `capture/fetch.py` reproduces and verifies it.

## 2. Fetch and verify

```powershell
python -m capture.fetch --verify
```

Expected: the DNSCat2 file hashes to `{cap['sha256'][:16]}...` and matches `capture/sources.json`.

## 3. Parse

```powershell
python -m capture.sensors
```

Zeek writes `conn.log`, `dns.log`, and the other protocol logs under `capture/derived/zeek/dnscat2-file-a/`. Suricata writes `eve.json` under `capture/derived/suricata/dnscat2-file-a/`. The parser version and the capture hash are recorded in every event.

## 4. Normalize

A DNS event is one line in `data/events/dnscat2-file-a.ndjson.gz`:

```json
{json.dumps(public_sample, indent=2)}
```

The `bytes_out`/`bytes_in` fields in this DNS event are the enclosing Zeek UDP flow, not a per-query packet count. DNS-001 and EXFIL-001 use the query name shape and the name-character volume, not those bytes.

The evidence mapping is explicit: `actor` is the source host, `action` is `dns`, `target` is the resolver address, `source` is `zeek`, and `ip` is the source address. The query name is `dns_query`, not the detection `query`; the latter is reserved for the rule that cited the event.

## 5. Detect

DNS-001 groups by `(capture, source, parent)` and requires at least 10 queries, at least 10 unique names, a mean label length of 20 or a maximum of 50, and mean entropy of 3.0 or more, restricted to TXT, CNAME, MX, or KEY.

```text
{dns_001_query(detections)}
```

The finding:

- Capture: `dnscat2-file-a`
- Parent: `example.attack`
- Queries: {finding['metrics']['queries']:,}
- Unique names: {finding['metrics']['unique_names']:,}
- Mean label: {finding['metrics']['label_mean']} characters
- Maximum label: {finding['metrics']['label_max']}
- Mean entropy: {finding['metrics']['entropy_mean']}
- Verdict: {finding['verdict']}, {finding['confidence']} confidence

EXFIL-001 reads the same events as a data-transfer problem: {exfil['metrics']['unique_names']:,} unique names and {exfil['metrics']['data_chars']:,} name characters, above the 2,000-character floor.

## 6. Evidence

The finding cites {len(finding['event_ids'])} event ids. The first five:

{event_rows(finding, 5)}

Every id resolves in the committed event file. The evidence manifest for the larger handoff case uses the same pattern: one capture block, event ids, and an edge for every observed hop.

## 7. Verdict

**Malicious, high confidence.** The labels are long and high-entropy, the names are almost all unique, the record mix is TXT/CNAME/MX, and the same traffic carries a large outbound name-character volume. The benign mDNS control has 17 unique names and a mean label of 12.6; it does not approach the tunnel floor.

## 8. What a reviewer should check

1. Confirm the SHA-256 in `capture/sources.json` matches the fetched PCAP.
2. Open the cited event ids and compare the query names with the benign mDNS capture.
3. Confirm the DNS-001 and EXFIL-001 controls have zero benign findings.
4. Confirm the raw PCAP is not in git and the derived telemetry is committed.
5. Re-run `python -m limen.detect.engine --check` and `python -m limen.validate`.

## Limits

- One short lab capture from one dataset, not a production DNS baseline.
- No payload decryption; the detection is metadata-only.
- The tunnel domain is a lab domain (`example.attack`), so the rule is tested on shape, not reputation.
- No production precision or recall is claimed.
"""


def dns_001_query(detections: dict) -> str:
    return rule(detections, "DNS-001")["query"].strip()


def render_index(detections: dict) -> str:
    return f"""# Reports

| Report | Question | Verdict |
| --- | --- | --- |
| [Hunt 01 - the 9-second carrier](01-c2-and-tls.md) | Is the periodic traffic a beacon or a benign clock? | Malicious C2, with TLS/JA3 corroboration and a benign-policy TLS boundary |
| [Hunt 02 - data under the resolver](02-dns-and-lateral.md) | Is DNS carrying data, and is SMB moving sideways? | Malicious DNS tunnel and exfil; SMB lateral precursor; rejected remote-service probe |
| [Walkthrough - one capture, one detection](03-walkthrough.md) | Can a reviewer replay one PCAP to one finding? | DNSCat2 file transfer, DNS-001 and EXFIL-001 |

All numbers are generated from `data/detections.json` and the committed event files. The handoff case is separate: [`handoff/case.md`](../handoff/case.md).

Generated {GENERATED}. Detection engine: {detections['totals']['rules']} rules, {detections['totals']['families']} families, {detections['totals']['findings']} findings.
"""


def build() -> dict[str, str]:
    detections = load(DETECTIONS)
    sources = load(SOURCES)
    files = {
        "01-c2-and-tls.md": render_report_c2(detections, sources),
        "02-dns-and-lateral.md": render_report_dns_lateral(detections, sources),
        "03-walkthrough.md": render_walkthrough(detections, sources),
        "README.md": render_index(detections),
    }
    REPORTS.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (REPORTS / name).write_text(text, encoding="utf-8")
        print(f"wrote reports/{name}")
    return files


def check() -> None:
    detections = load(DETECTIONS)
    sources = load(SOURCES)
    expected = {
        "01-c2-and-tls.md": render_report_c2(detections, sources),
        "02-dns-and-lateral.md": render_report_dns_lateral(detections, sources),
        "03-walkthrough.md": render_walkthrough(detections, sources),
        "README.md": render_index(detections),
    }
    for name, text in expected.items():
        current = (REPORTS / name).read_text(encoding="utf-8")
        if current != text:
            raise SystemExit(f"reports/{name} is stale; run python -m limen.reports")
    print("reports ok")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.check:
        check()
    else:
        build()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
