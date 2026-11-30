# Method

Limen asks one question of every capture: **is this traffic malicious, or is it a benign lookalike?** The method is deliberately boring. Capture, parse, normalize, group, measure, compare with a control, and cite the events.

## 1. Capture

Use an approved public PCAP. Record the source, licence, SHA-256, capture window, sensor configuration, parser version, and retention note. Do not commit the raw PCAP unless redistribution is clear. Rebase a relative clock only when the source is explicit about it, and record both windows.

A capture enters the corpus only after the licence gate. The manifest is the source of truth: `capture/sources.json`. `capture.fetch` reproduces the bytes; `capture.sensors` reruns the parsers.

## 2. Parse

Zeek writes `conn`, `dns`, `http`, `ssl`, `smb_files`, and `smb_mapping` logs. Suricata writes `eve.json`. The sensor versions are pinned in `capture/sensor-config.json`; the Zeek JA3 script is vendored with its commit and licence.

## 3. Normalize

Every event gets a stable id and the same envelope:

```json
{
  "schema": "limen.event/v1",
  "id": "evt_...",
  "time": "2026-11-02T00:04:53.774Z",
  "capture": "ctu6-malware-1",
  "sensor": "zeek",
  "source": "zeek",
  "kind": "flow",
  "actor": "192.168.1.115",
  "action": "flow",
  "target": "41.108.179.197:1177",
  "ip": "192.168.1.115",
  "parser": "zeek/9.0.1",
  "retention": "..."
}
```

The evidence mapping is explicit: `actor` is the source host, `action` is the kind, `target` is the destination, `source` is the sensor, and `ip` is the source address. `data/NORMALIZATION.md` has the field tables.

The id is a SHA-256 over the capture, sensor, log, uid, timestamp, five-tuple, and a per-log sequence. The same capture and parser version produce the same ids. The raw log uid is retained for provenance.

## 4. Hunt

Five hypotheses:

1. **C2 beaconing.** A host that returns to the same public endpoint on a near-constant interval is more likely C2 than a legitimate periodic service.
2. **DNS tunneling.** DNS is carrying data when labels are long and high-entropy and the mix shifts to TXT, NULL, or KEY with many unique subdomains.
3. **Lateral movement.** An SMB remote-service pipe or a multi-port internal fan-out is a precursor to a pivot.
4. **Staging/exfiltration.** A sustained outbound channel produces more unique names, more name characters, or repeated transfers than ordinary resolution.
5. **TLS/JA3.** A rare fingerprint, legacy protocol version, or certificate without a matching name separates malware TLS from common clients.

Each hypothesis becomes one or more rules. The thresholds are measured against the corpus:

- C2-001: at least 20 TCP flows, mean interval 5-600 s, CV <= 0.35, public unicast destination, non-discovery port. The primary group has 7,046 flows, median 9.02 s, CV 0.221.
- C2-002: at least 3 successful POSTs, at least 2 distinct URI hashes, at least 100 request bytes, host seen from at most 2 sources.
- C2-003: at least 100 A/AAAA queries to one parent, at most 2 unique names, mean first-label length <= 20.
- DNS-001: at least 10 queries, 10 unique names, mean label >= 20 or max >= 50, mean entropy >= 3.0, TXT/CNAME/MX/KEY.
- DNS-002: at least 20 TXT/NULL/KEY queries to one parent in 10 minutes.
- DNS-003: at least 30 unique names under one parent in 10 minutes.
- LAT-001: SMB file open on a remote-service pipe (`atsvc`, `svcctl`, `psexesvc`, `winreg`, and the rest).
- LAT-002: at least 3 remote-service ports on one target, internal or external.
- EXFIL-001: at least 100 unique TXT/CNAME/MX names and 2,000 name characters.
- EXFIL-002: at least 100 KEY queries and 50 unique names.
- TLS-001: at least 10 TLS flows, legacy version, no SNI, JA3 seen on one host.
- TLS-002: legacy or weak cipher with a certificate and no SNI, evaluated on benign captures as a policy boundary.

## 5. Compare with a control

A rule is not validated because it fires. It is validated when a malicious capture fires and a benign capture does not. The controls are generated from the same run and written to `data/detections.json`:

- C2-001, C2-002, C2-003, DNS-001, DNS-002, DNS-003, LAT-001, LAT-002, EXFIL-001, EXFIL-002, and TLS-001 have zero benign findings.
- TLS-002 has two benign-policy findings by design. It is scoped to benign captures so it does not duplicate TLS-001 on the malware capture.

The benign controls are chosen to test the lookalikes: 651 periodic neighbour-discovery groups, mDNS with 17 unique names, ordinary search POSTs with one URI and status 204, modern TLS with SNI, ordinary SMB, and an inbound 90 MB download.

## 6. Cite the evidence

Every finding has a stable id, a rule id, a capture, a window, an actor, a target, the measured metrics, the query, the false-positive note, the benign control, and event ids.

- A finding cites up to 20 event ids. The full event count is recorded separately.
- The handoff cites 26 events: 20 flow events, 5 DNS events, and 1 Suricata event. Every cited id exists in `evidence.json` and in the committed event file.
- Every edge has `observed: true` only when the events behind it are in the manifest. A route is observed only when every edge is observed.

## 7. Label honestly

Labels are capture-level. The source datasets provide more detail; the CTU-IDSEVAL-6 labels are documented in the source, but the engine does not join them to every flow. That is a coarse ground truth and a known limitation. The reports state what was benign and why, not just what the rule matched.

## 8. State the limits

No production precision or recall, no actor attribution, no payload truth, no host telemetry. The CTU captures carry a relative clock. The SMB lateral evidence is one trace and a rejected probe. The corpus is attack-heavy. The evaluation page records these limits.
