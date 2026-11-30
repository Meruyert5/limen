# Hunt 01 - the 9-second carrier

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

| Destination | Flows | Median | CV | Bytes out/in | States |
| --- | --- | --- | --- | --- | --- |
| 41.108.179.197:1177 | 7,046 | 9.02 s | 0.221 | 0/0 | S0:7046 |
| 41.108.189.58:1177 | 68 | 9.02 s | 0.225 | 0/0 | S0:68 |
| 41.104.122.61:1177 | 132 | 9.02 s | 0.221 | 0/0 | S0:132 |

The first events in the evidence manifest:

| Event | Time | Actor | Target | Bytes out/in |
| --- | --- | --- | --- | --- |
| `evt_562865adf01594b0` | 2026-11-02T00:04:53.774Z | 192.168.1.115 | 41.108.179.197:1177 | 0/0 |
| `evt_0516309a9ccade09` | 2026-11-02T00:05:02.774Z | 192.168.1.115 | 41.108.179.197:1177 | 0/0 |
| `evt_50a8bd120b0dcc5b` | 2026-11-02T00:05:19.775Z | 192.168.1.115 | 41.108.179.197:1177 | 0/0 |
| `evt_6458f3584c04a580` | 2026-11-02T00:05:28.771Z | 192.168.1.115 | 41.108.179.197:1177 | 0/0 |
| `evt_031c0678d6f431b2` | 2026-11-02T00:05:42.788Z | 192.168.1.115 | 41.108.179.197:1177 | 0/0 |

The three destinations are not independent noise. They share the same 9.02-second median and the same port. The first is the primary carrier; the other two are alternates. A single destination could be a misconfigured client; three destinations with the same cadence is a campaign shape.

### C2-002 - HTTP POST tasking

The Cryptowall 4 capture contains three successful POSTs to `homealldaylong.com` with rotating query tokens and a 123 KB response. The benign search traffic in `ctu6-benign-user` also posts 13 times, but it uses one URI and status 204. The rule requires at least three POSTs, at least two distinct URI hashes, status 200, and a host seen from at most two sources.

| Capture | Target | Posts | Unique URIs | Request bytes | Response bytes |
| --- | --- | --- | --- | --- | --- |
| chr-cryptowall4-c2 | homealldaylong.com | 3 | 3 | 399 | 123672 |
| chr-ek-cryptowall4 | homealldaylong.com | 3 | 3 | 399 | 123672 |

The exploit-kit capture repeats the same three POSTs to the same host. It is the same C2 session observed through a different capture, not a third independent beacon. The finding is kept per capture because the evidence ids are per capture; the report does not double-count it as a new campaign.

### C2-003 - the dynamic-DNS heartbeat

The same malware capture resolved `ddns.net` **7,342 times** with one unique name. The host's IPv6 address is the Zeek actor. Suricata also raised `ET DYN_DNS DNS Query to DynDNS Domain *.ddns.net` from the IPv4 address in the same capture. The two addresses share a capture, but the identity is inferred, not proven at the packet level; that distinction is recorded in the handoff case.

| Event | Time | Actor | Target | Type | Name chars |
| --- | --- | --- | --- | --- | --- |
| `evt_c5e1fbc0aef58082` | 2026-11-02T00:04:53.586Z | fd2d:ab8c:225:0:81d3:fd3e:7f62:aec8 | fd2d:ab8c:225::1:53 | A | 16 |
| `evt_8efe5b681fdb8e6e` | 2026-11-02T00:04:53.729Z | fd2d:ab8c:225:0:81d3:fd3e:7f62:aec8 | fd2d:ab8c:225::1:53 | AAAA | 16 |
| `evt_01a81de1784d8c91` | 2026-11-02T00:05:19.444Z | fd2d:ab8c:225:0:81d3:fd3e:7f62:aec8 | fd2d:ab8c:225::1:53 | A | 16 |
| `evt_5456da5a5781f09e` | 2026-11-02T00:05:19.714Z | fd2d:ab8c:225:0:81d3:fd3e:7f62:aec8 | fd2d:ab8c:225::1:53 | AAAA | 16 |

### TLS-001 - a rare fingerprint with no SNI

The second CTU malware capture contains **2,570 TLS flows** with one JA3 fingerprint, `31e9eb1069522058eb96aba87cf5fbc4`, no SNI, and TLS 1.0. The fingerprint appears on one host in the corpus. The benign TLS clients in the corpus - Chrome 34, Chrome 125, OpenJDK, and the Facebook session - all present SNI and modern protocol versions.

| Event | Time | Actor | Target | Bytes out/in |
| --- | --- | --- | --- | --- |
| `evt_f1b932e17ab81bee` | 2026-11-03T00:34:44.425Z | 192.168.1.113 | 195.88.209.128:443 | 1092/3754 |
| `evt_31e464a660d6efd1` | 2026-11-03T00:55:11.245Z | 192.168.1.113 | 82.146.48.44:443 | 565/3496 |
| `evt_772568666a2c17c0` | 2026-11-03T00:55:12.962Z | 192.168.1.113 | 82.202.226.138:443 | 501/7421 |
| `evt_fcd6507118bbb36e` | 2026-11-03T01:23:01.558Z | 192.168.1.113 | 195.88.209.128:443 | 1092/3754 |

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
