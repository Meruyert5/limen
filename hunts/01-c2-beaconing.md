# Hunt 01 - C2 beaconing

**Question.** Is a host that returns to the same public endpoint at a near-constant interval beaconing, or is it a legitimate periodic service?

**Hypothesis.** If a host contacts the same public endpoint at a near-constant interval, and the destination is rare in the corpus, the flow is more likely command-and-control than NTP, OCSP, telemetry, updates, or local discovery.

**Window.** `ctu6-malware-1`, 2026-11-02T00:04:53.774Z to 2026-11-02T22:40:54.621Z (lab-rebased; the source PCAP clock is relative).

**Query.**

```text
flow
  where proto = "tcp" and public(dst_ip)
    and dst_port not in (0,53,67,68,123,137,138,1900,5353,5355,546,547)
  group by capture, src_ip, dst_ip, dst_port
  window 10m
  having count >= 20 and 5 <= mean_interval <= 600 and cv(interval) <= 0.35
```

**Reviewed captures.** `ctu6-malware-1`, `ctu6-benign-user`, `chr-cryptowall4-c2`, `chr-ek-cryptowall4`, `chr-ratinfected`.

**Findings.**

| Rule | Capture | Target | Flows | Median | CV | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| C2-001 | ctu6-malware-1 | 41.108.179.197:1177 | 7,046 | 9.02 s | 0.221 | `evt_562865adf01594b0`, `evt_0516309a9ccade09`, `evt_50a8bd120b0dcc5b` |
| C2-001 | ctu6-malware-1 | 41.104.122.61:1177 | 132 | 9.02 s | 0.221 | `evt_3f4ca6fa0ef574de`, `evt_5d394ee1a4a0229e`, `evt_9315a7ff997b123d` |
| C2-001 | ctu6-malware-1 | 41.108.189.58:1177 | 68 | 9.02 s | 0.225 | `evt_ab209d48f218feef`, `evt_bbbbd34290321a40`, `evt_678fe239579871ae` |
| C2-002 | chr-cryptowall4-c2 | homealldaylong.com | 3 POSTs | - | - | `evt_b6483a33d94aef83`, `evt_40cf7bd814fee86f`, `evt_8c1f1c96bd63f0ec` |
| C2-003 | ctu6-malware-1 | ddns.net | 7,342 queries | - | - | `evt_c5e1fbc0aef58082`, `evt_8efe5b681fdb8e6e`, `evt_01a81de1784d8c91` |

All 7,046 primary flows are `S0`: a SYN, no completed handshake, zero bytes. The capture proves repeated attempted contact, not a completed session. The three destinations share the same cadence and port.

**Verdict.** Malicious, high confidence. The cadence is stable across 22 hours and three destinations, the destination is public unicast and rare, the DNS heartbeat is a second behaviour, and the benign controls do not pass.

**Benign control.** `ctu6-benign-user` contains 651 periodic neighbour-discovery groups, mDNS, DHCPv6, and Facebook TLS. None survives the public-unicast, TCP, non-discovery, and rarity filters. The benign search POSTs use one URI and status 204; Cryptowall uses rotating URI hashes and status 200.

**Limits.** One capture, one sensor vantage point, no host telemetry. The SYN-only flows do not prove a completed C2 session. The IPv4 IDS alert and the IPv6 DNS heartbeat share a capture; the identity is inferred, not proven.

**Full report.** [`reports/01-c2-and-tls.md`](../reports/01-c2-and-tls.md).
