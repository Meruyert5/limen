# Hunt 04 - Staging and exfiltration

**Question.** Does a sustained outbound channel produce more unique names and name characters than ordinary resolution, and does a repeated transfer to a rare destination separate staging from a benign upload?

**Hypothesis.** DNS exfiltration is visible in the name volume even when the byte count per query is small. A DNS2TCP KEY transfer and a DNSCat2 TXT/CNAME/MX transfer are different shapes of the same problem: data leaves through the resolver.

**Window.** `dnscat2-file-a`, `dnscat2-file-b`, `dns2tcp-c2-a`, `dns2tcp-c2-b`, 2022-04-01 (absolute).

**Query.**

```text
dns
  where qtype in ("TXT","CNAME","MX")
  group by capture, src_ip, parent
  window 10m
  having unique(dns_query) >= 100
     and sum(length(dns_query)) >= 2000
```

```text
dns
  where qtype = "KEY"
  group by capture, src_ip, parent
  window 10m
  having count >= 100 and unique(dns_query) >= 50
```

**Reviewed captures.** `dnscat2-file-a`, `dnscat2-file-b`, `dns2tcp-c2-a`, `dns2tcp-c2-b`, `ctu6-benign-user`, `wireshark-dns-mdns`, `chr-download-fast`.

**Findings.**

| Rule | Capture | Queries | Unique | Name chars | Evidence |
| --- | --- | --- | --- | --- | --- |
| EXFIL-001 | dnscat2-file-a | 2,205 | 2,205 | 108,287 | `evt_e03b46a66c6e59a7`, `evt_8319ca2b559b22e8` |
| EXFIL-001 | dnscat2-file-b | 2,217 | 2,217 | 108,875 | `evt_98b9cd15e3ec2708`, `evt_de64c34d39c70f2b` |
| EXFIL-002 | dns2tcp-c2-a | 104 KEY | 104 | - | `evt_6d98eab53f894749`, `evt_01413f886e62ae96` |
| EXFIL-002 | dns2tcp-c2-b | 112 KEY | 112 | - | `evt_abd78d068e050059`, `evt_2b53f083dfcdb406` |

**Verdict.** Malicious, high confidence. The name-character volume is far above the benign resolution. The DNS2TCP captures use KEY records; the benign corpus has none.

**Benign control.** `ctu6-benign-user` and `wireshark-dns-mdns` are far below both floors. `chr-download-fast` is a single inbound 90 MB download, not an outbound transfer. No benign capture contains a KEY query.

**Limits.** The committed byte counters on DNS events are the enclosing UDP flow, not per-query bytes; the rule uses name length and unique names. No payload is reconstructed. The captures are short lab sessions.

**Full report.** [`reports/02-dns-and-lateral.md`](../reports/02-dns-and-lateral.md) and [`reports/03-walkthrough.md`](../reports/03-walkthrough.md).
