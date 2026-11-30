# Hunt 02 - DNS tunneling

**Question.** When DNS is the only channel that leaves the network, can label shape, record type, and subdomain fan-out separate a tunnel from ordinary resolution?

**Hypothesis.** A tunnel carries data in long, high-entropy labels and shifts the query mix toward TXT, NULL, or KEY records with many unique subdomains. Ordinary resolution may be frequent, but it is not long, unique, and encoded at the same time.

**Window.** The four Korving-F captures, 2022-04-01 (absolute); DNS2TCP and DNSCat2 under `example.attack`.

**Query.**

```text
dns
  where qtype in ("TXT","CNAME","MX","KEY")
  group by capture, src_ip, parent
  window 10m
  having count >= 10
     and unique(dns_query) >= 10
     and (mean(label_length) >= 20 or max(label_length) >= 50)
     and mean(label_entropy) >= 3.0
```

**Reviewed captures.** `dnscat2-file-a`, `dnscat2-file-b`, `dns2tcp-c2-a`, `dns2tcp-c2-b`, `wireshark-dns-mdns`, `ctu6-benign-user`.

**Findings.**

| Rule | Capture | Queries | Unique names | Mean label | Entropy | Evidence |
| --- | --- | --- | --- | --- | --- | --- |
| DNS-001 | dnscat2-file-a | 2,205 | 2,205 | 33.3 | 3.59 | `evt_e03b46a66c6e59a7`, `evt_8319ca2b559b22e8` |
| DNS-001 | dnscat2-file-b | 2,217 | 2,217 | 34.0 | 3.64 | `evt_98b9cd15e3ec2708`, `evt_de64c34d39c70f2b` |
| DNS-002 | dns2tcp-c2-a | 104 KEY | 104 | 24.5 | 2.89 | `evt_6d98eab53f894749`, `evt_01413f886e62ae96` |
| DNS-002 | dnscat2-file-a | 762 TXT | 762 | - | - | `evt_e03b46a66c6e59a7`, `evt_4ed1ff6066e0b02a` |
| DNS-003 | dnscat2-file-a | 2,205 | 2,205 | - | - | `evt_e03b46a66c6e59a7`, `evt_8319ca2b559b22e8` |
| DNS-003 | dns2tcp-c2-b | 112 | 112 | - | - | `evt_abd78d068e050059`, `evt_2b53f083dfcdb406` |

The DNSCat2 file transfer uses TXT, CNAME, and MX. DNS2TCP uses KEY records. Both have a maximum label of 60-63 characters and thousands of unique names.

**Verdict.** Malicious, high confidence. The tunnel shape is distinct from the benign resolution: long labels, high entropy, unique names, and record types that ordinary clients do not use at volume.

**Benign control.** `wireshark-dns-mdns` has 471 events, 17 unique names under its largest parent, a mean label of 12.6, and mean entropy 2.99. `ctu6-benign-user` resolves `facebook.com` and `bing.com` with more than two unique names; it does not pass the long-window heartbeat or the tunnel floors. No benign capture contains a KEY query.

**Limits.** Four short lab sessions from one dataset, no payload decryption, no production DNS baseline. The detection uses name shape and volume, not reputation.

**Full report.** [`reports/02-dns-and-lateral.md`](../reports/02-dns-and-lateral.md) and [`reports/03-walkthrough.md`](../reports/03-walkthrough.md).
