# Hunts

Five hypotheses, five families, twelve rules. Each file records the question, the query, the reviewed captures, the finding, the verdict, the benign control, and the limits. The full narrative is in the two reports.

| Hunt | Hypothesis | Rules | Verdict |
| --- | --- | --- | --- |
| [01 - C2 beaconing](01-c2-beaconing.md) | A stable interval to a rare public endpoint is C2, not a benign clock | C2-001, C2-002, C2-003 | Malicious, high confidence |
| [02 - DNS tunneling](02-dns-tunneling.md) | Long, high-entropy labels and TXT/KEY bursts carry data | DNS-001, DNS-002, DNS-003 | Malicious, high confidence |
| [03 - Lateral movement](03-lateral-movement.md) | SMB remote-service pipes and remote-service fan-out precede a pivot | LAT-001, LAT-002 | Malicious precursor; no confirmed fan-out |
| [04 - Staging and exfiltration](04-staging-exfiltration.md) | Repeated outbound data channels carry more unique names than ordinary resolution | EXFIL-001, EXFIL-002 | Malicious, high confidence |
| [05 - TLS and JA3](05-tls-ja3.md) | Rare fingerprints and legacy TLS separate malware from common clients | TLS-001, TLS-002 | Malicious C2 plus a benign-policy boundary |

The reports are [`reports/01-c2-and-tls.md`](../reports/01-c2-and-tls.md), [`reports/02-dns-and-lateral.md`](../reports/02-dns-and-lateral.md), and [`reports/03-walkthrough.md`](../reports/03-walkthrough.md).
