# Reports

| Report | Question | Verdict |
| --- | --- | --- |
| [Hunt 01 - the 9-second carrier](01-c2-and-tls.md) | Is the periodic traffic a beacon or a benign clock? | Malicious C2, with TLS/JA3 corroboration and a benign-policy TLS boundary |
| [Hunt 02 - data under the resolver](02-dns-and-lateral.md) | Is DNS carrying data, and is SMB moving sideways? | Malicious DNS tunnel and exfil; SMB lateral precursor; rejected remote-service probe |
| [Walkthrough - one capture, one detection](03-walkthrough.md) | Can a reviewer replay one PCAP to one finding? | DNSCat2 file transfer, DNS-001 and EXFIL-001 |

All numbers are generated from `data/detections.json` and the committed event files. The handoff case is separate: [`handoff/case.md`](../handoff/case.md).

Generated 2026-11-28. Detection engine: 12 rules, 5 families, 29 findings.
