# ATT&CK coverage

Limen maps twelve techniques across the corpus. Eight are backed by a detection rule; four are capture context that the corpus exercises but the rule set does not claim to detect. The distinction matters: a capture label is not a detection.

## Rule-backed techniques

| Technique | Name | Rule | Evidence |
| --- | --- | --- | --- |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | LAT-001 | SMB `atsvc` open on 192.168.10.30:445 |
| T1046 | Network Service Discovery | LAT-002 | Internal probe and four scan captures |
| T1048.003 | Exfiltration Over Alternative Protocol | EXFIL-001, EXFIL-002 | DNSCat2 TXT/CNAME/MX and DNS2TCP KEY |
| T1053.005 | Scheduled Task/Job | LAT-001 | `atsvc` is the remote AT scheduler interface; precursor only |
| T1071.001 | Application Layer Protocol: Web Protocols | C2-001, C2-002, TLS-001 | Periodic TCP, Cryptowall POSTs, TLS C2 |
| T1071.004 | Application Layer Protocol: DNS | DNS-001, DNS-002, DNS-003 | Long labels, TXT/KEY bursts, subdomain fan-out |
| T1568.002 | Dynamic Resolution: Domain Generation Algorithms | C2-003 | 7,342 ddns.net queries, one unique name |
| T1573.002 | Encrypted Channel: Asymmetric Cryptography | TLS-001 | Rare JA3, no SNI, TLS 1.0 |

## Corpus-context techniques

These techniques are present in the capture labels or the source metadata. They are not the primary technique of a rule; the reports use them to describe the capture, not to claim detection.

| Technique | Name | Context |
| --- | --- | --- |
| T1041 | Exfiltration Over C2 Channel | Cryptowall POST tasking shape; C2-002 is the rule, T1071.001 is its primary technique |
| T1189 | Drive-by Compromise | The exploit-kit capture that ends at the Cryptowall C2 |
| T1557 | Adversary-in-the-Middle | The DNS hijack capture |
| T1557.002 | Adversary-in-the-Middle: ARP Cache Poisoning | The ARP poisoning capture |

## Tactics

| Tactic | Techniques in scope |
| --- | --- |
| Reconnaissance / Discovery | T1046 |
| Resource Development | Not in scope |
| Initial Access | T1189 (context) |
| Execution | T1053.005 (precursor) |
| Command and Control | T1071.001, T1071.004, T1568.002, T1573.002 |
| Lateral Movement | T1021.002, T1046 (precursor) |
| Exfiltration | T1048.003, T1041 (context) |
| Collection / Credential Access | T1557, T1557.002 (context) |

The table is deliberately small. This is a network lab; host, identity, and cloud techniques are covered by Penumbra and Apsis, not duplicated here.

## What is not covered

- SMB fan-out to many hosts is a gap. The licensed corpus has one `atsvc` trace and a rejected internal probe, not a confirmed fan-out.
- TLS payload inspection is out of scope. The TLS rules use metadata and JA3, not decryption.
- DNS payload reconstruction is out of scope. The DNS rules use name shape, record type, and volume.
- No claim of complete ATT&CK coverage. The matrix is a description of this corpus, not a coverage score.
