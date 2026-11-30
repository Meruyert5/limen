# Hunt 02 - data under the resolver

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

| Rule | Capture | Target | Verdict | Events |
| --- | --- | --- | --- | --- |
| DNS-001 | dnscat2-file-a | example.attack | malicious | 2,205 |
| DNS-001 | dnscat2-file-b | example.attack | malicious | 2,217 |
| DNS-002 | dns2tcp-c2-a | example.attack | malicious | 104 |
| DNS-002 | dns2tcp-c2-b | example.attack | malicious | 112 |
| DNS-002 | dnscat2-file-a | example.attack | malicious | 762 |
| DNS-002 | dnscat2-file-b | example.attack | malicious | 739 |
| DNS-003 | dns2tcp-c2-a | example.attack | malicious | 104 |
| DNS-003 | dns2tcp-c2-b | example.attack | malicious | 112 |
| DNS-003 | dnscat2-file-a | example.attack | malicious | 2,205 |
| DNS-003 | dnscat2-file-b | example.attack | malicious | 2,217 |
| EXFIL-001 | dnscat2-file-a | example.attack | malicious | 2,205 |
| EXFIL-001 | dnscat2-file-b | example.attack | malicious | 2,217 |
| EXFIL-002 | dns2tcp-c2-a | example.attack | malicious | 104 |
| EXFIL-002 | dns2tcp-c2-b | example.attack | malicious | 112 |
| LAT-001 | zeek-smb-at-schedule | 192.168.10.30:445 | malicious | 1 |
| LAT-002 | chr-synscan | 64.13.134.52 | malicious | 7 |

The first DNS evidence events from the DNSCat2 finding:

| Event | Time | Actor | Target | Type | Name chars |
| --- | --- | --- | --- | --- | --- |
| `evt_e03b46a66c6e59a7` | 2022-04-01T11:24:42.777Z | 192.168.0.30 | 192.168.0.10:53 | TXT | 163 |
| `evt_8319ca2b559b22e8` | 2022-04-01T11:24:43.780Z | 192.168.0.30 | 192.168.0.10:53 | CNAME | 114 |
| `evt_156ff09fd97d69bb` | 2022-04-01T11:24:44.804Z | 192.168.0.30 | 192.168.0.10:53 | MX | 96 |
| `evt_f4d4561453154add` | 2022-04-01T11:24:44.808Z | 192.168.0.30 | 192.168.0.10:53 | MX | 49 |
| `evt_4ed1ff6066e0b02a` | 2022-04-01T11:24:45.834Z | 192.168.0.30 | 192.168.0.10:53 | TXT | 49 |

The benign mDNS control has 471 events, 17 unique names under its largest parent, a mean label length of 12.6, and mean entropy 2.99. It stays below the DNS-001 and DNS-003 floors and is excluded from DNS-002 by record type and volume. The CTU user capture resolves `facebook.com` and `bing.com` with more than two unique names, so it does not pass the long-window heartbeat rule.

The byte counters are omitted from the DNS table on purpose: Zeek's DNS record is per transaction, while the normalized `bytes_out`/`bytes_in` come from the enclosing UDP flow. DNS-001 and EXFIL-001 use query-name shape and name characters, not those flow bytes.

### EXFIL-001 / EXFIL-002 - data, not just queries

EXFIL-001 requires at least 100 unique names and 2,000 name characters in TXT, CNAME, and MX. The DNSCat2 captures carry 2,205/2,217 unique names and tens of thousands of name characters. EXFIL-002 is the DNS2TCP KEY shape: at least 100 KEY queries and 50 unique names. No benign capture contains a KEY query.

| Rule | Capture | Queries | Unique | Name characters |
| --- | --- | --- | --- | --- |
| EXFIL-001 | dnscat2-file-a | 2205 | 2205 | 108287 |
| EXFIL-001 | dnscat2-file-b | 2217 | 2217 | 108875 |
| EXFIL-002 | dns2tcp-c2-a | 104 | 104 | - |
| EXFIL-002 | dns2tcp-c2-b | 112 | 112 | - |

### LAT-001 - SMB `atsvc`

The Zeek scheduled-task trace contains one SMB file open on the `atsvc` pipe at `192.168.10.30:445`. `atsvc` is the remote AT scheduler interface used to create a scheduled task on a remote host. The trace is small: it shows the open, not the follow-on task. The finding is a lateral-movement precursor, medium confidence, not a completed intrusion.

| Event | Time | Actor | Target | Share | Size |
| --- | --- | --- | --- | --- | --- |
| `evt_aee2bb82f8160778` | 2017-10-20T18:43:22.992Z | 192.168.10.31 | 192.168.10.30:445 | - | 0 |

### LAT-002 - the rejected probe

The second CTU malware capture contains four internal flows from `192.168.1.149` to `192.168.1.113` on ports 3389, 22, 445, and 139. Every one is rejected or reset; there are zero bytes in either direction. That is a probe, not a lateral movement. The finding is malicious because it occurs in a malware capture and touches the remote-service set, but the verdict is explicitly scoped to the precursor.

The same rule also fires on the standalone SYN-scan capture and the three CTU-IDSEVAL-6 port-scan captures. They are discovery probes, not completed lateral movement; the report keeps them as precursors and does not count them as new intrusions.

| Event | Time | Actor | Target | Bytes out/in |
| --- | --- | --- | --- | --- |
| `evt_8eaf576defb196a3` | 2010-07-04T20:24:16.403Z | 172.16.0.8 | 64.13.134.52:139 | 0/0 |
| `evt_e8eda0e27040cfc9` | 2010-07-04T20:24:16.466Z | 172.16.0.8 | 64.13.134.52:3389 | 0/0 |
| `evt_725053b051ceeedc` | 2010-07-04T20:24:17.477Z | 172.16.0.8 | 64.13.134.52:3389 | 0/0 |
| `evt_081ef3d59ff92f3a` | 2010-07-04T20:24:17.477Z | 172.16.0.8 | 64.13.134.52:139 | 0/0 |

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
