# Hunt 05 - TLS and JA3

**Question.** Can a rare JA3 fingerprint, a legacy protocol version, or a certificate without a matching name separate malware TLS from the common browser and runtime stacks?

**Hypothesis.** Malware TLS clients reuse a small set of fingerprints, often without SNI and often on legacy protocol versions. A fingerprint that is rare across the corpus, paired with no SNI and a legacy version, is a stronger signal than any one of those fields alone.

**Window.** `ctu6-malware-2` (2026-11-03, rebased) and the Zeek TLS traces (2014-2026, absolute).

**Query.**

```text
tls
  where version in ("TLSv10","TLSv11")
    and ja3 is not null
    and server_name is null
  group by capture, src_ip, ja3
  having count >= 10 and ja3_hosts <= 1
```

```text
tls
  where (version in ("TLSv10","TLSv11") or cipher contains any ("RC4","3DES","NULL","EXPORT"))
    and cert_chain_fps is not null
    and server_name is null
```

**Reviewed captures.** `ctu6-malware-2`, `zeek-tls-chrome34`, `zeek-tls-chrome125`, `zeek-tls-openjdk`, `zeek-tls12`, `zeek-tls-expired`, `zeek-tls13-ech`, `ctu6-benign-user`.

**Findings.**

| Rule | Capture | JA3 / version | Flows | Verdict | Evidence |
| --- | --- | --- | --- | --- | --- |
| TLS-001 | ctu6-malware-2 | `31e9eb1069522058eb96aba87cf5fbc4` / TLS 1.0 | 2,570 | malicious, high | `evt_f1b932e17ab81bee`, `evt_31e464a660d6efd1` |
| TLS-002 | zeek-tls-expired | TLS 1.0, certificate, no SNI | 2 | benign-policy | `evt_0604772100e5dff5`, `evt_98e9c957bd7d1634` |
| TLS-002 | zeek-tls12 | TLS 1.2, RC4, no SNI | 1 | benign-policy | `evt_98f66fe8df5d70e3` |

**Verdict.** TLS-001 is malicious, high confidence: 2,570 flows share one rare fingerprint, speak TLS 1.0, and never present SNI. TLS-002 is a policy finding, not an intrusion. It fires on two benign legacy clients to show the false-positive boundary; it is scoped to benign captures so it does not duplicate TLS-001.

**Benign control.** Chrome 34, Chrome 125, OpenJDK, and the Facebook session present SNI and modern TLS. Their JA3 values are common in the corpus, and none passes TLS-001.

**Limits.** JA3 is fragile: TLS 1.3, ECH, ClientHello randomization, and missing handshakes can change or hide the fingerprint. The capture does not decrypt the session. Two benign-policy findings are deliberate; they are not malware verdicts.

**Full report.** [`reports/01-c2-and-tls.md`](../reports/01-c2-and-tls.md).
