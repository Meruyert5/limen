# Walkthrough - one capture, one detection

This is the shortest path a reviewer can take from a public PCAP to a defensible detection. The capture is **DNSCat2 file transfer over CoreDNS** from the Korving-F DNS tunneling dataset. The rule is DNS-001, with EXFIL-001 as the exfiltration view of the same traffic.

## 1. Provenance

| Field | Value |
| --- | --- |
| Capture | `dnscat2-file-a` - DNSCat2 file transfer over CoreDNS |
| Source | Korving-F DNS Tunneling Dataset |
| Licence | MIT License (MIT) |
| URL | https://github.com/Korving-F/dns-tunnel-dataset |
| SHA-256 | `0fa0d5e4a9fbc5c18c46945349cee973e128ea8763046981fb8ad89992714c49` |
| Window | 2022-04-01T11:24:42.777Z to 2022-04-01T11:28:57.385Z |
| Sensors | Zeek 9.0.1 with JA3, Suricata 8.0.8 |
| Scenario | dns-tunnel, dns-exfil |

The raw PCAP is not committed. The manifest records the hash; `capture/fetch.py` reproduces and verifies it.

## 2. Fetch and verify

```powershell
python -m capture.fetch --verify
```

Expected: the DNSCat2 file hashes to `0fa0d5e4a9fbc5c1...` and matches `capture/sources.json`.

## 3. Parse

```powershell
python -m capture.sensors
```

Zeek writes `conn.log`, `dns.log`, and the other protocol logs under `capture/derived/zeek/dnscat2-file-a/`. Suricata writes `eve.json` under `capture/derived/suricata/dnscat2-file-a/`. The parser version and the capture hash are recorded in every event.

## 4. Normalize

A DNS event is one line in `data/events/dnscat2-file-a.ndjson.gz`:

```json
{
  "id": "evt_e03b46a66c6e59a7",
  "time": "2022-04-01T11:24:42.777Z",
  "capture": "dnscat2-file-a",
  "sensor": "zeek",
  "kind": "dns",
  "actor": "192.168.0.30",
  "action": "dns",
  "target": "192.168.0.10:53",
  "dns_query": "7cbf03471f000000009ccb7e44e5c1b350a91b2c4b745990395c28899bd2.0a00397b655dd38c564274407f8cb188a3cc2df1acba995335051ea4b508.6485bf9d1d72d2f472940f7fa6.example.attack",
  "qtype": "TXT",
  "rcode": "0",
  "bytes_out": 147977,
  "bytes_in": 791188,
  "parser": "zeek/9.0.1",
  "retention": "Derived metadata only. Raw PCAP is not committed. Event provenance is the capture hash, the Zeek parser version, and the log uid."
}
```

The `bytes_out`/`bytes_in` fields in this DNS event are the enclosing Zeek UDP flow, not a per-query packet count. DNS-001 and EXFIL-001 use the query name shape and the name-character volume, not those bytes.

The evidence mapping is explicit: `actor` is the source host, `action` is `dns`, `target` is the resolver address, `source` is `zeek`, and `ip` is the source address. The query name is `dns_query`, not the detection `query`; the latter is reserved for the rule that cited the event.

## 5. Detect

DNS-001 groups by `(capture, source, parent)` and requires at least 10 queries, at least 10 unique names, a mean label length of 20 or a maximum of 50, and mean entropy of 3.0 or more, restricted to TXT, CNAME, MX, or KEY.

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

The finding:

- Capture: `dnscat2-file-a`
- Parent: `example.attack`
- Queries: 2,205
- Unique names: 2,205
- Mean label: 34.0 characters
- Maximum label: 60
- Mean entropy: 3.62
- Verdict: malicious, high confidence

EXFIL-001 reads the same events as a data-transfer problem: 2,205 unique names and 108,287 name characters, above the 2,000-character floor.

## 6. Evidence

The finding cites 20 event ids. The first five:

| Event | Time | Actor | Target | Type | Name chars |
| --- | --- | --- | --- | --- | --- |
| `evt_e03b46a66c6e59a7` | 2022-04-01T11:24:42.777Z | 192.168.0.30 | 192.168.0.10:53 | TXT | 163 |
| `evt_8319ca2b559b22e8` | 2022-04-01T11:24:43.780Z | 192.168.0.30 | 192.168.0.10:53 | CNAME | 114 |
| `evt_156ff09fd97d69bb` | 2022-04-01T11:24:44.804Z | 192.168.0.30 | 192.168.0.10:53 | MX | 96 |
| `evt_f4d4561453154add` | 2022-04-01T11:24:44.808Z | 192.168.0.30 | 192.168.0.10:53 | MX | 49 |
| `evt_4ed1ff6066e0b02a` | 2022-04-01T11:24:45.834Z | 192.168.0.30 | 192.168.0.10:53 | TXT | 49 |

Every id resolves in the committed event file. The evidence manifest for the larger handoff case uses the same pattern: one capture block, event ids, and an edge for every observed hop.

## 7. Verdict

**Malicious, high confidence.** The labels are long and high-entropy, the names are almost all unique, the record mix is TXT/CNAME/MX, and the same traffic carries a large outbound name-character volume. The benign mDNS control has 17 unique names and a mean label of 12.6; it does not approach the tunnel floor.

## 8. What a reviewer should check

1. Confirm the SHA-256 in `capture/sources.json` matches the fetched PCAP.
2. Open the cited event ids and compare the query names with the benign mDNS capture.
3. Confirm the DNS-001 and EXFIL-001 controls have zero benign findings.
4. Confirm the raw PCAP is not in git and the derived telemetry is committed.
5. Re-run `python -m limen.detect.engine --check` and `python -m limen.validate`.

## Limits

- One short lab capture from one dataset, not a production DNS baseline.
- No payload decryption; the detection is metadata-only.
- The tunnel domain is a lab domain (`example.attack`), so the rule is tested on shape, not reputation.
- No production precision or recall is claimed.
