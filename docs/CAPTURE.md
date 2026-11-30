# Capture lab

The corpus is 35 approved public captures across 7 behaviour groups. The raw PCAPs are not committed. The manifest records what a reviewer needs to reproduce and verify them.

## Manifest fields

Every entry in `capture/sources.json` has:

| Field | Meaning |
| --- | --- |
| `id` | Stable capture id used by every event and finding |
| `title` | Human title |
| `source`, `publisher`, `url`, `doi`, `commit`, `retrieved` | Provenance |
| `raw_file` | Local filename under `capture/raw/` |
| `license` | Name, SPDX id, URL, redistribution flag, note |
| `sha256`, `bytes` | Raw PCAP hash and size |
| `window` | Observed window in the committed corpus |
| `source_window` | Window before rebasing |
| `time_basis`, `offset_seconds` | `absolute` or `relative-rebased`, with the offset |
| `sensor` | Zeek version, Suricata version, sensor config SHA-256 |
| `parser` | Normalizer name and version |
| `retention` | Why the event is retained and what is not committed |
| `redistribution` | Whether the raw file may be redistributed |
| `scenarios`, `labels`, `techniques`, `focus_ip`, `notes` | Hunt context |

## Sources

| Source | Licence | Captures | Scenarios |
| --- | --- | --- | --- |
| [CTU-IDSEVAL-6](https://zenodo.org/records/21027042) | CC BY 4.0 | 6 | benign user, two malware C2, three port scans |
| [IoT-23](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/) | CC BY 4.0 | 1 | Torii IoT C2 |
| [Korving-F DNS tunnel](https://github.com/Korving-F/dns-tunnel-dataset) | MIT (README) | 4 | DNS2TCP and DNSCat2, C2 and file transfer |
| [chrissanders/packets](https://github.com/chrissanders/packets) | Free to use with citation | 13 | HTTP C2, exploit kit, RAT, scans, benign web/DNS/ICMP |
| [Zeek test traces](https://github.com/zeek/zeek) | BSD-3-Clause | 10 | SMB `atsvc`, SMB baselines, real TLS handshakes |
| [Wireshark test captures](https://github.com/wireshark/wireshark) | GPL-2.0 | 1 | mDNS |

The full per-capture table, including hashes and windows, is in `capture/sources.json` and in the Captures view of the dashboard.

## Redistribution

- CC BY 4.0, MIT, BSD-3-Clause, and GPL-2.0 sources are recorded with their licence URL. The raw files are still not committed; the repository keeps the hash and the derived telemetry.
- The chrissanders/packets captures are citation-only. Their raw files are not redistributed.
- No customer traffic, credentials, or personal data are in the corpus.
- HTTP query strings are not stored. The parser keeps the path, the query parameter keys, and a short hash of the query. DNS names are stored as observed metadata.

## Sensors

The sensor configuration is pinned in `capture/sensor-config.json`:

| Component | Version | Digest or hash |
| --- | --- | --- |
| Zeek | 9.0.1 | `sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0` |
| Suricata | 8.0.8 | `sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3` |
| ET Open rules | fetched 2026-11-28 | `3c27d27afb155b67a4213c35198143cbd460d36bd1ea9c93998caffddb236bb3` |
| JA3 for Zeek | commit `502cc6395811c54743b0561419d61900a6df3ff7` | vendored BSD-3-Clause |

Zeek runs with `-C` to tolerate checksum-offload traces and loads the vendored JA3 script. Suricata runs with the pinned ET Open ruleset. Both write into `capture/derived/`, which is gitignored.

## Relative clock

The CTU-IDSEVAL-6 PCAPs carry a relative clock starting at 1970-01-01. Limen rebases six captures to these lab anchors:

| Capture | Anchor |
| --- | --- |
| `ctu6-benign-user` | 2026-11-01T00:00:00Z |
| `ctu6-malware-1` | 2026-11-02T00:00:00Z |
| `ctu6-malware-2` | 2026-11-03T00:00:00Z |
| `ctu6-portscan-1` | 2026-11-04T00:00:00Z |
| `ctu6-portscan-2` | 2026-11-04T01:00:00Z |
| `ctu6-portscan-3` | 2026-11-04T02:00:00Z |

The offset is stored as `offset_seconds`; `source_window` keeps the original 1970 window; `window` is the rebased window. Intervals are unchanged. The source dates for the two malware captures are 2017-03-08 and 2018-03-27; the lab anchor is not a claim about the original wall-clock time.

The other 29 captures keep their absolute dates.

## Fetch and verify

```powershell
python -m capture.fetch --list
python -m capture.fetch --verify
python -m capture.fetch
```

The fetch script downloads the CTU-IDSEVAL-6 archive once, extracts the six PCAPs, downloads the four DNS-tunnel archives and extracts their `dns.pcap`, and downloads the direct GitHub files at the pinned commits. It verifies every SHA-256 against the manifest and refuses a mismatch.

## Re-run the sensors

```powershell
python -m capture.sensors
```

The script checks the Docker images, verifies the ET Open rules hash, runs Zeek with JA3, and runs Suricata for every capture. It writes a log to `capture/derived/sensors.log`.

## Retention

The committed event files retain only normalized metadata: capture id, sensor, parser, timestamps, five-tuple, byte and packet counts, DNS query names, HTTP paths and parameter keys, TLS JA3/SNI, SMB paths, IDS signatures, and the event id. They do not contain payloads, credentials, cookies, authorization headers, or raw query strings. The raw PCAP is not committed.
