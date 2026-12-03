# Notices and third-party licences

Limen contains original code, documentation, rules, and derived telemetry. It also uses public captures, test traces, fonts, and a JA3 script. The original Limen code is MIT-licensed. The third-party material keeps its own licence.

## Captures and datasets

The raw PCAPs are **not** committed. `capture/sources.json` records the source, licence, SHA-256, capture window, sensor configuration, parser version, and retention note for every capture. `capture/fetch.py` reproduces and verifies the files.

| Source | Licence | Use |
| --- | --- | --- |
| [CTU-IDSEVAL-6](https://zenodo.org/records/21027042), Stratosphere Laboratory, Czech Technical University | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | Six captures: benign user traffic, two malware C2, three port scans |
| [IoT-23](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/), Stratosphere Laboratory | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) | One Torii C2 capture |
| [Korving-F DNS Tunneling Dataset](https://github.com/Korving-F/dns-tunnel-dataset) | MIT, as stated in the repository README | Four DNS2TCP and DNSCat2 captures |
| [chrissanders/packets](https://github.com/chrissanders/packets) | Free to use with citation, as stated in the repository README | Thirteen teaching captures: HTTP C2, exploit kit, RAT, scans, benign web/DNS/ICMP |
| [Zeek test traces](https://github.com/zeek/zeek) | BSD-3-Clause | Ten SMB and TLS traces |
| [Wireshark test captures](https://github.com/wireshark/wireshark) | GPL-2.0 | One mDNS capture |

The chrissanders/packets captures are citation-only. Their raw PCAPs are not redistributed in this repository; only derived telemetry is committed. The same rule applies to every source: the repository keeps the hash and the normalized events, not the raw packet file.

### CTU-IDSEVAL-6 note

The CTU-IDSEVAL-6 PCAPs carry a relative clock starting at 1970-01-01. Limen rebases them to documented lab anchors (2026-11-01 through 2026-11-04) and records both `window` and `source_window` in `capture/sources.json`. Intervals are preserved. The source dates for the two malware captures are 2017-03-08 and 2018-03-27; the lab anchor is not a claim about the original wall-clock capture time.

## Sensors

- **Zeek 9.0.1** container `zeek/zeek:9.0.1`, digest `sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0`. Zeek is BSD-3-Clause.
- **Suricata 8.0.8** container `jasonish/suricata:8.0.8`, digest `sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3`. Suricata is GPL-2.0.
- **Emerging Threats Open** ruleset, fetched on 2026-11-28, SHA-256 `3c27d27afb155b67a4213c35198143cbd460d36bd1ea9c93998caffddb236bb3`. The ruleset is not committed; only the derived alerts are. ET Open keeps its own licence and terms.
- **JA3 for Zeek** by Salesforce, BSD-3-Clause, commit `502cc6395811c54743b0561419d61900a6df3ff7`. The vendored scripts are under `capture/zeek/ja3/`; see the licence file there.

## Fonts

The workbench self-hosts the following fonts, all under the SIL Open Font License 1.1:

- **Archivo**, Omnibus-Type.
- **Source Serif 4**, Adobe.
- **IBM Plex Mono**, IBM.

The WOFF2 files are in `dashboard/console/assets/v5/`. The site makes no request to a font CDN.

## Visual identity

The Limen name, wordmark, workbench design, and screenshots are brand identifiers of the project. The MIT licence covers the code, rules, tests, configuration, and documentation; it does not grant trademark rights to the visual identity. If you plan to reuse the identity in a product, please ask first.

Limen is an independent portfolio project. It is not affiliated with, endorsed by, or sponsored by any dataset publisher, sensor vendor, or company using the Limen name.

## Author

**Meruyert Oshayeva** - detection engineering, detection-as-code, and interface design.
