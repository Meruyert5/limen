"""Capture manifest source of truth.

The committed capture/sources.json is generated from this file. Every capture
must have a source, a licence, a SHA-256, an observed flow window, sensor and
parser versions, and a retention note. Raw PCAPs stay out of git.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "capture" / "raw"
ZEEK = ROOT / "capture" / "derived" / "zeek"
SURICATA = ROOT / "capture" / "derived" / "suricata"
OUT = ROOT / "capture" / "sources.json"
SENSOR_FILE = ROOT / "capture" / "sensor-config.json"
GENERATED = "2026-11-28T00:00:00Z"
ANCHORS = {
    "ctu6-benign-user": "2026-11-01T00:00:00Z",
    "ctu6-malware-1": "2026-11-02T00:00:00Z",
    "ctu6-malware-2": "2026-11-03T00:00:00Z",
    "ctu6-portscan-1": "2026-11-04T00:00:00Z",
    "ctu6-portscan-2": "2026-11-04T01:00:00Z",
    "ctu6-portscan-3": "2026-11-04T02:00:00Z",
}
RETENTION = (
    "Derived metadata only. The raw PCAP is not committed; capture/fetch.py "
    "reproduces and verifies it. Events retain the parser version and the "
    "capture hash, not payloads, credentials, or personal data."
)

CC_BY_4 = {
    "name": "Creative Commons Attribution 4.0 International",
    "spdx": "CC-BY-4.0",
    "url": "https://creativecommons.org/licenses/by/4.0/",
    "redistribution": True,
}
MIT_README = {
    "name": "MIT License",
    "spdx": "MIT",
    "url": "https://github.com/Korving-F/dns-tunnel-dataset",
    "redistribution": True,
    "note": "The README states MIT. The repository has no standalone LICENSE file at the pinned commit.",
}
CITE_ONLY = {
    "name": "Free to use with citation",
    "spdx": "NOASSERTION",
    "url": "https://github.com/chrissanders/packets",
    "redistribution": False,
    "note": "The README permits use with citation. Raw PCAPs are not redistributed in this repository.",
}
BSD_3 = {
    "name": "BSD 3-Clause",
    "spdx": "BSD-3-Clause",
    "url": "https://github.com/zeek/zeek/blob/master/COPYING",
    "redistribution": True,
}
GPL_2 = {
    "name": "GNU General Public License v2.0",
    "spdx": "GPL-2.0",
    "url": "https://github.com/wireshark/wireshark/blob/master/COPYING",
    "redistribution": True,
}

SOURCES = {
    "ctu-idseval-6": {
        "source": "CTU-IDSEVAL-6 / Stratosphere Laboratory, Czech Technical University",
        "publisher": "Stratosphere Laboratory, Czech Technical University",
        "url": "https://zenodo.org/records/21027042",
        "doi": "10.5281/zenodo.21027042",
        "retrieved": "2026-11-28",
        "license": CC_BY_4,
    },
    "iot23": {
        "source": "IoT-23 / Stratosphere Laboratory, Czech Technical University",
        "publisher": "Stratosphere Laboratory, Czech Technical University",
        "url": "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-20-1/",
        "doi": "10.5281/zenodo.4743746",
        "retrieved": "2026-11-28",
        "license": CC_BY_4,
    },
    "dns-tunnel": {
        "source": "Korving-F DNS Tunneling Dataset",
        "publisher": "Tallinn University of Technology (TalTech)",
        "url": "https://github.com/Korving-F/dns-tunnel-dataset",
        "commit": "bdc4486751f5e87fa6100b17dd57fc001743b43c",
        "retrieved": "2026-11-28",
        "license": MIT_README,
    },
    "chrissanders": {
        "source": "chrissanders/packets",
        "publisher": "Chris Sanders",
        "url": "https://github.com/chrissanders/packets",
        "commit": "0412fb1dc0aa671128f9da6689e0dbd4459c0b51",
        "retrieved": "2026-11-28",
        "license": CITE_ONLY,
    },
    "zeek": {
        "source": "Zeek test traces",
        "publisher": "Zeek project",
        "url": "https://github.com/zeek/zeek",
        "commit": "d57e0fed9d4543749da41ac668a11fb8c34ac4f5",
        "retrieved": "2026-11-28",
        "license": BSD_3,
    },
    "wireshark": {
        "source": "Wireshark test captures",
        "publisher": "Wireshark Foundation",
        "url": "https://github.com/wireshark/wireshark",
        "commit": "2cd559ff6312755d59b7ca4d9b67c5c79fecd244",
        "retrieved": "2026-11-28",
        "license": GPL_2,
    },
}


def cap(
    capture_id: str,
    source_id: str,
    title: str,
    raw_file: str,
    scenarios: list[str],
    traffic: str,
    role: str,
    techniques: list[str] | None = None,
    notes: str = "",
    focus_ip: str = "",
) -> dict:
    entry = {
        "id": capture_id,
        "source_id": source_id,
        "title": title,
        "raw_file": raw_file,
        "scenarios": scenarios,
        "labels": {"traffic": traffic, "role": role},
        "techniques": techniques or [],
        "notes": notes,
    }
    if focus_ip:
        entry["focus_ip"] = focus_ip
    return entry


CAPTURES = [
    cap("ctu6-benign-user", "ctu-idseval-6", "CTU-IDSEVAL-6 benign user traffic", "ctu6-benign-user.pcap", ["benign-user"], "benign", "baseline", notes="200 hosts; web, TLS, mDNS, DHCPv6, and local discovery traffic."),
    cap("ctu6-malware-1", "ctu-idseval-6", "CTU-IDSEVAL-6 malware capture 1 (Botnet-230-1)", "ctu6-malware-1.pcap", ["c2-beacon", "dns-heartbeat"], "malicious", "c2", ["T1071.001", "T1568.002"], notes="7,046 TCP connections to 41.108.179.197:1177 at a 9.02 s median; 7,378 DNS queries to ddns.net.", focus_ip="fd2d:ab8c:225:0:81d3:fd3e:7f62:aec8"),
    cap("ctu6-malware-2", "ctu-idseval-6", "CTU-IDSEVAL-6 malware capture 2 (Botnet-327-2)", "ctu6-malware-2.pcap", ["tls-c2", "remote-service-probe"], "malicious", "c2", ["T1071.001", "T1573.002", "T1046"], notes="2,570 TLS 1.0 flows with a single JA3 and no SNI; four rejected internal remote-service probes."),
    cap("ctu6-portscan-1", "ctu-idseval-6", "CTU-IDSEVAL-6 port scan 1", "ctu6-portscan-1.pcap", ["portscan"], "malicious", "scan", ["T1046"], notes="2,001 flows; one source, one target, many destination ports including 445 and 3389."),
    cap("ctu6-portscan-2", "ctu-idseval-6", "CTU-IDSEVAL-6 port scan 2", "ctu6-portscan-2.pcap", ["portscan"], "malicious", "scan", ["T1046"], notes="202 flows; one source, one target, service-port sweep."),
    cap("ctu6-portscan-3", "ctu-idseval-6", "CTU-IDSEVAL-6 port scan 3", "ctu6-portscan-3.pcap", ["portscan"], "malicious", "scan", ["T1046"], notes="131,150 flows in 104 seconds; high-rate port sweep."),
    cap("iot23-torii-20", "iot23", "IoT-23 Torii C&C (capture 20-1)", "iot23-torii-20.pcap", ["iot-c2"], "malicious", "c2", ["T1071.001"], notes="3,209 connections from the Torii-infected IoT device."),
    cap("dns2tcp-c2-a", "dns-tunnel", "DNS2TCP C2, KEY record, uncompressed", "dns2tcp-c2-a.pcap", ["dns-tunnel", "dns-exfil"], "malicious", "dns-tunnel", ["T1071.004", "T1048.003"], notes="208 KEY queries under example.attack; 104 unique names; max label 63.", focus_ip="192.168.0.30"),
    cap("dns2tcp-c2-b", "dns-tunnel", "DNS2TCP C2, KEY record, compressed", "dns2tcp-c2-b.pcap", ["dns-tunnel", "dns-exfil"], "malicious", "dns-tunnel", ["T1071.004", "T1048.003"], notes="224 KEY queries under example.attack; 112 unique names; max label 63.", focus_ip="192.168.0.30"),
    cap("dnscat2-file-a", "dns-tunnel", "DNSCat2 file transfer over CoreDNS", "dnscat2-file-a.pcap", ["dns-tunnel", "dns-exfil"], "malicious", "dns-exfil", ["T1071.004", "T1048.003"], notes="4,545 queries; 2,205 unique names under example.attack; TXT, CNAME, and MX.", focus_ip="192.168.0.30"),
    cap("dnscat2-file-b", "dns-tunnel", "DNSCat2 file transfer over BIND9", "dnscat2-file-b.pcap", ["dns-tunnel", "dns-exfil"], "malicious", "dns-exfil", ["T1071.004", "T1048.003"], notes="4,434 queries; 2,217 unique names under example.attack; TXT, CNAME, and MX.", focus_ip="192.168.0.30"),
    cap("chr-cryptowall4-c2", "chrissanders", "Cryptowall 4 HTTP C2", "chr-cryptowall4-c2.pcapng", ["http-c2"], "malicious", "c2", ["T1071.001", "T1041"], notes="Three POSTs to homealldaylong.com with rotating URI tokens and a 123 KB response."),
    cap("chr-ek-cryptowall4", "chrissanders", "Exploit kit to Cryptowall 4", "chr-ek-cryptowall4.pcapng", ["exploit-kit", "http-c2"], "malicious", "c2", ["T1189", "T1071.001"], notes="Exploit-kit redirect chain ending in the same Cryptowall C2 host."),
    cap("chr-ratinfected", "chrissanders", "RAT-infected host traffic", "chr-ratinfected.pcapng", ["rat"], "malicious", "c2", ["T1071.001"], notes="Small RAT infection capture; HTTP and DNS only, no TLS handshake."),
    cap("chr-synscan", "chrissanders", "SYN scan", "chr-synscan.pcapng", ["portscan"], "malicious", "scan", ["T1046"], notes="1,994 connections; SYN sweep."),
    cap("chr-tcp-ports", "chrissanders", "TCP port teaching capture", "chr-tcp-ports.pcapng", ["tcp-ports"], "benign", "baseline", notes="Teaching capture of TCP port behaviour, including a Wireshark HTTP session."),
    cap("chr-dns", "chrissanders", "DNS query and response", "chr-dns.pcap", ["benign-dns"], "benign", "baseline"),
    cap("chr-http-post", "chrissanders", "Benign HTTP POST", "chr-http-post.pcapng", ["benign-http"], "benign", "baseline"),
    cap("chr-lotsofweb", "chrissanders", "Benign web browsing", "chr-lotsofweb.pcapng", ["benign-web"], "benign", "baseline", notes="385 flows across CDN, news, and advertising hosts."),
    cap("chr-download-fast", "chrissanders", "Benign large download", "chr-download-fast.pcapng", ["benign-download"], "benign", "baseline", notes="One inbound bulk transfer from mirror.rackspace.com; false-positive control for exfiltration volume."),
    cap("chr-dns-isp-hijack", "chrissanders", "DNS hijack response", "chr-dns-isp-hijack.pcapng", ["dns-hijack"], "malicious", "dns-hijack", ["T1557"], notes="Search traffic redirected through a hijack domain."),
    cap("chr-arppoison", "chrissanders", "ARP poisoning", "chr-arppoison.pcapng", ["arp-poisoning"], "malicious", "lan", ["T1557.002"], notes="LAN ARP poisoning with HTTP traffic to a search page."),
    cap("chr-http-google", "chrissanders", "Benign HTTP to Google", "chr-http-google.pcapng", ["benign-http"], "benign", "baseline"),
    cap("chr-icmp-echo", "chrissanders", "Benign ICMP echo", "chr-icmp-echo.pcapng", ["benign-icmp"], "benign", "baseline"),
    cap("zeek-smb-at-schedule", "zeek", "SMB scheduled-task (atsvc) access", "zeek-smb-at-schedule.pcap", ["lateral-smb"], "malicious", "lateral", ["T1021.002", "T1053.005"], notes="One SMB session opens atsvc on 192.168.10.30:445; the remote scheduled-task interface used for lateral execution."),
    cap("zeek-smb2-readwrite", "zeek", "SMB2 read/write baseline", "zeek-smb2-readwrite.pcap", ["smb-baseline"], "benign", "baseline"),
    cap("zeek-smb2-100-files", "zeek", "SMB2 100 small files", "zeek-smb2-100-files.pcap", ["smb-baseline"], "benign", "baseline"),
    cap("zeek-smb2-krb", "zeek", "SMB2 with Kerberos", "zeek-smb2-krb.pcap", ["smb-baseline"], "benign", "baseline"),
    cap("zeek-tls-chrome34", "zeek", "Chrome 34 TLS handshake", "zeek-tls-chrome34.pcap", ["tls-baseline"], "benign", "baseline"),
    cap("zeek-tls-chrome125", "zeek", "Chrome 125 TLS 1.3 with Kyber", "zeek-tls-chrome125.pcap", ["tls-baseline"], "benign", "baseline"),
    cap("zeek-tls-openjdk", "zeek", "OpenJDK TLS 1.3 handshake", "zeek-tls-openjdk.pcap", ["tls-baseline"], "benign", "baseline"),
    cap("zeek-tls12", "zeek", "Legacy TLS 1.2 with RC4", "zeek-tls12.pcap", ["weak-tls"], "benign", "weak-tls", notes="Policy anomaly: RC4 cipher and no SNI, but a benign test client."),
    cap("zeek-tls13-ech", "zeek", "TLS 1.3 with Encrypted ClientHello", "zeek-tls13-ech.pcap", ["tls-baseline"], "benign", "baseline"),
    cap("zeek-tls-expired", "zeek", "Expired certificate TLS handshake", "zeek-tls-expired.pcap", ["weak-tls"], "benign", "weak-tls", notes="Policy anomaly: TLS 1.0 and an expired certificate, but a benign test client."),
    cap("wireshark-dns-mdns", "wireshark", "mDNS service discovery", "wireshark-dns-mdns.pcap", ["benign-dns"], "benign", "baseline"),
]


def sensor_hash() -> str:
    config = json.loads(SENSOR_FILE.read_text(encoding="utf-8"))
    canonical = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def read_zeek(path: Path):
    fields: list[str] = []
    with path.open(encoding="utf-8", errors="replace", newline="") as fh:
        for raw_line in fh:
            line = raw_line.rstrip("\r\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#") or not line:
                continue
            row = next(csv.reader([line], delimiter="\t"))
            if len(row) == len(fields):
                yield dict(zip(fields, row))


def iso(value: float) -> str:
    return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def observed_window(capture_id: str) -> dict:
    spans: list[tuple[float, float]] = []
    for logname in ("conn", "dns", "http", "ssl", "smb_files", "smb_mapping"):
        path = ZEEK / capture_id / f"{logname}.log"
        if not path.exists():
            continue
        for row in read_zeek(path):
            try:
                ts = float(row["ts"])
            except (KeyError, ValueError):
                continue
            raw_duration = row.get("duration", "0") or "0"
            try:
                duration = float(raw_duration)
            except ValueError:
                duration = 0.0
            spans.append((ts, ts + duration))
    eve = SURICATA / capture_id / "eve.json"
    if eve.exists():
        with eve.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if record.get("event_type") != "alert":
                    continue
                try:
                    ts = datetime.fromisoformat(record["timestamp"].replace("Z", "+00:00")).timestamp()
                except (KeyError, ValueError):
                    continue
                spans.append((ts, ts))
    if not spans:
        raise ValueError(f"no usable timestamps for {capture_id}")
    start = min(s for s, _ in spans)
    end = max(e for _, e in spans)
    source_window = {"from": iso(start), "to": iso(end)}
    anchor = ANCHORS.get(capture_id)
    if anchor:
        anchor_ts = datetime.fromisoformat(anchor.replace("Z", "+00:00")).timestamp()
        offset = anchor_ts - start
        return {
            "window": {"from": iso(start + offset), "to": iso(end + offset)},
            "source_window": source_window,
            "offset_seconds": round(offset, 3),
            "time_basis": "relative-rebased",
        }
    return {
        "window": source_window,
        "source_window": source_window,
        "offset_seconds": 0,
        "time_basis": "absolute",
    }


def build(check: bool = False) -> dict:
    sensor_sha = sensor_hash()
    config = json.loads(SENSOR_FILE.read_text(encoding="utf-8"))
    captures = []
    for entry in CAPTURES:
        raw = RAW / entry["raw_file"]
        if not raw.exists():
            raise FileNotFoundError(f"missing raw capture {raw}")
        source = SOURCES[entry["source_id"]]
        digest = hashlib.sha256(raw.read_bytes()).hexdigest()
        window_info = observed_window(entry["id"])
        notes = entry["notes"]
        if entry["source_id"] == "ctu-idseval-6":
            notes = (notes + " " if notes else "") + (
                "The source PCAP clock is relative; timestamps are rebased to the lab anchor with the intervals preserved."
            )
        record = {
            "schema": "limen.capture/v1",
            "generated": GENERATED,
            "id": entry["id"],
            "title": entry["title"],
            **{k: v for k, v in source.items() if k != "license"},
            "raw_file": entry["raw_file"],
            "license": source["license"],
            "sha256": digest,
            "bytes": raw.stat().st_size,
            "window": window_info["window"],
            "source_window": window_info["source_window"],
            "time_basis": window_info["time_basis"],
            "offset_seconds": window_info["offset_seconds"],
            "sensor": {
                "zeek": config["zeek"]["version"],
                "suricata": config["suricata"]["version"],
                "config_sha256": sensor_sha,
            },
            "parser": config["parser"],
            "retention": RETENTION,
            "redistribution": source["license"]["redistribution"],
            "scenarios": entry["scenarios"],
            "labels": entry["labels"],
            "techniques": entry["techniques"],
            "notes": notes,
            "focus_ip": entry.get("focus_ip", ""),
        }
        captures.append(record)
    manifest = {
        "schema": "limen.manifest/v1",
        "generated": GENERATED,
        "sensor_config_sha256": sensor_sha,
        "captures": captures,
    }
    if check:
        current = json.loads(OUT.read_text(encoding="utf-8"))
        if current != manifest:
            raise SystemExit("capture/sources.json is stale; run python -m capture.manifest --write")
        print(f"capture/sources.json ok ({len(captures)} captures)")
        return manifest
    OUT.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT} ({len(captures)} captures)")
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.write:
        build()
    elif args.check:
        build(check=True)
    else:
        print(json.dumps(build(check=True), indent=2)[:2000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
