"""Fetch and verify the public captures used by Limen.

Raw PCAPs are not committed. This script downloads them into capture/raw,
extracts the six CTU-IDSEVAL-6 captures and the four DNS-tunnel captures from
their archives, and verifies every SHA-256 against capture/sources.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "capture" / "raw"
CACHE = RAW / ".cache"
SOURCES = ROOT / "capture" / "sources.json"
USER_AGENT = "limen-capture-fetch/0.1 (+https://github.com/Meruyert5/limen)"
ZENODO = "https://zenodo.org/api/records/21027042/files/pcap.zip/content"
CTU_MEMBER = {
    "ctu6-benign-user": "pcap/ctu-idseval-6-benign-user-traffic-1.pcap",
    "ctu6-malware-1": "pcap/ctu-idseval-6-malicious-malware-1.pcap",
    "ctu6-malware-2": "pcap/ctu-idseval-6-malicious-malware-2.pcap",
    "ctu6-portscan-1": "pcap/ctu-idseval-6-malicious-portscan-1.pcap",
    "ctu6-portscan-2": "pcap/ctu-idseval-6-malicious-portscan-2.pcap",
    "ctu6-portscan-3": "pcap/ctu-idseval-6-malicious-portscan-3.pcap",
}
DNS_TAR = {
    "dns2tcp-c2-a": "https://raw.githubusercontent.com/Korving-F/dns-tunnel-dataset/bdc4486751f5e87fa6100b17dd57fc001743b43c/dns_tunnel_c2/55db4c68c292a14ff92dd9f5fb712b01/55db4c68c292a14ff92dd9f5fb712b01_full_dataset.tar.gz",
    "dns2tcp-c2-b": "https://raw.githubusercontent.com/Korving-F/dns-tunnel-dataset/bdc4486751f5e87fa6100b17dd57fc001743b43c/dns_tunnel_c2/833c16e0c082100518d4a3a200b822c2/833c16e0c082100518d4a3a200b822c2_full_dataset.tar.gz",
    "dnscat2-file-a": "https://raw.githubusercontent.com/Korving-F/dns-tunnel-dataset/bdc4486751f5e87fa6100b17dd57fc001743b43c/dns_tunnel_file_transfer/16985c987adf046c5af25fa918803186/16985c987adf046c5af25fa918803186_full_dataset.tar.gz",
    "dnscat2-file-b": "https://raw.githubusercontent.com/Korving-F/dns-tunnel-dataset/bdc4486751f5e87fa6100b17dd57fc001743b43c/dns_tunnel_file_transfer/8c2ef973a2d27a2c4581f347aa196b5b/8c2ef973a2d27a2c4581f347aa196b5b_full_dataset.tar.gz",
}
IOT23 = "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-IoT-Malware-Capture-20-1/2018-10-02-13-12-30-192.168.100.103.pcap"
CHR = "https://raw.githubusercontent.com/chrissanders/packets/0412fb1dc0aa671128f9da6689e0dbd4459c0b51"
ZEEK = "https://raw.githubusercontent.com/zeek/zeek/d57e0fed9d4543749da41ac668a11fb8c34ac4f5"
WS = "https://raw.githubusercontent.com/wireshark/wireshark/2cd559ff6312755d59b7ca4d9b67c5c79fecd244"
DIRECT = {
    "iot23-torii-20": IOT23,
    "chr-cryptowall4-c2": f"{CHR}/cryptowall4_c2.pcapng",
    "chr-ek-cryptowall4": f"{CHR}/ek_to_cryptowall4.pcapng",
    "chr-ratinfected": f"{CHR}/ratinfected.pcapng",
    "chr-synscan": f"{CHR}/synscan.pcapng",
    "chr-tcp-ports": f"{CHR}/tcp_ports.pcapng",
    "chr-dns": f"{CHR}/dns.pcap",
    "chr-http-post": f"{CHR}/http_post.pcapng",
    "chr-lotsofweb": f"{CHR}/lotsofweb.pcapng",
    "chr-download-fast": f"{CHR}/download-fast.pcapng",
    "chr-dns-isp-hijack": f"{CHR}/dns_isp_hijack.pcapng",
    "chr-arppoison": f"{CHR}/arppoison.pcapng",
    "chr-http-google": f"{CHR}/http_google.pcapng",
    "chr-icmp-echo": f"{CHR}/icmp_echo.pcapng",
    "zeek-smb-at-schedule": f"{ZEEK}/doc/traces/20171220_smb_at_schedule.pcap",
    "zeek-smb2-readwrite": f"{ZEEK}/testing/btest/Traces/smb/smb2readwrite.pcap",
    "zeek-smb2-100-files": f"{ZEEK}/testing/btest/Traces/smb/smb2_100_small_files.pcap",
    "zeek-smb2-krb": f"{ZEEK}/testing/btest/Traces/krb/smb2_krb.pcap",
    "zeek-tls-chrome34": f"{ZEEK}/testing/btest/Traces/tls/chrome-34-google.pcap",
    "zeek-tls-chrome125": f"{ZEEK}/testing/btest/Traces/tls/chrome-1250-tls-x25519-kyber.pcap",
    "zeek-tls-openjdk": f"{ZEEK}/testing/btest/Traces/tls/openjdk-25.0.2-zeek.org.pcap",
    "zeek-tls12": f"{ZEEK}/testing/btest/Traces/tls/tls1.2.pcap",
    "zeek-tls13-ech": f"{ZEEK}/testing/btest/Traces/tls/tls13-ech.pcap",
    "zeek-tls-expired": f"{ZEEK}/testing/btest/Traces/tls/tls-expired-cert.pcap",
    "wireshark-dns-mdns": f"{WS}/test/captures/dns-mdns.pcap",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def download(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=180) as resp, dest.open("wb") as fh:
        shutil.copyfileobj(resp, fh)


def extract_zip_member(archive: Path, member: str, dest: Path) -> None:
    with zipfile.ZipFile(archive) as zf:
        with zf.open(member) as src, dest.open("wb") as out:
            shutil.copyfileobj(src, out)


def extract_tar_pcap(archive: Path, dest: Path) -> None:
    with tarfile.open(archive, "r:gz") as tf:
        members = [m for m in tf.getmembers() if m.isfile() and m.name.endswith("dns.pcap")]
        if not members:
            raise RuntimeError(f"no dns.pcap in {archive}")
        member = members[0]
        with tf.extractfile(member) as src, dest.open("wb") as out:
            shutil.copyfileobj(src, out)


def fetch_one(capture: dict, cache: Path) -> None:
    dest = RAW / capture["raw_file"]
    if dest.exists() and sha256(dest) == capture["sha256"]:
        print(f"ok      {capture['id']}")
        return
    cache.mkdir(parents=True, exist_ok=True)
    if capture["id"] in CTU_MEMBER:
        archive = cache / "ctu-idseval-6-pcap.zip"
        if not archive.exists():
            print(f"fetch   {capture['id']} (CTU-IDSEVAL-6 archive)")
            download(ZENODO, archive)
        with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
            temp = Path(tmp.name)
        extract_zip_member(archive, CTU_MEMBER[capture["id"]], temp)
        shutil.move(str(temp), dest)
    elif capture["id"] in DNS_TAR:
        archive = cache / f"{capture['id']}.tar.gz"
        if not archive.exists():
            print(f"fetch   {capture['id']} (DNS tunnel archive)")
            download(DNS_TAR[capture["id"]], archive)
        with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
            temp = Path(tmp.name)
        extract_tar_pcap(archive, temp)
        shutil.move(str(temp), dest)
    elif capture["id"] in DIRECT:
        print(f"fetch   {capture['id']}")
        download(DIRECT[capture["id"]], dest)
    else:
        raise RuntimeError(f"no fetch rule for {capture['id']}")
    actual = sha256(dest)
    if actual != capture["sha256"]:
        raise SystemExit(f"{capture['id']}: sha256 {actual} != {capture['sha256']}")
    print(f"verify  {capture['id']}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()
    manifest = json.loads(SOURCES.read_text(encoding="utf-8"))
    captures = manifest["captures"]
    if args.list:
        for capture in captures:
            print(f"{capture['id']:24} {capture['raw_file']:32} {capture.get('url', '')}")
        return 0
    if args.verify:
        missing = 0
        for capture in captures:
            path = RAW / capture["raw_file"]
            if not path.exists():
                print(f"missing {capture['id']}: {path}")
                missing += 1
                continue
            actual = sha256(path)
            if actual != capture["sha256"]:
                print(f"bad     {capture['id']}: {actual}")
                missing += 1
            else:
                print(f"ok      {capture['id']}")
        if missing:
            raise SystemExit(f"{missing} captures missing or mismatched")
        print(f"verified {len(captures)} captures")
        return 0
    for capture in captures:
        fetch_one(capture, CACHE)
    print(f"fetched and verified {len(captures)} captures")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
