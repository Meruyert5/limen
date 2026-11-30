"""Reproduce the Zeek and Suricata logs from the fetched captures.

The images are pinned by tag and digest in capture/sensor-config.json. The
Suricata ruleset is ET Open; the expected SHA-256 is recorded so a rolling
rules update cannot silently change the corpus.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "capture" / "raw"
DERIVED = ROOT / "capture" / "derived"
ZEEK_OUT = DERIVED / "zeek"
SURICATA_OUT = DERIVED / "suricata"
RULES = DERIVED / "suricata-rules"
JA3 = ROOT / "capture" / "zeek" / "ja3"
SOURCES = ROOT / "capture" / "sources.json"
CONFIG = ROOT / "capture" / "sensor-config.json"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def run(command: list[str], log: Path) -> None:
    with log.open("a", encoding="utf-8") as fh:
        fh.write("$ " + " ".join(command) + "\n")
        fh.flush()
        result = subprocess.run(command, stdout=fh, stderr=subprocess.STDOUT)
    if result.returncode != 0:
        raise SystemExit(f"command failed ({result.returncode}): {' '.join(command)}")


def image_digest(image: str) -> str:
    result = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{index .RepoDigests 0}}", image],
        capture_output=True, text=True, check=True,
    )
    value = result.stdout.strip()
    return value.split("@", 1)[-1] if "@" in value else value


def ensure_image(image: str, expected: str, log: Path) -> None:
    result = subprocess.run(["docker", "image", "inspect", image], capture_output=True, text=True)
    if result.returncode != 0:
        run(["docker", "pull", image], log)
    actual = image_digest(image)
    if expected and actual != expected:
        raise SystemExit(f"{image}: digest {actual} != {expected}")


def ensure_rules(log: Path, allow_drift: bool) -> str:
    RULES.mkdir(parents=True, exist_ok=True)
    rules = RULES / "suricata.rules"
    expected = json.loads(CONFIG.read_text(encoding="utf-8"))["suricata"]["rules_sha256"]
    if not rules.exists():
        run([
            "docker", "run", "--rm",
            "-v", f"{RULES}:/var/lib/suricata/rules",
            "--entrypoint", "suricata-update",
            "jasonish/suricata:8.0.8", "update",
        ], log)
    if not rules.exists():
        raise SystemExit("suricata.rules still missing after suricata-update")
    actual = sha256(rules)
    if actual != expected:
        message = f"ET Open rules hash {actual} != recorded {expected}; the feed is rolling"
        if allow_drift:
            print(f"WARNING: {message}", file=sys.stderr)
        else:
            raise SystemExit(message + " (use --allow-rules-drift to proceed)")
    return actual


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--allow-rules-drift", action="store_true")
    ap.add_argument("--skip-suricata", action="store_true")
    args = ap.parse_args()

    if shutil.which("docker") is None:
        raise SystemExit("docker is not available")
    config = json.loads(CONFIG.read_text(encoding="utf-8"))
    manifest = json.loads(SOURCES.read_text(encoding="utf-8"))
    DERIVED.mkdir(parents=True, exist_ok=True)
    log = DERIVED / "sensors.log"
    log.write_text("", encoding="utf-8")

    ensure_image(config["zeek"]["image"], config["zeek"]["digest"], log)
    if not args.skip_suricata:
        ensure_image(config["suricata"]["image"], config["suricata"]["digest"], log)
        ensure_rules(log, args.allow_rules_drift)

    for capture in manifest["captures"]:
        raw = RAW / capture["raw_file"]
        if not raw.exists():
            raise SystemExit(f"missing raw capture {raw}; run python -m capture.fetch")
        zeek_dir = ZEEK_OUT / capture["id"]
        if args.force or not (zeek_dir / "conn.log").exists():
            zeek_dir.mkdir(parents=True, exist_ok=True)
            print(f"zeek     {capture['id']}")
            run([
                "docker", "run", "--rm",
                "-v", f"{RAW}:/pcap:ro",
                "-v", f"{zeek_dir}:/logs",
                "-v", f"{JA3}:/ja3:ro",
                config["zeek"]["image"],
                "zeek", "-C", "-r", f"/pcap/{capture['raw_file']}",
                "/ja3/__load__.zeek", "Log::default_logdir=/logs",
            ], log)
        else:
            print(f"zeek ok  {capture['id']}")
        if args.skip_suricata:
            continue
        suricata_dir = SURICATA_OUT / capture["id"]
        if args.force or not (suricata_dir / "eve.json").exists():
            suricata_dir.mkdir(parents=True, exist_ok=True)
            print(f"suricata {capture['id']}")
            run([
                "docker", "run", "--rm",
                "-v", f"{RAW}:/pcap:ro",
                "-v", f"{suricata_dir}:/logs",
                "-v", f"{RULES}:/var/lib/suricata/rules:ro",
                config["suricata"]["image"],
                "-r", f"/pcap/{capture['raw_file']}", "-l", "/logs",
            ], log)
        else:
            print(f"suricata ok {capture['id']}")
    print(f"done; log: {log}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
