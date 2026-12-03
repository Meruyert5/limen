"""Generate and validate the Penumbra handoff from the committed corpus."""

from __future__ import annotations

import argparse
import gzip
import json
import shutil
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
HANDOFF = ROOT / "handoff"
SCHEMA = ROOT / "schema"
SOURCES = ROOT / "capture" / "sources.json"
DETECTIONS = ROOT / "data" / "detections.json"
EVENTS = ROOT / "data" / "events"
CAPTURE_ID = "ctu6-malware-1"
GENERATED = "2026-11-28T00:00:00Z"
FLOW_RULE = "C2-001"
DNS_RULE = "C2-003"


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def find_finding(detections: dict, rule_id: str, target_prefix: str = "") -> dict:
    for finding in detections["findings"]:
        if finding["rule_id"] == rule_id and (not target_prefix or finding["target"].startswith(target_prefix)):
            return finding
    raise SystemExit(f"no finding {rule_id} {target_prefix}")


def load_evidence_events(capture_id: str, flow_ids: list[str], dns_ids: list[str]):
    wanted = set(flow_ids) | set(dns_ids)
    found: dict[str, dict] = {}
    ids_event: dict | None = None
    path = EVENTS / f"{capture_id}.ndjson.gz"
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            event = json.loads(line)
            if event["id"] in wanted:
                found[event["id"]] = event
            if (
                ids_event is None
                and event["kind"] == "ids"
                and "DYN_DNS" in event.get("signature", "")
                and event.get("src_ip") == "192.168.1.115"
            ):
                ids_event = event
    missing = wanted - set(found)
    if missing:
        raise SystemExit(f"missing events: {sorted(missing)}")
    if ids_event:
        found[ids_event["id"]] = ids_event
    return found, ids_event


def evidence_event(event: dict, query: str) -> dict:
    keys = (
        "id", "time", "actor", "action", "target", "source", "ip", "kind",
        "src_ip", "src_port", "dst_ip", "dst_port", "proto", "bytes_out",
        "bytes_in", "duration", "parser", "retention", "capture", "sensor", "label",
    )
    out = {k: event[k] for k in keys if k in event}
    out["query"] = query
    return out


def render_case(alert: dict, evidence: dict, capture: dict, flow_finding: dict, dns_finding: dict) -> str:
    flow = [e for e in evidence["events"] if e["query"] == FLOW_RULE]
    dns = [e for e in evidence["events"] if e["query"] == DNS_RULE]
    ids = [e for e in evidence["events"] if e["query"] not in (FLOW_RULE, DNS_RULE)]
    ids_line = (
        f"Suricata also raised `{ids[0]['action']}` on `{ids[0]['target']}` at {ids[0]['time']} "
        f"(`{ids[0]['id']}`): {ids[0].get('query', '')}. The alert's IPv4 source is 192.168.1.115; "
        "the Zeek DNS heartbeat actor is the host's IPv6 address, so the shared identity is inferred "
        "from the capture, not proven at the packet level."
        if ids else
        "Suricata did not alert on the beacon itself. A SYN-only beacon to a non-standard port is a "
        "behavioural finding; the IDS layer is contextual, not the reason for the verdict."
    )
    flow_rows = "\n".join(
        f"| `{e['id']}` | {e['time']} | {e['actor']} | {e['target']} | {e['bytes_out']}/{e['bytes_in']} |"
        for e in flow[:6]
    )
    dns_rows = "\n".join(
        f"| `{e['id']}` | {e['time']} | {e['actor']} | {e['target']} | {e['bytes_out']}/{e['bytes_in']} |"
        for e in dns[:3]
    )
    return f"""# Case 01 — the 9-second carrier

**Capture:** `{capture['id']}` — {capture['title']}
**Source:** {capture['source']}
**Licence:** {capture['license']['name']} ({capture['license']['spdx']}), {capture['url']}
**SHA-256:** `{capture['sha256']}`
**Capture window:** {capture['window']['from']} to {capture['window']['to']} (lab-rebased; source clock {capture['source_window']['from']} to {capture['source_window']['to']})
**Finding window:** {alert['window']['from']} to {alert['window']['to']}
**Sensors:** Zeek {capture['sensor']['zeek']} with JA3, Suricata {capture['sensor']['suricata']} with ET Open
**Finding:** `flow.suspicious` — periodic TCP beacon
**Verdict:** malicious, high confidence

## Summary

The host `192.168.1.115` opened 7,046 TCP connections to `41.108.179.197:1177` over a 22-hour window in the capture. The median interval between connection starts is **9.02 seconds**, the coefficient of variation is **0.221**, and every connection is `S0`: a SYN with no completed handshake and no payload. Two additional destinations, `41.108.189.58:1177` and `41.104.122.61:1177`, share the same cadence. In the same capture, the host's IPv6 address `{dns[0]['actor'] if dns else 'fd2d:ab8c:225:0:81d3:fd3e:7f62:aec8'}` resolved `ddns.net` 7,342 times with one unique name.

This is the shape of a blocked or failing command-and-control beacon: fixed interval, repeated destination, no payload, and a dynamic-DNS heartbeat alongside it. It is not a scan: the destination is public unicast, the port is fixed, the interval is stable, and the same host repeats the pattern across three destinations.

## What the capture contains

The capture is the CTU-IDSEVAL-6 Botnet-230-1 malware capture. It is a real public capture from the Stratosphere Laboratory, released under CC BY 4.0. The source PCAP clock is relative; the committed corpus rebases it to a lab anchor and records both windows in `capture.json`. The intervals are unchanged.

The capture is deliberately not a clean attack-only file. It contains ordinary web traffic, DNS, NTP, IPv6 neighbour discovery, and host chatter. The hunt has to separate the beacon from that background.

## The beacon

| Metric | Value |
| --- | --- |
| Connections to 41.108.179.197:1177 | 7,046 |
| Median interval | {flow_finding['metrics']['median_interval']} s |
| Mean interval | {flow_finding['metrics']['mean_interval']} s |
| Coefficient of variation | {flow_finding['metrics']['cv']} |
| Connection state | All 7,046 are S0 (SYN, no handshake) |
| Bytes out / in | 0 / 0 |
| Destinations with the same cadence | 3 |
| DNS heartbeat | {dns_finding['metrics']['queries']:,} queries to `ddns.net`, {dns_finding['metrics']['unique_names']} unique name |

The three destinations are not independent noise. They share the same 9.02 s median and the same port. The first is the primary carrier; the other two are alternates. The DNS heartbeat resolves the same dynamic-DNS parent thousands of times without name diversity, which is a resolution channel, not ordinary browsing.

## Evidence

The first flow events in the evidence manifest:

| Event | Time | Actor | Target | Bytes out/in |
| --- | --- | --- | --- | --- |
{flow_rows}

The first DNS heartbeat events:

| Event | Time | Actor | Target | Bytes out/in |
| --- | --- | --- | --- | --- |
{dns_rows}

{ids_line}

The full sample is in `evidence.json`. Every event id in the alert exists in that manifest; the manifest's capture block carries the source, licence, SHA-256, window, sensor versions, and retention note.

## Why this is not benign

The filters are deliberately narrow:

- The destination must be **public unicast**. This removes IPv6 neighbour discovery, mDNS, SSDP, DHCPv6, and the multicast chatter that produces hundreds of perfectly periodic groups in the benign capture.
- The transport must be **TCP** and the destination port must not be a discovery port (53, 123, 1900, 5353, and the rest).
- The group needs **at least 20 connections**, a mean interval between 5 and 600 seconds, and a coefficient of variation at or below 0.35.
- The destination must be **rare**: it is contacted by one internal source in the corpus.

The benign baseline `ctu6-benign-user` contains 651 periodic neighbour-discovery groups and ordinary Facebook TLS. None survive the public-unicast, TCP, non-discovery, and rarity filters. The benign large-download capture is inbound, not outbound. The TLS controls present SNI and modern protocol versions. No benign capture produced a C2-001 finding.

NTP, OCSP, telemetry, update checks, and push notifications are the expected lookalikes. They are excluded by the discovery-port set, the public-unicast rule, and the 9-second cadence with a single rare destination.

## What was benign in this corpus

This case is not claiming that every capture is malicious. The corpus includes:

- `ctu6-benign-user`: user browsing, Facebook TLS, mDNS, DHCPv6, and local discovery.
- `chr-download-fast`: a single inbound 90 MB download from `mirror.rackspace.com`.
- `zeek-smb2-readwrite`, `zeek-smb2-100-files`, `zeek-smb2-krb`: ordinary SMB file access.
- `zeek-tls-chrome34`, `zeek-tls-chrome125`, `zeek-tls-openjdk`, `zeek-tls13-ech`: modern TLS clients with SNI.
- `zeek-tls-expired` and `zeek-tls12`: legacy TLS on benign test clients. They are reported as `benign-policy`, not as intrusions, by TLS-002.

The two benign-policy TLS findings are deliberate: they show where a TLS policy rule would fire on a benign legacy client, and why that finding is not a malware verdict.

## Verdict

**Malicious, high confidence.** The host is beaconing to three public destinations on a fixed 9-second cadence, with a parallel dynamic-DNS heartbeat. The traffic is SYN-only, so the capture does not prove a completed C2 session; it proves repeated attempted contact. That distinction is recorded in the alert (`bytes_out = 0`, `conn_state = S0`) and in the response guidance.

## Limits

- One capture, one sensor vantage point. There is no host telemetry, EDR, proxy, or memory evidence in this case.
- The source PCAP clock is relative; the lab rebase preserves intervals but not the original wall-clock date.
- The detection is behavioural. A production deployment needs a baseline of sanctioned periodic traffic and a tuning period.
- No production precision or recall is claimed. The corpus is a small, labelled lab set, not an enterprise benchmark.
- The IPv4 IDS alert and the IPv6 DNS heartbeat share a capture; the host identity is inferred, not proven.

## Reproduction

```powershell
python -m capture.fetch --verify
python -m capture.sensors
python -m limen.build --write
python -m limen.detect.engine
python -m limen.handoff --write
python -m limen.validate
```

The alert and evidence validate against the copied schemas in `schema/`. The Apsis v1 sample is a regression fixture: the v1.1 copies are additive and still accept it.
"""


def render_response(alert: dict, capture: dict) -> str:
    return f"""# Response — case 01

**Host:** `192.168.1.115`
**Finding:** `flow.suspicious` — periodic TCP beacon
**Severity:** high
**Capture:** `{capture['id']}` (`{capture['sha256'][:16]}…`)

This is containment guidance for the traffic and the host that produced it. It is a dry-run design: the repository does not call an EDR, firewall, DNS, or ticketing API.

## Immediate containment

1. **Isolate the host** `192.168.1.115` from the network, preserving its memory and local logs. Do not power it off before memory capture if the incident process allows.
2. **Block egress** to `41.108.179.197`, `41.108.189.58`, and `41.104.122.61` on TCP/1177. Block the /32s, not a broad range; the three destinations share a cadence but not a proven ownership block.
3. **Sinkhole or block** `ddns.net` resolution for the host at the resolver and at the endpoint. The DNS heartbeat is part of the same behaviour.
4. **Preserve evidence**: the PCAP, Zeek `conn`/`dns`/`ssl` logs, Suricata `eve.json`, the firewall session table, and the host's EDR process/network telemetry.
5. **Reset credentials** used on the host and revoke any tokens or sessions that could have been exposed. Treat the host as untrusted until it is rebuilt or cleaned and verified.
6. **Hunt for the same pattern** on other hosts: TCP/1177, a ~9 s cadence, the three destinations, and `ddns.net` lookups. Use the C2-001 query, not the IP alone.

## Validation

- Re-run C2-001 after the block. The expected result is zero groups for `192.168.1.115` and no new destination with the same cadence.
- Check the firewall and proxy for TCP/1177 to the three addresses.
- Check DNS logs for `ddns.net` from the host and from the resolver.
- Check Suricata for `ET DYN_DNS DNS Query to DynDNS Domain *.ddns.net` from `192.168.1.115` to `8.8.8.8:53`. The alert is corroboration, not the primary detection.
- Confirm that the evidence event ids in `evidence.json` still resolve in the committed manifest before closing the case.

## Eradication and recovery

- Collect memory, autoruns, scheduled tasks, services, browser extensions, and recently written executables from the host.
- Identify the initial infection vector from the host's mail, browser, and download history. The beacon alone does not prove the vector.
- Reimage if the host cannot be cleaned with confidence, or if the malware family is unknown.
- Reconnect only after a clean period with the block in place and a fresh baseline of the host's network behaviour.
- Keep the block and the DNS sinkhole until the host is rebuilt and the account is secured.

## Guardrails

| Control | Scope | Why | Verification |
| --- | --- | --- | --- |
| Egress deny to the three /32s on TCP/1177 | Network firewall | Breaks the observed carrier | Firewall hit count stays zero after isolation |
| DNS sinkhole for `ddns.net` | Resolver and endpoint | Breaks the resolution heartbeat | No new ddns.net queries from the host |
| C2-001 detection in the sensor | Zeek/Suricata | Catches the cadence, not just the IP | Replay the capture; the rule fires on the three groups |
| Egress allowlist for non-standard ports | Network | Reduces the next carrier's freedom | New TCP/1177 egress is denied by default |
| TLS/JA3 policy | Sensor | Catches the next client stack | TLS-001 remains green on the malware control |
| Alert on repeated public destinations with a stable interval | SOC | Detects the behaviour after the IP rotates | Tabletop replay with a new destination |

## What not to do

- Do not block the entire `41.104.0.0/16` or `41.108.0.0/16`. The three /32s are the observed destinations; a broad block is disproportionate and may affect unrelated services.
- Do not rely on the IP addresses alone. The dynamic-DNS heartbeat and the cadence are the durable signals.
- Do not claim attribution from this capture. There is no actor, campaign, or malware-family proof in the packet metadata.
- Do not auto-block from this repository. The response is a design for a human operator, not a live connector.

## Rollback

Remove the three /32 blocks and the DNS sinkhole only after the host is rebuilt or verified clean, the credentials are rotated, and a 24-hour observation window shows no recurrence. Keep the C2-001 detection enabled; it is not host-specific.
"""


def render_readme(alert: dict, evidence: dict, capture: dict) -> str:
    return f"""# Limen -> Penumbra handoff

This is the delivered network handoff. It is data, not code: one alert, the evidence behind it, the capture provenance, the human case, and the response guidance.

> **Delivered to Penumbra** at commit [`8066029`](https://github.com/Meruyert5/penumbra/commit/8066029), in [`integrations/network`](https://github.com/Meruyert5/penumbra/tree/main/integrations/network).

| Field | Value |
| --- | --- |
| Status | **Delivered to Penumbra** |
| Penumbra commit | [`8066029`](https://github.com/Meruyert5/penumbra/commit/8066029) |
| Penumbra integration | [`integrations/network`](https://github.com/Meruyert5/penumbra/tree/main/integrations/network) |
| Source repository | `https://github.com/Meruyert5/limen` |
| Contract | `penumbra.alert/v1` + revision `1.1`; `penumbra.evidence/v1` + revision `1.1` |
| Finding | `flow.suspicious` — periodic TCP beacon, three destinations |
| Verdict | Malicious, high confidence |
| Capture | `{capture['id']}` — {capture['title']} |
| Licence | {capture['license']['name']} ({capture['license']['spdx']}) |
| SHA-256 | `{capture['sha256']}` |
| Window | {capture['window']['from']} to {capture['window']['to']} |
| Sensors | Zeek {capture['sensor']['zeek']}, Suricata {capture['sensor']['suricata']}, ET Open |
| Evidence events | {len(evidence['events'])} |
| Alert event ids | {len(alert['event_ids'])} |

## Artifacts

| File | Purpose |
| --- | --- |
| `alert.json` | The `flow.suspicious` finding: host, three-destination beacon, route, edge, event ids, technique, confidence, benign alternative. |
| `evidence.json` | The capture block and the cited flow, DNS heartbeat, and Suricata events, with event ids on every edge. |
| `capture.json` | Source, licence, SHA-256, capture and source windows, sensor and parser versions, retention, redistribution. |
| `case.md` | The narrative from capture to verdict, including what was benign and why. |
| `response.md` | Containment, validation, eradication, guardrails, rollback, and what not to do. |
| `schema/` | The alert, evidence, and capture contracts copied into the handoff. |

## Contract revision

The v1 Apsis kinds remain valid. This handoff adds:

- `revision: "1.1"` as an optional marker. Absence means v1.0.
- `kind: "flow.suspicious"` with `capture`, `sensor`, `window`, `flow`, `event_ids`, `technique`, `confidence`, and `benign_alternative`.
- `account` is optional for flow findings. It is `null` here: a packet capture has no AWS account.
- The evidence `capture` block, per-event `id`, `parser`, and `retention`, and `event_ids` on every edge.

The schema files are copies. They do not modify Apsis. The Apsis v1 alert and evidence are a regression fixture in `tests/fixtures/apsis-*.json` and validate against the v1.1 copies.

## How to consume it

1. Read `alert.json`. The `route` is the observed one-hop path; `edges` cites the observed edge. The `flow` is the representative carrier.
2. Open `evidence.json`. Every `event_ids` value in the alert exists in `events`; every edge has the event ids that observed it. The capture block carries the SHA-256 and the retention note.
3. Use `case.md` for the human narrative and `response.md` for containment.
4. Do not import Limen code. Do not write back to a sensor. The contract is the coupling.

## Validate

```powershell
python -m limen.validate
```

The validator checks the copied schemas, every alert event id, every edge event id, the capture hash against the manifest, and the v1 Apsis regression.

## Boundary

- Limen owns capture, parsing, hunting, detections, and the verdict.
- Penumbra owns intake, triage, response, and casework.
- The connector is the evidence manifest, not a shared database, a connector API, or a cross-repository import.

## Limits

- One capture and one sensor vantage point. No host, EDR, proxy, or memory telemetry.
- The PCAP clock is relative; the corpus records the rebased window and the source window.
- The beacon is SYN-only. The capture proves repeated attempted contact, not a completed C2 session.
- The corpus is a small labelled lab set. No production precision or recall is claimed.

## Portfolio scale

**493,620 events is PCAP volume, not a ranking.** Packet captures are high-volume;
Penumbra leads with 9,224 curated events and 1,381 real validation events, Apsis
leads with graph reachability, and Limen leads with 35 captures and 493,620
normalized events. The comparison uses the unit each project actually proves.

- [Penumbra](https://meruyert5.github.io/penumbra/)
- [Apsis](https://meruyert5.github.io/apsis/)
- [Penumbra scale table](https://github.com/Meruyert5/penumbra/blob/main/docs/roadmap.md#scale-is-not-one-number)
"""


def build() -> dict:
    detections = load_json(DETECTIONS)
    sources = load_json(SOURCES)
    meta = next(c for c in sources["captures"] if c["id"] == CAPTURE_ID)
    flow_finding = find_finding(detections, FLOW_RULE, "41.108.179.197")
    dns_finding = find_finding(detections, DNS_RULE, "ddns.net")
    flow_ids = flow_finding["event_ids"]
    dns_ids = dns_finding["event_ids"][:5]
    found, ids_event = load_evidence_events(CAPTURE_ID, flow_ids, dns_ids)
    events = sorted(
        (evidence_event(e, "C2-001") for e in found.values() if e["kind"] != "dns" and e["kind"] != "ids"),
        key=lambda e: e["time"],
    )
    events += sorted(
        (evidence_event(e, "C2-003") for e in found.values() if e["kind"] == "dns"),
        key=lambda e: e["time"],
    )
    if ids_event:
        events += [evidence_event(ids_event, ids_event.get("signature", "Suricata alert"))]
    events.sort(key=lambda e: (e["time"], e["id"]))
    all_ids = [e["id"] for e in events]
    flow_events = [e for e in events if e["query"] == "C2-001"]
    dns_events = [e for e in events if e["query"] == "C2-003"]
    first_flow = flow_events[0]
    alert = {
        "schema": "penumbra.alert/v1",
        "revision": "1.1",
        "kind": "flow.suspicious",
        "source": "limen",
        "generated": GENERATED,
        "account": None,
        "principal": None,
        "route": [first_flow["actor"], flow_finding["target"]],
        "edges": ["e0"],
        "observed": True,
        "firstSeen": flow_finding["window"]["from"],
        "lastSeen": flow_finding["window"]["to"],
        "cut": [],
        "guardrails": [
            "Egress deny to 41.108.179.197, 41.108.189.58, and 41.104.122.61 on TCP/1177",
            "DNS sinkhole for ddns.net at the resolver and endpoint",
            "C2-001 periodic-beacon detection with a 9 s cadence and a rare public destination",
        ],
        "evidence": "evidence.json",
        "severity": "high",
        "title": "Periodic TCP beacon to 41.108.179.197:1177",
        "summary": (
            "192.168.1.115 opened 7,046 TCP connections to 41.108.179.197:1177 at a 9.02 s median "
            "with CV 0.221, plus 68 and 132 connections to two alternates at the same cadence. "
            "The host's IPv6 address resolved ddns.net 7,342 times with one unique name. "
            "All primary flows are SYN-only (S0, zero bytes)."
        ),
        "technique": "T1071.001",
        "confidence": "high",
        "benign_alternative": (
            "NTP, OCSP, telemetry, update checks, push notifications, and local discovery are the "
            "lookalikes. They are excluded by public-unicast destination, TCP, a non-discovery port, "
            "a 9 s cadence, and destination rarity; no benign capture produced a C2-001 finding."
        ),
        "capture": CAPTURE_ID,
        "sensor": "zeek/9.0.1+suricata/8.0.8",
        "window": flow_finding["window"],
        "flow": {
            "src_ip": first_flow["src_ip"],
            "src_port": first_flow["src_port"],
            "dst_ip": first_flow["dst_ip"],
            "dst_port": first_flow["dst_port"],
            "proto": first_flow["proto"],
            "service": first_flow.get("service", ""),
            "bytes_out": 0,
            "bytes_in": 0,
            "duration": round(sum(e.get("duration", 0) for e in flow_events) / len(flow_events), 3),
            "flows": flow_finding["metrics"]["flows"],
            "ja3": None,
            "ja3s": None,
            "sni": None,
            "version": None,
        },
        "event_ids": all_ids,
    }
    evidence_capture = {k: v for k, v in meta.items() if k not in ("schema", "generated")}
    evidence = {
        "schema": "penumbra.evidence/v1",
        "revision": "1.1",
        "account": None,
        "capture": evidence_capture,
        "window": {
            "from": min(e["time"] for e in events),
            "to": max(e["time"] for e in events),
        },
        "events": events,
        "edges": [
            {
                "id": "e0",
                "source": first_flow["actor"],
                "target": flow_finding["target"],
                "technique": "T1071.001",
                "observed": True,
                "firstSeen": flow_finding["window"]["from"],
                "lastSeen": flow_finding["window"]["to"],
                "count": flow_finding["metrics"]["flows"],
                "event_ids": [e["id"] for e in flow_events],
                "ports": [first_flow["dst_port"]],
            },
            {
                "id": "e1",
                "source": dns_events[0]["actor"] if dns_events else "fd2d:ab8c:225:0:81d3:fd3e:7f62:aec8",
                "target": "ddns.net:53",
                "technique": "T1568.002",
                "observed": True,
                "firstSeen": dns_finding["window"]["from"],
                "lastSeen": dns_finding["window"]["to"],
                "count": dns_finding["metrics"]["queries"],
                "event_ids": [e["id"] for e in dns_events],
                "ports": [53],
            },
        ],
    }
    capture = dict(meta)
    capture["schema"] = "limen.capture/v1"
    capture["generated"] = GENERATED

    write_json(HANDOFF / "alert.json", alert)
    write_json(HANDOFF / "evidence.json", evidence)
    write_json(HANDOFF / "capture.json", capture)
    (HANDOFF / "case.md").write_text(render_case(alert, evidence, capture, flow_finding, dns_finding), encoding="utf-8")
    (HANDOFF / "response.md").write_text(render_response(alert, capture), encoding="utf-8")
    (HANDOFF / "README.md").write_text(render_readme(alert, evidence, capture), encoding="utf-8")
    (HANDOFF / "schema").mkdir(parents=True, exist_ok=True)
    for name in ("alert.schema.json", "evidence.schema.json", "capture.schema.json"):
        shutil.copyfile(SCHEMA / name, HANDOFF / "schema" / name)
    print(f"handoff: {len(evidence['events'])} events, {len(alert['event_ids'])} alert ids, {len(evidence['edges'])} edges")
    return {"alert": alert, "evidence": evidence, "capture": capture}


def validate_payloads(alert: dict, evidence: dict, capture: dict) -> None:
    alert_schema = load_json(HANDOFF / "schema" / "alert.schema.json")
    evidence_schema = load_json(HANDOFF / "schema" / "evidence.schema.json")
    capture_schema = load_json(HANDOFF / "schema" / "capture.schema.json")
    Draft202012Validator(alert_schema).validate(alert)
    Draft202012Validator(evidence_schema).validate(evidence)
    Draft202012Validator(capture_schema).validate(capture)
    ids = {e["id"] for e in evidence["events"]}
    if len(ids) != len(evidence["events"]):
        raise SystemExit("duplicate evidence event ids")
    for event_id in alert["event_ids"]:
        if event_id not in ids:
            raise SystemExit(f"alert cites missing event {event_id}")
    edge_ids = {e["id"] for e in evidence["edges"]}
    for edge in alert["edges"]:
        if edge not in edge_ids:
            raise SystemExit(f"alert cites missing edge {edge}")
    for edge in evidence["edges"]:
        for event_id in edge["event_ids"]:
            if event_id not in ids:
                raise SystemExit(f"edge cites missing event {event_id}")
        if not edge["observed"]:
            raise SystemExit("observed route edge is false")
    if evidence["capture"]["sha256"] != capture["sha256"]:
        raise SystemExit("capture hash mismatch")
    for event in evidence["events"]:
        for key in ("id", "time", "source", "parser", "retention"):
            if key not in event or event[key] in ("", None):
                raise SystemExit(f"event missing {key}: {event.get('id')}")
    print("contracts valid")


def check() -> None:
    alert = load_json(HANDOFF / "alert.json")
    evidence = load_json(HANDOFF / "evidence.json")
    capture = load_json(HANDOFF / "capture.json")
    validate_payloads(alert, evidence, capture)
    print("handoff ok")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.write:
        payload = build()
        validate_payloads(payload["alert"], payload["evidence"], payload["capture"])
    elif args.check:
        check()
    else:
        ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
