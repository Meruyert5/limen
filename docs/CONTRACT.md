# Contract

Limen delivers one network finding to Penumbra. The contract is a format, not an API: an alert, an evidence manifest, a capture record, a case, a response, and the copied schemas.

## Why v1.1 exists

The v1 alert and evidence contracts were written for Apsis, a cloud-identity project. They require a 12-digit AWS `account`, an identity `route`, and graph `edges`. A packet capture has no AWS account. Adding a `flow.suspicious` kind without changing those requirements would force a fake account, which would break the no-fabrication rule.

The v1.1 revision is additive:

| Field | v1 | v1.1 |
| --- | --- | --- |
| `schema` | `penumbra.alert/v1` | unchanged |
| `revision` | absent | optional `"1.1"` |
| `kind` | Apsis kinds | adds `flow.suspicious` |
| `account` | required 12-digit AWS account | optional; `null` for flow findings |
| `route`, `edges`, `observed` | required | still supported; required for path kinds |
| `capture`, `sensor`, `window`, `flow` | none | required for `flow.suspicious` |
| `event_ids`, `technique`, `confidence`, `benign_alternative` | none | required for `flow.suspicious` |
| Evidence `capture` | none | required in revision 1.1 |
| Evidence event `id`, `parser`, `retention` | none | required in revision 1.1 |
| Evidence edge `event_ids` | none | required in revision 1.1 |

The v1.1 files are copies in `handoff/schema/`. Apsis is not modified. The Apsis v1 alert and evidence are regression fixtures in `tests/fixtures/`; they still validate against the v1.1 copies.

## Alert

The handoff alert is `handoff/alert.json`:

```json
{
  "schema": "penumbra.alert/v1",
  "revision": "1.1",
  "kind": "flow.suspicious",
  "source": "limen",
  "generated": "2026-11-28T00:00:00Z",
  "account": null,
  "principal": null,
  "route": ["192.168.1.115", "41.108.179.197:1177"],
  "edges": ["e0"],
  "observed": true,
  "firstSeen": "2026-11-02T00:04:53.774Z",
  "lastSeen": "2026-11-02T22:40:54.621Z",
  "cut": [],
  "guardrails": ["..."],
  "evidence": "evidence.json",
  "severity": "high",
  "title": "Periodic TCP beacon to 41.108.179.197:1177",
  "summary": "...",
  "technique": "T1071.001",
  "confidence": "high",
  "benign_alternative": "...",
  "capture": "ctu6-malware-1",
  "sensor": "zeek/9.0.1+suricata/8.0.8",
  "window": { "from": "...", "to": "..." },
  "flow": { "src_ip": "...", "dst_ip": "...", "dst_port": 1177, "proto": "tcp", "flows": 7046 },
  "event_ids": ["evt_...", "..."]
}
```

The path is one observed hop. The DNS heartbeat edge (`e1`) is supporting evidence in `evidence.json`, not part of the route.

## Evidence

`handoff/evidence.json` has:

- `capture`: the source block, licence, SHA-256, window, source window, sensor, parser, retention, redistribution, and scenario labels.
- `events`: 26 normalized events, each with `id`, `time`, `actor`, `action`, `target`, `source`, `ip`, `parser`, `retention`, and the network fields.
- `edges`: `e0` for the beacon and `e1` for the DNS heartbeat. Every observed edge has `event_ids`.

The evidence window contains every cited event. The capture hash matches `capture/sources.json`. The full payload validates against `handoff/schema/evidence.schema.json`.

## Rules

1. **No fabricated events.** Every event comes from a parser run over an approved capture. The evidence event id exists in the committed event file.
2. **Every event has provenance.** `source`, `time`, `parser`, and `retention` are required.
3. **A route is observed only when every edge is observed.** The alert route uses `e0`; `e0.observed` is true and its event ids are in the manifest.
4. **No silent schema change.** v1.1 is a copied, documented revision. The v1 files remain valid.
5. **No connector.** There is no shared database, no cross-repository import, and no write-back to Penumbra or Apsis.

## Validation

```powershell
python -m limen.validate
```

The command validates:

- the capture manifest entries against `capture.schema.json`;
- the alert, evidence, and capture against the copied schemas;
- every alert event id in the evidence;
- every edge event id in the evidence;
- every event's provenance and window;
- the capture hash against `capture/sources.json`;
- the Apsis v1 regression.

Expected output:

```text
capture manifest ok: 35 captures
handoff ok: 26 events, 26 alert ids, 2 edges, capture ctu6-malware-1
Apsis v1 regression ok
```

## Consumption

Read `alert.json` first, then `evidence.json`, then `case.md` and `response.md`. Do not import Limen code. Do not write back to the sensor. The manifest is the interface.
