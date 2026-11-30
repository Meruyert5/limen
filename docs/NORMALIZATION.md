# Normalization

The parser turns Zeek logs and Suricata alerts into one event envelope. The envelope is the unit of evidence: a finding cites event ids, and the handoff manifest carries the events behind the ids.

## Event envelope

```json
{
  "schema": "limen.event/v1",
  "id": "evt_562865adf01594b0",
  "ts": 1793577878.543545,
  "time": "2026-11-02T00:04:53.774Z",
  "capture": "ctu6-malware-1",
  "sensor": "zeek",
  "source": "zeek",
  "kind": "flow",
  "actor": "192.168.1.115",
  "action": "flow",
  "target": "41.108.179.197:1177",
  "ip": "192.168.1.115",
  "src_ip": "192.168.1.115",
  "src_port": 49162,
  "dst_ip": "41.108.179.197",
  "dst_port": 1177,
  "proto": "tcp",
  "duration": 1.5,
  "bytes_out": 0,
  "bytes_in": 0,
  "packets_out": 2,
  "packets_in": 0,
  "conn_state": "S0",
  "uid": "CtsIc226dqo2H89tI4",
  "label": "malicious",
  "scenario": "c2-beacon",
  "parser": "zeek/9.0.1",
  "retention": "Derived metadata only. Raw PCAP is not committed. ..."
}
```

The evidence mapping is the same for every kind:

| Evidence field | Event field |
| --- | --- |
| `actor` | source host |
| `action` | `flow`, `dns`, `http`, `tls`, `ids`, `smb` |
| `target` | destination host/port, or the HTTP host |
| `source` | `zeek` or `suricata` |
| `ip` | source address |

## Zeek mapping

| Log | Kind | Fields used |
| --- | --- | --- |
| `conn.log` | `flow` | `ts`, `uid`, five-tuple, `proto`, `service`, `duration`, `orig_bytes`, `resp_bytes`, `conn_state`, packet counts |
| `dns.log` | `dns` | `ts`, `uid`, five-tuple, `query`, `qtype_name`, `rcode`, `answers` |
| `http.log` | `http` | `ts`, `uid`, five-tuple, `method`, `host`, `uri`, `status_code`, `request_body_len`, `response_body_len`, `resp_mime_types`, `user_agent` |
| `ssl.log` | `tls` | `ts`, `uid`, five-tuple, `version`, `cipher`, `server_name`, `ja3`, `ja3s`, `validation_status`, `cert_chain_fps`, `sni_matches_cert` |
| `smb_files.log` | `smb` | `ts`, `uid`, five-tuple, `action`, `path`, `name`, `size`, `share` |
| `smb_mapping.log` | `smb` | `ts`, `uid`, five-tuple, `path`, `share_type` |

The connection index enriches DNS, HTTP, TLS, and SMB events with the enclosing `conn.log` bytes, duration, packets, service, and connection state. The event keeps both the protocol-specific fields and the connection context.

### DNS byte caveat

Zeek's DNS record is per transaction, but the `bytes_out`/`bytes_in` on the normalized DNS event come from the enclosing UDP flow. They are not a per-query packet count. DNS-001 and EXFIL-001 use the query-name shape and name-character volume, not those bytes. The reports say this explicitly.

### HTTP redaction

The parser does not store the raw query string. It stores:

- `uri`: the path, with the query and fragment removed.
- `query_keys`: the sorted parameter names.
- `uri_hash`: a SHA-256 prefix over the full original URI.

This keeps the C2 URI rotation testable without committing potentially personal query values.

### TLS

JA3 and JA3S are computed by the vendored Salesforce script; the fields are copied into `ssl.log`. `cert_chain_fps` and `sni_matches_cert` support the TLS policy rule. The parser does not decrypt the session.

### SMB

`smb_files.log` fields are mapped by name, not by column index. If `path` is empty and `name` is present, the name becomes the path; this is what makes the `atsvc` open visible. `smb_mapping.log` becomes a `tree_connect` event with the share path.

## Suricata mapping

`eve.json` alert records become `kind: ids`:

| Event field | Suricata source |
| --- | --- |
| `time`, `ts` | `timestamp` |
| `actor`, `ip`, `src_ip`, `src_port` | `src_ip`, `src_port` |
| `target`, `dst_ip`, `dst_port` | `dest_ip`, `dest_port` |
| `proto` | `proto`, lowercased |
| `signature`, `signature_id`, `category` | `alert.*` |
| `severity` | `alert.severity` 1-4 mapped to high/medium/low/low |
| `ids_action` | `alert.action` |
| `bytes_out`, `bytes_in` | `flow.bytes_toserver`, `flow.bytes_toclient` |
| `flow_id`, `uid` | `flow_id` |

Suricata is used for IDS alerts, not to duplicate the Zeek flow/DNS/HTTP/TLS tables.

## Stable ids

```text
evt_<sha256(capture | sensor | log | seq | uid | ts | src | sport | dst | dport)[:16]>
```

The capture id, sensor, log name, row sequence, uid, timestamp, and five-tuple are included. Re-running the same parser on the same log produces the same ids. The ids are the join key between a finding, the dashboard, the evidence manifest, and the case.

## Determinism and checks

- The normalizer sorts events by `(time, id)` before writing.
- Gzip headers use `mtime=0`.
- `data/manifest.json` records the uncompressed event SHA-256, count, kind counts, labels, and first/last event.
- `python -m limen.build --check` reads every event, verifies the hash, count, duplicate ids, required fields, capture id, and window.
- The event schema is `schema/event.schema.json`.

## Evidence schema

The handoff evidence is `penumbra.evidence/v1` + revision `1.1`. It adds a `capture` block, per-event `id`, `parser`, `retention`, and `event_ids` on every edge. The evidence event strips internal fields such as `uid`, `ts`, `scenario`, `service`, and `conn_state`; the external contract keeps the normalized fields that a triage view needs.

The evidence event does not carry the raw log line. The raw capture is reproducible from the hash and the fetch script; the parser version is in every event.
