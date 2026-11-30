from __future__ import annotations

import json

import pytest
from jsonschema import Draft202012Validator

from limen.parse.zeek import (
    clean,
    conn_index,
    dns_event,
    events_from_log,
    flow_event,
    http_event,
    iso,
    smb_event,
    tls_event,
    to_float,
    to_int,
)


@pytest.fixture
def meta():
    return {
        "id": "unit-capture",
        "offset_seconds": 100.0,
        "labels": {"traffic": "malicious"},
        "scenarios": ["unit"],
    }


def write_log(path, fields, rows):
    lines = ["#separator \\x09", "#fields\t" + "\t".join(fields)]
    lines.extend("\t".join(str(x) for x in row) for row in rows)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


CONN_FIELDS = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state", "orig_pkts", "resp_pkts"]


def test_clean_dash():
    assert clean("-") == ""
    assert clean(None) == ""
    assert clean("x") == "x"


def test_to_int_dash():
    assert to_int("-") == 0
    assert to_int(None) == 0
    assert to_int("12") == 12
    assert to_int("12.9") == 12


def test_to_float_dash():
    assert to_float("-") == 0.0
    assert to_float(None) == 0.0
    assert to_float("1.5") == 1.5


def test_iso_epoch():
    assert iso(0).startswith("1970-01-01T00:00:00")
    assert iso(0).endswith("Z")


def test_conn_index(tmp_path):
    path = tmp_path / "conn.log"
    write_log(path, CONN_FIELDS, [["1.0", "C1", "10.0.0.1", "1234", "10.0.0.2", "80", "tcp", "http", "1.5", "10", "20", "SF", "2", "3"]])
    index = conn_index(path)
    assert index["C1"]["bytes_out"] == 10
    assert index["C1"]["bytes_in"] == 20
    assert index["C1"]["duration"] == 1.5
    assert index["C1"]["packets_out"] == 2


def test_flow_event_mapping(tmp_path, meta):
    path = tmp_path / "conn.log"
    write_log(path, CONN_FIELDS, [["1.0", "C1", "10.0.0.1", "1234", "10.0.0.2", "80", "tcp", "http", "1.5", "10", "20", "SF", "2", "3"]])
    event = next(events_from_log(meta, path, conn_index(path)))
    assert event["actor"] == "10.0.0.1"
    assert event["action"] == "flow"
    assert event["target"] == "10.0.0.2:80"
    assert event["source"] == "zeek"
    assert event["ip"] == "10.0.0.1"
    assert event["ts"] == 101.0


def test_flow_event_label_and_scenario(tmp_path, meta):
    path = tmp_path / "conn.log"
    write_log(path, CONN_FIELDS, [["1.0", "C1", "10.0.0.1", "1234", "10.0.0.2", "80", "tcp", "http", "1.5", "10", "20", "SF", "2", "3"]])
    event = next(events_from_log(meta, path, conn_index(path)))
    assert event["label"] == "malicious"
    assert event["scenario"] == "unit"
    assert event["parser"] == "zeek/9.0.1"
    assert event["retention"]


def test_flow_event_id_stable(tmp_path, meta):
    path = tmp_path / "conn.log"
    write_log(path, CONN_FIELDS, [["1.0", "C1", "10.0.0.1", "1234", "10.0.0.2", "80", "tcp", "http", "1.5", "10", "20", "SF", "2", "3"]])
    one = next(events_from_log(meta, path, conn_index(path)))
    two = next(events_from_log(meta, path, conn_index(path)))
    assert one["id"] == two["id"]
    assert one["id"].startswith("evt_")


def test_flow_event_schema(tmp_path, meta, root):
    path = tmp_path / "conn.log"
    write_log(path, CONN_FIELDS, [["1.0", "C1", "10.0.0.1", "1234", "10.0.0.2", "80", "tcp", "http", "1.5", "10", "20", "SF", "2", "3"]])
    event = next(events_from_log(meta, path, conn_index(path)))
    schema = json.loads((root / "schema" / "event.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(event)


def test_dns_event_fields(tmp_path, meta):
    path = tmp_path / "dns.log"
    fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "query", "qtype_name", "rcode", "answers"]
    write_log(path, fields, [["1.0", "C1", "10.0.0.1", "5555", "10.0.0.2", "53", "udp", "a.example.test", "A", "NOERROR", "1.2.3.4,5.6.7.8"]])
    event = next(events_from_log(meta, path, {}))
    assert event["kind"] == "dns"
    assert event["dns_query"] == "a.example.test"
    assert event["qtype"] == "A"
    assert event["answers"] == 2
    assert event["target"] == "10.0.0.2:53"


def test_dns_event_empty_answers(tmp_path, meta):
    path = tmp_path / "dns.log"
    fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "query", "qtype_name", "rcode", "answers"]
    write_log(path, fields, [["1.0", "C1", "10.0.0.1", "5555", "10.0.0.2", "53", "udp", "a.example.test", "A", "NXDOMAIN", "-"]])
    event = next(events_from_log(meta, path, {}))
    assert event["answers"] == 0


def test_http_event_redacts_query(tmp_path, meta):
    path = tmp_path / "http.log"
    fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "method", "host", "uri", "status_code", "request_body_len", "response_body_len", "resp_mime_types", "user_agent"]
    write_log(path, fields, [["1.0", "C1", "10.0.0.1", "5555", "10.0.0.2", "80", "POST", "evil.test", "/x.php?b=2&a=1", "200", "131", "14", "text/plain", "UA"]])
    event = next(events_from_log(meta, path, {}))
    assert event["uri"] == "/x.php"
    assert event["query_keys"] == "a,b"
    assert len(event["uri_hash"]) == 16
    assert event["host"] == "evil.test"
    assert event["target"] == "evil.test"


def test_http_event_status_and_bytes(tmp_path, meta):
    path = tmp_path / "http.log"
    fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "method", "host", "uri", "status_code", "request_body_len", "response_body_len", "resp_mime_types", "user_agent"]
    write_log(path, fields, [["1.0", "C1", "10.0.0.1", "5555", "10.0.0.2", "80", "POST", "evil.test", "/x.php", "200", "131", "14", "text/plain", "UA"]])
    event = next(events_from_log(meta, path, {}))
    assert event["status"] == 200
    assert event["request_bytes"] == 131
    assert event["response_bytes"] == 14
    assert event["mime"] == "text/plain"


def test_tls_event_fields(tmp_path, meta):
    path = tmp_path / "ssl.log"
    fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "version", "cipher", "server_name", "ja3", "ja3s", "validation_status", "cert_chain_fps", "sni_matches_cert"]
    write_log(path, fields, [["1.0", "C1", "10.0.0.1", "5555", "10.0.0.2", "443", "TLSv10", "TLS_RSA_WITH_RC4_128_MD5", "-", "bd9c", "ae7e", "-", "certfp", "-"]])
    event = next(events_from_log(meta, path, {}))
    assert event["kind"] == "tls"
    assert event["tls_version"] == "TLSv10"
    assert event["cipher"].startswith("TLS_RSA")
    assert event["sni"] == ""
    assert event["ja3"] == "bd9c"
    assert event["cert_chain_fps"] == "certfp"


def test_tls_event_sni(tmp_path, meta):
    path = tmp_path / "ssl.log"
    fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "version", "cipher", "server_name", "ja3", "ja3s", "validation_status", "cert_chain_fps", "sni_matches_cert"]
    write_log(path, fields, [["1.0", "C1", "10.0.0.1", "5555", "10.0.0.2", "443", "TLSv13", "TLS_AES_128_GCM_SHA256", "example.test", "abc", "def", "-", "certfp", "T"]])
    event = next(events_from_log(meta, path, {}))
    assert event["sni"] == "example.test"
    assert event["sni_matches_cert"] == "T"


def test_smb_files_name_becomes_path(tmp_path, meta):
    path = tmp_path / "smb_files.log"
    fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "action", "path", "name", "size", "share"]
    write_log(path, fields, [["1.0", "C1", "10.0.0.1", "5555", "10.0.0.2", "445", "SMB::FILE_OPEN", "-", "atsvc", "0", "-"]])
    event = next(events_from_log(meta, path, {}))
    assert event["kind"] == "smb"
    assert event["path"] == "atsvc"
    assert event["smb_action"] == "SMB::FILE_OPEN"
    assert event["target"] == "10.0.0.2:445"


def test_smb_mapping_tree_connect(tmp_path, meta):
    path = tmp_path / "smb_mapping.log"
    fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "path", "share_type"]
    write_log(path, fields, [["1.0", "C1", "10.0.0.1", "5555", "10.0.0.2", "445", "\\\\host\\ADMIN$", "DISK"]])
    event = next(events_from_log(meta, path, {}))
    assert event["smb_action"] == "tree_connect"
    assert event["share"] == "\\\\host\\ADMIN$"


def test_events_from_log_ignores_unknown(tmp_path, meta):
    path = tmp_path / "weird.log"
    path.write_text("#fields\ta\n1\n", encoding="utf-8")
    assert list(events_from_log(meta, path, {})) == []


def test_event_id_changes_with_sequence(tmp_path, meta):
    path = tmp_path / "conn.log"
    write_log(path, CONN_FIELDS, [
        ["1.0", "C1", "10.0.0.1", "1234", "10.0.0.2", "80", "tcp", "http", "1.5", "10", "20", "SF", "2", "3"],
        ["1.0", "C1", "10.0.0.1", "1234", "10.0.0.2", "80", "tcp", "http", "1.5", "10", "20", "SF", "2", "3"],
    ])
    events = list(events_from_log(meta, path, conn_index(path)))
    assert len(events) == 2
    assert events[0]["id"] != events[1]["id"]


def test_common_event_uses_conn_bytes(tmp_path, meta):
    conn = tmp_path / "conn.log"
    write_log(conn, CONN_FIELDS, [["1.0", "C1", "10.0.0.1", "1234", "10.0.0.2", "53", "udp", "dns", "0.2", "10", "20", "SF", "1", "1"]])
    dns = tmp_path / "dns.log"
    fields = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "query", "qtype_name", "rcode", "answers"]
    write_log(dns, fields, [["1.0", "C1", "10.0.0.1", "1234", "10.0.0.2", "53", "udp", "a.test", "A", "NOERROR", "-"]])
    event = next(events_from_log(meta, dns, conn_index(conn)))
    assert event["bytes_out"] == 10
    assert event["bytes_in"] == 20
    assert event["duration"] == 0.2
