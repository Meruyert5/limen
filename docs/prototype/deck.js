/* ============================================================
   LIMEN / signal observatory — prototype v2
   Vanilla JS: state, scope, instruments, palette, drawers.
   ============================================================ */
(() => {
  "use strict";

  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const fmt = n => Number(n).toLocaleString("en-US");
  const esc = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const clamp = (n, a, b) => Math.max(a, Math.min(b, n));

  /* ---------------- data ---------------- */
  const CAPS = [
    { id: "ctu6-malware-2", src: "CTU-IDSEVAL-6", lic: "CC-BY-4.0", label: "malicious", events: 188155, findings: 2, sha: "3f2a91c4d70e5b1188e4", win: "2026-11-03 → 12-07", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 7,
      kinds: { flow: 185506, dns: 63, tls: 2570, ids: 36 }, note: "2,570 TLS 1.0 flows, one JA3, no SNI; four rejected internal remote-service probes." },
    { id: "ctu6-portscan-3", src: "CTU-IDSEVAL-6", lic: "CC-BY-4.0", label: "malicious", events: 131150, findings: 1, sha: "9d1e07aa3c5f2041b6d2", win: "2026-11-04 02:00 → 02:01", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 11,
      kinds: { flow: 131150 }, note: "131,150 flows in 104 seconds; high-rate port sweep." },
    { id: "ctu6-malware-1", src: "CTU-IDSEVAL-6", lic: "CC-BY-4.0", label: "malicious", events: 98096, findings: 3, sha: "e09df1ac62d9753e", win: "2026-11-02 → 11-07", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 3,
      kinds: { flow: 90060, dns: 7733, http: 60, ids: 243 }, note: "7,046 TCP connections at a 9.02 s median; 7,342 ddns.net queries." },
    { id: "ctu6-benign-user", src: "CTU-IDSEVAL-6", lic: "CC-BY-4.0", label: "benign", events: 42151, findings: 0, sha: "b71c0d2e49a8f631", win: "2026-11-01", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 5,
      kinds: { flow: 35046, dns: 2311, tls: 601, http: 94, ids: 4099 }, note: "200 hosts; web, TLS, mDNS, DHCPv6 and local discovery." },
    { id: "dnscat2-file-a", src: "Korving-F / TalTech", lic: "MIT", label: "malicious", events: 9228, findings: 3, sha: "8a1b6f30d2c47e59", win: "2022-04-01", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 17,
      kinds: { flow: 134, dns: 4545, ids: 4549 }, note: "4,545 queries; 2,205 unique names under example.attack." },
    { id: "dnscat2-file-b", src: "Korving-F / TalTech", lic: "MIT", label: "malicious", events: 11062, findings: 3, sha: "4c8e2a1f9b7d03e6", win: "2022-04-01", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 13,
      kinds: { flow: 2194, dns: 4434, ids: 4434 }, note: "4,434 queries; 2,217 unique names under example.attack." },
    { id: "dns2tcp-c2-a", src: "Korving-F / TalTech", lic: "MIT", label: "malicious", events: 525, findings: 3, sha: "1b7d3e9a4c60f825", win: "2022-04-01", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 29,
      kinds: { flow: 105, dns: 208, ids: 212 }, note: "208 KEY queries; 104 unique names; max label 63." },
    { id: "dns2tcp-c2-b", src: "Korving-F / TalTech", lic: "MIT", label: "malicious", events: 566, findings: 2, sha: "7e2c9b1d4a60f358", win: "2022-04-01", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 31,
      kinds: { flow: 114, dns: 224, ids: 228 }, note: "224 KEY queries; 112 unique names." },
    { id: "iot23-torii-20", src: "IoT-23 / Stratosphere", lic: "CC-BY-4.0", label: "malicious", events: 4021, findings: 0, sha: "d20f9c4b8e1a5733", win: "2018-10-02", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 19,
      kinds: { flow: 3209, dns: 812 }, note: "Torii-infected IoT device; command-and-control traffic." },
    { id: "chr-cryptowall4-c2", src: "chrissanders/packets", lic: "NOASSERTION", label: "malicious", events: 6, findings: 1, sha: "c1d9e2b74a08f635", win: "2016-01-04", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 37,
      kinds: { flow: 3, http: 3 }, note: "Three POSTs to homealldaylong.com with rotating URI tokens." },
    { id: "chr-ek-cryptowall4", src: "chrissanders/packets", lic: "NOASSERTION", label: "malicious", events: 30, findings: 1, sha: "a7b3c9d1e5f20468", win: "2015-12-21", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 41,
      kinds: { flow: 14, http: 16 }, note: "Exploit-kit redirect chain ending at the same Cryptowall C2." },
    { id: "chr-synscan", src: "chrissanders/packets", lic: "NOASSERTION", label: "malicious", events: 1994, findings: 1, sha: "6f31e8a05d9b2c47", win: "2015-03-12", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 43,
      kinds: { flow: 1994 }, note: "1,994 connections; SYN sweep." },
    { id: "zeek-smb-at-schedule", src: "Zeek test traces", lic: "BSD-3-Clause", label: "malicious", events: 24, findings: 1, sha: "c4a9f10b7e2d8536", win: "2017-10-20", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 47,
      kinds: { flow: 1, smb: 23 }, note: "SMB open on the atsvc remote-service pipe." },
    { id: "zeek-tls-expired", src: "Zeek test traces", lic: "BSD-3-Clause", label: "benign", events: 3, findings: 1, sha: "0b5e8d2a4c71f936", win: "2014-03-13", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 53,
      kinds: { flow: 2, tls: 1 }, note: "Policy anomaly: TLS 1.0 and an expired certificate, benign test client." },
    { id: "chr-lotsofweb", src: "chrissanders/packets", lic: "NOASSERTION", label: "benign", events: 1346, findings: 0, sha: "5d9a7c1e3b08f264", win: "2016-05-18", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 59,
      kinds: { flow: 385, http: 961 }, note: "385 flows across CDN, news and advertising hosts." },
    { id: "wireshark-dns-mdns", src: "Wireshark test captures", lic: "GPL-2.0", label: "benign", events: 471, findings: 0, sha: "2c8f0e6a1d94b735", win: "2015-06-01", sensor: "Zeek 9.0.1 / Suricata 8.0.8", parser: "zeek/9.0.1", seed: 61,
      kinds: { flow: 169, dns: 302 }, note: "mDNS service discovery; 17 unique names, mean label 12.6." }
  ];
  const CAP = Object.fromEntries(CAPS.map(c => [c.id, c]));
  const TL_CAPS = ["ctu6-malware-1", "ctu6-malware-2", "ctu6-portscan-3", "ctu6-benign-user", "dnscat2-file-a", "dnscat2-file-b", "dns2tcp-c2-a", "dns2tcp-c2-b", "iot23-torii-20", "chr-cryptowall4-c2", "zeek-smb-at-schedule", "zeek-tls-expired"].map(id => CAP[id]);

  const RULES = [
    { id: "C2-001", fam: "c2", tech: "T1071.001", sev: "high", logic: "periodic_flow", status: "validated" },
    { id: "C2-002", fam: "c2", tech: "T1071.001", sev: "high", logic: "http_post_cluster", status: "validated" },
    { id: "C2-003", fam: "c2", tech: "T1568.002", sev: "high", logic: "dns_heartbeat", status: "validated" },
    { id: "DNS-001", fam: "dns", tech: "T1071.004", sev: "high", logic: "dns_tunnel_labels", status: "validated" },
    { id: "DNS-002", fam: "dns", tech: "T1071.004", sev: "high", logic: "dns_record_burst", status: "validated" },
    { id: "DNS-003", fam: "dns", tech: "T1071.004", sev: "high", logic: "dns_subdomain_fanout", status: "validated" },
    { id: "LAT-001", fam: "lateral", tech: "T1021.002", sev: "high", logic: "smb_remote_pipe", status: "validated" },
    { id: "LAT-002", fam: "lateral", tech: "T1046", sev: "medium", logic: "remote_service_probe", status: "validated" },
    { id: "EXFIL-001", fam: "exfil", tech: "T1048.003", sev: "high", logic: "dns_exfil_bulk", status: "validated" },
    { id: "EXFIL-002", fam: "exfil", tech: "T1048.003", sev: "high", logic: "dns_key_transfer", status: "validated" },
    { id: "TLS-001", fam: "tls", tech: "T1573.002", sev: "high", logic: "tls_fingerprint", status: "validated" },
    { id: "TLS-002", fam: "tls", tech: "T1573.002", sev: "medium", logic: "tls_policy", status: "policy" }
  ];

  const FINDINGS = [
    { id: "C2-001", fam: "c2", cap: "ctu6-malware-1", target: "41.108.179.197:1177", verdict: "malicious", conf: "high", weight: 98, count: 3,
      title: "Periodic TCP beacon", metrics: [["7,046", "flows"], ["9.02", "s median"], ["0.221", "CV"], ["3", "destinations"]],
      summary: "A host returns to three public endpoints on a 9.02 s median; every primary flow is SYN-only with zero payload.",
      fired: "A stable cadence, a rare public unicast destination, a non-discovery port, and a parallel DDNS heartbeat. None of the four filters is decorative.",
      not: "NTP, OCSP, telemetry and push notifications repeat, but they spread across a band, use discovery ports, or are shared by many sources.",
      control: "ctu6-benign-user: 651 periodic neighbour-discovery groups, mDNS, DHCPv6, Facebook TLS. Zero pass C2-001.",
      ev: ["evt_562865adf01594b0", "evt_0516309a9ccade09", "evt_50a8bd120b0dcc5b"] },
    { id: "C2-003", fam: "c2", cap: "ctu6-malware-1", target: "ddns.net", verdict: "malicious", conf: "high", weight: 91, count: 1,
      title: "Long-window DNS heartbeat", metrics: [["7,342", "queries"], ["1", "unique name"], ["24 h", "window"]],
      summary: "One host resolves a dynamic-DNS parent 7,342 times with a single name and a short label.",
      fired: "A resolution channel that repeats without name diversity is a heartbeat, not browsing. The parent is dynamic-DNS.",
      not: "Search and CDN parents repeat, but resolve many distinct names. .local and .arpa are excluded.",
      control: "ctu6-benign-user resolves facebook.com and bing.com with more than two unique names; no benign parent passes.",
      ev: ["evt_c5e1fbc0aef58082", "evt_8efe5b681fdb8e6e", "evt_01a81de1784d8c91"] },
    { id: "DNS-001", fam: "dns", cap: "dnscat2-file-a", target: "example.attack", verdict: "malicious", conf: "high", weight: 95, count: 2,
      title: "Long high-entropy DNS labels", metrics: [["2,205", "queries"], ["2,205", "unique"], ["33.3", "mean label"], ["3.59", "entropy"]],
      summary: "Encoded data under one parent, carried by TXT, CNAME and MX names that ordinary clients do not use at this volume.",
      fired: "Label length, Shannon entropy, unique-name count and record type all exceed the benign baseline at once.",
      not: "mDNS service discovery is frequent but short and repetitive; .local is excluded and the entropy floor keeps it below the line.",
      control: "wireshark-dns-mdns: 17 unique names, mean label 12.6, entropy 2.99. Negative.",
      ev: ["evt_e03b46a66c6e59a7", "evt_8319ca2b559b22e8", "evt_156ff09fd97d69bb"] },
    { id: "DNS-002", fam: "dns", cap: "dns2tcp-c2-a", target: "example.attack", verdict: "malicious", conf: "high", weight: 88, count: 4,
      title: "TXT or KEY DNS burst", metrics: [["104", "KEY"], ["112", "CNAME"], ["10 m", "window"]],
      summary: "A burst of KEY, TXT and CNAME queries to one parent, the record types DNS tunnels use for payloads.",
      fired: "The record mix and volume are outside ordinary client resolution at this rate.",
      not: "SPF, DKIM and service discovery use TXT, but not at this volume and not with this name diversity.",
      control: "The benign baseline has no KEY query and 19 TXT queries in total.",
      ev: ["evt_6d98eab53f894749", "evt_01413f886e62ae96", "evt_48b806dfe6fd64f7"] },
    { id: "DNS-003", fam: "dns", cap: "dnscat2-file-b", target: "example.attack", verdict: "malicious", conf: "high", weight: 86, count: 2,
      title: "Unique-subdomain fan-out", metrics: [["2,217", "unique"], ["10 m", "window"], ["4,434", "queries"]],
      summary: "Dozens of unique names under one parent in a short window, the shape of a DNS tunnel session table.",
      fired: "Name diversity under one parent is the session table; ordinary resolution does not mint thousands of names.",
      not: "CDN sharding and analytics create subdomains, but not this many under one parent with high-entropy labels.",
      control: "ctu6-benign-user (_tcp.local, 17 unique) and wireshark-dns-mdns are negative.",
      ev: ["evt_98b9cd15e3ec2708", "evt_de64c34d39c70f2b"] },
    { id: "LAT-001", fam: "lateral", cap: "zeek-smb-at-schedule", target: "192.168.10.30:445", verdict: "malicious", conf: "medium", weight: 74, count: 1,
      title: "SMB remote-service pipe access", metrics: [["1", "atsvc open"], ["445", "port"], ["0", "payload"]],
      summary: "An SMB open on the atsvc pipe, the remote AT scheduler interface used for scheduled-task execution.",
      fired: "atsvc is a specific remote-service pipe, not ordinary file access. It is the first step of a lateral pivot.",
      not: "The trace shows the open, not the follow-on task. The verdict is a precursor, not proof of execution.",
      control: "SMB read/write baselines open ordinary files and shares; none opens a remote-service pipe.",
      ev: ["evt_aee2bb82f8160778"] },
    { id: "LAT-002", fam: "lateral", cap: "ctu6-malware-2", target: "192.168.1.113", verdict: "malicious", conf: "medium", weight: 69, count: 5,
      title: "Remote-service probe and port fan-out", metrics: [["4", "ports"], ["4", "rejected"], ["0", "bytes"]],
      summary: "Four internal remote-service ports on one host, all rejected or reset: a probe, not a completed pivot.",
      fired: "One host touched at least three remote-service ports on one target. The pattern is discovery.",
      not: "Vulnerability scanners and admin scripts do this legitimately. This corpus has zero completed sessions.",
      control: "ctu6-benign-user has zero internal remote-service pairs; SMB baselines use one port and one target.",
      ev: ["evt_721790a7067cb795", "evt_6a867fdc7938fbae", "evt_5c936f581985e5e7", "evt_6c4d6a4de859ed4c"] },
    { id: "EXFIL-001", fam: "exfil", cap: "dnscat2-file-a", target: "example.attack", verdict: "malicious", conf: "high", weight: 93, count: 2,
      title: "DNSCat2-style data transfer", metrics: [["2,205", "unique"], ["108,287", "name chars"], ["TXT", "record"]],
      summary: "A sustained outbound channel encoded in TXT, CNAME and MX names.",
      fired: "The unique-name and name-character volume are far beyond ordinary DNS resolution.",
      not: "Large DNS-based service discovery exists, but it is not this unique or this long per name.",
      control: "ctu6-benign-user and wireshark-dns-mdns are far below both floors.",
      ev: ["evt_e03b46a66c6e59a7", "evt_8319ca2b559b22e8"] },
    { id: "EXFIL-002", fam: "exfil", cap: "dns2tcp-c2-b", target: "example.attack", verdict: "malicious", conf: "high", weight: 87, count: 2,
      title: "DNS2TCP KEY-record transfer", metrics: [["112", "KEY"], ["112", "unique"], ["63", "max label"]],
      summary: "A high-volume KEY-record tunnel, the DNS2TCP file-transfer shape.",
      fired: "KEY records are rare in ordinary client traffic; the volume and name diversity are tunnel-shaped.",
      not: "No benign capture contains a KEY query, so the rule has a clean floor.",
      control: "No benign KEY query in the corpus.",
      ev: ["evt_abd78d068e050059", "evt_2b53f083dfcdb406"] },
    { id: "TLS-001", fam: "tls", cap: "ctu6-malware-2", target: "ja3:31e9eb10…f5fbc4", verdict: "malicious", conf: "high", weight: 96, count: 1,
      title: "Rare JA3 with no SNI on legacy TLS", metrics: [["2,570", "flows"], ["TLS 1.0", "version"], ["0", "SNI"], ["1", "host"]],
      summary: "2,570 TLS flows share one client fingerprint, speak a legacy version, and never present a server name.",
      fired: "A rare fingerprint, no SNI, and a legacy version together are stronger than any field alone.",
      not: "Old appliances can look similar. Rarity removes common browser stacks, and the malware flows carry no certificate.",
      control: "Chrome 34, Chrome 125, OpenJDK and Facebook present SNI and modern versions; none passes.",
      ev: ["evt_f1b932e17ab81bee", "evt_31e464a660d6efd1"] },
    { id: "TLS-002", fam: "tls", cap: "zeek-tls-expired", target: "tls:TLSv10", verdict: "benign-policy", conf: "medium", weight: 54, count: 2,
      title: "Legacy TLS or weak cipher with a certificate", metrics: [["2", "flows"], ["TLS 1.0", "version"], ["cert", "present"], ["0", "SNI"]],
      summary: "A legacy handshake that presents a certificate but no server name. A policy finding, not an intrusion claim.",
      fired: "The rule is designed to fire on benign legacy clients so the false-positive boundary is visible and testable.",
      not: "It is scoped to benign captures and does not duplicate TLS-001 on the malware capture.",
      control: "Deliberate: zeek-tls-expired and zeek-tls12 are the two benign-policy positives.",
      ev: ["evt_0604772100e5dff5", "evt_98e9c957bd7d1634"] },
    { id: "C2-002", fam: "c2", cap: "chr-cryptowall4-c2", target: "homealldaylong.com", verdict: "malicious", conf: "high", weight: 84, count: 2,
      title: "Repeated HTTP POST to a rare host", metrics: [["3", "POSTs"], ["3", "URI hashes"], ["123 KB", "response"]],
      summary: "Three successful POSTs with rotating URI tokens to a host seen from one source.",
      fired: "Rotating URI hashes with status 200 and a rare host is tasking, not a search telemetry beacon.",
      not: "Benign search POSTs use one URI and status 204; comment forms use 302.",
      control: "ctu6-benign-user (13 Bing POSTs, one URI, status 204) and chr-http-post are negative.",
      ev: ["evt_b6483a33d94aef83", "evt_40cf7bd814fee86f"] }
  ];

  const HEAT = {};
  FINDINGS.forEach(f => {
    HEAT[f.id] = HEAT[f.id] || {};
    HEAT[f.id][f.cap] = (HEAT[f.id][f.cap] || 0) + f.count;
  });

  const HEAT_CAPS = ["ctu6-malware-1", "ctu6-malware-2", "ctu6-portscan-3", "ctu6-benign-user", "dnscat2-file-a", "dnscat2-file-b", "dns2tcp-c2-a", "iot23-torii-20", "chr-cryptowall4-c2", "zeek-smb-at-schedule", "zeek-tls-expired", "chr-lotsofweb"];

  const PORTS = [["443", 136184], ["53", 24726], ["1177", 7246], ["445", 119], ["80", 118], ["3389", 9], ["5353", 1905], ["1900", 677]];
  const TALKERS = [["192.168.1.115", 9877], ["192.168.0.30", 9734], ["192.168.1.113", 6490], ["192.168.1.2", 801], ["10.0.2.15", 611], ["192.168.10.31", 24]];
  const DNS_TUNNEL = [0, 0, 3, 18, 120, 410, 760, 620, 274];
  const DNS_BENIGN = [12, 140, 260, 38, 6, 2, 0, 0, 0];
  const JA3 = [
    ["31e9eb10…f5fbc4", 2570, "no", "mal"], ["a607f3a5…f36c8367", 4, "yes", ""], ["9d33d820…f4cd3c", 3, "yes", ""],
    ["bd9c99b3…ae9de3e", 1, "no", "pol"], ["2bbb16e5…c1e2f0a", 2, "no", "pol"], ["ee623e2c…20dd9fb", 2, "yes", ""]
  ];

  const MARKERS = [
    { cap: "ctu6-malware-1", pct: 18, rule: "C2-001", ev: "evt_562865adf01594b0", n: 7046 },
    { cap: "ctu6-malware-1", pct: 46, rule: "C2-003", ev: "evt_c5e1fbc0aef58082", n: 7342 },
    { cap: "ctu6-malware-2", pct: 64, rule: "TLS-001", ev: "evt_f1b932e17ab81bee", n: 2570 },
    { cap: "dnscat2-file-a", pct: 33, rule: "DNS-001", ev: "evt_e03b46a66c6e59a7", n: 2205 },
    { cap: "dnscat2-file-b", pct: 41, rule: "EXFIL-001", ev: "evt_98b9cd15e3ec2708", n: 2217 },
    { cap: "dns2tcp-c2-a", pct: 57, rule: "EXFIL-002", ev: "evt_6d98eab53f894749", n: 104 },
    { cap: "zeek-smb-at-schedule", pct: 72, rule: "LAT-001", ev: "evt_aee2bb82f8160778", n: 1 },
    { cap: "sctu6-portscan-3", pct: 86, rule: "LAT-002", ev: "evt_c2c8190bc8914d3d", n: 11 }
  ];
  MARKERS[7].cap = "ctu6-portscan-3";

  /* events */
  const EVENTS = [];
  const EV_SEEDS = [
    ["evt_562865adf01594b0", "192.168.1.115", "41.108.179.197:1177", "flow", "ctu6-malware-1", "malicious", "2026-11-02T00:04:53.774Z", "c2"],
    ["evt_0516309a9ccade09", "192.168.1.115", "41.108.179.197:1177", "flow", "ctu6-malware-1", "malicious", "2026-11-02T00:05:02.801Z", "c2"],
    ["evt_e03b46a66c6e59a7", "192.168.0.30", "192.168.0.10:53", "dns", "dnscat2-file-a", "malicious", "2022-04-01T11:24:42.777Z", "dns"],
    ["evt_8319ca2b559b22e8", "192.168.0.30", "192.168.0.10:53", "dns", "dnscat2-file-a", "malicious", "2022-04-01T11:24:43.780Z", "dns"],
    ["evt_f1b932e17ab81bee", "192.168.1.113", "195.88.209.128:443", "tls", "ctu6-malware-2", "malicious", "2026-11-03T00:34:59.487Z", "tls"],
    ["evt_aee2bb82f8160778", "192.168.10.31", "192.168.10.30:445", "smb", "zeek-smb-at-schedule", "malicious", "2017-10-20T20:03:22.992Z", "lateral"],
    ["evt_0604772100e5dff5", "192.168.4.149", "87.98.220.10:443", "tls", "zeek-tls-expired", "benign", "2014-03-13T21:20:02.951Z", "tls"],
    ["evt_b6483a33d94aef83", "192.168.122.145", "184.170.149.44:80", "http", "chr-cryptowall4-c2", "malicious", "2016-01-04T17:46:36.011Z", "c2"],
    ["evt_6d98eab53f894749", "192.168.0.30", "192.168.0.10:53", "dns", "dns2tcp-c2-a", "malicious", "2022-04-01T11:20:11.104Z", "exfil"],
    ["evt_8eaf576defb196a3", "10.0.0.5", "64.13.134.52:22", "flow", "chr-synscan", "malicious", "2015-03-12T09:14:02.221Z", "lateral"]
  ];
  EV_SEEDS.forEach(s => EVENTS.push({ id: s[0], actor: s[1], target: s[2], kind: s[3], cap: s[4], label: s[5], time: s[6], family: s[7] }));
  const KINDS = ["flow", "dns", "http", "tls", "ids", "smb"];
  const KIND_CAPS = {
    flow: ["ctu6-malware-1", "ctu6-malware-2", "chr-synscan", "ctu6-benign-user"],
    dns: ["dnscat2-file-a", "dns2tcp-c2-a", "ctu6-malware-1", "wireshark-dns-mdns"],
    http: ["chr-cryptowall4-c2", "chr-lotsofweb", "chr-ek-cryptowall4"],
    tls: ["ctu6-malware-2", "zeek-tls-expired", "ctu6-benign-user"],
    ids: ["ctu6-malware-1", "chr-ek-cryptowall4", "ctu6-benign-user"],
    smb: ["zeek-smb-at-schedule", "wireshark-dns-mdns"]
  };
  const KIND_TARGET = { flow: ["41.108.179.197:1177", "82.146.48.241:443", "64.13.134.52:22"], dns: ["192.168.0.10:53", "8.8.8.8:53"], http: ["184.170.149.44:80", "93.184.216.34:80"], tls: ["195.88.209.128:443", "87.98.220.10:443"], ids: ["8.8.8.8:53", "184.170.149.44:80"], smb: ["192.168.10.30:445", "127.0.0.1:445"] };
  const FAM_OF = { flow: "c2", dns: "dns", http: "c2", tls: "tls", ids: "c2", smb: "lateral" };
  const HOSTS = ["192.168.1.115", "192.168.1.113", "192.168.0.30", "192.168.122.145", "10.0.0.5", "192.168.10.31", "192.168.4.149"];
  function hash16(i) { const a = (i * 2654435761) >>> 0, b = (i * 2246822519 + 12345) >>> 0; return ("00000000" + a.toString(16)).slice(-8) + ("00000000" + b.toString(16)).slice(-8); }
  function isoAt(base, minutes) { return new Date(base + minutes * 60000).toISOString().replace(".000Z", "Z"); }
  const BASES = { flow: Date.UTC(2026, 10, 2), dns: Date.UTC(2022, 3, 1, 11, 20), http: Date.UTC(2016, 0, 4, 17, 40), tls: Date.UTC(2026, 10, 3), ids: Date.UTC(2026, 10, 2, 0, 42), smb: Date.UTC(2017, 9, 20, 20, 3) };
  for (let i = 10; i < 80; i++) {
    const kind = KINDS[i % KINDS.length];
    const cap = KIND_CAPS[kind][i % KIND_CAPS[kind].length];
    EVENTS.push({
      id: "evt_" + hash16(i * 31 + 7), actor: HOSTS[i % HOSTS.length], target: KIND_TARGET[kind][i % KIND_TARGET[kind].length],
      kind, cap, label: CAP[cap] ? CAP[cap].label : "malicious", time: isoAt(BASES[kind], i * 7 + 3), family: FAM_OF[kind]
    });
  }
  const EV_BY_ID = Object.fromEntries(EVENTS.map(e => [e.id, e]));

  const WAVE = (() => {
    let s = 20261130 >>> 0;
    const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
    const out = [];
    for (let i = 0; i < 120; i++) {
      let v = 2500 + rnd() * 2400;
      if ([14, 15, 16, 17].includes(i)) v += 5200;
      if ([39, 40, 41].includes(i)) v += 6500;
      if ([69, 70, 71, 72].includes(i)) v += 7600;
      if ([88, 89].includes(i)) v += 4300;
      if ([104, 105].includes(i)) v += 3100;
      out.push(Math.round(v));
    }
    return out;
  })();

  /* ---------------- state ---------------- */
  const state = {
    view: "overview", label: "all", family: "all", capture: null, query: "",
    compare: new Set(), hunt: "c2", survey: "all", dnsSeries: "both",
    heatFilter: null, flowQuery: "", selectedEvent: null, selectedMarker: -1,
    tlFocus: "", tlZoom: 100, control: "all"
  };

  /* ---------------- helpers ---------------- */
  function toast(msg) { const t = $("#toast"); t.textContent = msg; t.classList.add("on"); clearTimeout(toast._t); toast._t = setTimeout(() => t.classList.remove("on"), 1400); }
  async function copy(text, msg = "Copied") {
    try { await navigator.clipboard.writeText(text); }
    catch (_) { const ta = document.createElement("textarea"); ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0"; document.body.appendChild(ta); ta.select(); try { document.execCommand("copy"); } catch (__) {} ta.remove(); }
    toast(msg);
  }
  function sparkPath(seed, n = 40, w = 200, h = 60) {
    let s = seed >>> 0; const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
    const vals = []; let v = .45;
    for (let i = 0; i < n; i++) { v = clamp(v + (rnd() - .48) * .22, .08, .95); vals.push(v); }
    const pts = vals.map((y, i) => `${(i / (n - 1) * w).toFixed(1)},${(h - y * h).toFixed(1)}`);
    return { line: "M" + pts.join(" L"), area: `M0,${h} L${pts.join(" L")} L${w},${h} Z` };
  }
  function paintSpark(el, seed, color = "#C7FF2E") {
    if (!el) return;
    const { line, area } = sparkPath(seed);
    el.innerHTML = `<path d="${area}" fill="${color}" opacity=".22"></path><path d="${line}" fill="none" stroke="${color}" stroke-width="1.2"></path>`;
  }
  function uniqueId() { return "evt_" + hash16(Math.floor(Math.random() * 1e9)); }
  function scopeActive() { return state.label !== "all" || state.family !== "all" || state.capture || state.query; }
  function scopedCaps() {
    return CAPS.filter(c =>
      (state.label === "all" || c.label === state.label) &&
      (!state.capture || c.id === state.capture) &&
      (!state.query || (c.id + " " + c.src + " " + c.note).toLowerCase().includes(state.query.toLowerCase()))
    );
  }
  function scopedFindings() {
    return FINDINGS.filter(f =>
      (state.family === "all" || f.fam === state.family) &&
      (state.label === "all" || (state.label === "benign" ? f.verdict === "benign-policy" : f.verdict === "malicious")) &&
      (!state.capture || f.cap === state.capture) &&
      (!state.query || (f.id + " " + f.title + " " + f.target + " " + f.cap).toLowerCase().includes(state.query.toLowerCase()))
    );
  }

  /* ---------------- scope bar ---------------- */
  function renderScope() {
    const bits = [];
    bits.push(`<button class="chip ${state.label === "all" ? "off" : "lime"}" data-scope="label">label:${state.label}</button>`);
    bits.push(`<button class="chip ${state.family === "all" ? "off" : "violet"}" data-scope="family">family:${state.family}</button>`);
    bits.push(`<button class="chip ${!state.capture ? "off" : "magenta"}" data-scope="capture">${state.capture ? "cap:" + state.capture : "capture:all"}</button>`);
    if (state.query) bits.push(`<button class="chip ghost" data-scope="query">"${esc(state.query)}"</button>`);
    if (scopeActive()) bits.push(`<button class="chip lime" data-scope="reset">reset scope ×</button>`);
    $("#scope").innerHTML = bits.join("");
  }
  function setScope(patch, opts = {}) {
    Object.assign(state, patch);
    renderScope();
    renderView(state.view, true);
    if (!opts.silent) toast("Scope updated");
  }

  /* ---------------- navigation ---------------- */
  const VIEWS = ["overview", "captures", "survey", "hunts", "detections", "flows", "timeline", "reports", "handoff"];
  const CRUMBS = { overview: "SIGNAL DECK", captures: "CAPTURE LEDGER", survey: "NOISE FLOOR", hunts: "FIVE INSTRUMENTS", detections: "RULE SURFACE", flows: "EVENT EXPLORER", timeline: "SIGNAL OVER TIME", reports: "THE ARGUMENT", handoff: "THE CONTRACT" };
  const VIEWNUM = { overview: "01", captures: "02", survey: "03", hunts: "04", detections: "05", flows: "06", timeline: "07", reports: "08", handoff: "09" };

  function go(view, push = true) {
    if (!VIEWS.includes(view)) view = "overview";
    state.view = view;
    if (push) history.replaceState(null, "", "#" + view);
    renderView(view);
    window.scrollTo({ top: 0, behavior: reduced ? "auto" : "smooth" });
  }
  function renderView(view, keepScroll = false) {
    $$(".view").forEach(v => v.classList.toggle("active", v.id === "view-" + view));
    $$("#rail-nav button").forEach(b => b.setAttribute("aria-current", b.dataset.view === view ? "page" : "false"));
    $("#crumb").textContent = CRUMBS[view] || "SIGNAL DECK";
    if (!keepScroll) window.scrollTo({ top: 0, behavior: "auto" });
    if (view === "overview") renderOverview();
    if (view === "captures") renderCaptures();
    if (view === "survey") renderSurvey();
    if (view === "hunts") showHunt(state.hunt);
    if (view === "detections") renderDetections();
    if (view === "flows") renderFlows();
    if (view === "timeline") renderTimeline();
    if (view === "reports") initReports();
    if (view === "handoff") renderHandoff();
    $$("#view-" + view + " .count").forEach(countUp);
  }
  function countUp(el) {
    if (!el || el.dataset.done) return;
    const target = Number(el.dataset.n);
    el.dataset.done = "1";
    el.setAttribute("aria-label", fmt(target));
    if (reduced) { el.textContent = fmt(target); return; }
    const t0 = performance.now();
    const step = t => {
      const p = Math.min(1, (t - t0) / 800);
      el.textContent = fmt(Math.round(target * (1 - Math.pow(1 - p, 3))));
      if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  /* ---------------- ticker / clock ---------------- */
  function buildTicker() {
    const bits = [
      "<b>C2-001</b> 7,046 flows · 9.02 s · CV 0.221",
      "<i>TLS-001</i> JA3 31e9eb10 · 2,570 flows · no SNI",
      "<b>DNS-001</b> 2,205 unique names · entropy 3.59",
      "<i>LAT-001</i> atsvc open · 192.168.10.30:445",
      "<b>EXFIL-002</b> 112 KEY queries · example.attack",
      "<i>TLS-002</i> 2 benign-policy · boundary by design",
      "<em>35 captures</em> · 493,620 events · 12 rules · 29 findings",
      "<b>HANDOFF</b> 26 events · 2 edges · v1.1 valid",
      "<em>CTU-IDSEVAL-6</em> · IoT-23 · Korving-F · Zeek · Wireshark"
    ].map(x => `<span>${x}<em>◆</em></span>`).join("");
    $("#ticker-track").innerHTML = bits + bits;
  }
  function tickClock() {
    const d = new Date();
    $("#clock").textContent = d.toISOString().slice(11, 19) + " UTC";
  }

  /* ---------------- overview ---------------- */
  function renderOverview() {
    if (!$("#ov-wave").dataset.built) { buildWave(); $("#ov-wave").dataset.built = "1"; }
    if (!$("#ov-gauge").dataset.built) { buildGauge(); $("#ov-gauge").dataset.built = "1"; }
    if (!$("#ov-barcode").dataset.built) { buildBarcode(); $("#ov-barcode").dataset.built = "1"; }
    ["events", "caps", "rules", "find", "policy"].forEach((k, i) => paintSpark($("#sp-" + k), 100 + i * 17, i === 3 ? "#FF4D8D" : i === 4 ? "#9B5CFF" : "#C7FF2E"));
    buildWaterfall();
    buildSignals();
    buildMultiples();
  }

  function buildWave() {
    const wrap = $("#ov-wave");
    const W = 1200, H = 300, pad = 8, N = WAVE.length;
    const max = Math.max(...WAVE) * 1.08;
    const x = i => pad + i / (N - 1) * (W - pad * 2);
    const y = v => H - 26 - v / max * (H - 50);
    const line = WAVE.map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join(" ");
    const area = `${line} L${x(N - 1)},${H - 26} L${x(0)},${H - 26} Z`;
    const flags = [[16, "C2-001"], [40, "DNS-001"], [70, "TLS-001"], [89, "LAT-001"]];
    let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Corpus waveform with four finding spikes"><defs><linearGradient id="wf" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#C7FF2E" stop-opacity=".42"/><stop offset="1" stop-color="#C7FF2E" stop-opacity="0"/></linearGradient></defs>`;
    for (let i = 0; i <= 4; i++) { const gy = 26 + i * ((H - 52) / 4); svg += `<line x1="${pad}" y1="${gy}" x2="${W - pad}" y2="${gy}" stroke="#28332D" stroke-width="1" opacity=".6"/>`; }
    svg += `<rect x="${pad}" y="${y(2600)}" width="${W - pad * 2}" height="${H - 26 - y(2600)}" fill="#9B5CFF" opacity=".06"/>`;
    svg += `<path d="${area}" fill="url(#wf)" class="wavearea"/>`;
    svg += `<path d="${line}" fill="none" stroke="#C7FF2E" stroke-width="1.7" stroke-linejoin="round" pathLength="1" class="waveline"/>`;
    flags.forEach(([i, rule]) => {
      const mx = x(i);
      svg += `<line x1="${mx}" y1="18" x2="${mx}" y2="${H - 26}" stroke="#FF4D8D" stroke-width="1" opacity=".35" stroke-dasharray="2 4"/>`;
      svg += `<circle cx="${mx}" cy="${y(WAVE[i])}" r="3" fill="#FF4D8D"/>`;
      svg += `<text x="${mx + 5}" y="32" fill="#FF4D8D" font-family="IBM Plex Mono, monospace" font-size="7.5" opacity=".9">${rule}</text>`;
    });
    svg += `<line x1="${pad}" y1="${H - 26}" x2="${W - pad}" y2="${H - 26}" stroke="#28332D"/>`;
    svg += `<line id="wave-cursor" x1="0" y1="16" x2="0" y2="${H - 26}" stroke="#F4F0E5" stroke-width="1" opacity="0"/>`;
    for (let i = 0; i < N; i++) svg += `<rect x="${x(i) - (W / N) / 2}" y="12" width="${W / N}" height="${H - 34}" fill="transparent" data-i="${i}" style="cursor:crosshair"/>`;
    ["00:00", "06:00", "12:00", "18:00", "24:00"].forEach((lab, k) => {
      svg += `<text x="${pad + k * (W - pad * 2) / 4}" y="${H - 8}" fill="#7F8F82" font-family="IBM Plex Mono, monospace" font-size="7" text-anchor="${k === 0 ? "start" : k === 4 ? "end" : "middle"}">${lab}</text>`;
    });
    svg += `</svg>`;
    wrap.innerHTML = svg + `<div class="tip" id="wave-tip"></div>`;
    const cursor = wrap.querySelector("#wave-cursor");
    const tip = wrap.querySelector("#wave-tip");
    const svgEl = wrap.querySelector("svg");
    svgEl.addEventListener("mousemove", e => {
      const r = svgEl.getBoundingClientRect();
      const px = (e.clientX - r.left) / r.width * W;
      let i = Math.round((px - pad) / (W - pad * 2) * (N - 1)); i = clamp(i, 0, N - 1);
      cursor.setAttribute("x1", x(i)); cursor.setAttribute("x2", x(i)); cursor.setAttribute("opacity", ".5");
      tip.style.left = (x(i) / W * r.width) + "px";
      const hour = Math.floor(i / N * 24).toString().padStart(2, "0");
      tip.innerHTML = `<b>${hour}:00 UTC</b> · ${fmt(WAVE[i])} events<br>slice ${i + 1}/${N} · ${i % 9 === 0 ? "finding spike" : "background"}`;
      tip.classList.add("on");
    });
    svgEl.addEventListener("mouseleave", () => { cursor.setAttribute("opacity", "0"); tip.classList.remove("on"); });
    svgEl.addEventListener("click", e => {
      const i = Number(e.target.getAttribute && e.target.getAttribute("data-i"));
      if (Number.isNaN(i)) return;
      const cap = CAPS[i % CAPS.length];
      state.capture = cap.id; renderScope(); renderOverview(); toast("Scoped to " + cap.id);
    });
  }

  function buildGauge() {
    const el = $("#ov-gauge");
    let ticks = "";
    for (let i = 0; i < 36; i++) {
      const a = (-210 + i * 6.6) * Math.PI / 180;
      const r1 = i % 3 === 0 ? 56 : 60, r2 = 64;
      ticks += `<line x1="${80 + Math.cos(a) * r1}" y1="${80 + Math.sin(a) * r1}" x2="${80 + Math.cos(a) * r2}" y2="${80 + Math.sin(a) * r2}" stroke="${i < 30 ? "#C7FF2E" : "#28332D"}" stroke-width="${i % 3 === 0 ? 1.4 : .8}" opacity=".65"/>`;
    }
    el.innerHTML = `<circle cx="80" cy="80" r="52" fill="none" stroke="#28332D" stroke-width="7"/>
      <circle cx="80" cy="80" r="52" fill="none" stroke="#C7FF2E" stroke-width="7" pathLength="1" stroke-dasharray=".87 1" stroke-dashoffset="0" transform="rotate(-90 80 80)"/>
      ${ticks}
      <text x="80" y="82" text-anchor="middle" fill="#F4F0E5" font-family="Anton, sans-serif" font-size="28">87</text>
      <text x="80" y="95" text-anchor="middle" fill="#7F8F82" font-family="IBM Plex Mono, monospace" font-size="6">SIGNAL</text>`;
  }

  function buildBarcode() {
    const el = $("#ov-barcode");
    let s = 991; const rnd = () => { s = (s * 1103515245 + 12345) >>> 0; return s / 4294967296; };
    let html = "";
    for (let i = 0; i < 64; i++) {
      const h = 4 + Math.round(rnd() * 10);
      html += `<i style="height:${h}px;flex:1;background:${i % 7 === 0 ? "#FF4D8D" : "#C7FF2E"};opacity:${.3 + rnd() * .7};display:block"></i>`;
    }
    el.innerHTML = html;
    el.style.display = "flex";
    el.style.gap = "1px";
    el.style.alignItems = "flex-end";
    el.style.height = "14px";
    el.style.marginTop = "8px";
  }

  function binsFor(c) {
    let s = c.seed * 97 + 13; const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
    const out = [];
    for (let i = 0; i < 24; i++) {
      let base = c.events / 24;
      if (c.label === "malicious") base *= .35 + rnd() * 1.2;
      else base *= .5 + rnd() * .7;
      const n = Math.max(0, Math.round(base));
      const m = c.label === "malicious" ? Math.round(n * (.3 + rnd() * .6)) : 0;
      out.push({ n, m: Math.min(n, m) });
    }
    return out;
  }

  function buildWaterfall() {
    const host = $("#ov-waterfall");
    const list = scopedCaps();
    if (!list.length) { host.innerHTML = `<p class="micro" style="padding:10px">No captures in scope. Reset the scope bar.</p>`; return; }
    host.innerHTML = list.map(c => {
      const bins = binsFor(c); const max = Math.max(...bins.map(b => b.n), 1);
      const cells = bins.map((b, i) => {
        const op = (.08 + .92 * Math.pow(b.n / max, .6)).toFixed(2);
        return `<span class="${b.m > b.n * .2 ? "m" : ""}" style="opacity:${op}" title="${c.id} · slice ${i + 1}: ${fmt(b.n)} events, ${fmt(b.m)} malicious" data-cap="${c.id}" data-slice="${i + 1}"></span>`;
      }).join("");
      return `<div class="wfrow ${state.capture && state.capture !== c.id ? "dim" : ""}" data-cap="${c.id}"><span class="wfname">${c.id}</span><div class="wfcells">${cells}</div><span class="wfcount">${fmt(c.events)}</span><span class="wffind">${c.findings} f</span></div>`;
    }).join("");
    host.onclick = e => {
      e.stopPropagation();
      const cell = e.target.closest("span[data-slice]");
      const row = e.target.closest(".wfrow");
      if (cell) {
        const cap = cell.dataset.cap;
        $("#ov-wf-readout").innerHTML = `<span>cell <b>${cap} / ${cell.dataset.slice}</b></span><span>${cell.title}</span>`;
        setScope({ capture: cap }, { silent: true });
      } else if (row) openCapture(row.dataset.cap);
    };
  }

  function buildSignals() {
    const list = scopedFindings().slice().sort((a, b) => b.weight - a.weight).slice(0, 6);
    $("#ov-signals").innerHTML = list.map((f, i) => `
      <div class="sig" data-find="${f.id}">
        <span class="rank">${String(i + 1).padStart(2, "0")}</span>
        <div><div class="st">${f.id} · ${esc(f.title)}</div><div class="ss">${esc(f.cap)} → ${esc(f.target)}</div><div class="bar"><i style="--w:${f.weight}%"></i></div></div>
        <div class="right"><span class="chip ${f.verdict === "malicious" ? "magenta" : "violet"}">${f.verdict === "malicious" ? "mal" : "policy"}</span><b>${f.metrics[0][0]}</b></div>
      </div>`).join("");
  }

  function buildMultiples() {
    const list = scopedCaps();
    $("#ov-multiples").innerHTML = list.map(c => `
      <div class="mini" data-cap="${c.id}">
        <div class="mn">${c.id}</div>
        <svg viewBox="0 0 120 26" preserveAspectRatio="none">${(() => { const { line, area } = sparkPath(c.seed + 3, 24, 120, 26); return `<path d="${area}" fill="${c.label === "malicious" ? "#FF4D8D" : "#C7FF2E"}" opacity=".18"></path><path d="${line}" fill="none" stroke="${c.label === "malicious" ? "#FF4D8D" : "#C7FF2E"}" stroke-width="1.1"></path>`; })()}</svg>
        <div class="mm"><span>${fmt(c.events)}</span><span>${c.findings} f</span></div>
      </div>`).join("");
  }

  /* ---------------- captures ---------------- */
  function renderCaptures() {
    const q = ($("#cap-search").value || "").toLowerCase().trim();
    const lab = $("#cap-label").value, lic = $("#cap-licence").value, sort = $("#cap-sort").value;
    let list = CAPS.filter(c =>
      (!q || (c.id + " " + c.src + " " + c.note).toLowerCase().includes(q)) &&
      (!lab || c.label === lab) && (!lic || c.lic === lic)
    );
    list.sort((a, b) => sort === "id" ? a.id.localeCompare(b.id) : sort === "findings" ? b.findings - a.findings : sort === "label" ? a.label.localeCompare(b.label) : b.events - a.events);
    const tbody = $("#cap-table tbody");
    tbody.innerHTML = list.map(c => {
      const bins = binsFor(c), max = Math.max(...bins.map(b => b.n), 1);
      const strip = bins.map(b => `<span class="${b.m > b.n * .2 ? "m" : ""}" style="height:${Math.max(1, Math.round(b.n / max * 14))}px"></span>`).join("");
      const checked = state.compare.has(c.id) ? "checked" : "";
      return `<tr data-cap="${c.id}" class="${state.compare.has(c.id) ? "sel" : ""}">
        <td><input class="cbx" type="checkbox" data-compare="${c.id}" ${checked} aria-label="Compare ${c.id}"></td>
        <td><button class="rowbtn" data-cap-open="${c.id}">${c.id}</button><span class="sub">${c.note}</span></td>
        <td>${c.src}<span class="sub">${c.parser}</span></td>
        <td><span class="chip ${c.lic === "NOASSERTION" ? "violet" : "lime"}">${c.lic === "NOASSERTION" ? "cite" : c.lic}</span></td>
        <td class="mono">${c.win}<span class="sub">UTC</span></td>
        <td class="r">${fmt(c.events)}</td>
        <td><div class="strip">${strip}</div></td>
        <td class="r">${c.findings}</td>
        <td><span class="hash">${c.sha}…</span></td>
      </tr>`;
    }).join("");
    $("#cap-count").textContent = `${list.length} shown / 35 total`;
    $("#cap-compare").textContent = `Compare ${state.compare.size}`;
    $("#cap-compare").disabled = state.compare.size !== 2;
    renderLicenceDonut(list);
    renderCaptureSources(list);
    if (state.compare.size === 2) renderCompare(); else $("#cap-compare-panel").hidden = true;
  }
  function renderCaptureSources(list) {
    const counts = {};
    list.forEach(c => counts[c.src] = (counts[c.src] || 0) + 1);
    const max = Math.max(...Object.values(counts), 1);
    $("#cap-sources").innerHTML = Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([s, n]) => `<div class="bar wide"><span title="${s}" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${s}</span><span class="track"><span class="fill" style="--w:${n / max * 100}%"></span></span><span class="n">${n}</span></div>`).join("");
    const hash = list[0] ? list[0].sha + list[0].sha : "e09df1ac";
    let s = 17, html = "";
    for (let i = 0; i < 48; i++) { s = (s * 1103515245 + 12345) >>> 0; const h = 4 + (s % 10); html += `<i style="height:${h}px;flex:1;background:${i % 9 === 0 ? "#FF4D8D" : "#C7FF2E"};opacity:${.3 + (s % 70) / 100};display:block"></i>`; }
    const el = $("#cap-hash"); el.innerHTML = html; el.style.cssText = "display:flex;gap:1px;align-items:flex-end;height:14px;margin-top:8px";
    void hash;
  }
  function renderLicenceDonut(list) {
    const counts = {};
    list.forEach(c => counts[c.lic] = (counts[c.lic] || 0) + 1);
    const colors = { "CC-BY-4.0": "#C7FF2E", "MIT": "#E4FF9A", "BSD-3-Clause": "#9B5CFF", "GPL-2.0": "#FF4D8D", "NOASSERTION": "#A7B5A9" };
    const total = list.length || 1;
    let off = 0;
    const svg = $("#cap-donut");
    svg.innerHTML = `<circle cx="60" cy="60" r="42" fill="none" stroke="#1B2521" stroke-width="14"/>`;
    Object.entries(counts).forEach(([k, n]) => {
      const frac = n / total;
      svg.innerHTML += `<circle cx="60" cy="60" r="42" fill="none" stroke="${colors[k] || "#A7B5A9"}" stroke-width="14" pathLength="1" stroke-dasharray="${frac} 1" stroke-dashoffset="${-off}" transform="rotate(-90 60 60)"/>`;
      off += frac;
    });
    $("#cap-legend").innerHTML = Object.entries(counts).map(([k, n]) => `<div><i style="background:${colors[k] || "#A7B5A9"}"></i>${k === "NOASSERTION" ? "cite" : k} <span style="margin-left:auto;color:var(--ink)">${n}</span></div>`).join("");
  }
  function renderCompare() {
    const [a, b] = Array.from(state.compare).map(id => CAP[id]);
    if (!a || !b) { $("#cap-compare-panel").hidden = true; return; }
    const rows = [["events", a.events, b.events], ["findings", a.findings, b.findings], ["label", a.label, b.label], ["licence", a.lic, b.lic], ["window", a.win, b.win], ["sensor", a.sensor, b.sensor]];
    const maxE = Math.max(a.events, b.events, 1);
    $("#cap-compare-body").innerHTML = `<div style="display:grid;grid-template-columns:1fr 90px 1fr;gap:8px;font-family:var(--mono);font-size:8px;align-items:center">
      <div><b style="color:var(--lime)">${a.id}</b><div class="bar" style="margin-top:5px"><span class="track"><span class="fill" style="--w:${a.events / maxE * 100}%"></span></span></div></div>
      <div class="micro" style="text-align:center">metric</div>
      <div style="text-align:right"><b style="color:var(--magenta)">${b.id}</b><div class="bar" style="margin-top:5px"><span class="track"><span class="fill m" style="--w:${b.events / maxE * 100}%"></span></span></div></div>
      ${rows.map(([k, va, vb]) => `<div class="mono" style="color:var(--ink)">${va}</div><div class="micro" style="text-align:center">${k}</div><div class="mono" style="color:var(--ink);text-align:right">${vb}</div>`).join("")}
    </div>`;
    $("#cap-compare-panel").hidden = false;
  }

  /* ---------------- survey ---------------- */
  const PTS = (() => {
    let s = 404; const rnd = () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 4294967296; };
    const out = [];
    for (let i = 0; i < 300; i++) {
      const label = i % 5 === 0 ? "malicious" : "benign";
      out.push({ bytes: Math.round(Math.exp(rnd() * 13.8)), dur: Math.exp(rnd() * 4.6) / 10, label, cap: CAPS[i % CAPS.length].id, id: "P" + String(i + 1).padStart(3, "0") });
    }
    return out;
  })();
  let svZoom = 1, svX = 0, svY = 0, svBrush = null, svFilter = "all";
  function renderSurvey() {
    buildConstellation();
    buildSurveyDonut();
    const portsMax = Math.max(...PORTS.map(p => p[1]));
    $("#sv-ports").innerHTML = PORTS.map(([p, n]) => `<div class="bar"><span>${p}</span><span class="track"><span class="fill ${p === "1177" ? "m" : ""}" style="--w:${n / portsMax * 100}%"></span></span><span class="n">${fmt(n)}</span></div>`).join("");
    const talkMax = Math.max(...TALKERS.map(t => t[1]));
    $("#sv-talkers").innerHTML = TALKERS.map(([ip, n]) => `<div class="bar wide"><span title="${ip}" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${ip}</span><span class="track"><span class="fill" style="--w:${n / talkMax * 100}%"></span></span><span class="n">${fmt(n)}</span></div>`).join("");
    $("#sv-labels").innerHTML = `<div class="bar"><span>malicious</span><span class="track"><span class="fill m" style="--w:100%"></span></span><span class="n">${fmt(448324)}</span></div><div class="bar"><span>benign</span><span class="track"><span class="fill" style="--w:${(45296 / 448324 * 100).toFixed(1)}%"></span></span><span class="n">${fmt(45296)}</span></div><div class="micro" style="margin-top:2px">benign share 9.2% of events · 45,296 total</div>`;
    const srcCounts = {};
    CAPS.forEach(c => srcCounts[c.src] = (srcCounts[c.src] || 0) + 1);
    const srcMax = Math.max(...Object.values(srcCounts), 1);
    $("#sv-sources").innerHTML = Object.entries(srcCounts).map(([s, n]) => `<div class="bar wide"><span title="${s}" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${s}</span><span class="track"><span class="fill ${n > 4 ? "m" : ""}" style="--w:${n / srcMax * 100}%"></span></span><span class="n">${n}</span></div>`).join("");
    buildDrift();
    $("#sv-table").innerHTML = PTS.slice(0, 20).map(p => `<tr><td class="mono">${p.cap}</td><td><span class="chip ${p.label === "malicious" ? "magenta" : "lime"}">${p.label}</span></td><td class="r">${fmt(p.bytes)}</td><td class="r">${p.dur.toFixed(2)} s</td></tr>`).join("");
    $("#sv-count").textContent = PTS.length + " points";
    $("#sv-mode").textContent = svFilter === "all" ? "all traffic" : svFilter + " only";
  }
  function buildConstellation() {
    const wrap = $("#sv-const");
    wrap.querySelectorAll("svg").forEach(s => s.remove());
    const W = 820, H = 470, L = 56, T = 20, R = 18, B = 42;
    const xs = b => L + Math.log10(Math.max(b, 1)) / 6 * (W - L - R);
    const ys = d => H - B - Math.log10(Math.max(d, .01) + 1) / Math.log10(101) * (H - T - B);
    let s = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Flow constellation of bytes against duration"><g id="sv-inner">`;
    for (let i = 0; i < 7; i++) {
      const xx = L + i * (W - L - R) / 6;
      s += `<line x1="${xx}" y1="${T}" x2="${xx}" y2="${H - B}" stroke="#28332D" opacity=".7"/>`;
      s += `<text x="${xx}" y="${H - 18}" class="ax" text-anchor="middle" fill="#7F8F82" font-family="IBM Plex Mono, monospace" font-size="7">${["1", "10", "100", "1k", "10k", "100k", "1M"][i]}</text>`;
    }
    ["0.01", "0.1", "1", "10", "100"].forEach((lab, i) => {
      const yy = H - B - i / 4 * (H - T - B);
      s += `<line x1="${L}" y1="${yy}" x2="${W - R}" y2="${yy}" stroke="#28332D" opacity=".7"/>`;
      s += `<text x="${L - 6}" y="${yy + 2}" fill="#7F8F82" font-family="IBM Plex Mono, monospace" font-size="7" text-anchor="end">${lab}s</text>`;
    });
    PTS.forEach((p, i) => {
      const on = svFilter === "all" || p.label === svFilter;
      s += `<circle cx="${xs(p.bytes)}" cy="${ys(p.dur)}" r="${p.label === "malicious" ? 3 : 2.1}" fill="${p.label === "malicious" ? "#FF4D8D" : "#C7FF2E"}" opacity="${on ? (p.label === "malicious" ? .85 : .55) : .06}" data-i="${i}"/>`;
    });
    s += `</g></svg>`;
    wrap.insertAdjacentHTML("afterbegin", s);
    const svg = wrap.querySelector("svg");
    const tip = $("#sv-tip");
    svg.addEventListener("mousemove", e => {
      const c = e.target.closest("circle[data-i]");
      if (!c) { tip.classList.remove("on"); return; }
      const p = PTS[Number(c.dataset.i)], r = svg.getBoundingClientRect();
      tip.innerHTML = `<b style="color:${p.label === "malicious" ? "#FF4D8D" : "#C7FF2E"}">${p.label}</b> · ${fmt(p.bytes)} B · ${p.dur.toFixed(2)} s<br>${p.cap} · ${p.id}`;
      tip.style.left = Math.min(r.width - 160, e.clientX - r.left + 8) + "px";
      tip.style.top = (e.clientY - r.top + 8) + "px";
      tip.classList.add("on");
    });
    svg.addEventListener("mouseleave", () => tip.classList.remove("on"));
    svg.addEventListener("wheel", e => {
      e.preventDefault();
      svZoom = clamp(svZoom * (e.deltaY < 0 ? 1.12 : 1 / 1.12), .7, 5);
      applySvTransform();
    }, { passive: false });
    let down = false, sx = 0, sy = 0, brushing = false, bx = 0, by = 0, rect = null;
    svg.addEventListener("pointerdown", e => {
      const r = svg.getBoundingClientRect();
      if (e.shiftKey) {
        brushing = true; bx = e.clientX - r.left; by = e.clientY - r.top;
        rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        rect.setAttribute("class", "selrect"); svg.appendChild(rect);
      } else {
        down = true; sx = e.clientX; sy = e.clientY; wrap.classList.add("drag");
      }
      svg.setPointerCapture(e.pointerId);
    });
    svg.addEventListener("pointermove", e => {
      const r = svg.getBoundingClientRect();
      if (brushing && rect) {
        const x = e.clientX - r.left, y = e.clientY - r.top;
        rect.setAttribute("x", Math.min(bx, x)); rect.setAttribute("y", Math.min(by, y));
        rect.setAttribute("width", Math.abs(x - bx)); rect.setAttribute("height", Math.abs(y - by));
      } else if (down) {
        svX += (e.clientX - sx) / r.width * W; svY += (e.clientY - sy) / r.height * H;
        sx = e.clientX; sy = e.clientY; applySvTransform();
      }
    });
    svg.addEventListener("pointerup", e => {
      if (brushing && rect) {
        const r = svg.getBoundingClientRect();
        const x1 = Math.min(bx, e.clientX - r.left) / r.width * W, x2 = Math.max(bx, e.clientX - r.left) / r.width * W;
        const y1 = Math.min(by, e.clientY - r.top) / r.height * H, y2 = Math.max(by, e.clientY - r.top) / r.height * H;
        svBrush = { x1, y1, x2, y2 };
        const hit = PTS.filter(p => { const cx = xs(p.bytes), cy = ys(p.dur); return cx >= x1 && cx <= x2 && cy >= y1 && cy <= y2; });
        $("#sv-readout").innerHTML = `<span>selection <b>${hit.length} points</b></span><span>${hit.filter(p => p.label === "malicious").length} malicious · ${hit.filter(p => p.label === "benign").length} benign</span>`;
        $("#sv-clear").disabled = false;
        rect.remove(); rect = null; brushing = false;
      }
      down = false; wrap.classList.remove("drag");
    });
    applySvTransform();
    function applySvTransform() {
      const inner = $("#sv-inner");
      if (!inner) return;
      inner.setAttribute("transform", `translate(${W / 2 + svX} ${H / 2 + svY}) scale(${svZoom}) translate(${-W / 2} ${-H / 2})`);
      $("#sv-zoom").textContent = "zoom " + svZoom.toFixed(1) + "×";
    }
  }
  function buildSurveyDonut() {
    const data = [["flow", 452360, "#C7FF2E"], ["dns", 24726, "#E4FF9A"], ["ids", 12114, "#9B5CFF"], ["tls", 3191, "#FF4D8D"], ["http", 1110, "#A7B5A9"]];
    const total = data.reduce((a, b) => a + b[1], 0);
    let off = 0;
    const svg = $("#sv-donut");
    svg.innerHTML = `<circle cx="60" cy="60" r="42" fill="none" stroke="#1B2521" stroke-width="14"/>`;
    data.forEach(([n, v, c]) => {
      const frac = v / total;
      svg.innerHTML += `<circle cx="60" cy="60" r="42" fill="none" stroke="${c}" stroke-width="14" pathLength="1" stroke-dasharray="${frac} 1" stroke-dashoffset="${-off}" transform="rotate(-90 60 60)"/>`;
      off += frac;
    });
    $("#sv-legend").innerHTML = data.map(([n, v, c]) => `<div><i style="background:${c}"></i>${n} <span style="margin-left:auto;color:var(--ink)">${fmt(v)}</span></div>`).join("");
  }
  function buildDrift() {
    const el = $("#sv-drift");
    const { line, area } = sparkPath(707, 48, 420, 120);
    el.innerHTML = `<path d="${area}" fill="#C7FF2E" opacity=".14"></path><path d="${line}" fill="none" stroke="#C7FF2E" stroke-width="1.3"></path>
      <line x1="0" y1="100" x2="420" y2="100" stroke="#28332D"/><text x="0" y="116" fill="#7F8F82" font-family="IBM Plex Mono, monospace" font-size="7">00</text><text x="400" y="116" fill="#7F8F82" font-family="IBM Plex Mono, monospace" font-size="7" text-anchor="end">24</text>`;
  }

  /* ---------------- hunts ---------------- */
  const HUNT_COUNTS = [3, 2, 3, 4, 8, 24, 268, 196, 96, 42, 18, 12, 9, 7, 5, 4, 3, 2, 2, 1, 1, 1, 1, 1];
  function showHunt(name) {
    state.hunt = name;
    $$(".hunt").forEach(h => h.classList.toggle("active", h.id === "hunt-" + name));
    $$("[data-hunt][role=tab]").forEach(b => b.setAttribute("aria-selected", String(b.dataset.hunt === name)));
    if (name === "c2") buildDial();
    if (name === "dns") buildDns();
    if (name === "lateral") buildLateral();
    if (name === "exfil") buildExfil();
    if (name === "tls") buildTls();
  }
  function buildDial() {
    const el = $("#dial");
    const cx = 210, cy = 210, inner = 54, maxH = 100;
    const max = Math.max(...HUNT_COUNTS);
    let s = "";
    for (let r = 38; r <= 160; r += 26) s += `<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="#1B2521"/>`;
    HUNT_COUNTS.forEach((n, i) => {
      const a0 = (-90 + i * 15) * Math.PI / 180, a1 = (-90 + (i + 1) * 15 - 2) * Math.PI / 180;
      const h = inner + 14 + Math.log10(n + 1) / Math.log10(max + 1) * (maxH - 14);
      const d = `M${cx + Math.cos(a0) * inner},${cy + Math.sin(a0) * inner} L${cx + Math.cos(a0) * h},${cy + Math.sin(a0) * h} A${h},${h} 0 0 1 ${cx + Math.cos(a1) * h},${cy + Math.sin(a1) * h} L${cx + Math.cos(a1) * inner},${cy + Math.sin(a1) * inner} A${inner},${inner} 0 0 0 ${cx + Math.cos(a0) * inner},${cy + Math.sin(a0) * inner}`;
      s += `<path d="${d}" class="dial-bin" data-bin="${i}" fill="${n > 150 ? "#C7FF2E" : n > 40 ? "#E4FF9A" : "#28332D"}" opacity="${n > 150 ? ".95" : n > 40 ? ".7" : ".85"}"><title>${(i * 1.5).toFixed(1)}–${((i + 1) * 1.5).toFixed(1)} s: ${n} intervals</title></path>`;
    });
    [["0s", -90], ["9s", 0], ["18s", 90], ["27s", 180]].forEach(([lab, deg]) => {
      const a = deg * Math.PI / 180;
      s += `<text x="${cx + Math.cos(a) * 190}" y="${cy + Math.sin(a) * 190 + 3}" text-anchor="middle" fill="#7F8F82" font-family="IBM Plex Mono, monospace" font-size="7" style="paint-order:stroke;stroke:#080B0A;stroke-width:4">${lab}</text>`;
    });
    s += `<g id="dial-sweep" class="dial-sweep"><line x1="${cx}" y1="${cy}" x2="${cx}" y2="52" stroke="#C7FF2E" stroke-width="1.4" opacity=".85"/><circle cx="${cx}" cy="52" r="3" fill="#C7FF2E"/></g>`;
    s += `<circle cx="${cx}" cy="${cy}" r="26" fill="#080B0A" stroke="#28332D"/><text x="${cx}" y="${cy - 1}" text-anchor="middle" fill="#F4F0E5" font-family="Anton, sans-serif" font-size="22">9.02</text><text x="${cx}" y="${cy + 13}" text-anchor="middle" fill="#7F8F82" font-family="IBM Plex Mono, monospace" font-size="6">MEDIAN s</text>`;
    el.innerHTML = s;
    el.onclick = e => {
      const p = e.target.closest(".dial-bin"); if (!p) return;
      const i = Number(p.dataset.bin);
      $("#dial-readout").innerHTML = `<span>bin <b>${(i * 1.5).toFixed(1)}–${((i + 1) * 1.5).toFixed(1)} s</b></span><span>${HUNT_COUNTS[i]} intervals · ${i === 6 ? "peak" : "observed"}</span>`;
    };
    $("#dial-toggle").onclick = e => {
      const sw = $("#dial-sweep"); sw.classList.toggle("off");
      e.target.textContent = sw.classList.contains("off") ? "Resume sweep" : "Pause sweep";
    };
  }
  let beaconTimer = null, beaconStep = 0;
  function initBeacon() {
    $("#beacon-play").onclick = e => {
      const on = e.target.dataset.on !== "1";
      e.target.dataset.on = on ? "1" : "0";
      e.target.textContent = on ? "■ Stop beacon" : "▶ Play the beacon";
      clearInterval(beaconTimer);
      if (!on) { $("#beacon-state").textContent = "step 0 / 8"; return; }
      beaconStep = 0;
      const tick = () => {
        beaconStep = (beaconStep % 8) + 1;
        const dots = Array.from({ length: 8 }, (_, i) => `<span style="display:inline-block;width:5px;height:5px;margin-right:2px;background:${i < beaconStep ? "#C7FF2E" : "#28332D"}"></span>`).join("");
        $("#beacon-state").innerHTML = `step ${beaconStep} / 8 ${dots}`;
      };
      tick(); beaconTimer = setInterval(tick, reduced ? 1800 : 700);
    };
  }

  function buildDns() {
    const el = $("#dns-chart");
    const max = Math.max(...DNS_TUNNEL, ...DNS_BENIGN) * 1.08;
    const W = 720, H = 280, L = 42, T = 16, R = 16, B = 40;
    const bw = (W - L - R) / 9;
    let s = "";
    for (let i = 0; i <= 4; i++) {
      const yy = T + i * (H - T - B) / 4;
      s += `<line x1="${L}" y1="${yy}" x2="${W - R}" y2="${yy}" stroke="#28332D" opacity=".7"/>`;
      s += `<text x="${L - 5}" y="${yy + 2}" fill="#7F8F82" font-family="IBM Plex Mono, monospace" font-size="6.5" text-anchor="end">${fmt(Math.round(max * (4 - i) / 4))}</text>`;
    }
    for (let i = 0; i < 9; i++) {
      const x = L + i * bw;
      if (state.dnsSeries !== "benign") {
        const h = DNS_TUNNEL[i] / max * (H - T - B);
        s += `<rect x="${x + 3}" y="${H - B - h}" width="${bw - 6}" height="${h}" fill="#FF4D8D" opacity=".82"><title>DNSCat2 ${i * 8}–${i * 8 + 7}: ${DNS_TUNNEL[i]} queries</title></rect>`;
      }
      if (state.dnsSeries !== "tunnel") {
        const h = DNS_BENIGN[i] / max * (H - T - B);
        s += `<rect x="${x + bw / 2}" y="${H - B - h}" width="${bw / 2 - 3}" height="${h}" fill="#C7FF2E" opacity=".68"><title>mDNS ${i * 8}–${i * 8 + 7}: ${DNS_BENIGN[i]} queries</title></rect>`;
      }
      s += `<text x="${x + bw / 2}" y="${H - 16}" fill="#7F8F82" font-family="IBM Plex Mono, monospace" font-size="6.5" text-anchor="middle">${i * 8}–${i * 8 + 7}</text>`;
    }
    const th = Number($("#dns-slider").value);
    const tx = L + th / 64 * (W - L - R);
    s += `<line x1="${tx}" y1="${T}" x2="${tx}" y2="${H - B}" stroke="#9B5CFF" stroke-width="1.3" stroke-dasharray="4 4"/>`;
    s += `<text x="${tx + 4}" y="${T + 9}" fill="#9B5CFF" font-family="IBM Plex Mono, monospace" font-size="7">≥ ${th}</text>`;
    el.innerHTML = s;
    $("#dns-thresh").textContent = th;
    $("#dns-thresh-label").textContent = `threshold ${th} chars`;
    const over = DNS_TUNNEL.filter((n, i) => i * 8 + 7 >= th).reduce((a, b) => a + b, 0);
    const overB = DNS_BENIGN.filter((n, i) => i * 8 + 7 >= th).reduce((a, b) => a + b, 0);
    $("#dns-readout").innerHTML = `<span>tunnel above <b>${fmt(over)}</b></span><span>mDNS above ${state.dnsSeries === "tunnel" ? "hidden" : fmt(overB)}</span><span>series <b>${state.dnsSeries}</b></span>`;
    const qtypes = [["TXT", 1531, "m"], ["CNAME", 1444, "v"], ["MX", 1444, ""], ["KEY", 208, ""]];
    const qmax = Math.max(...qtypes.map(x => x[1]));
    $("#dns-qtypes").innerHTML = qtypes.map(([k, n, c]) => `<div class="bar"><span>${k}</span><span class="track"><span class="fill ${c}" style="--w:${n / qmax * 100}%"></span></span><span class="n">${fmt(n)}</span></div>`).join("");
  }
  function initDns() {
    $("#dns-slider").oninput = buildDns;
    $$("[data-dns-series]").forEach(b => b.onclick = () => {
      state.dnsSeries = b.dataset.dnsSeries;
      $$("[data-dns-series]").forEach(x => x.setAttribute("aria-pressed", String(x === b)));
      buildDns();
    });
  }

  function buildLateral() {
    const el = $("#lat-graph");
    el.innerHTML = `
      <rect x="32" y="44" width="170" height="60" rx="1" class="node"/><text x="117" y="69" text-anchor="middle" class="nlab">192.168.10.31</text><text x="117" y="85" text-anchor="middle" class="ax" fill="#7F8F82" font-size="7">Zeek SMB test</text>
      <rect x="510" y="44" width="178" height="60" rx="1" class="node"/><text x="599" y="69" text-anchor="middle" class="nlab">192.168.10.30:445</text><text x="599" y="85" text-anchor="middle" class="ax" fill="#7F8F82" font-size="7">atsvc pipe</text>
      <path d="M202 74 C320 74 390 74 510 74" class="edge m"/><text x="356" y="64" text-anchor="middle" class="ax" fill="#7F8F82" font-size="7">LAT-001 · T1021.002</text>
      <rect x="32" y="194" width="170" height="60" rx="1" class="node"/><text x="117" y="219" text-anchor="middle" class="nlab">192.168.1.149</text><text x="117" y="235" text-anchor="middle" class="ax" fill="#7F8F82" font-size="7">CTU malware host</text>
      <rect x="510" y="194" width="178" height="60" rx="1" class="node"/><text x="599" y="219" text-anchor="middle" class="nlab">192.168.1.113</text><text x="599" y="235" text-anchor="middle" class="ax" fill="#7F8F82" font-size="7">4 ports · 0 bytes</text>
      <path d="M202 224 C320 224 390 224 510 224" class="edge d" style="stroke:#FF4D8D"/><text x="356" y="214" text-anchor="middle" class="ax" fill="#7F8F82" font-size="7">LAT-002 · 22,139,445,3389</text>`;
    $$("#lat-graph .node").forEach((n, i) => {
      n.style.cursor = "pointer";
      n.onclick = () => {
        const name = i % 2 === 0 ? (i === 0 ? "192.168.10.31" : "192.168.1.149") : (i === 1 ? "192.168.10.30:445" : "192.168.1.113");
        $("#lat-readout").innerHTML = `<span>node <b>${name}</b></span><span>${i < 2 ? "1 SMB open · atsvc" : "4 remote-service ports · all rejected"}</span>`;
      };
    });
  }

  let exfilRAF = 0, exfilOn = false;
  function buildExfil() {
    const el = $("#exfil-chart");
    const W = 720, H = 300;
    const lanes = [["DNS2TCP · KEY", 104, 104, "#FF4D8D", 90, 6], ["DNSCat2 · TXT/CNAME/MX", 2205, 2205, "#C7FF2E", 190, 18]];
    let s = "";
    lanes.forEach(([label, q, u, color, y, count], li) => {
      s += `<text x="16" y="${y - 14}" fill="#A7B5A9" font-family="IBM Plex Mono, monospace" font-size="7.5">${label}</text>`;
      s += `<line x1="16" y1="${y}" x2="${W - 16}" y2="${y}" stroke="#28332D"/>`;
      for (let i = 0; i < count; i++) s += `<circle cx="${24 + i * ((W - 48) / count)}" cy="${y}" r="${li === 0 ? 3.6 : 2.2}" fill="${color}" opacity=".7" data-lane="${li}"/>`;
      s += `<text x="${W - 16}" y="${y + 20}" fill="#7F8F82" font-family="IBM Plex Mono, monospace" font-size="7" text-anchor="end">${fmt(q)} queries · ${fmt(u)} unique</text>`;
    });
    el.innerHTML = s;
  }
  function initExfil() {
    $("#exfil-play").onclick = e => {
      exfilOn = !exfilOn;
      e.target.textContent = exfilOn ? "■ Stop transfer" : "▶ Play transfer";
      cancelAnimationFrame(exfilRAF);
      const circles = $$("#exfil-chart circle");
      if (!exfilOn) { circles.forEach(c => c.style.transform = "none"); return; }
      let t = 0;
      const step = () => {
        if (!exfilOn) return;
        t = (t + 1) % 100;
        circles.forEach((c, i) => { c.style.transform = `translateX(${(t / 100) * ((i % 9) + 1) * 12}px)`; });
        exfilRAF = requestAnimationFrame(step);
      };
      exfilRAF = requestAnimationFrame(step);
    };
  }

  function buildTls() {
    const grid = $("#tls-matrix");
    const versions = ["TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"];
    grid.style.gridTemplateColumns = "150px repeat(4,1fr)";
    let s = `<div class="mh"></div>` + versions.map(v => `<div class="mh">${v}</div>`).join("");
    JA3.forEach(([fp, n, sni, kind], ri) => {
      s += `<div class="mr">${fp}</div>`;
      versions.forEach((v, ci) => {
        const active = (ri === 0 && ci === 0) || (ri === 3 && ci === 0) || (ri === 4 && ci === 2);
        const cls = active ? (kind === "mal" ? "on" : "pol") : "";
        s += `<div class="mc ${cls}" data-sni="${sni}" title="${fp} · ${v} · ${active ? n + " flows" : "none"}">${active ? n : ""}</div>`;
      });
    });
    grid.innerHTML = s;
    const versionsMix = [["TLS 1.0", 2570, "m"], ["TLS 1.2", 4, ""], ["TLS 1.3", 3, "v"]];
    const vmax = Math.max(...versionsMix.map(x => x[1]));
    $("#tls-versions").innerHTML = versionsMix.map(([k, n, c]) => `<div class="bar"><span>${k}</span><span class="track"><span class="fill ${c}" style="--w:${n / vmax * 100}%"></span></span><span class="n">${fmt(n)}</span></div>`).join("");
    grid.onclick = e => {
      const c = e.target.closest(".mc"); if (!c) return;
      $$(".mc", grid).forEach(x => x.style.outline = "");
      c.style.outline = "1px solid #C7FF2E";
      $("#tls-readout").textContent = c.title;
    };
    $$("[data-sni]").forEach(b => b.onclick = () => {
      $$("[data-sni]").forEach(x => x.setAttribute("aria-pressed", String(x === b)));
      const mode = b.dataset.sni;
      $$("#tls-matrix .mc").forEach(c => c.classList.toggle("off", mode !== "all" && c.dataset.sni !== mode));
      $("#tls-readout").textContent = mode === "all" ? "2,570 flows · 1 host" : mode === "no" ? "2,570 flows · no SNI" : "common clients · SNI present";
    });
  }

  /* ---------------- detections ---------------- */
  function renderDetections() {
    buildHeat();
    const fam = state.family;
    const verdict = state.label === "all" ? "all" : state.label;
    const control = state.control;
    let list = FINDINGS.filter(f =>
      (fam === "all" || f.fam === fam) &&
      (verdict === "all" || (verdict === "benign" ? f.verdict === "benign-policy" : f.verdict === "malicious")) &&
      (control === "all" || (control === "policy" ? f.verdict === "benign-policy" : f.verdict === "malicious")) &&
      (!state.heatFilter || (f.id === state.heatFilter.rule && (!state.heatFilter.cap || f.cap === state.heatFilter.cap)))
    );
    $("#det-count").textContent = `${list.length} findings`;
    $("#det-list").innerHTML = list.map(f => findingCard(f)).join("");
    bindFindingCards();
  }
  function buildHeat() {
    const el = $("#det-heat");
    el.style.gridTemplateColumns = `116px repeat(${HEAT_CAPS.length},1fr)`;
    let s = `<div></div>` + HEAT_CAPS.map(c => `<div class="hh" title="${c}">${c}</div>`).join("");
    RULES.forEach(r => {
      s += `<div class="hr" title="${r.id}">${r.id}</div>`;
      HEAT_CAPS.forEach(c => {
        const n = (HEAT[r.id] && HEAT[r.id][c]) || 0;
        const cls = n === 0 ? "zero" : n >= 3 ? "hot" : n === 2 ? "warm" : "cool";
        const on = state.heatFilter && state.heatFilter.rule === r.id && state.heatFilter.cap === c;
        s += `<div class="hc ${cls}" data-rule="${r.id}" data-cap="${c}" title="${r.id} · ${c} · ${n} finding${n === 1 ? "" : "s"}" style="${on ? "outline:1px solid #F4F0E5" : ""}">${n || ""}</div>`;
      });
    });
    el.innerHTML = s;
    el.onclick = e => {
      const c = e.target.closest(".hc"); if (!c) return;
      const rule = c.dataset.rule, cap = c.dataset.cap;
      if (state.heatFilter && state.heatFilter.rule === rule && state.heatFilter.cap === cap) state.heatFilter = null;
      else state.heatFilter = { rule, cap };
      const r = RULES.find(x => x.id === rule);
      state.family = r.fam;
      renderScope();
      renderDetections();
    };
  }
  function findingCard(f) {
    return `<article class="finding" data-findcard="${f.id}" data-family="${f.fam}" data-verdict="${f.verdict}">
      <div class="fhead"><div><span class="chip ${f.verdict === "malicious" ? "magenta" : "violet"}">${f.verdict}</span> <span class="fid">${f.id}</span> <span class="chip ghost">${f.fam}</span></div><span class="chip ghost">${f.conf} confidence</span></div>
      <p class="ftitle">${esc(f.title)}</p>
      <div class="fmeta"><span>${f.cap}</span><span>${esc(f.target)}</span><span class="chip ${f.verdict === "benign-policy" ? "violet" : "lime"}" style="font-size:6px">${f.verdict === "benign-policy" ? "policy" : "validated"}</span></div>
      <p class="fsum">${esc(f.summary)}</p>
      <div class="fmetrics">${f.metrics.map(([v, l]) => `<div><b>${v}</b><span>${l}</span></div>`).join("")}</div>
      <div class="why"><button class="btn sm" data-why="${f.id}-f">Why it fired</button><button class="btn sm" data-why="${f.id}-n">Why it did not</button></div>
      <div class="whypanel mal" id="why-${f.id}-f"><b>${esc(f.fired)}</b></div>
      <div class="whypanel benign" id="why-${f.id}-n">${esc(f.not)}</div>
      <div class="controlbox"><b>Benign control.</b> ${esc(f.control)}</div>
      <div class="evchips">${f.ev.map(ev => `<span class="evchip" data-ev="${ev}">${ev}</span>`).join("")}<span class="evchip" data-find="${f.id}">open evidence →</span></div>
    </article>`;
  }
  function bindFindingCards() {
    $$("[data-why]").forEach(b => b.onclick = () => { const el = $("#why-" + b.dataset.why); if (el) el.classList.toggle("show"); });
  }

  /* ---------------- flows ---------------- */
  function parseFlowQuery(q) {
    const tokens = { kind: "", label: "", capture: "", family: "", text: "" };
    q.trim().split(/\s+/).filter(Boolean).forEach(part => {
      const m = part.match(/^(kind|label|capture|family):(.*)$/i);
      if (m) tokens[m[1].toLowerCase()] = m[2].toLowerCase();
      else tokens.text += " " + part.toLowerCase().replace(/"/g, "");
    });
    tokens.text = tokens.text.trim();
    return tokens;
  }
  function renderFlows() {
    const tokens = parseFlowQuery(state.flowQuery);
    const list = EVENTS.filter(e =>
      (!tokens.kind || e.kind === tokens.kind) &&
      (!tokens.label || e.label === tokens.label) &&
      (!tokens.capture || e.cap.includes(tokens.capture)) &&
      (!tokens.family || e.family === tokens.family) &&
      (!tokens.text || (e.id + " " + e.actor + " " + e.target + " " + e.kind + " " + e.cap).toLowerCase().includes(tokens.text))
    );
    $("#flow-count").textContent = `${list.length} rows`;
    $("#flow-tokens").innerHTML = Object.entries(tokens).filter(([, v]) => v).map(([k, v]) => `<span class="chip lime">${k}:${esc(v)}</span>`).join("") + (state.flowQuery ? `<span class="chip ghost" data-flow-clear>clear ×</span>` : "");
    const kinds = {};
    list.forEach(e => kinds[e.kind] = (kinds[e.kind] || 0) + 1);
    const kmax = Math.max(...Object.values(kinds), 1);
    $("#flow-kinds").innerHTML = Object.entries(kinds).sort((a, b) => b[1] - a[1]).map(([k, n]) => `<div class="bar"><span>${k}</span><span class="track"><span class="fill ${k === "dns" ? "v" : k === "tls" ? "m" : ""}" style="--w:${n / kmax * 100}%"></span></span><span class="n">${n}</span></div>`).join("");
    $("#flow-body").innerHTML = list.slice(0, 80).map((e, i) => `<tr tabindex="0" data-i="${i}" data-id="${e.id}" data-kind="${e.kind}" data-label="${e.label}" class="${state.selectedEvent === e.id ? "sel" : ""}">
      <td><button class="rowbtn" data-ev="${e.id}">${e.id}</button></td><td class="mono">${e.time.replace("T", " ").replace("Z", "")}</td><td>${e.cap}</td><td><span class="chip ghost">${e.kind}</span></td><td class="mono">${e.actor}</td><td class="mono">${e.target}</td><td><span class="chip ${e.label === "malicious" ? "magenta" : "lime"}">${e.label}</span></td>
    </tr>`).join("");
    bindFlowRows();
  }
  function bindFlowRows() {
    const body = $("#flow-body");
    body.onclick = e => {
      const tr = e.target.closest("tr"); if (!tr) return;
      state.selectedEvent = tr.dataset.id;
      $$("#flow-body tr").forEach(x => x.classList.toggle("sel", x.dataset.id === state.selectedEvent));
      const u = new URL(location.href); u.searchParams.set("event", state.selectedEvent); u.hash = "flows";
      history.replaceState(null, "", u);
      const b = e.target.closest("[data-ev]");
      if (b) openEvent(b.dataset.ev);
    };
    body.onkeydown = e => {
      const tr = e.target.closest("tr"); if (!tr) return;
      const rows = $$("#flow-body tr").filter(x => !x.hidden);
      const pos = rows.indexOf(tr);
      if (e.key === "ArrowDown") { e.preventDefault(); rows[Math.min(rows.length - 1, pos + 1)].focus(); }
      if (e.key === "ArrowUp") { e.preventDefault(); rows[Math.max(0, pos - 1)].focus(); }
      if (e.key === "Enter") { e.preventDefault(); openEvent(tr.dataset.id); }
    };
  }

  /* ---------------- timeline ---------------- */
  let tlPlay = null, tlPlaying = false;
  function renderTimeline() {
    const lanes = TL_CAPS;
    const z = state.tlZoom / 100;
    const start = (1 - z) / 2, end = 1 - start;
    const zoomLabel = $("#tl-zoom-label"); if (zoomLabel) zoomLabel.textContent = state.tlZoom + "%";
    $("#tl-lanes").innerHTML = lanes.map(c => {
      const bins = binsFor(c), max = Math.max(...bins.map(b => b.n), 1);
      const slice = bins.slice(Math.floor(start * 24), Math.ceil(end * 24));
      const bars = slice.map(b => `<span class="${b.m > b.n * .2 ? "m" : ""}" style="height:${Math.max(1, Math.round(b.n / max * 15))}px;opacity:${(.25 + .6 * b.n / max).toFixed(2)}" title="${c.id} · ${fmt(b.n)} events"></span>`).join("");
      return `<div class="tlrow"><span class="tlname">${c.id}</span><div class="tlbars" data-lane="${c.id}" style="grid-template-columns:repeat(${slice.length},1fr)">${bars}</div></div>`;
    }).join("");
    lanes.forEach(c => {
      const bar = $(`#tl-lanes .tlbars[data-lane="${c.id}"]`);
      if (!bar) return;
      bar.style.position = "relative";
      MARKERS.filter(m => m.cap === c.id).forEach((m, mi) => {
        const p = (m.pct - start * 100) / (z * 100) * 100;
        if (p < 0 || p > 100) return;
        const b = document.createElement("button");
        b.className = "tlmarker"; b.style.left = p + "%"; b.dataset.mi = MARKERS.indexOf(m);
        b.setAttribute("aria-label", `${m.rule} on ${m.cap}, ${fmt(m.n)} events`);
        b.onmouseenter = () => { $("#tl-readout").innerHTML = `<span>${m.rule} · <b>${m.cap}</b></span><span>${fmt(m.n)} events · ${m.ev}</span>`; };
        b.onclick = () => selectMarker(MARKERS.indexOf(m));
        bar.appendChild(b);
      });
    });
    $("#tl-table").innerHTML = MARKERS.map((m, i) => `<tr data-mi="${i}" style="cursor:pointer"><td class="mono">${String(i + 1).padStart(2, "0")}</td><td><span class="chip magenta">${m.rule}</span></td><td>${m.cap}</td><td class="r">${m.pct}%</td><td class="r">${fmt(m.n)}</td><td class="mono">${m.ev}</td></tr>`).join("");
    $("#tl-table").onclick = e => { const tr = e.target.closest("tr[data-mi]"); if (tr) selectMarker(Number(tr.dataset.mi)); };
    if (!$("#tl-focus").dataset.built) {
      TL_CAPS.forEach(c => $("#tl-focus").insertAdjacentHTML("beforeend", `<option value="${c.id}">${c.id}</option>`));
      $("#tl-focus").dataset.built = "1";
    }
  }
  function initTimeline() {
    $("#tl-focus").onchange = e => {
      state.tlFocus = e.target.value;
      $$("#tl-lanes .tlrow").forEach((row, i) => row.style.opacity = !state.tlFocus || TL_CAPS[i].id === state.tlFocus ? "1" : ".22");
      $("#tl-readout").innerHTML = `<span>focus <b>${state.tlFocus || "all lanes"}</b></span><span>${state.tlFocus ? "single capture window" : "normalized lanes"}</span>`;
    };
    $("#tl-zoom").oninput = e => { state.tlZoom = Number(e.target.value); renderTimeline(); };
    $("#tl-step").onclick = () => { const cur = Number($("#tl-state").dataset.i || -1); selectMarker((cur + 1) % MARKERS.length); };
    $("#tl-reset").onclick = () => {
      tlPlaying = false; clearInterval(tlPlay); $("#tl-head").hidden = true; $("#tl-play").textContent = "▶ Play the signal";
      $("#tl-state").textContent = "marker 0 / 8"; $("#tl-state").dataset.i = "-1"; $$(".tlmarker").forEach(m => m.classList.remove("on"));
    };
    $("#tl-play").onclick = e => {
      tlPlaying = !tlPlaying;
      e.target.textContent = tlPlaying ? "■ Pause signal" : "▶ Play the signal";
      $("#tl-head").hidden = !tlPlaying;
      clearInterval(tlPlay);
      if (!tlPlaying) return;
      let p = 0;
      tlPlay = setInterval(() => {
        p = (p + 1) % 101;
        $("#tl-head").style.left = `calc(132px + (100% - 132px) * ${p / 100})`;
        const idx = MARKERS.findIndex(m => Math.abs(m.pct - p) < 4);
        if (idx >= 0) selectMarker(idx);
      }, reduced ? 900 : 220);
    };
    let brushing = false, sx = 0;
    $("#tl-track").addEventListener("pointerdown", e => {
      if (e.target.closest(".tlmarker")) return;
      brushing = true; const r = e.currentTarget.getBoundingClientRect(); sx = clamp((e.clientX - r.left) / r.width, 0, 1);
      $("#tl-brush").hidden = false; $("#tl-brush").style.left = sx * 100 + "%"; $("#tl-brush").style.width = "0%";
    });
    $("#tl-track").addEventListener("pointermove", e => {
      if (!brushing) return;
      const r = e.currentTarget.getBoundingClientRect(); const x = clamp((e.clientX - r.left) / r.width, 0, 1);
      const a = Math.min(sx, x), b = Math.max(sx, x);
      $("#tl-brush").style.left = a * 100 + "%"; $("#tl-brush").style.width = (b - a) * 100 + "%";
      $("#tl-readout").innerHTML = `<span>brush <b>${(a * 100).toFixed(0)}–${(b * 100).toFixed(0)}%</b></span><span>${Math.round((b - a) * 12)} lanes affected</span>`;
    });
    $("#tl-track").addEventListener("pointerup", () => { brushing = false; });
  }
  function selectMarker(i) {
    const m = MARKERS[i]; if (!m) return;
    $$(".tlmarker").forEach(x => x.classList.toggle("on", Number(x.dataset.mi) === i));
    $("#tl-state").textContent = `marker ${i + 1} / ${MARKERS.length}`;
    $("#tl-state").dataset.i = String(i);
    $("#tl-readout").innerHTML = `<span>${m.rule} · <b>${m.cap}</b></span><span>${fmt(m.n)} events · ${m.ev}</span>`;
    $("#tl-head").hidden = false; $("#tl-head").style.left = `calc(132px + (100% - 132px) * ${m.pct / 100})`;
  }

  /* ---------------- reports ---------------- */
  let reportsInit = false;
  function initReports() {
    const sc = $("#rep-scroll"), bar = $("#rep-progress"), pct = $("#rep-pct");
    const upd = () => {
      const max = sc.scrollHeight - sc.clientHeight;
      const p = max > 0 ? clamp(sc.scrollTop / max * 100, 0, 100) : 0;
      bar.style.width = p + "%"; pct.textContent = Math.round(p) + "% read";
    };
    if (reportsInit) { upd(); return; }
    reportsInit = true;
    sc.addEventListener("scroll", upd); upd();
    $$(".toc a").forEach(a => a.onclick = e => {
      e.preventDefault(); const id = a.getAttribute("href").slice(1); const el = $("#" + id);
      if (el) sc.scrollTo({ top: el.offsetTop - 8, behavior: reduced ? "auto" : "smooth" });
    });
    sc.addEventListener("scroll", () => {
      let cur = null;
      $$("[id^='r-']").forEach(h => { if (sc.scrollTop >= h.offsetTop - 40) cur = h.id; });
      $$(".toc a").forEach(a => a.classList.toggle("on", a.getAttribute("href") === "#" + cur));
    });
    $("#rep-cites").innerHTML = ["evt_562865adf01594b0", "evt_0516309a9ccade09", "evt_e03b46a66c6e59a7", "evt_f1b932e17ab81bee", "evt_aee2bb82f8160778"].map(id => `<span class="evchip" data-ev="${id}">${id}</span>`).join("");
  }

  /* ---------------- handoff ---------------- */
  const PAYLOADS = {
    alert: `{
  "schema": "penumbra.alert/v1",
  "revision": "1.1",
  "kind": "flow.suspicious",
  "source": "limen",
  "generated": "2026-11-28T00:00:00Z",
  "account": null,
  "route": ["192.168.1.115", "41.108.179.197:1177"],
  "edges": ["e0"],
  "observed": true,
  "firstSeen": "2026-11-02T00:04:38.543Z",
  "lastSeen": "2026-11-02T22:40:54.621Z",
  "severity": "high",
  "technique": "T1071.001",
  "confidence": "high",
  "capture": "ctu6-malware-1",
  "sensor": "zeek/9.0.1+suricata/8.0.8",
  "event_ids": ["evt_562865adf01594b0", "…"]
}`,
    evidence: `{
  "schema": "penumbra.evidence/v1",
  "revision": "1.1",
  "account": null,
  "capture": {
    "id": "ctu6-malware-1",
    "license": { "spdx": "CC-BY-4.0" },
    "sha256": "e09df1ac…a2932c8ce",
    "sensor": { "zeek": "9.0.1", "suricata": "8.0.8" }
  },
  "window": { "from": "…", "to": "…" },
  "events": [ { "id": "evt_562865adf01594b0", "…": "…" } ],
  "edges": [ { "id": "e0", "observed": true, "event_ids": ["…"] } ]
}`,
    capture: `{
  "schema": "limen.capture/v1",
  "id": "ctu6-malware-1",
  "title": "CTU-IDSEVAL-6 malware capture 1",
  "source": "CTU-IDSEVAL-6 / Stratosphere Laboratory",
  "license": { "spdx": "CC-BY-4.0", "redistribution": true },
  "sha256": "e09df1ac…a2932c8ce",
  "window": { "from": "2026-11-02T00:00:00Z", "to": "…" },
  "sensor": { "zeek": "9.0.1", "suricata": "8.0.8" },
  "retention": "Derived metadata only. Raw PCAP is not committed."
}`,
    schema: `schema/
  alert.schema.json      penumbra.alert/v1 + revision 1.1
  evidence.schema.json   penumbra.evidence/v1 + revision 1.1
  capture.schema.json    limen.capture/v1
  event.schema.json      limen.event/v1`
  };
  function renderHandoff() {
    const checks = [
      ["Alert schema", "penumbra.alert/v1 + revision 1.1"], ["Evidence schema", "penumbra.evidence/v1 + revision 1.1"],
      ["Alert ids", "26 cited, all in evidence.json"], ["Edge ids", "e0 and e1 cite their events"],
      ["Observed route", "the one-hop route edge is observed"], ["Capture hash", "matches capture/sources.json"], ["Apsis v1", "the v1 fixture still validates"]
    ];
    $("#ho-checks").innerHTML = checks.map(([n, d], i) => `<li style="--i:${i}"><span class="pass">PASS</span><span><b>${n}.</b> ${d}</span></li>`).join("");
    if (!$("#ho-tree").dataset.built) {
      $("#ho-tree").innerHTML = [["alert", "alert.json"], ["evidence", "evidence.json"], ["capture", "capture.json"], ["schema", "schema/"]].map(([k, l], i) => `<button data-schema="${k}" aria-current="${i === 0}">${l}</button>`).join("");
      $("#ho-tree").dataset.built = "1";
      $("#ho-tree").onclick = e => {
        const b = e.target.closest("[data-schema]"); if (!b) return;
        $$("#ho-tree button").forEach(x => x.setAttribute("aria-current", String(x === b)));
        $("#ho-name").textContent = b.dataset.schema === "schema" ? "schema/" : b.dataset.schema + ".json";
        $("#ho-json code").textContent = PAYLOADS[b.dataset.schema];
      };
    }
    $("#ho-json code").textContent = PAYLOADS.alert;
    $("#ho-copy").onclick = () => copy($("#ho-json code").textContent, "JSON copied");
    $("#ho-compare").onchange = e => { $$(".apsisrow").forEach(r => r.style.display = e.target.checked ? "table-row" : "none"); };
    $("#ho-events").innerHTML = ["evt_562865adf01594b0", "evt_0516309a9ccade09", "evt_c5e1fbc0aef58082", "evt_8efe5b681fdb8e6e", "evt_e03b46a66c6e59a7", "evt_f1b932e17ab81bee", "evt_aee2bb82f8160778", "evt_6d98eab53f894749"].map(id => `<span class="evchip" data-ev="${id}">${id}</span>`).join("");
  }

  /* ---------------- drawers ---------------- */
  function openDrawer() { $("#scrim").classList.add("on"); $("#drawer").classList.add("on"); $("#drawer").setAttribute("aria-hidden", "false"); $("#dclose").focus(); }
  function closeDrawer() { $("#scrim").classList.remove("on"); $("#drawer").classList.remove("on"); $("#drawer").setAttribute("aria-hidden", "true"); }
  function openCapture(id) {
    const c = CAP[id]; if (!c) return;
    $("#dtitle").textContent = c.id;
    $("#dbody").innerHTML = `<p class="micro">${esc(c.src)} · ${c.label}</p>
      <p style="font-size:11px;color:var(--muted);margin:6px 0 10px">${esc(c.note)}</p>
      <dl><dt>licence</dt><dd>${c.lic}</dd><dt>sha256</dt><dd>${c.sha}…</dd><dt>window</dt><dd>${c.win}</dd><dt>sensor</dt><dd>${c.sensor}</dd><dt>parser</dt><dd>${c.parser}</dd><dt>retention</dt><dd>derived metadata only</dd></dl>
      <h4>actions</h4><div class="evchips"><span class="evchip" data-copy="${c.sha}">copy hash</span><span class="evchip" data-copy="python -m capture.fetch --verify">copy fetch</span><span class="evchip" data-scope-cap="${c.id}">scope this capture</span><span class="evchip" data-go="detections">open findings</span></div>
      <h4>density</h4><div class="strip" style="height:30px">${binsFor(c).map(b => `<span class="${b.m > b.n * .2 ? "m" : ""}" style="height:${Math.max(1, Math.round(b.n / Math.max(...binsFor(c).map(x => x.n), 1) * 30))}px"></span>`).join("")}</div>
      <h4>integrity</h4><p style="font-size:10px;color:var(--dim)">The raw PCAP is not committed. The hash above is the verification key.</p>`;
    openDrawer();
  }
  function openFinding(id) {
    const f = FINDINGS.find(x => x.id === id); if (!f) return;
    $("#dtitle").textContent = f.id;
    $("#dbody").innerHTML = `<div style="display:flex;gap:5px;flex-wrap:wrap"><span class="chip ${f.verdict === "malicious" ? "magenta" : "violet"}">${f.verdict}</span><span class="chip ghost">${f.fam}</span><span class="chip ghost">${f.conf} confidence</span></div>
      <p style="font-family:var(--ui);font-weight:600;font-size:14px;margin:8px 0 4px">${esc(f.title)}</p>
      <p style="font-size:11px;color:var(--muted)">${esc(f.summary)}</p>
      <div class="fmetrics">${f.metrics.map(([v, l]) => `<div><b>${v}</b><span>${l}</span></div>`).join("")}</div>
      <h4>why it fired</h4><p style="font-size:10.5px;color:var(--muted)">${esc(f.fired)}</p>
      <h4>why it did not</h4><p style="font-size:10.5px;color:var(--muted)">${esc(f.not)}</p>
      <div class="controlbox"><b>Benign control.</b> ${esc(f.control)}</div>
      <h4>evidence ids</h4><div class="evchips">${f.ev.map(ev => `<span class="evchip" data-ev="${ev}">${ev}</span>`).join("")}</div>
      <h4>actions</h4><div class="evchips"><span class="evchip" data-go="detections">open workbench</span><span class="evchip" data-go="handoff">open handoff</span></div>`;
    openDrawer();
  }
  function openEvent(id) {
    const e = EV_BY_ID[id] || { id, actor: "unknown", target: "unknown", kind: "flow", cap: "unknown", label: "unknown", time: "unknown", family: "" };
    state.selectedEvent = id;
    $("#dtitle").textContent = "event";
    $("#dbody").innerHTML = `<p class="micro">normalized event</p><p class="mono" style="color:var(--lime);font-size:10px;word-break:break-all;margin:6px 0 10px">${id}</p>
      <dl><dt>time</dt><dd>${e.time}</dd><dt>capture</dt><dd>${e.cap}</dd><dt>kind</dt><dd>${e.kind}</dd><dt>label</dt><dd>${e.label}</dd><dt>actor</dt><dd>${e.actor}</dd><dt>target</dt><dd>${e.target}</dd><dt>sensor</dt><dd>zeek · zeek/9.0.1</dd><dt>retention</dt><dd>derived metadata only</dd></dl>
      <h4>actions</h4><div class="evchips"><span class="evchip" data-copy="${id}">copy id</span><span class="evchip" data-copy-link="${id}">copy link</span><span class="evchip" data-go="timeline">show in timeline</span><span class="evchip" data-go="handoff">open handoff</span></div>
      <h4>provenance</h4><p style="font-size:10px;color:var(--dim)">The id is a hash over capture, sensor, log, sequence, uid, timestamp and five-tuple.</p>`;
    openDrawer();
  }
  function eventLink(id) { const u = new URL(location.href); u.hash = "flows"; u.searchParams.set("event", id); return u.href; }

  /* ---------------- palette ---------------- */
  const PAL = (() => {
    const items = [];
    VIEWS.forEach(v => items.push({ label: CRUMBS[v], meta: "view " + VIEWNUM[v], act: () => go(v) }));
    RULES.forEach(r => items.push({ label: r.id + " · " + r.tech, meta: "rule " + r.fam, act: () => { state.family = r.fam; state.heatFilter = { rule: r.id, cap: "" }; renderScope(); go("detections"); } }));
    CAPS.forEach(c => items.push({ label: c.id, meta: "capture · " + c.label, act: () => openCapture(c.id) }));
    FINDINGS.forEach(f => items.push({ label: f.id + " · " + f.target, meta: "finding · " + f.verdict, act: () => { go("detections"); setTimeout(() => openFinding(f.id), 60); } }));
    return items;
  })();
  let palIdx = 0, palItems = PAL;
  function openPalette() { $("#palette").classList.add("on"); $("#pal-input").value = ""; filterPalette(""); $("#pal-input").focus(); }
  function closePalette() { $("#palette").classList.remove("on"); }
  function filterPalette(q) {
    const s = q.toLowerCase().trim();
    palItems = PAL.filter(x => !s || (x.label + " " + x.meta).toLowerCase().includes(s)).slice(0, 40);
    palIdx = 0;
    renderPalette();
  }
  function renderPalette() {
    $("#pal-list").innerHTML = palItems.length ? palItems.map((x, i) => `<div class="palitem ${i === palIdx ? "on" : ""}" data-pal="${i}"><span class="k">${x.meta}</span><b>${esc(x.label)}</b></div>`).join("") : `<div class="palitem"><span class="k">none</span><b>No match</b></div>`;
    const on = $(".palitem.on"); if (on) on.scrollIntoView({ block: "nearest" });
  }
  function initPalette() {
    $("#cmd-open").onclick = openPalette;
    $("#pal-input").oninput = e => filterPalette(e.target.value);
    $("#pal-input").onkeydown = e => {
      if (e.key === "ArrowDown") { e.preventDefault(); palIdx = Math.min(palItems.length - 1, palIdx + 1); renderPalette(); }
      if (e.key === "ArrowUp") { e.preventDefault(); palIdx = Math.max(0, palIdx - 1); renderPalette(); }
      if (e.key === "Enter") { e.preventDefault(); const x = palItems[palIdx]; if (x) { closePalette(); x.act(); } }
      if (e.key === "Escape") closePalette();
    };
    $("#pal-list").onclick = e => { const it = e.target.closest("[data-pal]"); if (!it) return; const x = palItems[Number(it.dataset.pal)]; if (x) { closePalette(); x.act(); } };
    $("#palette").onclick = e => { if (e.target.id === "palette") closePalette(); };
  }

  /* ---------------- events wiring ---------------- */
  function bindGlobal() {
    document.addEventListener("click", e => {
      const g = e.target.closest("[data-go]");
      if (g) { e.preventDefault(); go(g.dataset.go); if (g.dataset.hunt) setTimeout(() => showHunt(g.dataset.hunt), 40); return; }
      const c = e.target.closest("[data-copy]"); if (c) { e.preventDefault(); copy(c.dataset.copy, "Copied"); return; }
      const cl = e.target.closest("[data-copy-link]"); if (cl) { e.preventDefault(); copy(eventLink(cl.dataset.copyLink), "Link copied"); return; }
      const f = e.target.closest("[data-find]"); if (f) { e.preventDefault(); openFinding(f.dataset.find); return; }
      const ev = e.target.closest("[data-ev]"); if (ev) { e.preventDefault(); openEvent(ev.dataset.ev); return; }
      const sc = e.target.closest("[data-scope-cap]"); if (sc) { e.preventDefault(); closeDrawer(); setScope({ capture: sc.dataset.scopeCap }); return; }
      const scb = e.target.closest("[data-scope]"); if (scb) {
        e.preventDefault(); const k = scb.dataset.scope;
        if (k === "reset") setScope({ label: "all", family: "all", capture: null, query: "" });
        else if (k === "capture") setScope({ capture: null });
        else if (k === "label") setScope({ label: "all" });
        else if (k === "family") setScope({ family: "all" });
        else if (k === "query") setScope({ query: "" });
        return;
      }
      const fcl = e.target.closest("[data-flow-clear]"); if (fcl) { state.flowQuery = ""; $("#flow-query").value = ""; renderFlows(); return; }
      const cap = e.target.closest("[data-cap]"); if (cap) { state.capture = cap.dataset.cap; renderScope(); if (state.view === "overview") renderOverview(); return; }
    });
    $$("#rail-nav button").forEach(b => b.onclick = () => go(b.dataset.view));
    $("#share").onclick = () => copy(location.href, "View link copied");
    $("#scrim").onclick = closeDrawer;
    $("#dclose").onclick = closeDrawer;
    $("#help").onclick = e => { if (e.target.id === "help" || e.target.closest("[data-close-help]")) $("#help").classList.remove("on"); };
    $("#cap-search").oninput = renderCaptures;
    $("#cap-label").onchange = renderCaptures;
    $("#cap-licence").onchange = renderCaptures;
    $("#cap-sort").onchange = renderCaptures;
    $("#cap-table").onclick = e => {
      const cb = e.target.closest("[data-compare]");
      if (cb) {
        const id = cb.dataset.compare;
        if (state.compare.has(id)) state.compare.delete(id); else { if (state.compare.size >= 2) state.compare.delete(Array.from(state.compare)[0]); state.compare.add(id); }
        renderCaptures(); return;
      }
      const b = e.target.closest("[data-cap-open]");
      if (b) { openCapture(b.dataset.capOpen); return; }
      const tr = e.target.closest("tr[data-cap]");
      if (tr) openCapture(tr.dataset.cap);
    };
    $("#cap-compare").onclick = () => { if (state.compare.size === 2) renderCompare(); };
    $("#cap-clear").onclick = () => { state.compare.clear(); renderCaptures(); };
    $$("[data-survey]").forEach(b => b.onclick = () => {
      $$("[data-survey]").forEach(x => x.setAttribute("aria-pressed", String(x === b)));
      svFilter = b.dataset.survey; buildConstellation(); $("#sv-mode").textContent = svFilter === "all" ? "all traffic" : svFilter + " only";
    });
    $("#sv-reset").onclick = () => { svZoom = 1; svX = 0; svY = 0; buildConstellation(); };
    $("#sv-clear").onclick = () => { svBrush = null; $("#sv-readout").innerHTML = `<span>selection <b>none</b></span><span>hover a point</span>`; $("#sv-clear").disabled = true; buildConstellation(); };
    $$("[data-hunt][role=tab]").forEach(b => b.onclick = () => showHunt(b.dataset.hunt));
    $("#dns-slider").oninput = buildDns;
    $$("[data-dns-series]").forEach(b => b.onclick = () => { state.dnsSeries = b.dataset.dnsSeries; $$("[data-dns-series]").forEach(x => x.setAttribute("aria-pressed", String(x === b))); buildDns(); });
    $("#beacon-play").onclick = initBeaconPlay;
    $("#dial-toggle").onclick = e => { const sw = $("#dial-sweep"); if (!sw) return; sw.classList.toggle("off"); e.target.textContent = sw.classList.contains("off") ? "Resume sweep" : "Pause sweep"; };
    $$("[data-fam]").forEach(b => b.onclick = () => { $$("[data-fam]").forEach(x => x.setAttribute("aria-pressed", String(x === b))); state.family = b.dataset.fam; renderScope(); renderDetections(); });
    $$("[data-verdict]").forEach(b => b.onclick = () => { $$("[data-verdict]").forEach(x => x.setAttribute("aria-pressed", String(x === b))); state.label = b.dataset.verdict === "benign-policy" ? "benign" : b.dataset.verdict || "all"; renderScope(); renderDetections(); });
    $$("[data-control]").forEach(b => b.onclick = () => { $$("[data-control]").forEach(x => x.setAttribute("aria-pressed", String(x === b))); state.control = b.dataset.control || "all"; renderDetections(); });
    $("#flow-query").oninput = e => { state.flowQuery = e.target.value; renderFlows(); };
    document.addEventListener("keydown", e => {
      const typing = /INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName);
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); $("#palette").classList.contains("on") ? closePalette() : openPalette(); return; }
      if (e.key === "Escape") { closeDrawer(); closePalette(); $("#help").classList.remove("on"); return; }
      if (typing) return;
      if (e.key === "?") { e.preventDefault(); $("#help").classList.add("on"); return; }
      if (e.key === "/") { e.preventDefault(); const q = state.view === "flows" ? $("#flow-query") : state.view === "captures" ? $("#cap-search") : $("#flow-query"); if (q) { go(state.view === "captures" ? "captures" : "flows"); setTimeout(() => q.focus(), 30); } return; }
      if (/^[1-9]$/.test(e.key)) { go(VIEWS[Number(e.key) - 1]); }
    });
  }
  let beaconOn = false;
  function initBeaconPlay() {
    beaconOn = !beaconOn;
    const btn = $("#beacon-play");
    btn.textContent = beaconOn ? "■ Stop beacon" : "▶ Play beacon";
    clearInterval(beaconTimer);
    if (!beaconOn) { $("#beacon-state").textContent = "step 0 / 8"; return; }
    let step = 0;
    beaconTimer = setInterval(() => {
      step = (step % 8) + 1;
      const dots = Array.from({ length: 8 }, (_, i) => `<span style="display:inline-block;width:5px;height:5px;margin-right:2px;background:${i < step ? "#C7FF2E" : "#28332D"}"></span>`).join("");
      $("#beacon-state").innerHTML = `step ${step} / 8 ${dots}`;
    }, reduced ? 1800 : 700);
  }
  let tlTimer = null;
  function initTimelinePlay() {
    const on = $("#tl-play").dataset.on !== "1";
    $("#tl-play").dataset.on = on ? "1" : "0";
    $("#tl-play").textContent = on ? "■ Pause signal" : "▶ Play the signal";
    $("#tl-head").hidden = !on;
    clearInterval(tlTimer);
    if (!on) return;
    let p = 0;
    tlTimer = setInterval(() => {
      p = (p + 1) % 101;
      $("#tl-head").style.left = `calc(132px + (100% - 132px) * ${p / 100})`;
      const idx = MARKERS.findIndex(m => Math.abs(m.pct - p) < 4);
      if (idx >= 0) selectMarker(idx);
    }, reduced ? 900 : 220);
  }

  /* ---------------- init ---------------- */
  buildTicker(); tickClock(); setInterval(tickClock, 1000);
  renderScope();
  renderOverview();
  renderCaptures();
  renderSurvey();
  showHunt("c2");
  renderDetections();
  renderFlows();
  renderTimeline();
  renderHandoff();
  initPalette();
  bindGlobal();
  initDns();
  initExfil();
  initTimeline();
  initReports();
  const start = (location.hash || "#overview").slice(1);
  go(VIEWS.includes(start) ? start : "overview");
  window.addEventListener("hashchange", () => {
    const v = location.hash.slice(1);
    if (VIEWS.includes(v) && v !== state.view) renderView(v);
  });
  const evParam = new URLSearchParams(location.search).get("event");
  if (evParam) { go("flows"); setTimeout(() => openEvent(evParam), 80); }
})();
