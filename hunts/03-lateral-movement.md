# Hunt 03 - Lateral movement

**Question.** Do SMB remote-service pipes or remote-service port fan-out separate a precursor from a healthy baseline?

**Hypothesis.** An SMB open on `atsvc`, `svcctl`, `psexesvc`, `winreg`, or a similar remote-service pipe is a lateral-movement precursor. A host that touches three or more remote-service ports on one target is probing; a completed session needs a follow-on flow.

**Window.** `zeek-smb-at-schedule` (2017-10-20, absolute), `ctu6-malware-2` (2026-11-05, rebased), and the CTU port scans (2026-11-04, rebased).

**Query.**

```text
smb
  where smb_action = "SMB::FILE_OPEN"
    and path in ("atsvc","svcctl","psexesvc","winreg","spoolss","lsarpc","samr","drsuapi")
```

```text
flow
  where dst_port in (22,139,445,3389,5985,5986)
  group by capture, src_ip, dst_ip
  window 10m
  having unique(dst_port) >= 3
```

**Reviewed captures.** `zeek-smb-at-schedule`, `zeek-smb2-readwrite`, `zeek-smb2-100-files`, `zeek-smb2-krb`, `ctu6-malware-2`, `ctu6-portscan-1`, `ctu6-portscan-2`, `ctu6-portscan-3`, `chr-synscan`, `ctu6-benign-user`.

**Findings.**

| Rule | Capture | Target | What | Evidence |
| --- | --- | --- | --- | --- |
| LAT-001 | zeek-smb-at-schedule | 192.168.10.30:445 | SMB `atsvc` open | `evt_aee2bb82f8160778` |
| LAT-002 | ctu6-malware-2 | 192.168.1.113 | 4 internal ports, all rejected | `evt_721790a7067cb795`, `evt_6a867fdc7938fbae`, `evt_5c936f581985e5e7`, `evt_6c4d6a4de859ed4c` |
| LAT-002 | ctu6-portscan-1 | 147.32.83.161 | external remote-service fan-out | `evt_5f3d77e2790da4a8`, `evt_a00832210c35866b` |
| LAT-002 | ctu6-portscan-3 | 147.32.83.161 | 6 remote-service ports | `evt_c2c8190bc8914d3d`, `evt_8113203fd42713b8` |
| LAT-002 | chr-synscan | 64.13.134.52 | external remote-service fan-out | `evt_8eaf576defb196a3`, `evt_e8eda0e27040cfc9` |

**Verdict.** The SMB `atsvc` open is a malicious lateral-movement precursor, medium confidence. The internal probe is a malicious precursor: four ports, all rejected or reset, zero bytes. The scans are discovery precursors, not completed lateral movement. The report keeps the distinction.

**Benign control.** `ctu6-benign-user` has zero internal remote-service pairs. `zeek-smb2-readwrite`, `zeek-smb2-100-files`, and `zeek-smb2-krb` open ordinary files and shares; none opens a remote-service pipe. The SMB baselines use one port and one target.

**Limits.** One SMB trace. The licensed corpus does not contain a confirmed SMB fan-out capture; that is a real gap, recorded rather than hidden. `atsvc` is the remote AT scheduler interface, but the trace shows the open, not the follow-on task.

**Full report.** [`reports/02-dns-and-lateral.md`](../reports/02-dns-and-lateral.md).
