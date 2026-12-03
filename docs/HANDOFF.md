# Handoff

This is the fast path for a new session or a reviewer. It records the current state, the commands that reproduce it, and the decisions that need a human.

## Current state

| Item | Value |
| --- | --- |
| Author | Meruyert Oshayeva |
| Branch | `main` |
| Latest commit | use `git log -1 --oneline`; the repository is clean after each release |
| Repository | <https://github.com/Meruyert5/limen> |
| Live site | <https://meruyert5.github.io/limen/> |
| Built site | `site/` (generated, gitignored) |
| Captures | 35 public captures, 7 behaviour groups |
| Events | 493,620 normalized events |
| Findings | 29: 27 malicious, 2 benign-policy |
| Rules | 12 in 5 families |
| Tests | 188 passing |
| Lighthouse | 100 accessibility / 100 best practices / 100 SEO |
| Handoff | `penumbra.alert/v1` + revision 1.1, `penumbra.evidence/v1` + revision 1.1 |
| Penumbra delivery | **Delivered** at [`8066029`](https://github.com/Meruyert5/penumbra/commit/8066029) in [`integrations/network`](https://github.com/Meruyert5/penumbra/tree/main/integrations/network) |

## What this project owns

- Capture acquisition, licence gate, hashes, windows, sensor and parser versions.
- Zeek/Suricata parsing, normalization, event ids, and evidence mapping.
- Five hunts and twelve detections, with benign controls.
- The two reports and the walkthrough.
- The Penumbra handoff and its validation.

Penumbra owns intake, triage, response, and casework. Apsis owns the cloud-identity graph and its handoff. Do not edit either repository from this session.

## Rebuild and verify

```powershell
node --check dashboard\assets\app.js
python -m limen.build --check
python -m limen.detect.engine --check
python -m limen.reports --check
python -m limen.validate
python -m limen.site.build
python -m pytest -q
```

The site build is Python-only. Node is needed only for the JavaScript syntax check and the browser checks.

## Handoff acceptance

`python -m limen.validate` prints:

```text
capture manifest ok: 35 captures
handoff ok: 26 events, 26 alert ids, 2 edges, capture ctu6-malware-1
Apsis v1 regression ok
```

The handoff README explains how to consume the payloads. The source repository and commit are the delivery. Penumbra should copy the artifacts into `integrations/network/`, update its plan from planned to delivered, and rebuild its dashboard. It should not import Limen code.

## Public hosting

GitHub Pages is the public host. The Pages workflow builds `site/` and deploys it on every push to `main`. `site/`, `capture/raw/`, and `capture/derived/` are gitignored. Do not publish the working tree or the raw captures.

## Open decisions

1. **Name collision.** Limen is a word in other contexts. The portfolio uses it as a working identity with a disclaimer; it is not a trademark claim. Revisit before a commercial launch.
2. **SMB fan-out.** The licensed corpus has one SMB `atsvc` trace and a rejected internal probe, not a confirmed SMB fan-out capture. The lateral report records the gap. A future capture would strengthen LAT-001/LAT-002.
3. **Relative clock.** The CTU-IDSEVAL-6 captures carry a relative clock. The corpus records both windows; a reviewer should not read the lab anchor as the original capture date.
4. **Coarse labels.** Labels are capture-level. A per-flow join to the CTU-IDSEVAL-6 labels would be a stronger ground truth.
5. **ET Open.** The ruleset is rolling. The hash is recorded; a later update can change the alert set. The committed derived events are the reproducible artifact.

## Do not

- Do not commit `site/`, `capture/raw/`, or `capture/derived/`.
- Do not add real customer traffic, credentials, or personal data.
- Do not claim production precision, recall, or actor attribution.
- Do not edit Penumbra or Apsis.
- Do not silently change the v1.1 schemas; copy, document, and test.
- Do not call the port-scan findings "completed lateral movement." They are discovery precursors.
- Do not call the SYN-only beacon a completed C2 session.
