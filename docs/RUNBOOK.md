# Runbook

## Prerequisites

- Python 3.11 or 3.12.
- Docker Desktop with Compose v2 for the capture replay.
- About 2 GB free disk for raw captures, Zeek/Suricata logs, and Docker images.
- Node is not required for the committed site build. Chrome is needed only for the screenshot and Lighthouse checks.

## First run without Docker

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m pytest
python -m limen.site.build
python -m http.server 8765 --directory site
```

Open `http://127.0.0.1:8765/`. The committed `data/` is enough to inspect, test, and build the workbench.

## Full replay

```powershell
python -m capture.fetch --verify
python -m capture.sensors
python -m limen.build --write
python -m limen.detect.engine
python -m limen.reports
python -m limen.handoff --write
python -m limen.validate
python -m limen.site.build
```

Expected counts:

- 35 captures.
- 493,620 events.
- 29 findings: 27 malicious, 2 benign-policy.
- 12 rules, 5 families, 12 techniques.
- 185 tests.

The committed `data/manifest.json`, `data/detections.json`, reports, and handoff are generated from these commands.

## Checks before a release

```powershell
python -m limen.build --check
python -m limen.detect.engine --check
python -m limen.reports --check
python -m limen.validate
python -m pytest -q
git diff --exit-code
```

The first two read every committed event and re-run the engine. The reports check regenerates the three reports in memory and compares them. The handoff validates the copied schemas and the Apsis v1 regression.

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `docker: ... pipe ... not found` | Docker Desktop is not running | Start Docker Desktop; wait for the Linux engine |
| `capture.fetch` hash mismatch | The source changed, or the download was truncated | Re-run fetch; check the recorded SHA-256 |
| `capture/sensors.py` says the ET Open hash changed | The rules feed is rolling | Re-run with `--allow-rules-drift` only if you are deliberately accepting a new ruleset; record the new hash |
| `Zeek` has no `ssl.log` for a TLS trace | The trace is synthetic or pre-filtered | Use a real handshake trace; the CTU and Zeek traces contain real ClientHellos |
| `limen.build --check` says an event is outside the window | A parser timestamp or the rebase anchor changed | Re-run `capture.manifest --write`, then `limen.build --write` |
| `limen.detect.engine --check` says stale | The event corpus changed after the last detection run | Re-run `limen.detect.engine` |
| `limen.handoff --check` fails | The detections or events changed | Re-run `limen.handoff --write` |
| The site shows a blank flow table | The JSON fetch failed, or the page is open from `file://` | Serve `site/` over HTTP; check the console |
| The workbench is missing styles or fonts | The build did not copy `dashboard/console/assets` | Re-run `limen.site.build` |
| Lighthouse is below 100 | A heading order, name, contrast, or label regression | Run the Lighthouse check on the workbench; inspect the failing audit |

## Relative clock

If you rebuild the CTU-IDSEVAL-6 captures, the `source_window` starts at 1970. The rebase anchors are in `capture/manifest.py`. Changing an anchor changes every event timestamp and every finding window; regenerate the corpus, detections, reports, handoff, and site together.

## Publish

The Pages workflow builds `site/` on every push to `main`. To build locally:

```powershell
python -m limen.site.build
```

`site/` is gitignored. The workflow uploads only the generated site. Do not commit `site/`, `capture/raw/`, or `capture/derived/`.

## Release checks

1. `git status --short` is clean.
2. `python -m pytest -q` passes.
3. `python -m limen.validate` prints three ok lines.
4. `python -m limen.site.build` succeeds.
5. Lighthouse is 100 accessibility / 100 best practices / 100 SEO on the workbench.
6. `git ls-files` has no `.pcap`, `.pcapng`, `.zip` capture, or secret.
7. The README and handoff README point to the public repository and the live site.
8. The final commit SHA is recorded in the release message.
