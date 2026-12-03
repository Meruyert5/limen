# Contributing

Limen is a portfolio lab, but it is maintained like software. Keep changes test-first, keep the evidence reproducible, and never add material you do not have the right to redistribute. Participation follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Before a change

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m limen.build --check
python -m limen.detect.engine --check
python -m limen.validate
```

## Rules for changes

- **No raw PCAPs in git.** Put them under `capture/raw/`, which is ignored. Commit the hash and the derived telemetry.
- **No customer, employer, credential, or personal data.** The corpus is public and synthetic or public and labelled.
- **No hand-written events.** Every event must come from `capture/sensors.py` and `limen.build`.
- **Every new detection needs:** a rule id, family, technique, severity, query, false-positive note, benign control, at least one positive finding, and a test that cites events.
- **Every schema change needs:** a copied schema, a revision note, a regression test for the previous version, and a validator update.
- **Every finding needs:** a stable id, a window, metrics, event ids, a query, and a control.
- **Every report needs:** a hypothesis, a method, the benign controls, the verdict, the limits, and event citations.
- **Every workbench change needs:** a Lighthouse check and a reduced-motion check.

## Adding a capture

1. Add a `cap(...)` entry in `capture/manifest.py` with the source, licence, raw file, scenario, label, and notes.
2. Add the download rule in `capture/fetch.py`.
3. Run `python -m capture.fetch`, `python -m capture.sensors`, `python -m capture.manifest --write`, `python -m limen.build --write`, and the detection/report/handoff/site chain.
4. Verify the hash, the licence flag, and the window. If the capture has a relative clock, add an anchor and document it.

## Adding a rule

1. Add the metadata and query to `rules/detections.yml`.
2. Add the handler to `limen/detect/engine.py` if the logic is new.
3. Add a positive test, a negative test, and a boundary test.
4. Run the engine and check the control status. A rule with no positive is not a detection; a rule with a benign finding needs a verdict and a false-positive note.
5. Update `docs/ATTACK.md` if the technique changes.

## Commits

Use a short imperative subject and a body that says what evidence changed. Example:

```text
Add external port-scan coverage to LAT-002

The three CTU port-scan captures were labelled malicious but had no
finding. LAT-002 now groups remote-service ports for any source and
destination; the internal probe remains a separate finding.
```

## License

By contributing, you agree that your code and documentation are MIT-licensed and that any data you add has a recorded, compatible licence.
