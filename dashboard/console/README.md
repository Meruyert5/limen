# Limen workbench console

The Limen project workbench. A radial analyst console for network threat hunting:
nine modes orbit a live signal field, with capture provenance, hunt queries, rule
evidence, flow review, a timeline, full hunt reports, and the Penumbra handoff
inside one instrument.

## Open it

The source lives in `dashboard/console/`. The site build copies it to the root
`index.html`, so the deployed workbench is:

<https://meruyert5.github.io/limen/>

Local preview:

```powershell
start dashboard\console\limen.html
```

The workbench is static: `limen.css`, `limen.js`, and
`limen-data.js` sit beside it, the fonts are self-hosted in `assets/v5/`, and
there is no server, CDN, or network request.

## The workstation

- **Watch floor:** `Q` opens the 29-finding triage queue. Search rule, target,
  capture, or summary; filter by severity; sort by severity, newest, or capture;
  select a finding to open its rule.
- **Focus mode:** `F` blows the aperture up to the full viewport and hides the
  reading column and spectrum rail. `Esc` or **EXIT FOCUS** returns.
- **Command deck:** `Ctrl K` / `Cmd K` searches every mode, capture, rule, hunt,
  report, and cited event. Arrow keys move, Enter opens.
- **Clickable stage telemetry:** the four corner readouts around the aperture jump
  to Corpus, Captures, Detections, and Findings.
- **Cross-evidence pivots:** findings open the rule or capture they came from;
  reports open in a viewport-bounded reader; the handoff manifest opens events.
- **Analyst controls:** filter Flow by verdict, export the current sample as CSV,
  pin a flow, sweep the timeline, and step through contract events.
- **Right analyst rail:** live probe, watch-floor severity mix, family coverage,
  and corpus rhythm; each card is a control, not decoration.
- **Mode-specific scope:** the spectrum trace changes shape by mode (steps, pulses,
  noise, sawtooth, node spikes) instead of redrawing the same sine wave.
- **Inner signatures:** each radial field has its own inner instrument — oscillating
  wave rings, capture strata, noise jitter, hunt chevrons, rule dots, flow vortex,
  clock ticks, broadcast rings, or contract loops.
- **Instrument motion:** 36-tick outer scale, slow frame sweep, mode transition,
  tunnel particles, animated bars/findings/edges, and a reduced-motion static state.

## Modes

| Mode | Instrument |
| --- | --- |
| Signal | 35 capture rays, corpus composition, verdict split, 24-bin rhythm, coverage matrix |
| Captures | capture provenance, 24-bin volume, findings, source/licence/hash/window |
| Noise | clickable protocol wedges, kind share, talkers, ports, verdict split |
| Hunt | hypothesis spokes, full query, CV gate, evidence spread, findings |
| Rules | 12-rule constellation, params, SQL, finding spread, matched events |
| Flow | 762 flow particles, verdict mix, sample profile, related findings, CSV export |
| Time | 35 ribbons × 24 bins, histogram, top captures and findings in the selected bin |
| Argument | three transmission bands and a full-text in-console reader |
| Contract | convergence nodes, 2 edges, 26 event ticks, checks, provenance |

## Verification

- Lighthouse accessibility **100**.
- No console errors.
- No horizontal overflow from 320 px upward.
- No text/diagram overlap across 21 checked viewports from 320×640 to 2560×1440.
- The mobile report panel is viewport-bounded; the report scrolls internally.
- Keyboard: `1`–`9`, command deck, in-mode arrows, focus-visible controls.
- Reduced motion: static wormhole, no sweep, no scope animation.
- All counts, captures, rules, findings, reports, event ids, checks, and provenance
  fields come from the corpus and the delivered handoff.
- No outbound links and no delivery-commit reference in the workbench.
