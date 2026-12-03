# Limen — Event Horizon · prototype v5

**This is a design prototype, not the production dashboard.** It exists so the
direction can be approved or denied before any template, CSS, JavaScript, chart
renderer, or handoff page is replaced.

Open it:

```powershell
start docs\prototype\event-horizon.html
```

Or double-click `docs/prototype/event-horizon.html`. It is static: `event-horizon.css`,
`event-horizon.js`, and `horizon-data.js` sit beside it, the fonts are self-hosted in
`assets/v5/`, and there is no server, CDN, or network request.

## The direction

**A radial wormhole console for network threat hunting.** Not a dashboard, not a
scroll presentation, not an editorial field guide.

Nine signal modes orbit a live event horizon. The wormhole is the instrument and
the navigation: nine gates sit on its rim, a spectrum rail runs beneath it, and
each mode materialises a different radial data field around the aperture. There is
no left sidebar, no card grid, no search bar, no teal control surface.

- **Type:** Martian Mono for the station names and figures, Archivo for the briefs,
  IBM Plex Mono for telemetry. The key figure lives inside the wormhole core, not in
  a side metric block.
- **Palette:** void, bone, magenta, amber, violet, with cyan only for benign data.
- **Material:** a canvas wormhole with a black core, elliptical tunnel rings,
  spiralling particle trails, a photon ring, chromatic offsets, scanlines, and grain.
- **Navigation:** nine orbital gates, a nine-band spectrum rail, `1`–`9`, and arrow
  keys for in-mode selection. Decorative coordinate rails and the scope label were
  removed to keep the eye on the figure.
- **Command deck:** `Ctrl K` / `Cmd K` opens a searchable deck for every mode,
  capture, hunt, rule, report, and cited event. Arrow keys move, Enter opens.
- **Stage telemetry:** four clickable corner readouts jump to Signal, Captures,
  Rules, and Hunt. They are active instrument controls, not decoration.
- **Instrument motion:** a 36-tick outer scale, a slow frame sweep, and a short
  core-figure transition on every mode change.
- **Flow export:** the Flow readout exports the current filtered sample as CSV.
- **Modes:** signal, captures, noise, hunt, rules, flow, time, argument, contract.

## What changed from v4

- v4 was a light editorial field guide. It read as a presentation.
- v5 is a dark, spatial security instrument. It has no pages to scroll, no paper, no
  serif display, and no editorial plate system.
- The layout is deliberately not Apsis: no persistent left rail, no rectangular card
  row, no panel grid, no teal-dominant palette, no top search. The data lives in a
  radial field around a wormhole.

## The nine modes

| Mode | Data instrument |
| --- | --- |
| Signal | 35 capture rays, composition ring; 840 bins in the readout |
| Captures | 35 radial capture bars; selected capture provenance, 24-bin volume figure, findings |
| Noise | six clickable protocol wedges, kind share, talkers, ports |
| Hunt | five hypothesis spokes, full query, CV gate, findings |
| Rules | 12-rule constellation across five families; params, SQL, matched events |
| Flow | 762 flow particles on a duration/bytes polar field; related findings |
| Time | 35 concentric ribbons × 24 bins; top captures and findings in the selected bin |
| Argument | three transmission bands; each report opens in an in-console reader |
| Contract | convergence nodes, 2 edges, 26 event ticks, 7 checks, provenance |

## Try these

- Press `Ctrl K` and search for `ctu6-malware-1`, `C2-001`, or `walkthrough`.
- Click the four telemetry corners around the wormhole.
- Use `1`–`9` for modes and arrows inside captures, hunts, rules, flow, time, and contract.
- In Flow, filter to `MALICIOUS` and export the current sample as CSV.
- Open a report from Argument; the full text stays in the console.
- Click the gates, bars, wedges, spokes, particles, ribbons, arcs, or event ticks.

## Verification

- Lighthouse **accessibility 100**.
- No console errors.
- No horizontal overflow at 320, 390, 768, 1024, 1440, or 1920.
- No text/diagram overlap across 21 checked viewports from 320×640 to 2560×1440,
  including 320×640, 390×667, 390×844, 768×1024, 1024×768, 1101×1000,
  1280×720, 1440×600, 1440×720, and 1440×1000. The stage is measured between
  the active brief and readout; it shrinks rather than colliding on short screens.
- The mobile report panel is viewport-bounded; the report document scrolls
  inside it instead of extending past the screen.
- Keyboard: `1`–`9`, arrow selection inside captures/hunt/rules/flow/time/contract,
  focus-visible controls.
- One clear focal point: the mode figure sits in the wormhole core at roughly
  5.4vw on desktop and 3.2rem on mobile; the left column is title, brief, and a
  compact context readout; no coordinate rails or duplicate metrics.
- Reduced motion: static wormhole, no sweep, no scope animation.
- All counts, captures, rules, findings, reports, event ids, checks, and provenance
  fields come from the corpus and the delivered handoff.
- No outbound links and no commit reference in the console. Reports open in a
  full-text reader; capture provenance, hunt queries, rule evidence, flow findings,
  time-bin contents, and the handoff manifest are rendered in place.
- No corpus, parser, detection engine, report, handoff, or production template is
  changed by this prototype.

## Previous directions

- `field-guide.html` / `field-guide.css` / `field-guide.js` — the rejected v4
  editorial field guide.
- `signal-deck-v3.html` / `v3.css` / `v3.js` — the rejected observatory console.
- `signal-deck.html` / `deck.css` / `deck.js` — the rejected v2 signal deck.

They are kept only for comparison.

## Gate

No commit or push until the direction is approved. Reply **approve** or **deny**
in chat, with any changes to the wormhole, palette, modes, density, or motion.
