# Limen workbench console

**Status:** design research and direction for `dashboard/console/limen.html`.
The console is the project workbench and deploys at the site root.

## Why v4 was rejected

v4 was a careful editorial object, but it was still a presentation: paper plates,
Bodoni headlines, a scroll catalog. Limen is a security project, not a monograph.
It also shared too much with Apsis: a dark console, a persistent left navigation,
dense data blocks, and a calm control-surface tone.

## Apsis, explicitly

Apsis is a dark teal control surface with a left sidebar, a top search, rectangular
panel rows, and KPI cards. v5 removes all of those:

| Apsis pattern | v5 decision |
| --- | --- |
| Persistent left sidebar | Nine orbital gates on the wormhole rim |
| Rectangular panels/cards | Radial instruments with hairline frames |
| Teal-dominant palette | Magenta / amber / violet on void, cyan only for benign |
| Top search bar | No search; `1`–`9`, gates, and the spectrum rail |
| Page-like scroll | One full-screen console with mode layers |
| KPI tile row | Giant mono metrics embedded in the scene copy |

## The concept

**A wormhole sonar for packet evidence.** The aperture is both the subject and
the navigation. A canvas tunnel of elliptical rings, spiralling particles, a black
core, and a photon ring sits at the center of the screen. Nine gates orbit it. Each
gate retunes the tunnel and materialises a radial data field: capture signatures,
protocol wedges, hypothesis spokes, a rule constellation, a flow particle field, a
circular time spectrogram, transmission bands, or a convergence plate.

The interface language is a security instrument, not a presentation:

- Martian Mono station names and figures; Archivo briefs; IBM Plex Mono telemetry.
- Magenta is the active signal, amber is warning/attention, violet is analysis,
  cyan is benign. No teal surface.
- The key figure sits **inside the wormhole core** at roughly 5.4vw, so the eye has
  one focal point. The left column carries only the mode name, a short brief, and a
  compact context readout.
- Removed the decorative coordinate rails, duplicate side metrics, and scope label.
  The instrument frame, gates, and spectrum rail carry the structure.
- Hairlines, reticles, a live UTC clock, a mode lock, and a spectrum rail with a
  sweep cursor.
- Data detail is a scrollable instrument readout, not a card.

## The nine modes

| Mode | Radial field | Left readout |
| --- | --- | --- |
| Signal | 35 capture rays + composition arcs; 840 bins in the readout | compact corpus context |
| Captures | 35 radial capture bars | source, licence, hash, window, sensors, 24-bin volume, findings |
| Noise | six clickable log protocol wedges | kind share, talkers, ports |
| Hunt | five hypothesis spokes | full query, CV gate, findings |
| Rules | 12-node constellation in five family sectors | rule logic, params, SQL, matched events |
| Flow | 762 points on a duration/bytes polar field | filters, pinned flow, related findings |
| Time | 35 concentric ribbons × 24 bins; radial cursor | sweep, top captures, findings in bin |
| Argument | three transmission bands | each report opens full-text in an in-console reader |
| Contract | five nodes, two data edges, 26 event ticks | manifest, checks, provenance, events |

## The analyst layer

The console is not only a figure. It borrows the useful interaction density of
Penumbra and Apsis without copying their page structures:

- Command deck (`Ctrl K`) searches modes, 35 captures, 5 hunts, 12 rules, 3
  reports, and 26 cited events.
- Watch floor (`Q`) is a 29-finding triage queue with severity filters, search,
  and severity/newest/capture sorting.
- Focus mode (`F`) expands the aperture to the full viewport and hides the
  reading column and spectrum rail.
- Four clickable telemetry corners around the aperture jump to the corpus,
  captures, rules, and findings.
- Cross-evidence pivots turn finding rows into links to the capture or rule that
  supports them.
- The right analyst rail carries a live probe, watch-floor severity mix, family
  coverage, and corpus rhythm; each is a control.
- The spectrum trace changes shape per mode: stepped captures, hunt pulses, rule
  spikes, noise, sawtooth time, and contract nodes.
- Flow exports the current filtered sample as CSV.
- Captures carry provenance and an event-volume figure; hunts carry query,
  CV gate, evidence spread, and findings; rules carry parameters, SQL, finding
  spread, and matched events.
- Signal carries corpus rhythm and a family coverage matrix.
- Reports open in a viewport-bounded reader instead of leaving the console.
- The outer frame has a 36-tick scale, a slow sweep, and the core figure swaps
  with a short transition.

## Three moves that prove it

1. **The wormhole is the navigation.** The nine gates sit on the rim; the mode lock
   is a reticle at the center; the spectrum rail is a second tuning surface. The
   page is one instrument, not nine pages.
2. **The data is radial, not rectangular.** Every mode uses the same geometry and
   different data: sectors, spokes, wedges, nodes, particles, rings, ticks. No card
   grid, no panel row.
3. **The type is terminal-scale, not editorial.** The mode figure is the largest
   object on screen and sits at the wormhole centre; the title is secondary; the
   context is 14px mono with 12.5–13px secondary text. No serif, no paper. The
   screen reads as a console.

## What we will not do

- No left sidebar, card grid, KPI tile row, or top search.
- No teal control-surface palette.
- No paper, serif, or scroll presentation.
- No zero-byte flow scatter; the flow field uses 762 rows with real duration/bytes.
- No invented counts. The tunnel and scope are atmosphere; the instruments are data.
- No outbound links or commit references in the console. The ledgers and reports are
  combined into the instrument; the reader is the only place the long prose appears.
- No change to the corpus, rules, hunts, reports, or handoff evidence.

## Verification

- Nine gates, nine bands, nine layers, 35 signal rays, 762 flow points, 840 time
  bins, 26 contract events, 2 handoff edges, 7 checks, 3 in-console reports.
- Lighthouse accessibility 100; no console errors.
- No outbound links, no commit references, and no links into older page designs.
  Reports open in the reader; every ledger has its own readout in the console.
- No horizontal overflow at 320, 390, 768, 1024, 1440, or 1920.
- No text/diagram overlap across 21 viewports from 320×640 to 2560×1440. The
  mobile stage is measured between the active brief and readout and shrinks
  instead of colliding; the reader is viewport-bounded and scrolls internally.
- Keyboard mode switching and in-mode arrow selection; reduced-motion static tunnel.
- Fonts self-hosted; no third-party scripts or network requests.
