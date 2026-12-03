# Design

Limen is a network signal workbench, not an eclipse and not an orbital workbench. The design language is an RF lab bench: matte instrument surfaces, hairline grids, calibrated axes, monospace telemetry, and one signal colour per state.

## Principles

1. **The data is the decoration.** No stock imagery, no orbital bodies, no glowing glass. The waterfall, the periodicity dial, the packet constellation, and the waveform lanes are the visual identity.
2. **One meaning per colour.** Cyan is observed or benign. Amber is a candidate or a policy finding. Red is malicious. Green is validated. Colour is never the only encoding; every chart has a label, a title, or a table.
3. **Instrument, not website.** Square corners, 1 px rules, fixed grids, measured numerals, and a single full-bleed instrument on each page.
4. **Accessible by construction.** The dark palette is checked for contrast, every chart has a text alternative, focus is visible, and motion is optional.

## Palette

| Token | Value | Use | Contrast on field |
| --- | --- | --- | --- |
| `--field` | `#0a0e0f` | page ground | - |
| `--panel` | `#101719` | instrument panel | - |
| `--panel-2` | `#0c1213` | inset, code, chart ground | - |
| `--line` | `#223033` | rules and axes | - |
| `--ivory` | `#f1ebdd` | primary text | 16.32:1 |
| `--muted` | `#8fa09d` | secondary text | 7.10:1 |
| `--dim` | `#748581` | tertiary labels | 5.00:1 |
| `--signal` | `#57e0d0` | observed / benign / focus | 11.99:1 |
| `--amber` | `#f0a63a` | candidate / policy | 9.44:1 |
| `--alarm` | `#e05b4f` | malicious | 5.34:1 |
| `--verified` | `#79d493` | validated | 10.76:1 |

Chips use dark field text on the signal, amber, alarm, and verified fills. The dark text is 5.34:1 or better on every fill.

## Type

| Role | Family | Weight | Notes |
| --- | --- | --- | --- |
| Display and UI | Archivo | 400, 600, 700 | tight tracking, large hero, uppercase mono micro-labels |
| Report prose | Source Serif 4 | 400, 600 | long-form reading at 1.7 line-height |
| Telemetry | IBM Plex Mono | 400, 500 | events, hashes, metrics, queries, axes |

The WOFF2 files are self-hosted in `dashboard/assets/fonts/`. The site uses `font-display: swap` and preloads the two most important faces. All three families are OFL; see `NOTICE.md`.

## Layout

- Maximum width 1280 px, 16-40 px gutter, 64 px background grid.
- Panels use a 1 px border, a 2 px corner, and small corner marks. No blur, no glass, no drop shadow.
- The hero is a two-column instrument on desktop: question on the left, corpus readout on the right.
- Tables are dense, scroll horizontally on small screens, and use tabular numerals for counts.
- The flow explorer is a two-column bench: table and a sticky inspector. On mobile the inspector stacks below.
- Reports use a 210 px contents rail and a 780 px reading column.

## Motion

Motion is instrument motion, not cinematic motion.

- UI state: 120-180 ms opacity and border transitions.
- Hero and panel entrance: a single 550 ms rise, no looping background.
- Charts: static SVG. Hover only changes opacity; every mark has a `<title>`.
- The waterfall and the dial are readable without motion. `prefers-reduced-motion: reduce` removes the entrance animation and all transitions.

There is no parallax, no starfield, no orbiting body, no auto-playing video, and no infinite animation.

## Charts

| Chart | View | Data | Text alternative |
| --- | --- | --- | --- |
| Capture waterfall | Overview | 24 normalized bins per capture, malicious share per cell | capture table with event counts and malicious bins |
| Periodicity dial | Hunts | inter-arrival histogram, 24 bins of 2.5 s, log-scaled radial bars | metrics line under the chart |
| DNS label distribution | Hunts | first-label length for DNSCat2 vs mDNS | mean and count in the adjacent panel |
| Packet constellation | Survey | sampled flows, bytes vs duration, log axes | first 20 rows in a table |
| Waveform lanes | Timeline | 24 bins per capture, finding chips | full capture table |
| Lateral graph | Hunts | SMB `atsvc` and rejected remote-service probe | finding tables |
| Handoff convergence | Handoff | capture → host → C2 + DNS, 26 event ids, 2 observed edges | 26-event table and edge table |

## Accessibility evidence

- WCAG 2.2 AA target; contrast ratios above are measured from the final tokens.
- Skip link, one `<main>`, one `<h1>` per page, ordered headings, labelled navigation, `aria-current="page"`, visible focus, and `aria-live` on the flow inspector.
- All decorative SVG is labelled with `<title>`; charts with data have a table alternative.
- The site has no third-party scripts and a restrictive Content-Security-Policy meta tag.
- Lighthouse on the nine views plus a report page: **100 accessibility, 100 best practices, 100 SEO**.
- Reduced-motion, 200% zoom, keyboard-only navigation, and narrow viewports were checked manually.

The screenshots in `docs/assets/dashboard-*.png` mirror the Limen dashboard at
1440 px wide. Regenerate them from `dashboard/console/shots/` after changing the
dashboard.

## What is deliberately absent

- No eclipse, corona, planet, orbit, or starfield imagery.
- No generic dashboard cards with gradients and drop shadows.
- No third-party analytics, fonts, or JavaScript.
- No live data; the dashboard is a static export of the committed run.
