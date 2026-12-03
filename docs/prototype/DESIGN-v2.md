# Design - Limen signal deck v2

**Status:** proposal. The current dashboard is the pre-redesign site. This document defines the replacement. No template, CSS, JS, chart, data, parser, detection, report, or handoff change has been made. Nothing has been committed or pushed since the last public commit.

The name stays **Limen**. The thesis stays **the edge of the signal**. The design language is an electric citrus signal deck: poster-scale data typography, acid-lime traces, ultraviolet interference, and instruments that respond to the corpus.

## 1. Reference extraction

| Source | System extracted | Boundary |
| --- | --- | --- |
| Electric Lime can poster | Near-black field; acid lime; ultraviolet; ivory; compressed poster display; technical microcopy; outlined badge; grain and halftone; hard colour blocking; one loud hero | No can, bolt, "AMPLIFIED" layout, gradient lettering, product photo, or brand asset |
| Lemon / Leap into Freshness | Negative space; citrus-green secondary surface; rounded counterform; soft lime light; playful edge | No landscape, clouds, slice, character, or exact logo |

The first reference supplies the palette, type energy, microcopy, and texture. The second supplies the breathing room and a rounded counterform for the wordmark. The interface stays dark and instrumental; it does not become a juice ad or a light editorial page.

## 2. Tokens

### Palette

| Token | Value | Meaning | Contrast on `--field` |
| --- | --- | --- | --- |
| `--field` | `#07090A` | page ground | - |
| `--panel` | `#111514` | instrument surface | - |
| `--panel-2` | `#161C19` | inset / chart ground | - |
| `--line` | `#2B352E` | rules, axes, bezel | - |
| `--ink` | `#F4F0E5` | reading text | 17.52:1 |
| `--muted` | `#A7B5A9` | secondary text | 9.34:1 |
| `--dim` | `#7F8F82` | tertiary labels | 5.85:1 |
| `--lime` | `#C7FF2E` | signal / observed / benign | 16.89:1 |
| `--lime-soft` | `#E4FF9A` | benign fill, selected state | - |
| `--violet` | `#9B5CFF` | threshold / candidate / policy | 5.10:1 |
| `--magenta` | `#FF4D8D` | malicious | 6.36:1 |
| `--white` | `#FFFFFF` | maximum contrast, rare | - |

Semantics are fixed: lime = observed or benign; violet = candidate or policy; magenta = malicious; dim = no finding or absent; ivory = reading. Colour is never the only encoding; every state also has a label and a shape.

Chips use dark text on lime, violet, and magenta. The dark text is 5.10:1 or better on every fill. No lime text on a light surface.

### Type

| Role | Family | Weights | Use |
| --- | --- | --- | --- |
| Display | **Anton** (OFL) | 400 | KPI numerals, section numerals, poster headlines |
| UI | **Archivo** (OFL) | 400, 500, 600, 700 | navigation, labels, cards, controls |
| Telemetry | **IBM Plex Mono** (OFL) | 400, 500 | hashes, event ids, axes, microcopy |
| Reports | **Source Serif 4** (OFL) | 400, 600 | long-form prose |

Anton is the poster voice. Archivo is the instrument UI. Plex Mono is the provenance. Source Serif is the report. All are self-hosted; no font CDN.

Type scale:

| Token | Size | Line height | Tracking |
| --- | --- | --- | --- |
| `--display` | `clamp(4.5rem, 12vw, 12rem)` | 0.82 | -0.04em |
| `--h1` | `clamp(2.8rem, 6vw, 6rem)` | 0.90 | -0.02em |
| `--h2` | `clamp(1.9rem, 3.5vw, 3.5rem)` | 0.95 | -0.02em |
| `--h3` | `1.05rem` | 1.20 | 0 |
| `--body` | `0.95rem` | 1.55 | 0 |
| `--small` | `0.80rem` | 1.45 | 0 |
| `--caption` | `0.72rem` | 1.35 | 0.02em |
| `--micro` | `0.62rem` | 1.25 | 0.12em, uppercase |

Numbers use tabular figures. Display numerals are not sentences; they always carry a unit, denominator, and source.

### Grid and spacing

- 12 columns at 1440, 8 at 768, 4 at 390.
- Gutter: 24 px / 16 px / 12 px. Margins: 64 px / 32 px / 16 px.
- Maximum width: 1600 px. Baseline: 8 px.
- Asymmetry is deliberate: Overview 8/4, Survey 7/5, Detections 8/4, Flow Explorer 7/5. The full-bleed chart breaks the grid; the provenance rail stays inside it.
- Spacing scale: 4, 8, 12, 16, 24, 32, 48, 64, 96, 128.
- Touch targets: 44 x 44 px minimum.

### Surfaces and texture

- Matte panels, 1 px border, 2 px radius maximum.
- Registration crosses at panel corners; a 1 px lime or violet rule; occasional hard 4 px offset shadow.
- A low-opacity grain overlay (SVG fractal noise, 3-4%) and a halftone field on the signal hero only.
- No glassmorphism, no blurred panels, no soft ambient shadows.
- Provenance strips use real data: a hash strip is built from the first 16 hex characters of the actual SHA-256, not decorative bars.

### Wordmark and iconography

- Wordmark: `LIMEN` in Anton, tight tracking, with a 3 px lime threshold line cutting the `I`; the tagline `THE EDGE OF THE SIGNAL` in Plex Mono, wide-tracked.
- Mark: a vertical threshold line crossed by a three-point waveform. It is a signal spike, not the reference lightning bolt.
- Icons: 24 px grid, 1.5 px stroke, square caps, inline SVG, `currentColor`. Needed: pulse, threshold, packet, dial, graph, flow, matrix, copy, external, play, pause, filter, close, chevron, sort, check, alert.
- No icon font, no emoji as iconography, no copied reference assets.

## 3. Components

| Component | Contract |
| --- | --- |
| `instrument-panel` | mono header + status + body + source footer; registration marks; one primary action |
| `kpi` | display numeral, unit, denominator, source link, count-up; no fake trend |
| `chart-frame` | title, 20-25 word caption, "how to read" toggle, legend, table alternative |
| `annotation` | short mono label with a leader line to a data mark; no paragraph |
| `callout` | verdict + one-sentence reason + evidence link; coloured left rule |
| `evidence-chip` | `evt_...` with copy and "open in Flow Explorer" |
| `finding-card` | rule, family, severity, verdict; "why this is malicious" / "why this is benign"; benign control adjacent; metrics; evidence chips |
| `drawer` | right sheet 420 px, full-screen at 390; focus trap; `Esc` closes; URL state |
| `toolbar` | filter chips, search, select, sort; sticky; one line on desktop |
| `data-table` | sticky header, sortable, keyboard rows, virtualized in Flow Explorer |
| `segmented` | `All | Malicious | Benign-policy`, `Lime | Violet`; accessible radio group |
| `how-to-read` | `<details>` or popover; never always-visible prose |
| `progress` | report reading rail and timeline playhead; `aria-valuenow` |
| `schema-tree` | expandable JSON tree for the handoff; copy at every node |
| `status` | observed (lime), candidate (violet), malicious (magenta), validated (lime), policy (violet), absent (dim) |

## 4. Per-view interaction map

| View | Primary instrument | Data-driven interaction | Motion | Alternative / mobile |
| --- | --- | --- | --- | --- |
| **Overview** | Full-bleed corpus waveform + capture waterfall | Hover cursor names hour/capture/finding; click a spike filters the waterfall and opens the finding; KPI count-up; verdict split | Waveform draw 900 ms; one 10 s sweep; count-up 900 ms | SVG has a table of hours/captures; 390 stacks the waterfall under the path |
| **Captures** | Sortable capture ledger with a 24-bin density strip | Sort/filter; open drawer with licence, hash, window, sensor, parser, retention; copy hash/source; click a strip to open findings | Mini-strip draw 600 ms; drawer 180 ms | Cards at 390; drawer full-screen |
| **Survey** | Zoomable packet constellation + protocol donut | Hover point; wheel/pinch zoom; drag pan; filter by protocol/label; benign-only / malicious-only toggles | Donut arcs 800 ms; point fade 200 ms | First 20 points in a table; zoom controls at 390 |
| **Hunts** | Five instruments: periodicity dial, label histogram, lateral graph, exfil flow, JA3 matrix | Dial bins clickable and "play the beacon"; histogram threshold slider; graph node opens SMB events; flow packets toggle DNS2TCP/DNSCat2; matrix filters SNI/TLS | Dial sweep 10 s; histogram draw 700 ms; graph edges 900 ms; packets 1.2 s loop only while playing; matrix cells 200 ms | Each instrument has a table; slider and play controls are 44 px |
| **Detections** | Rule cards + finding workbench | "Why it fired" / "why it did not fire" toggles; family/verdict/control filters; benign control shown next to malicious finding; event ids link to Flow Explorer | Card reveal 180 ms; control bar fill 200 ms | Single-column cards; filters in a sticky toolbar |
| **Flow Explorer** | Virtualized event table + detail drawer | Keyboard row navigation; filter chips; copy event id; "show in timeline"; selected event in URL; finding link | Row highlight 120 ms; drawer 180 ms; table scroll virtualized | Full-screen drawer; table becomes a card list at 390 |
| **Timeline** | Scrubber with finding markers | Play/pause; brush selection; hover tooltip; zoom into a capture; "play the signal" steps findings in time order | Playhead 200 ms per step; marker pulse only while playing; no infinite loop | Scrubbable with arrow keys; marker list in a table |
| **Reports** | Contents rail + reading progress + inline evidence cards | Progress rail; "open finding" / "open flow"; evidence card hover; contents jump | Progress 120 ms; evidence card 180 ms | Contents collapses to a top sheet; body is intentionally static |
| **Handoff** | Schema tree + validation checklist | Expand the tree; copy alert/evidence/capture; "compare to Apsis v1"; checklist pass/fail; provenance drawer | Checklist draw 200 ms; tree expand 180 ms | Tree becomes accordions; checklist stacks |

Reports are the one place where the body is deliberately static: long-form reading should not move. It still has a data-driven progress rail, evidence cards, and open-finding/open-flow controls.

## 5. Motion

- UI state: 120-200 ms, `cubic-bezier(.2,.8,.2,1)`.
- Data draw: 600-1200 ms, `cubic-bezier(.16,1,.3,1)`.
- One ambient sweep, 8-12 s, only on the Overview waveform and the C2 dial. It pauses offscreen and under reduced motion.
- `transform`, `opacity`, SVG `stroke-dashoffset`, and CSS custom properties only. No width/height/top/left animation.
- Count-up starts at 0 and ends at the real value; the final text is present in the DOM for assistive tech.
- `prefers-reduced-motion`: no count-up, no sweep, no draw, no packet loop. The final chart, table, and numbers are visible.

## 6. Text rules

- One lede per view: 25-30 words maximum.
- One caption per figure: 20-25 words maximum.
- No paragraph above the fold. Long explanations go into a "how to read" `<details>` or `docs/`.
- Every KPI: `value + unit + denominator + source`. Example: `493,620 events / 493,620 normalized / data/manifest.json`.
- Every finding: a "why this is malicious" or "why this is benign" control, populated from the query, metrics, evidence, and the recorded benign alternative.
- Prefer annotations, callouts, and evidence chips over sentences.
- Report prose is the exception, and it is framed by a contents rail, progress, and evidence cards.

## 7. Responsive, keyboard, and accessibility

- **390:** one column; instruments stack; drawers full-screen; tap tooltips; 44 px targets; no horizontal page scroll; charts scroll only inside their frame.
- **768:** 8-column grid; two-up KPIs; compact toolbars; sticky header.
- **1440:** 12-column asymmetric grid; sticky provenance rail; hover and focus.
- Keyboard: skip link; 2 px lime focus; logical tab order; arrow keys in tables; `Enter` selects; `Esc` closes; URL preserves selection.
- Every chart has a table or text alternative. Every animated mark has a label. No color-only state.
- Contrast: all text tokens meet AA; chips use dark text on the accent fill; `--dim` remains above 4.5:1.
- Lighthouse 100 accessibility, best practices, and SEO on all nine views plus one report page. No console errors.

## 8. Social and release

- Render a 1200 x 630 OG image from the redesigned Overview.
- Add `og:image`, `og:image:alt`, `twitter:image`, `twitter:card=summary_large_image`.
- Add the favicon set (SVG, 32 px PNG, 180 px Apple touch) and `site.webmanifest`.
- Keep `robots.txt`, `sitemap.xml`, and `404.html`.
- Pin `requirements.txt` and `requirements-dev.txt` to exact versions.
- Add `ruff` to CI and run it.
- Expand the Lighthouse CI job to all nine views plus one report page.
- Keep the CSP, no third-party scripts, and no analytics.

## 9. What is replaced, and what is not

Replaced:

- `dashboard/templates/*.j2`
- `dashboard/assets/styles.css`
- `dashboard/assets/app.js`
- the chart rendering in `limen/site/build.py`
- the dashboard screenshots and the design section of the README, after approval

Not touched:

- `data/`, `capture/`, `limen/parse/`, `limen/detect/`, `reports/`, `handoff/`, `schema/`, `rules/`
- the public repository
- the name or the signal-observatory thesis

## 10. Acceptance checklist

- [ ] Every view has a data-driven interaction and an animation, or a documented reason to stay static.
- [ ] No view has a wall of text above the fold.
- [ ] Every chart has hover/tap context and a table/text alternative.
- [ ] Every KPI has unit, denominator, and source.
- [ ] Every finding has a why-malicious or why-benign control.
- [ ] 390 / 768 / 1440, keyboard, and reduced-motion checks pass.
- [ ] Lighthouse 100/100/100 on all nine views plus one report page.
- [ ] No console errors.
- [ ] CSP, no third-party scripts, no analytics.
- [ ] CI green, Pages green, screenshots refreshed, README and DESIGN updated.
- [ ] Commit and push only after explicit approval.
