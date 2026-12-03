# Concept - Limen signal deck v2

**Status:** design proposal. No template, CSS, JS, chart, corpus, parser, detection, report, or handoff change has been made. Nothing has been committed or pushed since the last public commit.

**Visual prototype:** [`docs/prototype/signal-deck.html`](prototype/signal-deck.html) — a clickable mock of all nine views for approval. It is a design artifact, not the production build.

**Name:** keep **Limen**. The electric-lime palette is a visual layer; the thesis is still the threshold, the edge of the signal. The reference posters do not suggest a stronger name, and a rename would break the portfolio trilogy.

## What the references give us

| Reference | Extract | Do not copy |
| --- | --- | --- |
| **Electric Lime can poster** | Black field, acid lime, ultraviolet, white; poster-scale compressed type; technical microcopy at the edge; outlined badge; grain and halftone; hard colour blocking; high contrast; one loud product hero | The can, the lightning bolt, the word "AMPLIFIED", the gradient lettering, the product photography, the exact layout |
| **Lemon / Leap into Freshness** | Generous negative space; a citrus-green secondary surface; a rounded wordmark counterform; soft lime light; a playful edge | The lemon landscape, clouds, slice, tiny character, exact logo, or any surreal scene |

The synthesis is **not a juice ad and not an editorial report**. It is the energy of the first poster applied to an RF bench: black instrument surfaces, acid-lime signal traces, ultraviolet interference, oversized data numerals, technical provenance microcopy, and instruments that respond to the corpus.

## The direction

**An electric citrus signal deck.**

- The field is near-black. Lime is the signal. Ultraviolet is the threshold and the candidate state. Hot magenta is the malicious call. Ivory is the reading text. The palette is loud in the data and disciplined in the chrome.
- The type is poster-scale where the number matters and monospace where the provenance matters. A huge Anton numeral is a measurement, not a headline.
- The layout is an instrument bench, not a stack of slides: a full-bleed waterfall, a periodicity dial, a packet constellation, a scrubber, a graph, a schema tree. Panels are 1 px, square, and marked with registration crosses.
- The data is the decoration. There is no giant hero headline with a paragraph under it. The hero is a waveform built from the corpus.

## Three visual moves that prove the direction

### 1. The signal hero is a waveform, not a headline

The Overview opens on a full-bleed **corpus waveform**: per-hour event density, lime for observed traffic, violet for the noise floor, hot-magenta finding spikes. A vertical cursor follows the pointer; a tooltip names the hour, capture, event count, and finding. Clicking a spike filters the waterfall and opens the finding.

The wordmark sits small in the instrument corner, not as a billboard. The page title is a small mono label and an accessible `h1`; the visual is the data. This is the single move that makes the dashboard feel like a signal deck rather than a report.

### 2. Poster-scale data typography, with technical microcopy as the bezel

Big numbers use **Anton**, compressed and tight, at 6-13 rem. Labels use **IBM Plex Mono** at 9-11 px, uppercase, wide-tracked. The metadata rail uses the same mono voice as a hash strip: capture id, parser, window, source. Registration marks, a barcode-like hash strip, and a 1 px lime/violet rule replace card shadows.

The result is the energy of the poster without copying its product shot: the number is the hero, the microcopy is the instrument label, and every value carries its unit, denominator, and source.

### 3. Every chart is a console, not an illustration

- The **capture waterfall** is a grid of inspectable cells, not a static SVG.
- The **periodicity dial** has a slow sweep, clickable bins, and a "play the beacon" step-through.
- The **packet constellation** zooms, pans, and filters.
- The **timeline** is a scrubber with a brush, finding markers, and a play control.
- The **handoff** is a schema tree and a pass/fail checklist, not three JSON blobs.

Every instrument has hover/tap context, a keyboard path, a table or text alternative, and a "how to read this" toggle. The motion is data-driven: the sweep stops on a bin, the packets move along a measured flow, the graph edges draw from observed events.

## What we will not do

- No giant hero headline, paragraph, and static SVG.
- No wall of prose above the fold; one lede of 25-30 words, captions of 20-25 words, everything else in `<details>`, tooltips, or docs.
- No copy of the energy-drink brand, can, lightning bolt, "AMPLIFIED" layout, gradient lettering, product photography, lemon landscape, clouds, slice, character, or exact logo.
- No neon-on-neon contrast failure; lime is a signal, not a background wash. The field stays dark.
- No infinite decorative loops except one slow, meaningful sweep; no parallax, starfield, orbiting bodies, or stock motion.
- No third-party scripts, fonts, CDN, analytics, or cookies. No new repository.
- No changes to the corpus, parsers, detection engine, reports, or handoff.
- No fabricated data or decorative numbers. Every animation is bound to a real event, count, or finding.
- No change to the name or the signal-observatory thesis.

## Data and text rules

- Every KPI shows **unit + denominator + source**: `493,620 events / 493,620 normalized / data/manifest.json`.
- Every figure has one caption of 20-25 words. The long explanation lives in a "how to read this" panel or a doc link.
- Every finding has a **"why this is malicious"** or **"why this is benign"** control, populated from the rule query, metrics, evidence, and the recorded benign alternative.
- Every evidence chip is an `evt_...` link to the Flow Explorer. Every capture reference opens the capture drawer.
- Long prose is allowed only in Reports and in the handoff case/response, and even there it is framed by an evidence card, a contents rail, and a progress bar.

## Motion

| Layer | Budget | Notes |
| --- | --- | --- |
| UI state | 120-200 ms | hover, focus, chip, drawer, toggle |
| Data draw | 600-1200 ms | waveform, dial, arcs, graph edges, count-up |
| Ambient sweep | 8-12 s, one | the only infinite motion; pauses offscreen and in reduced motion |
| Reduced motion | 0 ms | final state contains all information |

Motion uses `transform`, `opacity`, and SVG stroke draws. No width/height/top/left animation. No layout thrash. Every animation has a reduced-motion final state.

## Responsive, keyboard, accessibility

- **390:** single column, full-screen drawers, tap tooltips, 44 px targets, horizontal scroll only inside a table wrapper.
- **768:** 8-column grid, two-up KPIs, chart controls collapse into a compact toolbar.
- **1440:** 12-column asymmetric grid, sticky provenance rail, hover and focus states.
- Keyboard: skip link, visible lime focus, `Tab` order, arrow keys in tables, `Enter` selects, `Esc` closes drawers, URL preserves the selected event.
- Every chart has a table or text alternative. Every interactive SVG has a label and a keyboard path.
- Target: Lighthouse 100 accessibility, best practices, and SEO on all nine views plus one report page. No console errors.

## Social and release extensions

- A 1200 x 630 OG image rendered from the redesigned Overview, with `og:image`, `og:image:alt`, `twitter:image`, and `twitter:card=summary_large_image`.
- A real favicon set: SVG mark, 32 px PNG, 180 px Apple touch icon, web manifest.
- Keep `robots.txt`, `sitemap.xml`, and the 404.
- Pin `requirements.txt` and `requirements-dev.txt` to exact versions.
- Add `ruff` to CI and run it.
- Expand the Lighthouse CI job to all nine views plus one report page.
- Keep the CSP, no third-party scripts, and no analytics.

## Approval gate

This is Phase 0. I will not replace the templates, styles, script, or chart renderer until this direction is approved. I will not commit or push the redesign before approval.

The next step after approval is Phase 1: replace the dashboard, not restyle it. The corpus, parsers, detection engine, reports, handoff, and public repository stay untouched.
