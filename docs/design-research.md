# Limen v3 - design research and direction

**Status:** prototype research. This document precedes `signal-deck-v3.html`. It changes no
production template, CSS, JS, data, rule, hunt, report, or handoff. Nothing is committed.

**Name:** Limen. Latin for threshold: the point where a signal becomes perceptible. The v3
system treats the dashboard as an instrument tuned to that threshold, not a report about it.

## Method

Pinterest was the first surface, then the pins were opened, their images downloaded, and each
image inspected directly. No image-description model was available in this session, so the
evidence table below is written from direct inspection of the five files in
`%TEMP%\limen-refs\ref-1.jpg` to `ref-5.jpg`.

Search families: sound-wave poster, waveform interference, particle wormhole, black-hole and
tesseract poster, Japanese vertical typography, iridescent chrome / liquid metal.

| # | Pin | What the image actually is |
| --- | --- | --- |
| 1 | [Waves of Sound poster series](https://it.pinterest.com/pin/waves-of-sound-poster-series--27303141461754157/) | White field. Enormous CMYK + green wedges converge off-centre into a bullseye of thin concentric outlines at the right edge. Outlined display type with offset shadow sits inside the colour planes. |
| 2 | [Moire wave tutorial](https://www.pinterest.com/pin/584201382890508250/) | Fine parallel lines form a ribbon that phase-shifts from teal to blue to magenta. Three clean sine curves in red and blue show the phase relationship. Numbered steps on white. |
| 3 | [Particle wormhole tutorial](https://www.pinterest.com/pin/428123508350593968/) | Black field. Thousands of white-silver hairline particle trails spiral into an off-centre dark hole. Bright particle dots ride the streaks. One orange tutorial badge. |
| 4 | [Interstellar tesseract poster](https://www.pinterest.com/pin/539235755384394524/) | Black field. Giant white didone title, fine-line tesseract/lens diagram, dust specks, and vertical equations in the right margin. Editorial, not interface. |
| 5 | [Metal Blobs cover](https://www.pinterest.com/pin/1148206867532168698/) | Pale grey field. A blue-white chrome organic form, black grotesk "METAL" and a script "BLOBS", a hairline rule through the word, oversized 8K / 64 numerals. |

## Evidence table

| Reference | Attention | Structure | Typography | Colour | Texture / surface | Motion | What to take |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | One convergence point pulls the eye | Radial wedges, off-centre target | Outlined poster caps | Saturated CMYK against white | Flat ink, no shadow | Implied | Convergence as composition; type inside the field |
| 2 | The line field, then the phase | Wave ribbon over phase plots | Small numbered labels | Teal to magenta through blue | Hairline density | Implied interference | Many fine lines make material and depth |
| 3 | The dark hole, then the streaks | Off-centre spiral, vast negative space | Tiny badge only | Monochrome plus one accent | Particle trails, dust | Inward flow | A vortex built from particles, not a stock spiral |
| 4 | The title, then the diagram | Diagram under a giant serif | Didone display + vertical equations | White on black | Line art + dust | Still | Giant editorial serif with vertical marginalia |
| 5 | The chrome form | Form overlapping type | Grotesk + script + giant numerals | Cool chrome on warm grey | Iridescent metal | Still | Materia as a material, numerals overlapping the form |

## Direction

**Event Horizon / Materia.** A frequency-tuned observatory at the edge of the signal.

The page is a dark field with a particle wormhole at the edge of sight. Nine stations sit on a
frequency rail, like a receiver dial. Selecting a station retunes the vortex, the accent, and a
vertical Japanese annotation, then brings one scene into focus. The editorial layer is bone
paper: an enormous Instrument Serif headline, a single italic accent, one giant figure, a short
lede. The data layer is IBM Plex Mono, but small only where it is provenance, never for the main
reading. Chrome and spectral light provide the Materia surface.

Palette: void `#05060A`, bone `#F1EDE3`, spectral cyan `#59F2E3`, violet `#8B5CF6`, vermilion
`#FF5A3C`, amber `#F5B94A`. Type: Instrument Serif (display and italic), Space Grotesk (UI and
reading), IBM Plex Mono (data and provenance).

### Three moves that prove it

1. **The frequency rail is the navigation.** Nine stations are a tuner, not a sidebar: `40 Hz` to
   `9.6 kHz`, each mapped to one production view. The active station carries the scene index,
   accent, vertical annotation, and vortex geometry. Arrow keys and number keys retune.
2. **The event horizon is the atmosphere, and it responds to data.** A canvas vortex of fine
   particle trails sits behind every scene. Its centre, radius, spin, and colour are set per
   station. The overview adds a chrome Materia ring. Reduced motion gets one static frame.
3. **One instrument per scene, at poster scale.** Each view has one headline, one lede, one
   instrument, and one provenance line. The capture spectrum, flow particle field, rule
   constellation, waveform timeline, report argument, and handoff convergence are spatial
   instruments. Detail lives in an inspector, a disclosure, or a link to the production view.

### What we will not do

- No copy of the CMYK wedge poster, the tutorial UI, the orange badge, the Interstellar title or
  dust, or the blob render.
- No conventional sidebar, card grid, KPI tile row, or dashboard chrome.
- No tiny type for the main reading. Mono is for data labels, not paragraphs.
- No decorative numbers. Every figure, bar, point, ribbon, rule, event, and check is bound to the
  corpus or the delivered handoff.
- No infinite decorative loops. The vortex is slow and low-contrast; one sweep at a time.
- No third-party scripts, fonts, CDNs, analytics, or cookies. Fonts are self-hosted.
- No change to data, rules, hunts, reports, or handoff evidence.

## Nine stations

| # | Station | Production view | Instrument |
| --- | --- | --- | --- |
| 01 | Signal | Overview | 35-capture spectrum, composition mix, largest figure |
| 02 | Captures | Captures | Capture ladder + full spectrum + capture inspector |
| 03 | Noise | Survey | Flow particle field, talkers, ports |
| 04 | Hunt | Hunts | Five hypothesis bands with rule and finding detail |
| 05 | Rules | Detections | Five-family constellation with rule inspector |
| 06 | Flow | Flows | Flow particle field with verdict filters and inspector |
| 07 | Time | Timeline | 35 ribbon waveforms over normalized capture time |
| 08 | Argument | Reports | Three editorial report entries with contents |
| 09 | Contract | Handoff | Convergence figure, 26 event chips, checks, provenance |

## QA

- Layout at 390, 768, 1024, 1440, and 1920 px; no horizontal overflow.
- Keyboard: skip link, station rail with arrows/Home/End, number keys, scene focus, all
  instruments reachable, visible focus.
- `prefers-reduced-motion`: no canvas animation, no sweep, no entrance translation.
- Screen-reader structure: one `h1`, one `h2` per scene, labelled instruments, text alternatives.
- Contrast: bone on void, accent used for large text and marks; mono labels at 11 px or larger.
- Zero console errors; local fonts load; no network requests.
- Screenshots at 390, 768, and 1440 for approval. Production files untouched.
