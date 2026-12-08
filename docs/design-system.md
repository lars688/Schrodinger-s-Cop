# Design system of the side panel

This is how the side panel of Schrödinger’s Cop looks and behaves, and how to build
more of it so that a new part cannot be told from an old one. It is written for the
people who change the panel. The principles and the requirements behind it are in
[CX and UX principles](ux-principles.md).

The system has three layers. Each layer uses only the one before it.

| Layer | What it is | Where it lives |
| --- | --- | --- |
| Tokens | Every colour, type size, space, radius, size and duration, by name | [extension/panel/tokens.css](../extension/panel/tokens.css) |
| Components | A class, or a small function that builds one piece of the panel | [extension/panel/panel.css](../extension/panel/panel.css), and the helpers in [extension/panel/dom.js](../extension/panel/dom.js), [extension/panel/format.js](../extension/panel/format.js) and [extension/panel/gauge.js](../extension/panel/gauge.js) |
| Patterns | How components are put together into a view | This document, and the views under [extension/panel/](../extension/panel/) |

[test/unit/design-system.test.mjs](../test/unit/design-system.test.mjs) keeps the three
in step: it fails when the stylesheet gives a colour, a type size or a duration a value
of its own, when a token is not used or not listed here, when a colour pair this
document allows loses its contrast, and when this document names a token or a class
that does not exist.

## The look in one paragraph

The panel is an instrument, not a dashboard. After a recording it shows **one dial, one
word, one sentence and two numbers**, and everything else is one step away. A third
number shows only when it has something to count. The page is
a quiet grey canvas with white cards on it. Blue is the colour of what you can do. Red,
yellow, grey and green are the colours of what was observed, and they are used for
nothing else. Every state is said three times: with a shape, with a word and with a
colour.

## Rules that hold everywhere

1. **A value has one home.** A colour, a type size, a weight, a radius, a shadow or a
   duration is written in the token file and nowhere else. The stylesheet uses the name.
2. **Space comes from the scale.** The only lengths the stylesheet writes itself are a
   hairline (`1px`), the least width of a grid column, the largest size of a dialog or a
   preview, and coordinates inside a drawing.
3. **No inline style and no inline script.** The extension pages run under the default
   content security policy of Manifest V3. Build elements with `h()` and drawings with
   `s()`. A value that differs per element is set as a custom property through the
   CSSOM, and the stylesheet decides what to do with it. The needle of the dial is the
   example: the script sets `--gauge-angle`, the stylesheet turns the needle.
4. **Colours are hex pairs.** A colour token is `light-dark(#light, #dark)`. The
   contrast checks read hex only.
5. **Chrome 125 and later.** `light-dark()`, `@starting-style`, `text-wrap` and the
   individual transform properties are used without a fallback.
6. **A state is never told by colour alone.** See [Evidence states](#evidence-states).
7. **Only the key exchange decides a colour.** Certificate, Content Security Policy
   (CSP), Subresource Integrity and policy-pack data never change the colour of an
   endpoint or the outcome of a recording.

## Foundations

### Colour

All values are in the token file as a light and a dark value. The panel follows the
colour scheme of the browser.

**Surfaces**, from the page up to what lies on a card:

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| `--canvas` | `#f4f6fa` | `#0f1218` | The page behind the cards |
| `--bg` | `#ffffff` | `#171b23` | Cards, controls, the header |
| `--surface` | `#eef1f6` | `#1f242e` | A quiet area on a card: the hero of the summary, a hovered control, a notice |
| `--surface-2` | `#e3e7ee` | `#2a303c` | A tag |

**Text and lines:**

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| `--text` | `#141925` | `#e9ecf2` | Text |
| `--muted` | `#4a5361` | `#aab2c0` | Secondary text: hints, labels, units |
| `--border` | `#d5dae3` | `#343b48` | A line that separates or decorates. It does not have to be seen to use the panel |
| `--border-strong` | `#6f7887` | `#7d8798` | The boundary of a control. Keeps 3:1 |

**Action and brand:**

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| `--accent` | `#1f4fd8` | `#8fb0ff` | What you can do: the primary button, a link, the selected tab, the recording indicator |
| `--accent-hover` | `#1a40b0` | `#adc5ff` | The primary button under the pointer |
| `--accent-text` | `#ffffff` | `#0d1220` | Text on the accent colour |
| `--accent-bg` | `#eaf0ff` | `#1b2540` | The control strip |
| `--brand` | `#1b2a5c` | `#c5d1f5` | The needle and the hub of the dial |
| `--focus` | `#1f4fd8` | `#8fb0ff` | The focus ring |

**Evidence states.** Each state has four tokens: the colour for text and icons, a tint
to put behind them, a line around the tint, and a fill for drawings.

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| `--red` | `#a8201a` | `#ff9c94` | Red and Inconsistent endpoints, Failed, an error, a destructive action |
| `--red-bg` | `#fdecea` | `#3a1a18` | Tint |
| `--red-border` | `#e9a59f` | `#7a332d` | Line around the tint |
| `--red-fill` | `#cf3a30` | `#f0776d` | The red part of the dial |
| `--warn` | `#7a4a00` | `#ffd27a` | Intercepted endpoints, Needs investigation, a warning |
| `--warn-bg` | `#fff4d6` | `#3a2c0c` | Tint |
| `--warn-border` | `#dfbb5e` | `#7a5f1c` | Line around the tint |
| `--warn-fill` | `#b97d00` | `#e9b949` | The intercepted part of the dial |
| `--unknown` | `#4d5563` | `#aab2c0` | Unknown and Not observed endpoints, Inconclusive |
| `--unknown-bg` | `#eceef2` | `#262b36` | Tint |
| `--unknown-border` | `#b9c0cc` | `#4a5262` | Line around the tint |
| `--unknown-fill` | `#7c8595` | `#8892a3` | The part of the dial that was not judged |
| `--green` | `#0f6b3c` | `#7fd6a4` | Green endpoints, Passed, a confirmation |
| `--green-bg` | `#e6f4ec` | `#15301f` | Tint |
| `--green-border` | `#9bcfb2` | `#2c6344` | Line around the tint |
| `--green-fill` | `#1f8a52` | `#4fbf86` | The green part of the dial |

**Elevation.** Two shadows, and the veil behind a dialog. The last two digits of these
values are the opacity.

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| `--shadow-near` | `#10182814` | `#00000073` | The close part of a shadow |
| `--shadow-far` | `#10182814` | `#00000059` | The wide part of a shadow |
| `--backdrop` | `#00000073` | `#000000a6` | Behind a dialog |

| Token | Value | Use |
| --- | --- | --- |
| `--shadow-card` | `0 1px 2px var(--shadow-near), 0 4px 12px var(--shadow-far)` | A card on the canvas |
| `--shadow-raised` | `0 2px 4px var(--shadow-near), 0 8px 20px var(--shadow-far)` | A dialog, and a tile under the pointer |

**What may go on what.** These pairs are checked in both schemes. Anything else is not
part of the system: add the pair to the test before you use it.

| Foreground | On | Least contrast |
| --- | --- | --- |
| `--text`, `--muted` | `--canvas`, `--bg`, `--surface`, `--surface-2`, `--accent-bg` and every state tint | 4.5:1 |
| `--accent` as text | `--canvas`, `--bg`, `--surface`, `--accent-bg` | 4.5:1 |
| `--accent-text` | `--accent`, `--accent-hover` | 4.5:1 |
| A state colour (`--red`, `--warn`, `--unknown`, `--green`) | `--canvas`, `--bg`, `--surface` and its own tint | 4.5:1 |
| `--border-strong`, `--focus`, `--accent`, `--brand` as a line or a shape | `--canvas`, `--bg`, `--surface`, `--accent-bg` | 3:1 |
| A state fill (`--red-fill` and the others) | `--bg`, `--surface` | 3:1 |

Rules for colour:

- A state colour means evidence. Do not use red to draw attention to a button, and do
  not use green for “done” in a place where it can be read as a verdict.
- One state colour never sits on the tint of another.
- The lines around a tint (`--red-border` and the others) decorate. They are below 3:1
  on purpose. A control gets `--border-strong` or the state colour itself.
- `--brand` is for the needle. It is not a second accent.

### Type

One family for text and one for what is read letter by letter: hostnames in a list of
addresses, rule IDs, identifiers. Sizes are named by role and are in rem, so the font
size a person sets in the browser is kept. The sizes in px are those at the default of
16 px.

| Token | Value | Use |
| --- | --- | --- |
| `--font-sans` | `system-ui, -apple-system, "Segoe UI", Roboto, sans-serif` | Text |
| `--font-mono` | `ui-monospace, Consolas, monospace` | Rule IDs, addresses, identifiers |
| `--font-micro` | `0.6875rem` | 11 px. An eyebrow, a tag, an address |
| `--font-caption` | `0.75rem` | 12 px. Hints, labels, the foot of a tile |
| `--font-body` | `0.8125rem` | 13 px. Text |
| `--font-label` | `0.875rem` | 14 px. The label of a large control, a domain |
| `--font-title` | `1rem` | 16 px. The title of a view or a card |
| `--font-heading` | `1.25rem` | 20 px. The title of the start card |
| `--font-display` | `1.75rem` | 28 px. The outcome |
| `--font-metric` | `2.25rem` | 36 px. A number that leads: a tile, the live count |
| `--weight-regular` | `400` | Text |
| `--weight-strong` | `600` | Labels, summaries, what a row is about |
| `--weight-heavy` | `700` | The outcome, numbers that lead, badges |
| `--leading-tight` | `1.1` | Display and metric sizes |
| `--leading-snug` | `1.3` | Titles |
| `--leading-body` | `1.45` | Text |
| `--tracking-tight` | `-0.02em` | Display and metric sizes |
| `--tracking-caps` | `0.06em` | Text in capitals |

Rules for type:

- Sentence case everywhere. Capitals are for the eyebrow (`.eyebrow`) and the small
  group labels, and they are made by the stylesheet, never typed.
- The outcome and other text a test reads are not put in capitals.
- Numbers that are compared or that change use tabular figures.
- A long hostname or address may break anywhere; it never makes the panel scroll
  sideways.

### Space

| Token | Value | Use |
| --- | --- | --- |
| `--space-2xs` | `2px` | Between a label and its value |
| `--space-xs` | `4px` | Inside a badge; between an icon and its word |
| `--space-s` | `6px` | Between the parts of a control |
| `--space-m` | `8px` | Between related items |
| `--space-l` | `12px` | The padding of the panel and of a card section; between cards |
| `--space-xl` | `16px` | The padding of a card that stands alone |
| `--space-2xl` | `24px` | Around the outcome |

### Shape

| Token | Value | Use |
| --- | --- | --- |
| `--radius-s` | `4px` | A tag, a tab |
| `--radius-m` | `6px` | A control, a notice, a row |
| `--radius-l` | `10px` | A card, a tile, a dialog |
| `--radius-full` | `999px` | A badge, a chip |
| `--line` | `1px` | A line |
| `--line-strong` | `2px` | The focus ring, a risk notice |
| `--indicator` | `3px` | The selected tab, the top of the live card |
| `--stripe` | `5px` | The state stripe at the start of a row |

### Size

| Token | Value | Use |
| --- | --- | --- |
| `--target-min` | `24px` | The least size of anything that can be pressed (WCAG 2.2, 2.5.8) |
| `--control` | `28px` | The height of a button or a field |
| `--control-l` | `36px` | The height of an action that leads: start, stop, export |
| `--icon` | `16px` | An icon |
| `--icon-l` | `20px` | The icon of a tile or a headline |
| `--icon-xl` | `26px` | The icon of the outcome |
| `--dot` | `10px` | The state dot of the recorder |
| `--gauge-width` | `240px` | The dial at its widest |
| `--panel-min` | `300px` | The least width the panel is laid out for |

### Motion

Motion says that something changed and where. Nothing moves when the person asked for
reduced motion: every transition and animation is inside
`prefers-reduced-motion: no-preference`.

| Token | Value | Use |
| --- | --- | --- |
| `--motion-fast` | `120ms` | Hover and press |
| `--motion-base` | `180ms` | A chevron that turns, an arrow that moves |
| `--motion-slow` | `600ms` | The needle of the dial finding its place |
| `--motion-pulse` | `1600ms` | The dot that pulses while recording |
| `--ease-out` | `cubic-bezier(0.2, 0, 0, 1)` | Every transition |

### Icons

Icons are drawn on a 16 by 16 grid with a line of 1.6 and round ends, in the colour of
the text beside them. `icon(name)` builds one. An icon never stands alone: it has a
word next to it, or the control it is in has a name. Icons are hidden from assistive
technology.

| Icon | Shape | Stands for |
| --- | --- | --- |
| `red` | Circle with a cross | Red; Failed |
| `inconsistent` | Circle with a not-equal sign | Inconsistent |
| `intercepted` | Diamond with an exclamation mark | Intercepted; Needs investigation |
| `unknown` | Circle with a question mark | Unknown |
| `not-observed` | Circle with three dots | Not observed |
| `incomplete` | Circle with a bar | Not judged; Inconclusive |
| `excluded` | Empty circle | Not a network request |
| `green` | Circle with a check mark | Green; Passed |
| `warn` | Triangle with an exclamation mark | A warning; a bad CSP; a certificate with a block date |
| `unprotected` | Padlock with the shackle open | Unprotected now: a red endpoint with no encryption or a certificate problem |
| `shield` | Shield | A good CSP |
| `info` | Circle with an i | Information |
| `record`, `stop` | Ring with a dot; square | Start and stop a recording |
| `download`, `arrow`, `chevron`, `pulse` | | Export; go to; open and close; live |

## Evidence states

The panel reports three kinds of result. Each has its own words, and every value has a
shape, a word and a colour. The words come from the core library; do not write them
again in the panel.

**The state of an endpoint** is drawn by `stateBadge(state)`:

| State | Colour | Line of the badge | Icon |
| --- | --- | --- | --- |
| Red | red | solid | `red` |
| Inconsistent | red | double | `inconsistent` |
| Intercepted | yellow | dashed | `intercepted` |
| Unknown | grey | solid | `unknown` |
| Not observed | grey | dotted | `not-observed` |
| Green | green | solid | `green` |
| Not a network request | grey | none | `excluded` |

States that share a colour differ in the line of the badge and in the icon, so they can
be told apart without the colour and in forced colours.

**Unprotected now** is a word within red, not a state and not a colour. A Red or
Inconsistent endpoint has it when its rules include `R-CLEARTEXT` (no encryption) or
`R-CERT` (a certificate problem): nothing, or nothing trustworthy, protects what it
carries today, while the other red endpoints are encrypted and can be recorded now and
decrypted later. It is drawn as a tag beside the badge, `.tag-unprotected`, with the
`unprotected` icon and the words “Unprotected now”, in the red of the badge. The badge,
the stripe, the count of red endpoints, the dial and the outcome stay as they are.
`unprotectedRuleOf(endpoint)` in the core library decides it, and the words come from
there: `UNPROTECTED_LABEL`, `UNPROTECTED_REASON` and `UNPROTECTED_EXPLANATION`.

**The outcome of a recording** is drawn by the summary card:

| Outcome | Colour | Icon | Decided by |
| --- | --- | --- | --- |
| Failed | red | `red` | Any Red or Inconsistent endpoint |
| Needs investigation | yellow | `intercepted` | No red, and an Intercepted endpoint |
| Inconclusive | grey | `incomplete` | No red, none intercepted, and an endpoint that was not judged |
| Passed | green | `green` | Every endpoint is Green |

**The page verdict** (Red: Broken chain, Amber: Weak passive links, Grey: Evidence
incomplete, Green: Chain holds) uses the same four colours, with `.badge-page-red`,
`.badge-page-amber`, `.badge-page-grey` and `.badge-page-green`.

What says how urgent or what kind something is, and not how it was judged, has no
state colour: roles, data tiers, priorities, certificate and CSP tags are black on
white and differ in weight and line.

## Components

Each component is listed with what it is for, the classes it is made of, and the rules
for using it. Build elements with `h()`; a class named here is styled in the
stylesheet.

### Tabs

The four views: Record, History, Compare, Settings.

- Made of: `.tabs` with one `button` per view that has `role="tab"`.
- The selected tab has a line of `--indicator` in the accent colour under it and
  `aria-selected="true"`. The arrow keys move between tabs.
- The panel does not repeat the name and the icon of the product. Chrome draws them
  above the panel.

### Control strip

The state of the recorder in words, and the one action that changes it. It is the same
strip off and on, so the eye finds it in the same place.

| State | Made of | Says | Action |
| --- | --- | --- | --- |
| Off | `.control-strip` with `.off-state` and `.state-dot`, at the top of the Record view | “Recording is off. No debugger is attached.” | `button.start`, the primary button |
| On | `.recording-bar` with `.rec-dot`, `.rec-text` and `.elapsed`, in the header on every tab | The domain and the time that has passed | `button.stop` |

- There is exactly one Start button in the panel, and none before the first-run notice
  is confirmed.
- The strip is blue, not red. Recording is something the person does, not a finding.
- The time is a `role="timer"`. The dot pulses only when motion is allowed.

### Status line

One line under the tabs that says what just happened, such as “Recording stopped:
user.” `announce(text, kind)` writes it.

- Made of: `.status`, and `.status-error` for an error.
- It is a live region: a screen reader reads it without the focus moving.
- It clears itself. Anything a person must act on does not go here; it goes in a
  notice or a dialog.

### Button

| Variant | Class | Use |
| --- | --- | --- |
| Default | `button` | Every action that is not the main one |
| Primary | `button.primary` | The one main action of the state the view is in: Start when the recorder is off, Stop recording while it runs. A second primary button is only in a dialog |
| Danger | `button.danger` | An action that deletes. Always confirmed in a dialog |
| Link | `button.linklike` | An action inside a sentence |
| Large | `button.start`, `.live-stop`, and the buttons in `.export-row` | An action that leads, at `--control-l` |

- A label is a verb and what it acts on: “Start recording this tab”, “Export CBOM”,
  “Review red endpoints”.
- An icon goes before the label. A button with an icon only needs an accessible name.
- A button that is busy keeps its place and gets `aria-disabled="true"`; it is not
  removed.
- Least size `--target-min` in both directions; the default height is `--control`.

### Field

`field(label, control, { hint, inline })` builds a labelled control.

- Made of: `.field` with a `label`, the control and an optional `.hint`. `.field-inline`
  puts a checkbox before its label.
- Every control has a visible label. A hint is tied to the control with
  `aria-describedby`.
- A group of fields in a row: `.row`. A group of buttons: `.toolbar`.

### Badge

A state in a pill: icon, word, colour, line. `badge(verdict)` and `stateBadge(state)`
build it.

- Made of: `.badge` with `.badge-red`, `.badge-green`, `.badge-unknown`,
  `.badge-incomplete` or `.badge-excluded`.
- Do not build a badge by hand and do not change its word: the label comes from the
  core library.

### Tag

A fact about a thing in a small box: a role, a data tier, a rule ID, a priority.

- Made of: `.tag`, with `.tag-role`, `.tag-tier`, `.tag-rule`, `.tag-priority`,
  `.tag-finding`, `.tag-cert`, `.tag-csp`, `.tag-via` and others.
- A tag has no state colour, except two, both in red on the red background:
  `.tag-data`, which marks a red endpoint that carried data and a step of a journey
  that can have a side effect when replayed, and `.tag-unprotected`, which marks a red
  endpoint that is unprotected now.
- `.tag-unprotected` is the one tag with an icon, `unprotected`, before its words, and
  a line around it in its own colour: the two red tags can stand on one row, and the
  icon and the line tell them apart without the colour and in forced colours. Build it
  with `unprotectedTag(rule)` in `results.js`; with a rule, its tooltip says which of
  the two it is.
- Rule IDs and identifiers use `--font-mono`.

### Notice

Something the person should know before going on.

| Variant | Class | Use |
| --- | --- | --- |
| Neutral | `.notice` | Information |
| Warning | `.notice-warn` | Something that limits what the result means |
| Confirmation | `.notice-ok` | Something that was checked and holds |
| Risk | `.notice-risk` | Something that can hurt: a file with sensitive content is about to be made |

- Every notice starts with an icon and says the matter in words. The colour only adds
  to them.
- Notices stack in `.notices`. Text that explains the limits of a result uses `.limits`.
- Empty and loading states are a sentence: `.empty`, `.loading`.

### Disclosure

Detail that is there when asked for.

| Kind | Made of | Use |
| --- | --- | --- |
| Section | `details.section` | A foldable block inside a view: “How to record a site”, “Options for this recording” |
| Region | `.disclosure` (a button with `aria-expanded`) and `.details-region` | The evidence behind the summary: Details |
| Advanced | `details.advanced` | What few people need: more formats, replay, delete |

- One marker for all: a chevron before the label that turns when open.
- A closed region is `hidden="until-found"`, so find-in-page still finds its text and
  opens it.
- No heading inside a `summary`.
- A hint after the label says what is inside: `.disclosure-hint`.

### Card

A group that stands on its own on the canvas: `--bg`, a line, `--radius-l` and
`--shadow-card`.

| Card | Class | Holds |
| --- | --- | --- |
| Start | `.start-card` | What the extension does and how to record, before the first recording |
| First run | `.first-run` | The notice that must be confirmed once |
| Live | `.live-card` | A recording in progress: the domain, the live count of endpoints, three numbers, Stop |
| Summary | `.summary-card` | The result of a recording. See below |

Do not put a card in a card. Inside a card, separate with a line or with space.

### Summary card

The result of a recording, in this order. The order is the design: do not add a block
above the tiles.

| Part | Made of | Says |
| --- | --- | --- |
| Hero | `.summary-hero` | The dial, the outcome, the counts, what was recorded |
| Verdict banner | `.verdict-banner` | Why, in one sentence, and the facts behind it |
| Tiles | `.tiles` | Two numbers: endpoints and CSP. A third, certificates with a block date, only when it is not zero |
| Exports | `.summary-actions` with `.export-row` | Export CBOM, Export SBOM |
| How this is judged | `details.judged` | The rules, folded |

The card sets `--tone`, `--tone-bg` and `--tone-border` from the outcome. The plate
and the banner take their colour from those, so one class on the card colours all of
it.

#### Verdict gauge

`gauge(outcome)` draws the dial. `gaugeModel(outcome)` holds the arithmetic and is
tested without a browser.

- The arc is the endpoints by state, **red first**: red, intercepted, not judged,
  green. Each state takes the share of the half circle that its endpoints are of all
  endpoints.
- A state with at least one endpoint takes at least 6 degrees, so one red endpoint
  among hundreds is still seen. There are 2 degrees between two parts.
- The needle rests on the middle of the colour that decides the outcome. With one
  colour it points straight up.
- A part that is wide enough carries the icon of its state above it.
- A recording without endpoints shows an empty track.
- The dial is a picture of what the outcome and the counts beside it say. It is
  `aria-hidden`, nothing can be learned from it alone, and it is not a control.
- There is one dial per recording and no second chart of the same numbers. A bar with
  the same shares under the card was removed for that reason.
- Classes: `.gauge`, `.gauge-part`, `.gauge-tick`, `.gauge-glyph`, `.gauge-needle`,
  `.gauge-hub`, `.gauge-pin`.

#### Verdict plate

The outcome in one word, under the dial.

- Made of: `.verdict-plate` with an `.eyebrow` (“Observed outcome”) and the
  `.outcome-title`, which is the one `h2` of the card: icon and word.
- The word is one of Failed, Needs investigation, Inconclusive, Passed, and nothing
  else. It is never “compliant”, “safe” or “secure”.

#### Count chips

The legend of the dial: one count per state, in the order of the arc.

- Made of: `.count-chips` with one `.count-chip` per state. `.count-chip-red`,
  `.count-chip-intercepted` and `.count-chip-green` give it its colour; the count of
  endpoints that were not judged keeps the grey of the base class.
- Red and Green are always shown. Intercepted and Not judged are shown when there are
  any.
- A count above zero is a button that opens Details at those endpoints. A zero is not
  a button: `.count-chip-none`, dashed and plain.
- The accessible name says what the number counts and what pressing does: “Red 8
  endpoints, show in the list”.

#### Recording line

What was recorded, on one line: the domain in bold (`.summary-domain`), the time, the
duration and the number of pages. Made of: `.summary-eyebrow`.

#### Verdict banner

Why the outcome is what it is.

- Made of: `.verdict-banner` with `.outcome-text` (one sentence), `.outcome-why` when
  there is something to do first, and `.verdict-facts`: a list of `.verdict-fact` rows
  with a term and a value.
- The facts name the page verdict and the weakest link: the host, what it does in the
  page, and what was observed with its rule ID. At most five rows.
- A fact is a hostname, a count or a name. It never holds a header value, a cookie
  value, a body or a query string.

#### Tile

A number that leads somewhere.

- Made of: `.tiles` with two `.tile` elements. A tile has a `.tile-label`, a
  `.tile-value` (icon, `.tile-num`, `.tile-of`), a `.tile-foot` and, when it leads
  somewhere, a `.tile-go` with an arrow.
- Layout: the tiles stand side by side with equal widths, each at least 130 px wide. A
  tile that does not fit moves to the next row, and the tiles of a row share all of its
  width: no row has an empty place beside a tile.
- A third tile is allowed when a reading has something to count and would otherwise be
  missed: it is `.tile-wide` and is left out when its count is zero. It never stands
  before the two. Its foot is longer, so it is at least 200 px wide: it stands beside
  the two when the panel has room for that, from about 550 px, and takes the row under
  them in a narrower panel. The one in use counts the certificates under a CA key with
  a block date, in `.tile-warn` with the `warn` icon; the vendor and the date in its
  foot come from the policy pack.
- The tile of red endpoints has a second line in its foot, `.tile-unprotected`, when
  one of them is unprotected now: the `unprotected` icon and, for example, “2 of 8
  unprotected now: 1 without encryption · 1 with a certificate problem”. It is left out
  when the count is zero, is in the colour of the text, and is no button of its own:
  it is a part of the number above it, and the tile opens the red endpoints, where the
  unprotected ones have the tag and the **Protection** filter narrows the list to them.
  `unprotectedCountText()` in the core library writes it.
- Tone: `.tile-bad`, `.tile-warn`, `.tile-neutral`, `.tile-good`. The tone colours the
  number and its icon only.
- A tile that leads somewhere is a `button`; one that does not is a `div`. The whole
  tile is the target.
- Always give the total: “8 of 11”, not “8”.

#### Export row

- Made of: `.export-row` with two default buttons at `--control-l`, a `.hint` that says
  what each file is, and `.export-done`, which says what was saved and where.
- Both exports are default buttons. The primary button of the view is Start.
- A file is saved by the press itself. Formats that need a choice are under Advanced.
- Every export carries the sensitivity notice.

### Live card

A recording in progress.

- Made of: `.live-card` with `.live-eyebrow` (the pulsing `.live-dot` and “Analysing”),
  `.live-title` (the domain), `.live-count` (`.live-num` and `.live-unit`),
  `.live-stats` (pages, requests and the time that has passed), `.live-newest`,
  `.live-help` and `.live-stop`, the primary button while a recording runs.
- The card shows one thing: how many endpoints were found so far. The evidence fills in
  under it, folded, as “Live details”.
- New endpoints are announced to a screen reader at intervals, not one by one.

### Endpoint row

One endpoint in the list under Details.

- Made of: `.ep` with a stripe in the colour of its state (`.ep-red`, `.ep-green`,
  `.ep-unknown`), a head (`.ep-head`: chevron, badge, `.ep-host`, tags) that is a
  button, and a body (`.ep-body`) that opens under it.
- The stripe repeats the badge: solid, double for Inconsistent, dashed for Unknown.
- Lists keep the order red first, and among red the endpoints that received data first
  (UI-02). Where that order leaves two endpoints level, the one that is unprotected now
  comes first, then the one with more requests.
- A red endpoint that is unprotected now has the `.tag-unprotected` tag in its head,
  first among the tags after “Weakest link”, and a line in its body, under the state,
  that says which of the two it is.
- Facts in the body are term and value: `.facts`. Tables of counts: `.buckets`, `.mix`.
- Filters above the list: `.filters`, with one `.chip` per state and a field for each
  other reading. A field for a reading that only some recordings have is offered when
  the recording has it: **Protection** when a red endpoint is unprotected now,
  **Certificate flag** when a certificate has one. A press on a count by state in the
  summary sets these two back to All, so the list holds what the count counts.

### Dialog

A question that must be answered, or a preview before a file is made. `ask()` and
`confirmAction()` build it.

- Made of: `.dialog` (or `.dialog-wide`) with a title, a `.dialog-body` and
  `.dialog-actions`.
- A native modal `dialog`: the focus is kept inside, Escape closes it, and the focus
  returns to where it was.
- The action that confirms is named for what it does (“Delete recording”), not “OK”.
  A destructive one is `button.danger`.

## Patterns

### Summary first

After a recording the Record view reads from top to bottom: the control strip, the
summary card, then Details and Advanced, both closed. A person who reads only the top
of the panel has the outcome, the reason and what to do next.

### Three levels of detail

| Level | Shows | Open |
| --- | --- | --- |
| Summary | Outcome, reason, two numbers (a third when it is not zero), exports | Always |
| Details | Endpoints, CSP, policy pack, journey | One press |
| Advanced | Recording file, more formats, replay, compare, delete | One press |

A new feature goes to the lowest level where it is still found by the people who need
it.

### A number leads to its evidence

Every number in the summary that counts something can be pressed, and pressing it
opens Details at the rows it counts and moves the focus there. A number that leads
nowhere is not a button and does not look like one.

### States of a view

Every view is designed in each state it can be in, not only the full one.

| State | What the panel shows |
| --- | --- |
| First run | The first-run notice, and no Start button |
| Off, nothing recorded | The control strip and the start card |
| Recording | The recording bar on every tab and the live card |
| Stopped | The control strip, the folded help and the summary card |
| Nothing found | A sentence that says what was looked for and found empty |
| Loading | A sentence, for anything that takes longer than a moment |
| Error | What went wrong and what to do, in the status line or next to the control |

### Feedback

Every action answers within a moment, where the person is looking: the button changes,
the status line says what happened, and a saved file is named in `.export-done`.

## Words

- Say what was **observed**: “PQ key exchange observed”, “reached without PQ key
  exchange”. A recording is one browser, one network path, one moment.
- Never call a site “compliant”, “safe” or “secure”. Say “status under” and the name of
  the profile.
- The summary uses the words of a visitor, not of a specification. The rule ID follows
  as a tag for the person who needs it.
- A number has its unit and its total: “8 of 11”, “1 of 1 page”.
- Buttons are verbs. Headings are nouns. Sentences end with a full stop; labels do not.
- The interface writes “PQ”, “CBOM” and “SBOM”. The documentation writes PQC
  (post-quantum cryptography), CBOM (Cryptography Bill of Materials) and SBOM (software
  bill of materials), and spells each out once per page.

## Accessibility

The panel meets WCAG 2.2 at level AA. These rules are part of every component:

| Rule | Criterion | Checked by |
| --- | --- | --- |
| Text keeps 4.5:1, in the light and the dark scheme | 1.4.3 | unit/design-system, e2e/panel, e2e/summary-first |
| Control boundaries, the focus ring and the dial keep 3:1 | 1.4.11 | unit/design-system |
| A state has an icon and a word as well as a colour | 1.4.1 | e2e/panel |
| No sideways scroll at a width of 320 px | 1.4.10 | e2e/summary-first |
| Everything works with the keyboard; the focus is always visible | 2.1.1, 2.4.7 | e2e/panel |
| Anything that can be pressed is at least 24 by 24 px | 2.5.8 | e2e/summary-first |
| Every control has a name; a status is announced without moving the focus | 4.1.2, 4.1.3 | e2e/panel |
| Nothing moves when reduced motion is asked for | 2.3.3 | By design: all motion is inside the media query |
| Forced colours: every line and drawing uses system colours | | The last block of the stylesheet |

## Changing the system

**A new component**

1. Look for an existing component that does the job. Most new parts are a card, a
   notice, a tile or a disclosure with other words in it.
2. Write it with the tokens. If a value is missing, the token scale probably says to
   use the nearest one.
3. Design every state: empty, loading, error, long text, 320 px, dark, forced colours,
   keyboard, reduced motion.
4. Add it to this document: what it is for, what it is made of, the rules.
5. Run `npm test` and `npm run test:e2e`.

**A new token**

1. Add it to the token file under the right group, as a hex pair if it is a colour.
2. Add its row to this document.
3. If it is a colour, add the pairs it may be used in to the contrast tests.
4. Use it. A token that nothing uses fails the test.

**A changed value.** Change it in the token file and in its row here. The contrast
tests say whether the pairs still hold.

## From the mockup to the panel

The system started from a mockup of the panel. What was taken from it, and what was
changed on the way:

| In the mockup | In the panel | Why |
| --- | --- | --- |
| A dark blue bar with the name and the logo | Not repeated | Chrome draws the name and the icon above the side panel |
| A strip that says the recorder is off, with the start button in it | The control strip, off and on | Kept: the state and the action in one place |
| A dial with a red, grey and green arc, and a bar with the same shares below | One dial whose arc is the shares; the bar is gone | The two showed the same numbers |
| A red ribbon “Verdict: observed fail” | The verdict plate with the outcome in one word | The outcome has four fixed words; a tint keeps the contrast in both schemes |
| A banner with the weakest link, the protocol and the exposure | The verdict banner with facts | Kept, with the words of the core library and the rule ID |
| Counts named “PQC safe” and “Vulnerable” | Count chips named Red, Intercepted, Not judged and Green | Green means “PQ key exchange observed”, not “safe” |
| Two tiles with a number and a link | Tiles | Kept |
| A filled and an outlined export button | Two default buttons | The one primary action of the view is Start; two exports of equal weight look equal |
