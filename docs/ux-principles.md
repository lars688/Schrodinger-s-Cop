# CX and UX principles and requirements

This page says what the experience of Schrödinger’s Cop has to be, from the first time a
person hears of it to the day they send a supplier a list of what to fix. It has three
parts: the principles that decide a design question, the requirements that can be
checked, and the measures that say whether it worked.

- **CX**, customer experience, is everything a person meets: the store listing, the
  install, the first-run notice, the panel, the files it exports, the documentation and
  the help.
- **UX**, user experience, is the side panel itself.

How the panel is built to meet this is in the [design system](design-system.md). The
functional requirements are in the [requirements trace](requirements-trace.md); where a
requirement here repeats one from there, its ID is given.

## The promise

> Open a site, press one button, use the site, press Stop. Within a minute you know
> whether the recording failed, why, and what to send to whom. Nothing left your
> machine, and nothing the panel told you has to be taken back later.

Every principle below protects one part of that sentence.

## Who it is for

| Person | Comes with | Must leave with |
| --- | --- | --- |
| Site owner or developer | “Is my site ready, and what do I fix first?” | The outcome, the weakest link, and the list of red endpoints |
| Security or risk team | “Give me evidence per site, not a questionnaire.” | A CBOM (Cryptography Bill of Materials) that stands on its own, and a result they can repeat |
| Vendor manager | “What do I ask each third party for?” | Hostnames, rule IDs and an owner per red endpoint, with no payload in the file |
| Tester or auditor | “Did it change since last time?” | A comparison of two recordings, and a gate that fails a build |

Many of them have never read about post-quantum cryptography (PQC). The summary is
written for that reader. The expert finds the rule IDs, the handshake and the raw
evidence one step further in.

## The journey

| Stage | The person wants to | The experience must | Where |
| --- | --- | --- | --- |
| Find | Know what it does and what it does not claim | Say both in the first paragraph, with the same words the panel uses | Store listing, README |
| Install and first run | Know what it will see and store before it can see anything | Stay off until started, and explain the debugger permission once, in plain words | First-run notice |
| Record | Start, and know it is running | Need one press, and show on every tab that it records, which site, and for how long | Control strip, live card |
| Read | Know the result | Give the outcome in one word, the reason in one sentence, and two numbers | Summary card |
| Understand | See why | Lead from every number to the rows it counts | Details |
| Act | Give someone else the evidence | Save a standard file with one press, and say what is in it and that it is sensitive | Export CBOM, Export SBOM |
| Return | See what changed | Keep recordings on the machine, compare two, and let a pipeline do the same | History, Compare, gate runner |
| Get help | Get unstuck | Say what went wrong and what to do, and say honestly what the tool cannot see | Messages, Known limits, Support |

## CX principles

**CX-A. Trust comes first.** The extension is off until the person starts it. It says
what it stores before it stores anything. There is no account, and a recording sends
nothing off the machine. When trust and a feature pull in different directions, trust
wins.

**CX-B. Value in the first minute.** A first recording needs no setup, no choice and
no reading. Everything that can be chosen has a default that is right for most people,
and sits folded under “Options”.

**CX-C. Say only what was observed.** A recording is one browser, one network path,
one moment, and the words say so. Green means “PQ key exchange observed”. No site is
called compliant, safe or secure. What could not be judged is shown as not judged.

**CX-D. The person is in control.** Starting, stopping, exporting and deleting happen
because the person pressed something, and never as a side effect. Anything that cannot
be undone is confirmed first, with the thing named.

**CX-E. One voice.** The store listing, the documentation, the panel and the exported
files use the same words for the same things and the same colours for the same states.
A person who learnt “Red” in the panel finds “Red” in the file.

**CX-F. A result can leave the panel.** A person who receives an exported file can
read it without the extension and without the person who made it. Every export says
that it is sensitive and why.

**CX-G. Newcomer and expert, the same panel.** The summary is for the person who has
never heard of a key exchange. The evidence is for the person who wants the group, the
cipher and the rule ID. Neither has to pass through the other’s screen.

**CX-H. No dead end.** Every message that says something went wrong also says what to
do next. Every limit of the tool is written down where a person will look for it.

## UX principles

**UX-A. Outcome first.** After a recording, the first thing on the panel is the
outcome. One dial, one word, one sentence, two numbers. Nothing is placed above it. A
third number may follow the two when it has something to count, and is absent when it
has not.

**UX-B. One main action.** In every state of a view, one button is the primary one:
Start when the recorder is off, Stop while it runs. Everything else is quieter.

**UX-C. Say it three ways.** A state is a shape, a word and a colour. Take any one
away, in greyscale, in forced colours or with a screen reader, and the state is still
there.

**UX-D. Evidence is one step away.** Every number in the summary leads to the rows it
counts. Detail is folded, never removed, and find-in-page reaches it while it is
folded.

**UX-E. The recorder never hides.** Whether it records is visible on every tab of the
panel, in words, with the site and the time.

**UX-F. Calm.** Colour is for evidence and for the one main action. Movement is for a
change. The panel does not flash, count up or celebrate. A failed recording is shown
plainly, not loudly.

**UX-G. Uncertainty is shown.** Grey is a result. “Inconclusive” and “Needs
investigation” are outcomes with their own word, icon and next step, not errors and not
a weaker kind of pass.

**UX-H. Works for everyone.** Keyboard, screen reader, 320 px, 200 % zoom, light,
dark, forced colours and reduced motion are designed for, not repaired afterwards.

**UX-I. Same thing, same look.** A thing that looks like a button is a button. A
thing that does the same job as another looks the same. Every value comes from the
design system.

**UX-J. Steady.** The panel answers a press at once. A live update does not move what
the person is reading or take the focus away from where they are.

## Requirements

Each requirement can be checked. The last column says how:

- **Test**: an automated test fails when it does not hold. `unit/…` runs in Node.js,
  `e2e/…` in Chromium with the extension loaded.
- **Review**: a person checks it when the panel changes. It is on the checklist at the
  end of this page.
- **To measure**: a target that has not been measured yet.

### Trust and first use

| ID | Requirement | Checked by |
| --- | --- | --- |
| CX-01 | Before the first press on Start, no debugger is attached and nothing about the pages a person visits is stored (LC-01) | Test: e2e/extension “off after install…” |
| CX-02 | The first-run notice explains the debugger permission and what a recording stores. Until it is confirmed, the panel has no Start button (LC-03) | Test: e2e/panel “first run…” |
| CX-03 | Before a recording, the panel says in four steps how to record, and that only what is opened and used is checked | Test: e2e/panel “before a recording the panel says in four steps…” |
| CX-04 | A first recording needs one press. Every option has a default and is folded | Test: e2e/panel “off state: one explicit start action…”; Review |
| CX-05 | A recording stays on the device. Query strings, header values, cookie values and bodies are never stored (PRV-01, PRV-02) | Test: unit/capture, e2e/extension “exports: … no token or typed data is in any file” |
| CX-06 | Deleting everything returns the extension to its state after installation, after one confirmation (PRV-04) | Test: e2e/panel “delete all data…” |

### Recording

| ID | Requirement | Checked by |
| --- | --- | --- |
| UX-01 | When the recorder is off, the Record view starts with a strip that says “Recording is off. No debugger is attached.” and holds the one Start button of the panel (LC-02) | Test: e2e/panel “off state…” |
| UX-02 | While it records, every tab of the panel shows the domain, the elapsed time and a Stop button (LC-05) | Test: e2e/panel “start: the indicator shows the domain and the elapsed time…” |
| UX-03 | While it records, the Record view shows one thing: how many endpoints were found, with the pages and requests so far. The evidence is folded | Test: e2e/summary-first “while recording, the panel shows only that it is analysing…” |
| UX-04 | New endpoints are announced to a screen reader at most every 20 seconds, not one by one | Review |
| UX-05 | When a recording stops by itself, the panel says why (LC-08) | Test: e2e/panel “stop: the indicator goes, the stop reason is shown” |

### Reading the result

| ID | Requirement | Checked by |
| --- | --- | --- |
| UX-10 | After Stop, the summary card is the first content of the results, and its only second-level heading is the outcome: Failed, Needs investigation, Inconclusive or Passed | Test: e2e/summary-first “after Stop: Failed…”, “a site where every endpoint is green: Passed…” |
| UX-11 | The summary holds, in this order: the dial, the outcome, the counts by state, what was recorded, the reason, two numbers with their totals, the exports. All of it shows without opening anything. A third number, certificates with a block date, follows the two only when it is not zero | Test: e2e/summary-first “after Stop…”, “a certificate under a CA key with a block date…”; Review for the order |
| UX-12 | The dial shows the endpoints by state, red first, each with its share of the arc. A state with one endpoint is still seen. The needle rests on the colour that decides the outcome | Test: unit/design-system “dial: …”; e2e/summary-first “the dial shows the endpoints by state…” |
| UX-13 | The same numbers are drawn once. The dial is hidden from assistive technology, and everything it shows is also there as words and numbers | Test: e2e/summary-first “the dial shows the endpoints by state…” |
| UX-14 | A failed recording names the weakest link: the host, what it does in the page, and what was observed, with the rule ID | Review |
| UX-15 | Every count in the summary that is not zero is a button that opens Details at the rows it counts and moves the focus there. A zero is not a button | Test: e2e/summary-first “a tile opens the details…”, “the dial shows the endpoints by state…” |
| UX-16 | Details and Advanced are closed after a recording, and find-in-page finds text inside closed Details | Test: e2e/summary-first “after Stop…” |
| UX-17 | Every state and every outcome has an icon and a word as well as a colour (UI-06) | Test: e2e/panel “… a verdict is text, icon and colour” |
| UX-18 | Lists put red first, and among red the endpoints that received data first (UI-02). Where that order leaves two endpoints level, the one that is unprotected now comes first, then the one with more requests | Test: e2e/panel “endpoints are listed reds first…”; unit/unprotected “the order of the list: UI-02 as written, then unprotected endpoints first…” |
| UX-19 | An endpoint that could not be judged says why on its own row | Test: e2e/panel “an unknown endpoint says on its row why it is unknown…” |
| UX-20 | A red endpoint that is unprotected now, with no encryption (`R-CLEARTEXT`) or a certificate problem (`R-CERT`), says so with a shape and the words “Unprotected now” on its row, and the tile of red endpoints counts them with the total. A filter narrows the list to them, and their first fix option is about the reason. It is one red: the words add no state and no colour, and change no count of a state and no outcome | Test: unit/unprotected “acceptance: why an endpoint is red moves no outcome, state, colour or gate finding”; e2e/summary-first “unprotected now: a line on the red tile and a tag on the rows…” |

### Acting on the result

| ID | Requirement | Checked by |
| --- | --- | --- |
| CX-10 | Export CBOM and Export SBOM (the software bill of materials of the frontend) each save a valid CycloneDX file with one press, and the panel names the file that was written | Test: e2e/summary-first “Export CBOM and Export SBOM save at once…” |
| CX-11 | Every export carries the notice that a recording is sensitive | Test: unit/state “exports carry the state and the notice…” |
| CX-12 | An exported file uses the same state names and rule IDs as the panel | Test: unit/export; Review |
| CX-13 | Two recordings of one domain can be compared, and exactly what differs is reported (CMP-01) | Test: e2e/panel “compare: exactly the endpoint that differs is reported” |

### Words

| ID | Requirement | Checked by |
| --- | --- | --- |
| CX-20 | No site and no result is called compliant, safe or secure, in any wording. Green is “PQ key exchange observed”. A policy reading is “status under” a named profile (UI-08) | Test: the wording tests in unit/gate and e2e/panel (UI-08); unit/classify “green is labelled as an observation”; Review |
| CX-21 | The summary can be read by a person who does not know what a key exchange is. A term of the trade in the summary is explained where it stands or one press away, under “How this is judged” | Review |
| CX-22 | A number has its unit and its total: “8 of 11”, “1 of 1 page” | Test: e2e/summary-first “after Stop…” |
| CX-23 | A message about something that went wrong says what happened and what to do next. It does not blame the person and does not show a raw error alone | Review |
| CX-24 | A button is a verb and what it acts on. The store listing, the documentation and the panel use the same names for the same things | Review |

### Accessibility

The panel meets WCAG 2.2 at level AA (ACC-01).

| ID | Requirement | Checked by |
| --- | --- | --- |
| UX-30 | Text keeps a contrast of 4.5:1 with its background, in the light and the dark scheme (1.4.3) | Test: unit/design-system “contrast: text…”; e2e/panel and e2e/summary-first on the rendered panel |
| UX-31 | Control boundaries, the focus ring and the parts of the dial keep 3:1 (1.4.11) | Test: unit/design-system “contrast: control boundaries…” |
| UX-32 | No sideways scrolling at a width of 320 px (1.4.10) | Test: e2e/summary-first “WCAG 2.2 AA…” |
| UX-33 | Anything that can be pressed is at least 24 by 24 px (2.5.8) | Test: e2e/summary-first “WCAG 2.2 AA…” |
| UX-34 | Everything can be done with the keyboard, the focus is always visible, and a control that opens something moves the focus to it (2.1.1, 2.4.7, 2.4.3) | Test: e2e/panel “keyboard: …”, e2e/summary-first “a tile opens the details…” |
| UX-35 | Every control has a name that says what it does, and a status message is announced without moving the focus (4.1.2, 4.1.3) | Test: e2e/panel; Review with a screen reader |
| UX-36 | Type sizes are in rem. The panel can be used at 200 % text size (1.4.4) | Test: unit/design-system “tokens: …”; Review |
| UX-37 | Nothing moves when reduced motion is asked for, and nothing flashes | Review: all motion in the stylesheet is inside the media query |
| UX-38 | In forced colours, every boundary and every drawing is still seen | Review |

### Consistency

| ID | Requirement | Checked by |
| --- | --- | --- |
| UX-40 | Every colour, type size, weight, radius, shadow and duration in the panel comes from a token | Test: unit/design-system “the stylesheet gives no colour…” |
| UX-41 | Every token is used, and every token and class the design system document names exists | Test: unit/design-system “every token is used…”, “the design system document lists every token…” |
| UX-42 | A state colour is used for evidence, errors and destructive actions only. The recording indicator and the main action use the accent colour | Review |
| UX-43 | Certificate, Content Security Policy (CSP), Subresource Integrity and policy-pack data never change the colour of an endpoint or the outcome | Test: unit/state, unit/crypto-policy, unit/agility, unit/ca-key “acceptance: no CA key, issuer name or chain changes a colour…”; Review |
| UX-44 | A new part of the panel is built from the components of the design system, or is added to it with its states, its rules and its tests | Review |

### Speed and steadiness

| ID | Requirement | Checked by |
| --- | --- | --- |
| UX-50 | The panel shows a change within 100 ms of a press. Anything slower says at once that it is working | To measure |
| UX-51 | A live update does not move the focus, and does not move the content a person is reading by more than the rows that were added | Review |
| UX-52 | The summary of a recording with 5,000 requests shows within one second of Stop (PER-02) | To measure |
| UX-53 | The panel logs no error and no warning in any state | Test: e2e/summary-first “the summary-first panel logged no error or warning”; e2e/panel “… logged no error or warning” |

## Measures

Requirements say what the panel does. These say whether it worked for people. None has
been measured yet; each is a target to check in sessions with people from the four
groups above, five per round.

| Measure | How | Target |
| --- | --- | --- |
| Time to first outcome | From opening the panel for the first time to reading the outcome of a first recording, with no help | Under 2 minutes for 4 of 5 |
| Five-second read | Show the summary for five seconds, then ask for the outcome and what to do next | 5 of 5 name the outcome; 4 of 5 name the next step |
| Meaning of green | Ask what a green endpoint means | 5 of 5 answer without the words “safe” or “compliant” |
| Hand-over | Ask the person to give a colleague what a supplier needs to fix one red endpoint | 4 of 5 export or copy the right thing without help |
| Finding evidence | From the summary, find why one named endpoint is red | Under 30 seconds for 4 of 5 |
| Keyboard only | Record, read the outcome and export, without a pointer | 5 of 5 complete it |
| Confidence | “I know what this result does and does not tell me”, from 1 to 5 | Median of 4 or more |

## Checklist for a change to the panel

Go through this before a change to the panel is merged.

1. Does the outcome still come first, with nothing above it?
2. Is there still one primary button in each state of the view?
3. Is every new state said with a shape and a word as well as a colour?
4. Does every new number have a unit and a total, and lead to its rows?
5. Are the words those of the core library and of this page: observed, not judged,
   status under, never compliant?
6. Is it built from the components and tokens of the design system? If something new
   was needed, is it in the design system document with its states?
7. Was it looked at in the dark scheme, at 320 px, with the keyboard, in forced
   colours and with reduced motion?
8. Does a message that says something went wrong say what to do?
9. Do `npm test` and `npm run test:e2e` pass?
