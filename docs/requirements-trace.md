# Requirements trace

Every requirement of the specification (“Schrödinger’s Cop: Requirements
Specification”, 4 December 2026), where it is implemented, and what shows that it
works. Version 1.1.0.

**Status**

- **Tested**: an automated test exercises the behaviour. The test is named.
- **Built**: implemented, with no automated test of its own. The reason is given.
- **Partly**: one part is tested or built and another is not. Both are named.
- **Not built**.

**Test suites**

| Short name | File | Runs in |
| --- | --- | --- |
| unit/… | [test/unit/](../test/unit/) | Node.js, no browser |
| unit/state | [test/unit/state.test.mjs](../test/unit/state.test.mjs) | Node.js, no browser. Work package 1 of the improvement brief |
| unit/roles | [test/unit/roles.test.mjs](../test/unit/roles.test.mjs) | Node.js, no browser. Work package 2 of the improvement brief |
| e2e/roles | [test/e2e/roles.test.mjs](../test/e2e/roles.test.mjs) | Chromium with the unpacked extension, recording the page `/roles-test` of the fixture site through the panel. Work packages 2, 3 and 4 |
| unit/verdict | [test/unit/verdict.test.mjs](../test/unit/verdict.test.mjs) | Node.js, no browser. Work package 3 of the improvement brief |
| unit/priority | [test/unit/priority.test.mjs](../test/unit/priority.test.mjs) | Node.js, no browser. Work package 4 of the improvement brief |
| e2e/verdict | [test/e2e/verdict.test.mjs](../test/e2e/verdict.test.mjs) | Chromium with the unpacked extension, recording the pages `/amber-test` and `/plain` of the fixture site through the panel. Work packages 3 and 4 |
| e2e/extension | [test/e2e/extension.test.mjs](../test/e2e/extension.test.mjs) | Chromium with the unpacked extension, against the local fixture site |
| e2e/panel | [test/e2e/panel.test.mjs](../test/e2e/panel.test.mjs) | The panel page, driven by mouse and keyboard |
| e2e/gate | [test/e2e/gate.test.mjs](../test/e2e/gate.test.mjs) | The gate runner as its own process |
| e2e/other-extensions | [test/e2e/other-extensions.test.mjs](../test/e2e/other-extensions.test.mjs) | Chromium with this extension and two extensions generated for the test |
| unit/design-system | [test/unit/design-system.test.mjs](../test/unit/design-system.test.mjs) | Node.js, no browser. The tokens, the stylesheet, the contrast of every allowed colour pair, the design system document and the dial |
| e2e/summary-first | [test/e2e/summary-first.test.mjs](../test/e2e/summary-first.test.mjs) | Chromium with the unpacked extension: the summary card, the dial, the exports and WCAG 2.2 AA |

File names below are relative to [extension/](../extension/) unless they start with
`gate/` or `scripts/`. What could not be verified is collected in
[known-limits.md](known-limits.md).

## 5.1 Lifecycle

| ID | Priority | Status | Implemented in | Evidence |
| --- | --- | --- | --- | --- |
| LC-01 Off until activated | Must | Tested | `background/service-worker.js`, `background/recorder.js` | e2e/extension “off after install: no debugger attached and storage unchanged while browsing”; e2e/panel “off state” |
| LC-02 One explicit start action | Must | Tested | `panel/panel.js` | e2e/panel “off state: one explicit start action” |
| LC-03 First-run explanation and confirmation | Must | Tested | `panel/panel.js`, `background/service-worker.js` (`consent.accept`) | e2e/extension “a recording cannot start before the first-run notice is confirmed”; e2e/panel “first run” |
| LC-04 Fix domain, attach, cache off, reload | Must | Tested, changed | `background/recorder.js` (`start`), `core/controller.js` | e2e/extension “one recording of the shop”; unit/capture “controller sets up every level and resumes paused targets”. The cache is off by default and is now a setting (improvement brief, work package 1): unit/state “Disable cache while recording…”; e2e/extension “the cache setting…” |
| LC-05 Persistent indicator | Must | Tested | `panel/panel.js` (`renderBar`), toolbar badge in `background/service-worker.js` | e2e/panel “start: the indicator shows the domain and the elapsed time”; e2e/extension “the persistent indicator data names the domain and start time” |
| LC-06 Stop at any time | Must | Tested | `background/recorder.js` (`stop`) | e2e/panel “stop: the indicator goes, the stop reason is shown” |
| LC-07 Automatic stop | Must | Partly | `background/recorder.js` (`onMainFrameNavigated`, `tabGone`, `onDetach`) | Left domain and tab closed: e2e/extension “leaving the target domain stops the recording…”, “two activations give two history entries, and closing the tab is a stop reason”. Debugger detach by the banner or DevTools: built, not automated. What the navigation that left leaves behind: unit/capture “a navigation that leaves the recorded site is taken out from its first hop to another site on” |
| LC-08 Stop reason stored | Must | Partly | `core/recording.js` (`STOP_REASON`), `background/recorder.js` | Tested: user, left domain, tab closed, browser closed, limit reached. Built, not automated: debugger cancelled, DevTools opened, policy blocked, and “error” after an extension reload |
| LC-09 New entry per activation | Must | Tested | `background/recorder.js` | e2e/extension “two activations give two history entries…” |
| LC-10 One recording at a time | Must | Tested | `background/recorder.js` | e2e/extension “a second recording cannot start while one runs” |
| LC-11 Excursion hosts | Should | Tested | `background/recorder.js`, `core/inventory.js` | e2e/extension “an excursion host does not stop the recording and is recorded as third party”; unit/inventory “excursion hosts are captured as third parties” |
| LC-12 Preflight check | Should | Tested | `background/lookup.js` (`runPreflight`), `panel/settings.js` | e2e/extension “the preflight result is stored with the recording”, “a preflight that negotiates no PQ group is stored as such”; e2e/panel “first run” sets the address |
| LC-13 Policy block named, nothing recorded | Must | Built | `background/debugger-channel.js` (`explainAttachError`), `background/recorder.js` | No enterprise policy in the test browser. The attach happens before anything is stored |
| LC-14 Popups logged as events | Should | Tested | `core/capture.js`, `background/recorder.js` | e2e/extension “a new tab opened from the page is logged as an event with its host”; unit/capture “main-frame navigation and popups are reported” |

## 5.2 Capture

| ID | Priority | Status | Implemented in | Evidence |
| --- | --- | --- | --- | --- |
| CAP-01 Main frame, child frames, workers | Must | Tested | `core/controller.js`, `background/recorder.js` (`pollSharedWorkers`) | e2e/extension “requests of frames, workers and every request kind are captured”, “service worker and shared worker requests are captured”. The first requests of a shared worker are missed, see known limits |
| CAP-02 Every request kind and redirect hop | Must | Tested | `core/capture.js` | Same e2e test; unit/capture “every redirect hop is a resource of its own”, “CORS preflight is linked…”, “WebSocket handshakes are recorded…” |
| CAP-03 Per request fields | Must | Tested | `core/capture.js` | unit/capture “a secure response is recorded with its TLS evidence”; e2e/panel “expanding an endpoint…” |
| CAP-04 Per secure response fields | Must | Tested | `core/capture.js` | unit/capture “a secure response is recorded with its TLS evidence”; e2e/extension “a site that negotiates X25519MLKEM768 is green, with the group as evidence” |
| CAP-05 No bodies, cookie values, other header values | Must | Tested | `core/capture.js` (header allowlist), `core/protocol.js` (event filter) | unit/capture “no bodies, no cookie values, no header values outside the allowlist”; e2e/extension “exports: … no token or typed data is in any file” |
| CAP-06 Three booleans | Must | Tested | `core/capture.js` | unit/capture “blocked cookies do not count as cookies sent”; e2e/extension “a red endpoint that received a body is data-carrying”; unit/capture “cookies and credentials are counted for the redirect hop that sent them…” |
| CAP-07 Passive | Must | Tested | `core/protocol.js` | unit/gate “debugger commands pass a fixed allowlist; nothing forbidden is on any profile” (no Fetch domain, no interception, no request replay) |
| CAP-08 Reason code without evidence | Must | Tested | `core/capture.js`, `core/classify.js` | unit/capture “requests without evidence carry a reason code” |
| CAP-09 Certificate chain | Should | Partly | `core/controller.js` (`maybeFetchChain`), `core/x509.js` | unit/inventory “certificate reader names public key and signature algorithms”. Chrome answers for top-level origins only, so other endpoints have no chain |
| CAP-10 Continues across in-domain navigation | Must | Tested | `core/capture.js`, `background/recorder.js` | unit/capture “…in-domain navigation keeps capturing”; the shop journey in e2e/extension moves through several pages of the domain |

## 5.3 Attribution and inventory

| ID | Priority | Status | Implemented in | Evidence |
| --- | --- | --- | --- | --- |
| ATT-01 Initiator chain | Must | Tested | `core/attribution.js` | unit/inventory “acceptance: tag manager that loads an analytics script shows chain depth 2…”, “script initiator stacks resolve to the nearest recorded script”; e2e/extension “a script loaded by a tag manager shows chain depth 2 with both components named” |
| ATT-02 Inventory | Must | Tested | `core/inventory.js`, `panel/results.js` | unit/inventory “inventory lists endpoints with party, category, organisation and verdict”; e2e/panel “expanding an endpoint…” |
| ATT-03 Catalogue match | Must | Tested | `core/data/catalogue.js`, `core/attribution.js` | unit/inventory “catalogue is well formed, versioned and free of duplicates”, “catalogue matching: path entries win…” |
| ATT-04 Categories | Must | Tested | `core/inventory.js` | unit/inventory “inventory lists endpoints…”; e2e/panel “filters by verdict, party, category, component and text” |
| ATT-05 Organisation and TLS terminator | Should | Tested | `core/inventory.js` | unit/inventory “TLS terminator is named from allowlisted headers” |
| ATT-06 Unattributed and labels | Must | Tested | `core/inventory.js`, `shared/storage.js` (`setLabel`), `panel/results.js` | e2e/extension “labels persist per endpoint across recordings and never change a verdict”; e2e/panel “a label is shown as text, never run as markup…” |
| ATT-07 Source maps | Could | Not built | | |
| ATT-08 Catalogue version stored, licence | Must | Tested | `core/data/catalogue.js`, `core/version.js` | e2e/extension checks the stored versions in “leaving the target domain stops the recording…”. The catalogue is an own seed list; see [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md) |

## 5.4 Classification

| ID | Priority | Status | Implemented in | Evidence |
| --- | --- | --- | --- | --- |
| CLS-01 Classify and roll up | Must | Tested | `core/classify.js`, `core/inventory.js` | unit/classify rules 1 to 7, “first matching rule decides”, “roll-up rules”; e2e/extension verdict tests |
| CLS-02 Rule and observed values shown | Must | Tested | `panel/results.js` | e2e/panel “expanding an endpoint shows the rule, the observed values…” |
| CLS-03 Versioned rule set and allowlist | Must | Tested | `core/data/ruleset.js` | unit/classify “allowlist is data…”, “rule set is valid data with the section 7 rules in order”; versions checked in e2e/extension “leaving the target domain…” |
| CLS-04 Flags | Must | Tested | `core/classify.js`, `core/inventory.js` | unit/classify, unit/inventory; e2e/extension “suspected TLS interception is flagged without changing colour” |
| CLS-05 Data-carrying | Must | Tested | `core/inventory.js` | e2e/extension “a red endpoint that received a body is data-carrying” |
| CLS-06 Suspected TLS interception | Should | Tested, changed | `core/inventory.js`, `core/state.js`, `core/data/tls-names.js` | unit/inventory “suspected TLS interception: a known product issuer, or one private issuer across unrelated sites”. Changed by the improvement brief: the issuer of a known product moves its endpoints to the state Intercepted, out of the red and green counts (unit/state “endpoints behind a known interception product…”). One private issuer across unrelated sites stays a flag without a change of colour (unit/state “one private issuer…”, e2e/extension “suspected TLS interception is flagged without changing colour”) |

## 5.5 Results view

| ID | Priority | Status | Implemented in | Evidence |
| --- | --- | --- | --- | --- |
| UI-01 Verdict, counts, domain on top | Must | Tested, changed | `panel/results.js` | e2e/panel “start: … results fill in live”. The counts are a table with one row per state and a total per column (improvement brief, work package 1) |
| UI-02 Reds first, data-carrying first | Must | Tested | `core/inventory.js` (`sortEndpoints`), `panel/results.js` | e2e/panel “endpoints are listed reds first…”; unit/inventory “endpoints sort red data-carrying first…”; unit/unprotected “the order of the list: UI-02 as written, then unprotected endpoints first…” (where UI-02 leaves two endpoints level, the one that is [unprotected now](#unprotected-now-a-word-within-red) comes first, then the one with more requests) |
| UI-03 Expanded endpoint | Must | Tested | `panel/results.js` | e2e/panel “expanding an endpoint…” |
| UI-04 Live update | Must | Tested | `background/recorder.js` (live push), `panel/results.js` | e2e/panel “start: … results fill in live” |
| UI-05 Filters | Should | Tested | `panel/results.js` | e2e/panel “filters by verdict, party, category, component and text” |
| UI-06 Text and icon as well as colour | Must | Tested | `panel/dom.js`, `panel/format.js` (`stateBadge`), `panel/panel.css` | e2e/panel “… a verdict is text, icon and colour”. The states Inconsistent, Intercepted and Not observed have a word and an icon of their own; the test checks the three states the fixture shows |
| UI-07 Contact pack and security.txt | Should | Tested | `core/inventory.js` (`contactPack`), `background/lookup.js` | unit/inventory “contact pack carries the evidence for one red third party”; e2e/extension “the security.txt lookup asks the host of the endpoint, on request…” |
| UI-08 Wording of green | Must | Tested | all texts | unit/classify “green is labelled as an observation”; unit/gate “the phrase … appears nowhere in the product”; e2e/panel checks the rendered panel |

## 5.6 History

| ID | Priority | Status | Implemented in | Evidence |
| --- | --- | --- | --- | --- |
| HIS-01 Stored locally with dates, reason, verdict, counts | Must | Tested | `shared/storage.js`, `background/recorder.js` | e2e/extension (ISO 8601 with offset in “the persistent indicator data…”, stop reasons, counts); e2e/panel “history lists recordings…” |
| HIS-02 Versions and preflight stored | Must | Tested | `background/recorder.js` | e2e/extension “leaving the target domain stops the recording…” (versions), “the preflight result is stored with the recording” |
| HIS-03 Grouped by domain, newest first | Must | Tested | `panel/history.js` | e2e/panel “history lists recordings by domain, newest first…” |
| HIS-04 Name and notes | Should | Tested | `panel/history.js`, `background/service-worker.js` (`rename`) | e2e/extension “name, notes, delete and storage use”; e2e/panel history test |
| HIS-05 Export later | Must | Tested | `background/service-worker.js` (`export`) | Every export test works on a stored recording |
| HIS-06 Delete one or all, storage used | Must | Tested | `shared/storage.js`, `panel/history.js`, `panel/settings.js` | e2e/extension “delete all removes every recording”, “delete all data returns the extension to its state after installation…”; e2e/panel “delete all data…”. Nothing is left behind: unit/storage “nothing is written for a recording that is gone, so no row is left that belongs to none”, “rows that an earlier build left without a recording are deleted at the next start, locked or not”; e2e/extension “stored recordings are encrypted without a passphrase…” checks that every stored row belongs to a recording that is there |
| HIS-07 Retention | Should | Tested | `shared/storage.js` (`pruneOld`), `background/service-worker.js` (`prune`) | e2e/extension “retention removes stopped recordings older than the period…”. The hourly trigger itself is not tested |

## 6.1 Export

| ID | Priority | Status | Implemented in | Evidence |
| --- | --- | --- | --- | --- |
| EXP-01 CycloneDX 1.7 CBOM | Must | Tested | `core/export/cbom-1.7.js` | unit/export and e2e/extension validate against the official schema in [third_party/cyclonedx/](../third_party/cyclonedx/) |
| EXP-02 Resource CSV and endpoint CSV | Must | Tested | `core/export/csv.js` | unit/export “resource CSV: one row per resource…”, “endpoint CSV summarises…” |
| EXP-03 Red first, green last | Must | Tested | `core/export/csv.js` | unit/export “resource CSV: one row per resource, red first and green last…” |
| EXP-04 No query strings by default | Must | Tested | `core/export/*`, `core/capture.js` | unit/export and e2e/extension “a URL with a token in its query string appears without the token in every export”, “full URLs are refused for a recording that holds none” |
| EXP-05 Formula injection | Must | Tested | `core/export/csv.js` (`csvCell`) | unit/export “acceptance: CSV opens in a spreadsheet without executing a formula”; e2e/extension |
| EXP-06 Delimiter and byte order mark | Should | Tested | `core/export/csv.js` | unit/export; e2e/extension “the semicolon delimiter is available” |
| EXP-07 Metadata and limits statement | Must | Tested | `core/export/*` | unit/export; e2e/panel export preview |
| EXP-08 Native file export and import | Should | Tested | `core/export/native.js` | unit/export “…import re-classifies instead of trusting the file”; e2e/extension “native export and import round-trip, also encrypted”; unit/export: a rule set inside an imported file is not used. Format version 2 since work package 1; version 1 is still read: unit/state “the recording file is version 2…” |
| EXP-09 Mapper behind a version switch | Should | Tested | `core/export/cbom.js` | unit/export (an unknown version is refused). One mapper exists |
| EXP-10 File names | Must | Tested | `core/export/filenames.js` | unit/export; e2e/panel “export: … the file is named by domain and local start time”; unit/export “file names start with the domain and the local start time …”, “every file name is safe on every operating system …”; unit/export “the file name of a contact pack is valid for any host” |
| EXP-11 Preview | Should | Tested, changed | `panel/exporter.js` | The dialog names the file, its size and its warnings as soon as the options are set. The preview of the file is offered and no longer required before saving: a decision of the product owner on 2026-12-05. e2e/panel “export: choose the format and save, with no preview needed…” |

## 6.2 Compare

| ID | Priority | Status | Implemented in | Evidence |
| --- | --- | --- | --- | --- |
| CMP-01 Two recordings of one domain | Must | Tested | `panel/compare.js`, `core/compare.js` | e2e/extension “comparing two recordings that differ in one endpoint…” (another domain is refused); e2e/panel “compare” |
| CMP-02 Added, removed, changed, transitions | Must | Tested | `core/compare.js` | unit/inventory “comparison reports verdict transitions and TLS changes per endpoint” |
| CMP-03 TLS and certificate changes | Must | Tested | `core/compare.js` | Same; e2e/extension checks a changed issuer |
| CMP-04 Components and chains | Should | Partly | `core/compare.js` | Components added and removed: e2e/extension compare test, unit/inventory. Changed initiator chains: built, no test of its own |
| CMP-05 Normalised URLs, hashed names | Must | Tested | `core/compare.js` | unit/inventory “hashed file names fold so a new build is not a new resource” |
| CMP-06 Journey comparison | Must | Tested | `core/journey.js` (`compareJourneys`) | unit/journey “journeys compare so a different click path is not read as a site change” |
| CMP-07 Export as CSV and JSON | Should | Tested | `core/compare.js` (`comparisonRows`) | e2e/extension compare test |

## 6.3 Interaction recording and replay

| ID | Priority | Status | Implemented in | Evidence |
| --- | --- | --- | --- | --- |
| REP-01 Steps from trusted input | Must | Tested | `background/page-recorder.js`, `core/journey.js` | unit/journey “steps are validated and hold no typed data”; e2e/extension journey test. The recorder ignores events whose `isTrusted` is false |
| REP-02 Several selectors and coordinates | Must | Tested | `background/page-recorder.js` | unit/journey “several selectors per click: role and name, CSS, text” |
| REP-03 Sampled pointer trace | Should | Built | `background/page-recorder.js`, `background/recorder.js` | Stored and exported with the native file. No test reads the trace; replay does not play it back |
| REP-04 No typed characters or values | Must | Tested | `background/page-recorder.js`, `core/journey.js` | e2e/extension “the journey holds no typed characters…”, “exports: … no token or typed data is in any file”; e2e/extension “the journey keeps no text edited in place, one step per activation, and no step a script forged” |
| REP-05 Replay as a linked recording | Must | Tested | `background/replay.js` | e2e/extension “replaying the journey completes without typed data and reports fidelity” |
| REP-06 Wait for element and network quiet | Must | Tested | `background/replay.js`, `core/capture.js` (quiet detection) | Same; unit/capture “network quiet detection for replay” |
| REP-07 Pause at input steps | Must | Tested | `background/replay.js` | Same e2e test |
| REP-08 Confirmation before start and risk steps | Must | Tested | `background/replay.js`, `core/journey.js` (`stepRisk`) | Same; unit/journey “risk: form submission and user-defined patterns”; the Enter key as a submission: e2e/extension “the journey keeps no text edited in place, one step per activation…” |
| REP-09 Refuse outside the target domain | Must | Tested | `core/journey.js` (`replayPreflight`), `core/protocol.js` (`Page.navigate` guard) | e2e/extension “a journey that leaves the target domain is refused for replay”; unit/journey; a tab that shows another site: same e2e test (`wrong-tab`) |
| REP-10 DevTools Recorder format | Should | Tested | `core/journey.js` (`toRecorderFlow`) | unit/journey “Chrome DevTools Recorder flow…”. The file was not loaded into DevTools Recorder |
| REP-11 Fidelity report | Must | Tested | `background/replay.js` | e2e/extension replay test |

## 6.4 Playwright export and pipeline gate

| ID | Priority | Status | Implemented in | Evidence |
| --- | --- | --- | --- | --- |
| PW-01 Playwright script in TypeScript | Must | Tested | `core/export/playwright.js` | unit/journey “the generated script is valid TypeScript that Node can import, and it drives a page”; e2e/gate runs it |
| PW-02 Base URL as a parameter | Must | Tested | `core/export/playwright.js` | e2e/gate “the same script runs unchanged against a second base URL, compared by role” |
| PW-03 No secrets, named placeholders | Must | Tested | `core/export/playwright.js` | e2e/gate “the bundle holds … no secret”, “an input placeholder that is not bound stops the journey; no value is guessed”; unit/journey “the generated script acts in the document a step was recorded in, and types no value into another frame” |
| PW-04 Risk steps left out by default | Must | Tested | `core/export/playwright.js` | e2e/extension “the Playwright script has placeholders for inputs and leaves the risk step out” |
| PW-05 Gate bundle | Must | Tested | `core/export/gate-bundle.js` | e2e/gate “the bundle holds the script, the baseline, the policy and the rule set…” |
| PW-06 Baseline names source, date, environment | Must | Tested | `core/gate/baseline.js` | unit/gate “baseline names its source recording, date and environment” |
| PW-07 Plain text files, download only | Must | Tested | `core/export/gate-bundle.js`, `panel/exporter.js` | unit/gate “gate bundle: … plain text files” |
| PW-08 Preview warnings | Should | Tested | `core/export/playwright.js`, `panel/exporter.js` | e2e/extension “the Playwright script…” |
| GATE-01 Command-line runner | Must | Tested | `gate/src/cli.mjs`, `gate/src/runner.mjs`, `gate/src/cdp.mjs` | e2e/gate “against the recorded environment the gate passes…” |
| GATE-02 One shared core | Must | Tested | `gate/src/core.mjs` imports `extension/core` | Same test compares the verdicts of the runner with those of the extension, endpoint by endpoint |
| GATE-03 Fail on new endpoint and new red | Must | Tested | `core/gate/evaluate.js` | e2e/gate “a third-party script added to staging fails the gate and names the new endpoint”; unit/gate |
| GATE-04 Policy per finding type | Must | Tested | `core/gate/evaluate.js` | e2e/gate “the policy decides per finding type…”, “a changed certificate issuer is a finding of its own”; unit/gate |
| GATE-05 Baselines per environment, roles | Must | Tested | `core/gate/evaluate.js`, `core/gate/baseline.js` | e2e/gate second base URL test; unit/gate “first-party hosts map to a role…” |
| GATE-06 Allowlist with host patterns | Must | Tested | `core/gate/evaluate.js` | unit/gate “allowlisted host patterns let rotating third parties change hosts”; e2e/gate policy test; a host of the group that is red for a new reason fails: same unit test |
| GATE-07 Confirmation runs | Should | Tested | `gate/src/runner.mjs` | e2e/gate “with confirmation runs, a finding must repeat before it fails the build” |
| GATE-08 Four exit codes | Must | Tested | `gate/src/cli.mjs` | e2e/gate broken selector (2), classical preflight (3), configuration error (4), fail (1), pass (0) |
| GATE-09 Artefacts | Must | Tested | `gate/src/artefacts.mjs`, `core/gate/report.js` | e2e/gate pass test reads the summary, JUnit XML, JSON diff and CBOM; e2e/gate “a rule set in the bundle that is not the built-in one is named in the summary” |
| GATE-10 Never overwrites a baseline | Must | Tested | `gate/src/runner.mjs` | e2e/gate “propose writes a baseline proposal and never an approved baseline” |
| GATE-11 Post-deployment mode | Must | Tested | `gate/src/cli.mjs` (`--mode post-deploy`) | e2e/gate “post-deployment mode skips steps with side-effect risk” |
| GATE-12 Scheduled runs | Should | Tested | `gate/src/cli.mjs` (`--mode scheduled`) | Same test. Scheduling itself is the job of the pipeline |
| GATE-13 Container or Node.js, own SBOM and CBOM | Should | Partly | `gate/`, `gate/Dockerfile`, `gate/sbom/` | Node.js: e2e/gate, also against the packaged runner with `npm run test:dist`. SBOM and CBOM: unit/sbom. The container image was not built |
| GATE-14 Data in the workspace, no other network calls | Must | Partly | `gate/src/runner.mjs` | e2e/gate “configuration errors…” (an output folder inside the bundle is refused, under any spelling of the path) and the pass test (the browser profile beside the output folder is gone after the run). The runner has no network code beyond the browser it drives; no test watches the network of the runner process |

## 9. Non-functional requirements

| ID | Priority | Status | Implemented in | Evidence |
| --- | --- | --- | --- | --- |
| SEC-01 Manifest V3, no remote code, strict CSP | Must | Tested | `manifest.json` | unit/sbom “the manifest keeps the extension out of Incognito…”, “the extension has no third-party code…” |
| SEC-02 Minimum permissions | Must | Tested | `manifest.json` | unit/sbom: `debugger`, `storage`, `sidePanel`, `downloads`, no host permission |
| SEC-03 Allowlist wrapper | Must | Tested | `core/protocol.js`, `background/debugger-channel.js` | unit/gate “debugger commands pass a fixed allowlist…”, “command parameters are rebuilt from a whitelist”, “events outside the allowlist are dropped…”; unit/sbom “every debugger command goes through the allowlist wrapper…”. Since work package 2 the wrapper lets two bundled scripts be placed in a page, the journey recorder and the integrity observer, and refuses any other source; the gate runner places the integrity observer only: unit/roles “the gate runner can install the bundled integrity observer and nothing else (SEC-03)” |
| SEC-04 No network requests of its own | Must | Tested | `background/lookup.js` | unit/sbom (no fetch, XHR, beacon or socket in the extension); e2e/extension security.txt test counts the requests at the fixture: one by the extension, to the host of the endpoint. The browser can add a request for `/favicon.ico` to the same host before the lookup tab closes (see known limits) |
| SEC-05 No telemetry | Must | Tested | | Same unit test; the CSP sets `connect-src 'none'` |
| SEC-06 Page-derived strings untrusted | Must | Tested | `panel/dom.js`, `core/export/*` | e2e/panel “a label is shown as text, never run as markup”; unit/export “resource rows keep hostile strings as data”; unit/journey “page-derived text cannot change the structure of the generated script”; e2e/extension “messages from a web page are not accepted…”; unit/gate “page-derived strings cannot add Markdown links or images to the summary or the bundle text” |
| SEC-07 Passphrase encryption, AES-256-GCM | Should | Tested | `shared/crypto.js`, `shared/storage.js` | e2e/extension “stored recordings are encrypted without a passphrase; passphrase protection re-encrypts them and locks them”, “rows that an earlier build stored unencrypted still open, and are encrypted at the next start of the extension”. Without a passphrase the rows lie under the device key: unit/storage “a new recording is AES-256-GCM encrypted at rest without a passphrase…”, “plain rows of the version before still open, and are encrypted at the first start after the update”, “rows that belong to no recording are encrypted, and re-encrypted, like the rest”, “switching the passphrase on and off re-encrypts between the device key and the passphrase key, never to plain rows”, “delete all recordings keeps the device key; delete all data removes it…”. Labels and settings are not encrypted, see known limits |
| SEC-08 SBOM and CBOM of the extension | Must | Tested | `scripts/make-sbom.mjs`, `sbom/` | unit/sbom: valid CycloneDX 1.7 and current |
| SEC-09 Pinned dependencies, reproducible build | Must | Partly | `package.json`, `package-lock.json`, `scripts/build.mjs` | unit/sbom “the gate runner pins its dependencies…”. The extension has no dependency. The archive is written with fixed file times; two builds of the same tree gave the same SHA-256, checked by hand |
| PRV-01 Data stays on the device | Must | Tested | | As SEC-04 and SEC-05 |
| PRV-02 Redaction at capture | Must | Tested | `core/capture.js` | unit/capture “query strings and fragments are dropped at capture by default”; e2e/extension “a recording made with full URLs keeps them, and exports them only on request” |
| PRV-03 Not in Incognito | Must | Tested | `manifest.json` | unit/sbom manifest test. Chrome enforces the key |
| PRV-04 Deletable, uninstall removes all | Must | Partly | `shared/storage.js` | Deleting: as HIS-06. Uninstall: Chrome removes extension storage; not tested |
| PER-01 At most 10 % load time | Should | Partly | | Measured on the fixture with `scripts/measure-overhead.mjs`; figures in known limits. Not measured on a real reference page |
| PER-02 5,000 requests | Must | Tested | `core/capture.js`, `background/recorder.js` | e2e/extension “the request ceiling stops the recording…”: 5,000 requests recorded and persisted in about 5.5 s, panel open, longest stall of its main thread 7 ms; unit/capture “5,000 requests are reduced without loss” |
| PER-03 Persist as it arrives | Must | Tested | `background/recorder.js` (write every 400 ms) | e2e/extension “a restart of the background worker loses neither the recording nor the events that woke it” |
| REL-01 Finalise an interrupted recording | Must | Partly | `background/recorder.js` (`recover`) | “browser closed”: e2e/extension, after a normal close, after a crash, and after a crash with passphrase protection on (closed at the unlock). “error” after an extension reload: built, not automated |
| REL-02 Ceilings | Must | Tested | `core/capture.js`, `background/recorder.js` | e2e/extension same test: request ceiling and step ceiling both stop with “limit reached” |
| COM-01 Chrome 125 and later, three platforms | Must | Partly | `manifest.json` (`minimum_chrome_version`) | Tested on Chromium 159, Windows 11 only |
| COM-02 Other Chromium browsers | Could | Not tested | | |
| ACC-01 WCAG 2.2 AA, keyboard | Should | Partly | `panel/` | e2e/panel “keyboard: the tabs move with the arrow keys…”, control names in every state, “text contrast meets WCAG 2.2 AA on every tab, in the light and the dark scheme”. No full audit and no screen reader session |
| DIS-01 First run explains the warnings | Must | Tested | `panel/panel.js` | e2e/panel “first run: the notice explains the debugger permission…” |

## 7. Classification rules

All seven rules, the allowlist, the roll-up, the authentication reading and the sort
order are covered by [test/unit/classify.test.mjs](../test/unit/classify.test.mjs) and
[test/unit/inventory.test.mjs](../test/unit/inventory.test.mjs), and five of the rules
by live handshakes in e2e/extension (R-PQ-KEX, R-KEX-CLASSICAL, R-TLS-OLD, R-CLEARTEXT,
R-CERT).

## 13.2 Acceptance checks

| Check | Evidence |
| --- | --- |
| Off: no debugger attached, storage unchanged | e2e/extension “off after install…”. The test browses for seconds, not for an hour |
| A site that negotiates X25519MLKEM768 is green with the group as evidence | e2e/extension, against a fixture server limited to that group |
| TLS 1.2-only is red with R-TLS-OLD; a cleartext image is red with R-CLEARTEXT | e2e/extension |
| Tag manager loading an analytics script: depth 2, both named | e2e/extension, unit/inventory |
| Navigating to another domain stops with “left domain” | e2e/extension |
| Two activations give two entries | e2e/extension |
| Comparing two recordings that differ in one endpoint reports exactly that endpoint | e2e/extension, e2e/panel, unit/inventory |
| Replaying a ten-step journey completes without typed data and reports fidelity | e2e/extension (the checkout journey of the fixture shop) |
| CBOM validates; CSV opens without executing a formula | unit/export, e2e/extension. The CSV was checked cell by cell, not opened in Excel |
| A token in a query string appears in no export | unit/export, e2e/extension |
| The Playwright script runs unchanged against two base URLs | e2e/gate |
| One added third-party script fails the gate and names the endpoint | e2e/gate |
| A broken selector returns “journey could not complete” | e2e/gate |
| Extension and gate runner give identical verdicts | e2e/gate |

## Changes after the first review (5 December 2026)

Asked for by the product owner after trying version 1.0.0. They are not requirements of
the specification; where one touches a requirement, the requirement is named.

| Change | Touches | Implemented in | Evidence |
| --- | --- | --- | --- |
| The panel no longer shows the name and the icon that Chrome already shows above it | UI-01 | `panel/panel.html` | e2e/panel “the panel does not repeat the name and the icon…” |
| New icon: a cat under a police cap, one eye open and one crossed out | | `scripts/make-icons.mjs`, `icons/` | The build is reproducible with it (`npm run build` twice gives the same archive) |
| The panel says before, during and after a recording that only what is opened and used is checked, and counts pages and endpoints | UI-04 | `panel/panel.js`, `panel/results.js`, `core/journey.js` (`pagesOpened`), `core/capture.js` | e2e/panel “before a recording the panel says in four steps…”, “start: the indicator shows…”, “stop: the indicator goes…”; unit/journey “pages opened…”; unit/capture “a single-page application that changes the address…” |
| An unknown endpoint says why it is unknown; the CBOM carries the reasons | CLS-02, UI-03 | `core/classify.js` (`explainNoEvidence`), `core/inventory.js`, `panel/results.js`, `core/export/cbom-1.7.js` | unit/inventory “an unknown endpoint says what happened to its requests”; e2e/panel “an unknown endpoint says on its row why it is unknown…” |
| Saving an export needs no preview | EXP-11 | `panel/exporter.js` | e2e/panel “export: choose the format and save, with no preview needed…” |
| Requests of other browser extensions are kept out of the verdict, the endpoint list, the comparison and the exports, and are listed apart with a notice | CAP-01, ATT-01, EXP-01 | `core/attribution.js` (`ExtensionResolver`), `core/inventory.js`, `core/export/csv.js`, `core/compare.js`, `panel/results.js` | unit/inventory “requests of another browser extension are kept apart from the site…”; e2e/other-extensions, all tests |
| Extension traffic without PQ key exchange is shown as a risk, with the advice to remove the extension or ask the IT department | | `core/inventory.js`, `panel/results.js`, `background/service-worker.js` (`extensions.report`, `extensions.open`) | e2e/other-extensions “requests of another extension are kept apart… and flagged as a risk…”, “the panel shows the risk first…”, “extension traffic with PQ key exchange is mentioned, and is no risk” |
| Licence: MIT | | `LICENSE`, `package.json`, `gate/package.json`, `scripts/build.mjs`, `scripts/make-sbom.mjs` | unit/sbom; the build copies `LICENSE` into the archive and the packaged gate runner |

The permissions did not change: `debugger`, `storage`, `sidePanel`, `downloads` (SEC-04).
Naming an extension by its name would need `management`, so extensions are named by ID.

## Improvement brief (version 1.0, 5 December 2026)

The brief adds nine work packages on top of the specification. How it maps onto the
code, and the decisions taken, are in [improvement-mapping.md](improvement-mapping.md).
One package is built at a time; each gets its section here.

### Work package 1: request accounting and evidence states

Decisions D1, D6 and D7 of the mapping apply: Inconsistent counts as red, “Not a
network request” is a row of its own inside the total, requests of other extensions are
a number outside it, and a recording made with an earlier schema is shown with the
current model under a notice that gives the verdict as recorded.

| Requirement of the brief | Status | Implemented in | Evidence |
| --- | --- | --- | --- |
| Every request in exactly one state | Tested | `core/state.js` (`requestState`), `core/inventory.js` | unit/state “every request is in exactly one state and the buckets add up to the request total”; e2e/extension “every request is in exactly one state and the buckets add up to the totals”. The inventory refuses to build when the buckets do not add up |
| Every endpoint in exactly one state | Tested | `core/state.js` (`endpointStateOf`), `core/inventory.js` | unit/state “every endpoint is in exactly one state and the states add up to the endpoint total” |
| All buckets in the summary | Tested | `panel/results.js` (`bucketTable`) | e2e/panel “start: … results fill in live” reads the table: seven rows, also the empty ones, and both columns add up to their totals |
| State Inconsistent, with counts per group and protocol (`R-KEX-MIXED`) | Tested | `core/state.js` (`keyExchangeMix`), `core/inventory.js`, `panel/results.js` | unit/state “an endpoint that negotiated classical and PQ groups in one recording is Inconsistent” |
| State Intercepted, out of the red and green counts (`R-INTERCEPTED`); the existing detection is reused | Tested | `core/inventory.js`, `core/data/tls-names.js` | unit/state “endpoints behind a known interception product are Intercepted and leave the red and green counts”. Tested with protocol events that carry the issuer of such a product, not with a product installed |
| State Not observed (`R-NOT-OBSERVED`) | Tested | `core/state.js` (`localSourceOf`) | unit/state “a request answered from a cache, by a service worker or from a prefetch is Not observed”; e2e/extension “service worker and shared worker requests are captured”, “the cache setting…” |
| Unknown with a reason code | Tested | `core/state.js` (`unknownReasonOf`) | unit/state “Unknown carries a reason code: blocked, failed, cancelled, opaque or unfinished”. `unfinished` is a fifth code, see known limits |
| Setting “Disable cache while recording”, default on | Tested | `shared/storage.js`, `background/recorder.js`, `core/controller.js`, `panel/settings.js` | unit/state “Disable cache while recording is a setting…”; e2e/extension “the cache setting: left on, a request answered from the cache is Not observed; switched on, it shows its handshake”; e2e/panel “settings are kept…” |
| `evidenceQuality` per recording | Tested | `core/state.js` (`evidenceQualityOf`), `core/recording.js`, `panel/results.js`, `panel/history.js` | unit/state (interception before cache; a clean recording says so); e2e/extension as above |
| Existing rule IDs keep their meaning; new IDs are new | Tested | `core/state.js` (`STATE_RULES`); `core/data/ruleset.js` is unchanged | unit/state “a clean recording says so, and no state turns anything green that the rule engine did not”. The verdict and rule ID stored per request are not rewritten: the state is worked out when a recording is opened |
| Schema number; an old recording shows “not recorded” and is never changed silently | Tested | `core/recording.js` (`RECORDING_SCHEMA`, `schemaOf`), `core/export/native.js`, `panel/results.js` | unit/state “a recording carries its schema number; an older one is read without rewriting what it stored”, “the recording file is version 3, and files of version 1 and 2 are still imported as recordings of their schema”; e2e/panel “a recording made with an earlier schema is shown with the current model, and the panel says so” |
| Exports carry the state and a notice that a recording is sensitive | Partly | `core/export/csv.js`, `core/export/cbom-1.7.js`, `core/export/native.js`, `core/export/playwright.js` | unit/state “exports carry the state and the notice that a recording is sensitive” (CBOM still valid against the schema). The DevTools Recorder file has no field for the notice; the export dialog shows it |
| A redacted fixture from a real recording | Tested | `scripts/record-reference.mjs`, `scripts/make-fixture.mjs`, `test/fixtures/owasp.org-2026-12-05.json` | unit/state “the fixture script keeps hosts and TLS facts and removes the journey, names, identifiers and addresses”; unit/reference “owasp.org: the fixture is redacted …” |

Acceptance checks of the package:

| Check | Evidence |
| --- | --- |
| Bucket totals equal the request total for every recording | unit/state and e2e/extension as above; `buildInventory` throws when they differ |
| The buckets add up on a real recording; Inconsistent with counts per group | unit/reference “owasp.org: every request is in one state, the buckets add up …” (155 requests, 2 endpoints, the total its author saw). The owasp.org page had no Inconsistent endpoint, so Inconsistent with counts per group is tested on a synthetic endpoint (unit/state). The brief named a dnv.com recording; it was replaced by owasp.org on 5 December 2026 |
| Endpoints behind the interception certificate show Intercepted and leave the red and green counts | unit/state “endpoints behind a known interception product…” |

Not changed by this package: the comparison of two recordings and the gate work on the
three colours as before. The permissions and the dependencies did not change.

### Work package 2: roles, data facts and Subresource Integrity

Decisions D3, D4, D5 and D7 of the mapping apply: everything loaded inside a
cross-origin iframe gets the one role `frames`; the thresholds for “query parameters
only” are settings; no manifest permission was added; a recording made with schema 1
or 2 shows “Role not recorded” and keeps the “Data-carrying” chip it was made with.
The recording schema is 3 and the native file format is version 3.

| Requirement of the brief | Status | Implemented in | Evidence |
| --- | --- | --- | --- |
| A role per request, from resource type, frame and data facts | Tested | `core/roles.js` (`requestRole`, `runsCode`), `core/capture.js` (the frame of each request), `core/inventory.js` (`pageRoles`, `roleCounts`) | unit/roles “the role follows from the resource type, the frame and the data tier”, “a request is made in the top-level document, in a frame of its origin, or in a frame of another origin”, “a frame in a process of its own, a worker, a preflight and a WebSocket are placed too”, “after a restart of the background worker the frames are known again”; e2e/roles “each request has its role, its data facts and the place it was made in” |
| Data facts as booleans, counts and sizes only: `hasBody`, `bodyBytes`, `hasCookieHeader`, `hasAuthorizationHeader`, `queryParamCount`, `method`, `transport` | Tested | `core/capture.js`, `core/roles.js` (`dataFactsOf`, `transportOf`) | unit/roles “of a query string only the number of parameters is kept”, “of a request body only the size is kept, as the Content-Length header gives it”, “the transport follows from the resource type, the method and what started the request” |
| Data tier `high`, `medium`, `low` | Tested | `core/roles.js` (`dataTierOf`) | unit/roles “the data tier follows the brief: high, medium, low, with the query thresholds of the settings” |
| Thresholds for `low` in the settings (D4) | Tested | `shared/storage.js`, `panel/settings.js`, `background/recorder.js` (`meta.tiers`) | unit/roles “the tier thresholds are settings, kept in range, and travel with the recording”; e2e/roles “the tier thresholds are settings, and a recording keeps the numbers it was made with” |
| Role chips and a data tier replace the “Data-carrying” chip | Tested | `panel/results.js` | e2e/roles “the panel shows role chips and a data tier on every endpoint, in place of the “Data-carrying” chip”, “an expanded endpoint says what its requests do, what they carried and how its scripts were loaded”; e2e/panel “start: … results fill in live” |
| A role filter | Tested | `panel/results.js` | e2e/roles “the Role filter narrows the list” |
| SRI per script and stylesheet element: is `integrity` present; elements inserted after load are covered | Tested | `core/page-observer.js`, `background/page-recorder.js`, `core/capture.js` (`noteIntegrity`), `core/protocol.js` | unit/roles “a script or stylesheet is pinned when the element that loaded it has an integrity attribute”, “the integrity observer reports the kind of element, its address without query string, and yes or no”, “a message of the integrity observer is checked field by field”, “the integrity observer stops when its binding is gone, and does nothing in a page without one”; e2e/roles “integrity attributes are recorded per script and stylesheet, also for elements inserted after load” |
| SRI per endpoint: `all`, `some`, `none`, `n/a` | Tested | `core/roles.js` (`sriOf`), `core/inventory.js` | unit/roles “integrity rolls up per endpoint: all, some, none, n/a” |
| The gate runner records the same facts | Tested | `gate/src/runner.mjs`, `core/protocol.js` (profile `gate`) | unit/roles “the gate runner can install the bundled integrity observer and nothing else (SEC-03)”; e2e/gate “against the recorded environment the gate passes, with the verdicts the extension gave”: roles, data tier and SRI of every endpoint are equal in the extension and in the runner |
| Exports carry role, data tier, data facts and SRI | Tested | `core/export/csv.js`, `core/export/cbom-1.7.js`, `core/export/native.js` | unit/roles “exports carry roles, data tier, data facts and integrity; the recording file brings them back”; e2e/roles “acceptance: nor is it in any export, and the exports carry role, data tier and integrity” |
| An old recording shows “not recorded”; nothing stored is rewritten (section 2 of the brief) | Tested | `core/recording.js` (`inventoryOptions`: the schema decides), `panel/results.js` | unit/roles “a recording made before roles existed shows “not recorded”, and nothing stored is rewritten”; e2e/roles “a file made before roles existed shows “not recorded” in the panel, and keeps the chip it had”; e2e/panel “a recording made with an earlier schema…” |

Acceptance checks of the package:

| Check | Evidence |
| --- | --- |
| Every endpoint shows at least one role | unit/roles “every endpoint has at least one role, and so has every request that reached an endpoint”; e2e/roles “acceptance: every endpoint shows at least one role, and a script host and a beacon-only host get different roles” (nine endpoints, one or more role chips on each row of the panel); e2e/panel “start: …” on the journey of the fixture shop |
| A host that serves a script and a host that only receives beacons get different roles | unit/roles “a host that serves a script and a host that only receives beacons get different roles”; e2e/roles as above: `static.fastcdn.test` is “Runs code”, `collect.metrics.test` is “Receives data” |
| No header value, cookie value, body or full query string is persisted | unit/roles “no header value, cookie value, body or full query string is persisted”: marker strings in every header value, cookie, body, query string and fragment of a recording, then every stored row after every protocol event and sixteen outputs (all exports, gate bundle, contact packs, extension report) are searched for them, and every stored record is checked against a list of permitted fields. e2e/roles “acceptance: no header value, cookie value, body or full query string is in what the extension stored” reads the whole database of the extension in the browser, while recording and after it. The two exceptions that existed before this package are pinned by the same tests: the values of the response headers `Server`, `Via`, `Alt-Svc`, `X-Cache` and `X-Served-By`, and the full URL when the option is switched on for one recording (unit/roles “the per-recording full URL option is the one place a query string is kept”). A recording file that is imported is held to the same header allowlist, so an edited file cannot bring another header value in: unit/roles “exports carry roles, data tier, data facts and integrity; the recording file brings them back” |

Not changed by this package: verdicts, rules and the verdict of a recording. A role
changes no colour; the page verdict that reads the roles is work package 3. The permissions and the dependencies did not change.
The gate baseline does not hold roles yet; the gate policy of work package 8 will use
them.

### Work package 3: chain and page verdict

Decisions D1, D2, D3 and D7 of the mapping apply: Inconsistent counts as red; Amber is
shown with the count of red endpoints right under it; a `frames` endpoint can raise the
page to Amber only; a recording made before roles existed shows “Page verdict: not
recorded”. WP3 captures no new field: the initiator host and the “Loaded by” path come
from the initiator address that every schema stored, so the schema stays 3.

The list of endpoints keeps the order of UI-02 (red first, red data-carrying first; then,
since 8 December 2026, endpoints that are unprotected now; then request count). The
ranking of section 3.4 decides only which endpoint the headline names
and the order of the findings. The weakest endpoint is marked in the list with a
“Weakest link” chip where it stands.

| Requirement of the brief | Status | Implemented in | Evidence |
| --- | --- | --- | --- |
| Per request: initiator type, initiator host, frame id and document URL | Tested | `core/capture.js` (initiator type and address, frame, document URL, all stored since earlier schemas), `core/inventory.js` (`initiatorHostOf`) | unit/verdict ““Loaded by” shows the hosts a request came through, so the fan-out of a tag manager shows”; e2e/roles “work package 3: an expanded endpoint shows its findings, the hosts it was loaded by and the initiator of each request” (“parser from …”, “script from …”) |
| Endpoint detail shows “Loaded by”, the path back to the document | Tested | `core/inventory.js` (`hostPathOf`, `loadedByIndex`, `endpointDetail`), `panel/results.js` | unit/verdict as above: the Google Tag Manager fan-out of the sample site shows as “www → googletagmanager → this endpoint”; e2e/roles as above; e2e/verdict “acceptance: a page where only a passive endpoint is red is Amber…” |
| Page verdict Red, Amber, Grey, Green (section 3.4), the first line that applies decides | Tested | `core/verdict.js` (`pageVerdictOf`), `core/inventory.js`, `core/recording.js` (`meta.pageVerdict`) | unit/verdict “the first line that applies decides: Red before Amber before Grey before Green”, “Grey when no endpoint is red and one that runs code or receives data could not be judged”, “Red when an endpoint that receives data is red, with EXPOSURE-HNDL”; e2e/verdict (Amber and Green recorded in Chromium); e2e/roles (Red) |
| Headline names the weakest link by role, tier, rule and request count | Tested | `core/verdict.js` (`compareLinks`, `weakRuleOf`, `WEAK_RULE_ORDER`) | unit/verdict “the weakest link ranks by role, then data tier, then rule, then integrity, then request count”, “the rule of a red endpoint is the weakest one its red requests fired” |
| Findings `EXPOSURE-HNDL` and `INTEGRITY-FUTURE` (section 3.5) | Tested | `core/verdict.js` (`chainFindingsOf`), `panel/results.js` | unit/verdict “acceptance: an SRI-pinned script from a red host raises no INTEGRITY-FUTURE finding”, “Red when an endpoint that receives data is red, with EXPOSURE-HNDL”; e2e/roles “work package 3, acceptance: …” |
| The panel shows the page verdict, the findings and the history entry | Tested | `panel/results.js`, `panel/history.js`, `panel/panel.css` | e2e/verdict “the history names the page verdict of each recording”, “the Amber and Green headers, the findings and the legend meet WCAG 2.2 AA contrast in light and dark”; e2e/panel “start: …” (Red header on the shop journey) and the contrast tests of every tab |
| Exports carry the page verdict, the findings and the path | Tested | `core/export/csv.js` (`page_verdict`, `findings`, `loaded_by`, `initiator_host`), `core/export/cbom-1.7.js` (`page-verdict`, `page-verdict-headline`, `weakest-link`, `findings`, per service `weak-rule`, `findings`, `loaded-by`), contact pack | unit/verdict “exports carry the page verdict, the findings and the paths; the recording file brings them back”; e2e/roles “work package 3: an expanded endpoint shows…” |
| An old recording shows “not recorded” and no verdict is recomputed silently | Tested | `core/inventory.js` (`rolesRecorded`), `panel/results.js` | unit/verdict “a recording made before roles existed has no page verdict and no findings: “not recorded””; e2e/roles “a file made before roles existed shows “not recorded” in the panel, and keeps the chip it had” |

Acceptance checks of the package:

| Check | Evidence |
| --- | --- |
| The headline names one endpoint with its role and rule | unit/verdict “acceptance: the headline names one endpoint with its role and rule” (exact text); e2e/roles “work package 3, acceptance: …”: on `/roles-test` the headline reads “Weakest link: `mixed.libhost.test` runs code in the page with the classical key exchange group X25519 (R-KEX-CLASSICAL)…”, and the row of that endpoint carries the “Weakest link” chip |
| Changing only a passive endpoint to red in a test fixture yields Amber | unit/verdict “acceptance: changing only a passive endpoint to red turns a page that holds Amber”; e2e/verdict “acceptance: a page where only a passive endpoint is red is Amber, and its red endpoint count stays in view”: on `/amber-test` only `img.photohost.test` is on the classical server, and the panel reads “Amber: Weak passive links” over “Endpoints Red: 1 endpoint without PQ key exchange” |
| An SRI-pinned script from a red host raises no `INTEGRITY-FUTURE` finding | unit/verdict “acceptance: an SRI-pinned script from a red host raises no INTEGRITY-FUTURE finding”; e2e/roles “work package 3, acceptance: …”: `pinned.libhost.test` is red and has no finding, while `mixed.libhost.test` (one of two scripts pinned) and `static.fastcdn.test` (none pinned) each have one |

Not changed by this package: the colour of every endpoint and request, the rules, the
order of the list, the comparison and the gate. A finding changes no colour and has no
priority until work package 4. The permissions and the dependencies did not change.

### Work package 4: shelf life and priority

Decision D4 of the mapping applies: the mapping of the brief is the default, data tier
`high` raises one step and P1 stays P1, and the mapping is in the settings. The shelf life
is a field of the recording that the user sets, like its name; nothing new is captured, so
the schema stays 3. A recording without the field reads as “Not set”, which is the answer
the brief gives for an unanswered question.

| Requirement of the brief | Status | Implemented in | Evidence |
| --- | --- | --- | --- |
| One input per recording: “How long must the data in this journey stay confidential?” with five options | Tested | `core/priority.js` (`SHELF_LIVES`, `shelfLifeOf`), `core/recording.js` (`meta.shelfLife`), `background/service-worker.js` (`start`, `shelfLife.set`), `panel/panel.js` (before the start), `panel/results.js` (afterwards, above the findings) | unit/priority “one shelf life per recording: not set unless chosen, kept in the recording file, and nothing else is taken”; e2e/verdict “a page where everything … is Green, with the limits said” (chosen before the start); e2e/roles “work package 4, acceptance: …” (changed afterwards) |
| Priority for `EXPOSURE-HNDL`: under 1 year P3; 1 to 5 years and not set P2; 5 years and above P1; data tier `high` one step up | Tested | `core/priority.js` (`priorityOf`, `applyPriority`) | unit/priority “the mapping of the brief: …”, “an endpoint has the priority of its most pressing finding, and the summary carries it” |
| Mapping configurable in Settings | Tested | `shared/storage.js` (six settings, values other than P1, P2, P3 refused), `panel/settings.js`, `core/priority.js` (`priorityMappingFromSettings`) | unit/priority “the mapping comes from the settings…”, “the settings keep the mapping, and refuse a value that is not a priority”; e2e/roles “work package 4, acceptance: …” (5 to 10 years set to P3 in the Settings tab) |
| Priority never changes a colour | Tested | `core/priority.js`: applied to a finished inventory, it only adds fields | unit/priority “priority is applied to a finished inventory and only adds fields” (every shelf life, with and without the raise for tier high); e2e/roles as below |
| Exports carry the priority | Tested | `core/export/csv.js` (`shelf_life`, `priority`, `priority_mapping`), `core/export/cbom-1.7.js` (`shelf-life`, `priority-mapping`, `priorities`, per service `priority`), contact pack | unit/priority “exports carry the shelf life, the priority and the mapping that gave it”; e2e/roles “work package 4, acceptance: …” |

Acceptance check of the package:

| Check | Evidence |
| --- | --- |
| The same recording yields different priorities and identical colours under two shelf life settings | unit/priority “acceptance: the same recording yields different priorities and identical colours under two shelf life settings”: under 1 year and 5 to 10 years give P3/P2 and P1/P1, and the two inventories are deep-equal once the priority fields are taken out, every request state included. e2e/roles “work package 4, acceptance: the shelf life of the recording changes the priority of EXPOSURE-HNDL, and no colour”: in the panel, the shelf life of the `/roles-test` recording is changed to under 1 year (`collect.metrics.test` P3) and to 5 to 10 years (P1); verdict, state, rules and findings of every endpoint, the page verdict, the state counts and the class and badge of every row stay the same |

Not changed by this package: colours, states, rules, the page verdict, the findings and
their order, the list order, the comparison and the gate. `INTEGRITY-FUTURE` has no
priority, as the brief gives one for `EXPOSURE-HNDL` only. The permissions and the
dependencies did not change.

### Work package 5: authentication and certificate agility

Decision D4 applies to `R-CERT-EXPIRING` (7 days, in the settings) and decision D10 to
the chain (“chain not available for this endpoint” where the browser gives none). Nothing
new is captured: the signature scheme, the validity of each leaf and the chain of the
top-level document were already in schema 3, so the schema stays 3. Remaining days count
from the end of the recording, or from its start for one that never stopped, so a stored
recording reads the same every time it is opened.

| Requirement of the brief | Status | Implemented in | Evidence |
| --- | --- | --- | --- |
| Signature scheme of each handshake classified as classical, PQ, hybrid or unknown | Tested | `core/agility.js` (`signatureClass`, `endpointAgility`) | unit/agility “the handshake signature is classical, PQ, hybrid or unknown”, “behind interception nothing is read …” (the weakest class speaks for the endpoint) |
| Leaf `lifetimeDays`, `remainingDays`, `remainingFraction` | Tested | `core/agility.js` (`leafAgility`) | unit/agility “lifetime, remaining days and remaining fraction count from the end of the recording” |
| Lifetime bands: short-lived ≤10, automated-likely ≤100, standard ≤200, long-lived >200 days | Tested | `core/agility.js` (`lifetimeBandOf`) | unit/agility “lifetime bands break at 10, 100 and 200 days” |
| `R-CERT-RENEWAL-LATE` (less than a third left) and `R-CERT-EXPIRING` (fewer than 7 days, configurable) | Tested | `core/agility.js`, `shared/storage.js` (`certExpiringDays`, 0 to 365), `panel/settings.js` (Settings › Certificates) | unit/agility “R-CERT-RENEWAL-LATE below a third …”; e2e/verdict “work package 5: …” (60 days in Settings raises the flag on the stored recording) |
| Chain per certificate: subject, issuer, validity, key algorithm and size, signature algorithm; `longestLivedChainKey` | Tested | `core/agility.js` (`chainAgility`, `keyBitsOf`), `panel/results.js` (table “Chain as served”) | unit/agility “the chain lists every certificate …” |
| CA/Browser Forum caps: 398, 200 from 15 March 2026, 100 from 15 March 2027, 47 from 15 March 2029 | Tested | `core/data/cert-caps.js` (one table, `CERT_CAPS_VERSION`) | unit/agility “the lifetime cap follows the issue date …” |
| Skipped for Intercepted endpoints: “not valid behind interception” | Tested | `core/agility.js`, panel, CSV, CBOM | unit/agility “behind interception nothing is read …” |
| In the endpoint detail and the exports | Tested | `panel/results.js` (“Certificate and signature agility”, row chips), `core/export/csv.js` (`signature_class`, `cert_lifetime_days`, `cert_remaining_days`, `cert_lifetime_band`, `cert_flags`), `core/export/cbom-1.7.js` (certificate and service properties), contact pack | unit/agility “the endpoint detail, the summary and the contact pack …”, “the CSV and the CBOM carry …”; e2e/verdict “work package 5: …” |

Acceptance check of the package:

| Check | Evidence |
| --- | --- |
| Certificate and signature data appear in the endpoint detail and the exports, and no test can make them change an Exposure colour | unit/agility “acceptance: no certificate or signature input changes a colour, a state, a rule or a finding”: 40 random sets of validity and signature scheme for three endpoints, each under 0, 7 and 365 days for `R-CERT-EXPIRING`, assembled twice; page verdict, weakest link, findings, and verdict, state, rules, roles, tier and priority of every endpoint and request equal the baseline. e2e/verdict “work package 5: …”: the block is in the detail, and raising the setting to 60 days adds the `R-CERT-EXPIRING` chip while the page stays Amber and the endpoint red |

### A CA key with a block date

Added after work package 5, on the same lens. A browser vendor can announce a date from
which it blocks certificates under a kind of CA key; the first is the Chrome Root Program
(ECDSA P-256 CA keys, from 15 March 2027). The rule is data in the policy pack
(`trustPrograms`), and so are the CA certificates known to have such a key (`caKeys`).
Nothing new is captured: the chain of the top-level document and the issuer name of
every certificate were already recorded, so the schema stays as it is. No permission and
no dependency was added.

| Requirement | Status | Implemented in | Evidence |
| --- | --- | --- | --- |
| The rule, its date, what it covers and its source are pack data; a rule without a date, a key or a citation fails validation | Tested | `policy/policy-pack.json` (`trustPrograms`, `caKeys`), `policy/policy-pack.schema.json`, `core/crypto-policy.js` (`validatePack`, `caKeyRules`, `packCaKey`) | unit/ca-key “the pack carries the Chrome Root Program rule …”, “a pack without the two sections is valid; a rule without a date …” |
| CA keys read from the chain where there is one; the leaf key does not count | Tested | `core/agility.js` (`caKeyReading`) | unit/ca-key “a chain that was read gives the keys themselves …” |
| Without a chain: matched by issuer name against the chains of the recording, then the pack; otherwise not read, never clear | Tested | `core/agility.js` (`issuerKeysOf`, `caKeyReading`) | unit/ca-key “without a chain the issuer name is matched …”, “a chain read for the document names its CA key …” |
| Days left count from the end of the recording; in force from the date | Tested | `core/agility.js` (`caKeyReading`, `caKeyRuleText`) | unit/ca-key “the date counts from the end of the recording …” |
| Flag `R-CERT-CA-KEY`; nothing read behind interception or with a pack that has no rule | Tested | `core/agility.js` (`endpointAgility`) | unit/ca-key “a pack without a trust program reads nothing …” |
| A third number in the summary, only when an endpoint is affected, that opens the list at those endpoints; a filter by certificate flag; the reading in the endpoint detail | Tested | `panel/summary.js` (tile `ca-key`), `panel/results.js` (`reveal`, filter, “Certificate and signature agility”) | e2e/summary-first “a certificate under a CA key with a block date …”, “after Stop …” (no third tile), “WCAG 2.2 AA …” (with the third tile) |
| Fix options and the vendor ask list name the certificate; the history by organisation keeps its meaning | Tested | `core/ownership.js` (`replace-certificate`, `ask-vendor-certificate`, `vendorAskList`), `core/inventory.js` (contact pack) | unit/ca-key “fix options, the vendor ask list and the contact pack …”; unit/reference “owasp.org: no key exchange to fix, one certificate to ask a vendor about …” |
| In the CSV files and the CBOM | Tested | `core/export/csv.js` (`ca_key_status`, `ca_key`, `ca_key_rule`), `core/export/cbom-1.7.js` (`ca-key-status`, `ca-key`, `ca-key-rule`) | unit/ca-key “the CSV and the CBOM carry the reading …” |
| Gate finding `cert-ca-key`, warn by default | Tested | `core/gate/evaluate.js`, `core/gate/baseline.js` (`caKey` on an affected endpoint) | unit/ca-key “the gate: cert-ca-key warns by default …” |
| A stored recording keeps its reading until re-evaluated; the stamp keeps only the CA keys it used | Tested | `core/crypto-policy.js` (`policyExcerpt`), `core/recording.js` (`stampOf`) | unit/ca-key “a recording stamped with an older pack shows no CA key reading …”, “the recording: the flag, the counts, the summary, and a stamp …” |
| After Re-evaluate the summary card shows the third number at once, without reopening the recording | Tested | `panel/results.js` (`renderSummary`: the CA key counts are part of what tells the card to redraw) | e2e/summary-first “the summary card follows a re-evaluation: a block date a newer policy pack brings shows as the third number at once” (it fails without the counts in that check) |

Acceptance check:

| Check | Evidence |
| --- | --- |
| No CA key, issuer name or chain changes a colour, a state, a rule or a finding | unit/ca-key “acceptance: no CA key, issuer name or chain changes a colour, a state, a rule or a finding”: eight variants of issuer and chain on three endpoints, each read again from its stamp and with the recording ending before, on and after the date; verdict, page verdict, findings, counts by state and by request, and verdict, state, rules, flags, roles, tier, priority and policy status of every endpoint equal the baseline. e2e/summary-first: the same page recorded with and without the certificate has the same outcome, states and page verdict |
| On a real recording | unit/reference “owasp.org: the CA keys above its certificates …”: the chain of the page is read and clear; the storage host of a vendor is green, matched by issuer name, and stays green |

Not built: a profile for the weaker classical curves and a second browser program. Red
is not split into two states or two colours; the red endpoints that are unprotected now
have a word of their own, in the next section. What the reading cannot tell is in
[known limits](known-limits.md#certificate-and-signature-agility).

### Unprotected now: a word within red

Added on 8 December 2026. A red endpoint whose rules include `R-CLEARTEXT` (no
encryption) or `R-CERT` (the browser rejected the certificate, or did not report the
connection as secure) is unprotected today; the other red endpoints are encrypted with a
classical key exchange, so what they carry can be recorded today and decrypted later.
The panel gives the first kind the words “Unprotected now” and a place within red. No
state, colour, rule or gate finding was added, and the outcome is decided as before.
Nothing new is captured: the count comes from the state and the rule IDs an endpoint
already has, so the schema stays as it is. No permission and no dependency was added.

| Requirement | Status | Implemented in | Evidence |
| --- | --- | --- | --- |
| A Red or Inconsistent endpoint with `R-CLEARTEXT` or `R-CERT` among its rules is unprotected now; the same rule IDs on any other state say nothing | Tested | `core/verdict.js` (`UNPROTECTED_RULES`, `unprotectedRuleOf`, `isUnprotectedNow`) | unit/unprotected “the rules that say “unprotected today” are the first two of the weakest-link order”, “a red endpoint is unprotected now when its rules include R-CLEARTEXT or R-CERT …”, “only a red endpoint has the word …” |
| A count among the summary counts, as a part of red: the total and one number per rule | Tested | `core/verdict.js` (`unprotectedCounts`), `core/inventory.js` (`summarise`: `counts.unprotectedNow`) | unit/unprotected “a red endpoint is unprotected now …”; e2e/summary-first “unprotected now: a line on the red tile and a tag on the rows …” |
| A line in the foot of the tile of red endpoints, with a shape, the total and why; left out when the count is zero | Tested | `core/verdict.js` (`unprotectedCountText`), `panel/summary.js` (`.tile-unprotected`, “How this is judged”) | unit/unprotected “the count in words has its total and says why; nothing is said when there is none”; e2e/summary-first “unprotected now: …” (the line, the open padlock, the explanation), “after Stop: Failed …” (no line for a red endpoint that is encrypted) |
| A tag with a shape and the words on the row, in the red of the badge; why, in words, in the open row and in the legend of the states | Tested | `panel/results.js` (`unprotectedTag`, the row head, “Rule and observed values”, “What the states mean”, “Traffic from other extensions”), `panel/dom.js` (icon `unprotected`), `panel/panel.css` (`.tag-unprotected`) | e2e/summary-first “unprotected now: …”: every red row still says Red; the tag, its rule and its padlock are on the unprotected rows only; the badge, the stripe and the tag are one colour; contrast in both schemes and no sideways scroll at 320 px with them on screen |
| The order of the list: UI-02 as written, then unprotected endpoints, then request count | Tested | `core/inventory.js` (`sortEndpoints`) | unit/unprotected “the order of the list: UI-02 as written, then unprotected endpoints first, then most requests”; e2e/summary-first “unprotected now: …” (a red endpoint that carried data stands before an unprotected one that carried none) |
| A filter above the list narrows it to the unprotected endpoints, offered only when there is one; a count of the summary sets it back | Tested | `panel/results.js` (`renderFilters`: “Protection”, `matches`, `reveal`) | e2e/summary-first “unprotected now: …”: the filter offers “All” and “Unprotected now (n)”, leaves exactly the tagged rows in their order, and the count of red endpoints shows all of them again |
| The fix options of an unprotected endpoint start with its reason, by owner: https, or a certificate the browser accepts. Every other endpoint keeps its options | Tested | `core/ownership.js` (`serve-https`, `use-https`, `fix-certificate`, `ask-vendor-fix-certificate`, `unprotectedFix`, `fixOptionsOf`), `panel/results.js` (“Owner and fix options”) | unit/unprotected “the fix options of an unprotected endpoint start with its reason, by owner …”; e2e/summary-first “unprotected now: …” (the open row lists them in that order) |
| The exports say which red endpoints are unprotected, by rule: a last column in the CSV files and the vendor ask list, a property per service and a count in the CBOM; the contact pack asks for the reason first | Tested | `core/export/csv.js` (`unprotected_now`), `core/ownership.js` (`VENDOR_ASK_HEADER`, `vendorAskRows`), `core/export/cbom-1.7.js` (`unprotected-now`, `endpoints-red-unprotected-now`), `core/inventory.js` (`contactPack`, `extensionReport`) | unit/unprotected “the exports say which red endpoints are unprotected …” (the CBOM is valid CycloneDX 1.7; state and colour columns say what they said; every export carries the sensitivity notice); unit/ca-key and unit/ownership (no earlier column moved); e2e/summary-first “unprotected now: …” (the two files as the extension writes them) |

Acceptance check:

| Check | Evidence |
| --- | --- |
| Why an endpoint is red changes no outcome, state, colour or gate finding | unit/unprotected “acceptance: why an endpoint is red moves no outcome, state, colour or gate finding”: one page recorded three times, with its image host classical, in cleartext and with a rejected certificate; verdict, outcome, counts by state, page verdict, the state and verdict of every endpoint and the gate findings by type and action are equal. e2e/summary-first “unprotected now: …”: the six state keys, the outcome from them alone, the same dial parts, count chips and two tiles |

Decided by the owner on 8 December 2026: unprotected endpoints do not go above the
data-carrying ones, so UI-02 stays as written. Not built: a button of its own for the
line in the tile. It is a part of the count of red endpoints and shares its button, and
the filter narrows the list from there. The gate baseline does not hold the rule, and no
gate finding reads it. The limits are in
[known limits](known-limits.md#unprotected-now).

### Work package 7: ownership, remediation and vendor view

The owner and the fix options are worked out when a recording is opened, from fields it
already has. The history by organisation needs one summary per recording, written into
its metadata when it stops: hostnames and roles of weak third-party endpoints by
organisation. A recording stopped before that shows as “not recorded” there. The schema
stays 3.

| Requirement of the brief | Status | Implemented in | Evidence |
| --- | --- | --- | --- |
| Owner type: first party, vendor with organisation, unattributed | Tested | `core/ownership.js` (`ownerTypeOf`, `applyOwnership`) | unit/ownership “the owner type is …” |
| Fix options from a fixed catalogue, by owner and role | Tested | `core/ownership.js` (`FIX`, `FIX_TEXT`, `fixOptionsOf`), `panel/results.js` (“Owner and fix options”), contact pack | unit/ownership “the fix options follow owner and role …”; e2e/roles “work package 7, acceptance: …” |
| Vendor ask list export grouped by organisation: endpoints, roles, rule IDs, request counts | Tested | `core/ownership.js` (`vendorAskList`, `vendorAskRows`, `VENDOR_ASK_HEADER`), `background/service-worker.js` (`vendor-asks`), `panel/exporter.js` | unit/ownership “acceptance: the vendor ask list …”; e2e/roles “work package 7, acceptance: …” |
| History aggregated by organisation: sites affected, endpoints, roles | Tested | `core/ownership.js` (`organisationSummaryOf`, `organisationHistory`), `core/recording.js` (`meta.organisations`), `panel/history.js` (“By organisation”) | unit/ownership “the history by organisation …”; e2e/roles “work package 7, acceptance: …” |
| CSV and CBOM carry the owner type | Tested | `core/export/csv.js` (`owner_type`, `fix_options`), `core/export/cbom-1.7.js` (`owner-type`, `fix-options`) | unit/ownership “the CSV, the CBOM and the contact pack …” |

Acceptance check of the package:

| Check | Evidence |
| --- | --- |
| Every red finding has an owner type and at least one fix option | unit/ownership “acceptance: every red finding has an owner type and at least one fix option from the catalogue”; e2e/roles “work package 7, acceptance: …” on the `/roles-test` recording |
| The vendor export contains no payload data | unit/ownership “acceptance: the vendor ask list groups by organisation and carries no payload data”: a fixture with a token, an e-mail address and paths in its addresses gives a file without any of them, and without a scheme or a `?`; e2e/roles checks the same on a real recording |

### Work package 6: CSP evaluation and declared versus observed

Decisions D8 (vendored `csp_evaluator`, esbuild as one pinned dev dependency) and D9 (the
parsed policy per document, nonce and hash values replaced, report addresses without
query) apply. A recording made with this version says so in `meta.capture.csp`; one made
before shows “Content Security Policy: not recorded”. Schema 3 and file format 3 stay:
the new field is optional, and a file is checked field by field on import.

| Requirement of the brief | Status | Implemented in | Evidence |
| --- | --- | --- | --- |
| Capture CSP and CSP-Report-Only for documents, plus `<meta http-equiv>` | Tested | `core/capture.js` (`noteCspHeaders`, `noteMetaCsp`), `core/page-observer.js` (reports `<meta http-equiv>`), `core/export/native.js` | unit/csp-recording “a <meta http-equiv> policy is added to its document”, “no nonce, hash or report query is stored …”; e2e/verdict “work package 6: …” |
| Evaluate with csp_evaluator, locally; store findings per document | Tested | `core/csp/evaluate.js`, `core/vendor/csp-evaluator.js` (1.1.8, Apache-2.0, hash-checked by `scripts/vendor-csp.mjs`) | unit/csp; unit/csp-recording “the document shows its policies, the evaluator findings and the latent hosts”; unit/sbom (no network call in extension code) |
| Governing directive per request; statuses allowlisted, broadly-allowed, delegated, latent | Tested | `core/csp/match.js`, `core/csp/status.js`, `core/csp/lens.js` (`applyCspLens`) | unit/csp (matcher: wildcard subdomains, schemes, ports, paths, `'self'`); unit/csp-recording “each endpoint gets the status …” |
| “Accepted weak link” (red and allowlisted) and “unmanaged weak link” (red and broadly-allowed) | Tested | `core/csp/status.js` (`linkKind`), panel row chip and endpoint detail | unit/csp-recording; e2e/verdict “work package 6: …” |
| Per document view in the panel | Tested | `panel/results.js` (“Content Security Policy” section and endpoint block) | e2e/verdict “work package 6: …” |
| CSV `csp_status` (section 5) | Tested | `core/export/csv.js` (`csp_status`, `csp_link`), `core/export/cbom-1.7.js` (`csp-status`, `csp-link`) | unit/csp-recording “the CSV and the CBOM carry …” |

Acceptance check of the package:

| Check | Evidence |
| --- | --- |
| The matcher has unit tests for wildcard subdomains, schemes, ports, paths and `'self'` | unit/csp |
| A document without CSP marks all its endpoints broadly-allowed | unit/csp-recording “acceptance: a document without CSP marks all its endpoints broadly-allowed” |
| No CSP grade per resource host | unit/csp-recording “the CSV and the CBOM …” (no grade or score column). The summary-first panel added a grade per page of the site, never per host; see below |
| A policy never changes a colour | unit/csp-recording “a policy never changes a colour …”: the same page with a policy, without one and without the capture gives the same verdict, state, rules and findings for every endpoint and the same page verdict; e2e/verdict: the page stays Amber |

### Work package 8: CI policy gate

Decision D5 applies: CNAME resolution happens in the gate runner only, through `node:dns`;
the extension gained no permission. Baseline and policy are format 2; a format 1 file still
loads, is never rewritten, and the summary notes how it was read.

| Requirement of the brief | Status | Implemented in | Evidence |
| --- | --- | --- | --- |
| Readings labelled `vantage: ci-runner` | Tested | `gate/src/runner.mjs`, `core/gate/baseline.js`, `core/export/cbom-1.7.js` (`vantage`) | e2e/gate-policy “labels its readings …” |
| Fail on a new or newly red executes or receives-data endpoint; warn for passive | Tested | `core/gate/evaluate.js` (`new-red-active`, `turned-red-active`, `new-red-passive`; `frames` counts as passive) | unit/gate-policy (acceptance cases, Inconsistent, frames) |
| Optional failure on `R-CERT-EXPIRING` | Tested | `core/gate/evaluate.js` (`cert-expiring`, ignore by default), reads `certFlags` of work package 5 | unit/gate-policy “certificate expiry …” |
| A warning on `R-CERT-CA-KEY`, optional failure (added later) | Tested | `core/gate/evaluate.js` (`cert-ca-key`, warn by default) | unit/ca-key “the gate: cert-ca-key warns by default …” |
| CNAME check in CI | Tested | `gate/src/infrastructure.mjs` (`foreign-infrastructure`, warn), `--dns-server`, `--no-cname-check` | unit/gate-infrastructure; e2e/gate-policy “first-party host that resolves …” (a DNS responder on 127.0.0.1) |
| Shelf life and priority in the policy and the report (carried over from WP4) | Tested | `core/export/gate-bundle.js`, `core/gate/evaluate.js`, `core/gate/report.js` | unit/gate-policy “gate report gives …” |
| Format 1 baseline and policy still load | Tested | `core/gate/baseline.js` (`upgradeBaseline`, in memory), `core/gate/evaluate.js` | unit/gate-policy “baseline format 2 …”; e2e/gate-policy “format 1 baseline …” |

Acceptance check of the package:

| Check | Evidence |
| --- | --- |
| A classical tracking script fails the gate and a classical image host only warns | unit/gate-policy acceptance tests; e2e/gate-policy on the `/gate-policy` fixture page |

### Work package 9: experimental PQ report-only replay

| Requirement of the brief | Status | Implemented in | Evidence |
| --- | --- | --- | --- |
| Block Red and Inconsistent executes and receives-data endpoints and replay the journey | Tested | `gate/src/simulate.mjs`, `gate/src/runner.mjs` (`runSimulation`), command `simulate` | e2e/gate-simulate test 1 |
| Compare with an unblocked run; “no observed breakage” or “breaks”, with evidence | Tested | `gate/src/simulate.mjs` | unit/gate-simulate; e2e/gate-simulate test 1 |
| Labelled as a simulation; never a recording or a baseline | Tested | `gate/src/artefacts.mjs`, `validateBaseline` refuses it | e2e/gate-simulate test 1 (refused as `--baseline`) |
| Stops when the page's own origin would be blocked | Tested | `gate/src/runner.mjs` | e2e/gate-simulate test 2 |

Acceptance check of the package:

| Check | Evidence |
| --- | --- |
| The classical script host of the fixture is blocked, gets a verdict with evidence, and the report says it is a simulation | e2e/gate-simulate test 1: the script host is marked “breaks” with evidence, an analytics host “no observed breakage” |

### Work package 10: cryptographic policy pack

Decisions D1 to D11 of [wp10-mapping.md](wp10-mapping.md) apply. The pack is
`policy/policy-pack.json` (version 2026.12.0), checked by `policy/policy-pack.schema.json`
and bundled at build time; the extension fetches nothing. Recording schema 4 and native
format 4 add the stamp; both are additive (D7).

| Requirement of the brief | Status | Implemented in | Evidence |
| --- | --- | --- | --- |
| Versioned pack with schema; every IANA entry from the fetched registry files | Tested | `policy/`, `scripts/policy-bundle.mjs`, `core/crypto-policy.js` (`validatePack`) | unit/crypto-policy “the bundled pack is policy/policy-pack.json …” |
| `evaluate(observation, profileId, asOfDate)` gives class, status, citation and pack version | Tested | `core/crypto-policy.js` (`evaluate`, `evaluateHandshake`) | unit/crypto-policy “NIST IR 8547: dates and statuses …”, “EU roadmap …” |
| Profiles `nist-ir-8547` (default) and `eu-roadmap` (high-risk use cases, D4) | Tested | `policy/policy-pack.json` `profiles[]` | unit/crypto-policy NIST and EU tests |
| IANA “Recommended” kept as its own field, never a class | Tested | `iana.recommended`; the schema refuses a class without a review | unit/crypto-policy “IANA Recommended is a field of its own …” |
| Colour from class only; status never changes a colour | Tested | `core/classify.js` reads `groupClass`, never a status | unit/crypto-policy acceptance 4; e2e/policy acceptance 4 |
| Projection date: default 2031-01-01, picked in the recording view, default in Settings | Tested | `shared/storage.js` (`policyProfile`, `projectionDateDefault`, `projectionDate`), `panel/results.js`, `panel/settings.js` | e2e/policy “a fresh install …”, “… persist across a browser restart …”; unit/state settings test |
| Stamp, and re-evaluate on request | Tested | `core/recording.js` (`finishMeta`, `restampMeta`, `reevaluateRecording`), `background/service-worker.js` (`re-evaluate`) | unit/crypto-policy acceptance 7; e2e/policy acceptance 7, lazy stamping, running recording refused |
| Weekly CI refresh that opens a pull request; review through CODEOWNERS (D6) | Tested offline | `scripts/policy-refresh.mjs`, `.github/workflows/policy-refresh.yml`, `.github/CODEOWNERS` | unit/policy-refresh (8 tests); a live dry run found no changes. The workflow runs weekly on GitHub; it has not opened a pull request there yet. |
| Exports carry class, status, profile, date and pack | Tested | `core/export/csv.js` (`POLICY_COLUMNS`), `core/export/cbom-1.7.js` (`policy-*` properties), `core/export/native.js`, `core/export/gate-bundle.js` (`policy-pack.json`) | unit/crypto-policy acceptance 7 (CSV, CBOM); unit/gate bundle file list |
| Gate option to fail on a status | Tested | `gate/src/runner.mjs` (`--profile`, `--as-of`, `--fail-on-status`, `policyStatusFailures`), `gate/src/cli.mjs` | unit/crypto-policy “the gate fails on a status only when asked …” |
| `/.well-known/crypto-agility.json` (§8) | Not built | Waiting for Lars's approval, as the brief says | |

Acceptance checks of the package:

| Check | Evidence |
| --- | --- |
| 1. Pack 2026.12.0 gives the same colours on every existing fixture | unit/wp10-golden (309 cases and the owasp.org recording, golden file written before any change; the only difference is D3) |
| 2. No hardcoded lists remain outside `policy/` | unit/crypto-policy acceptance 2 walks `extension/` and `gate/src` for every classified name, cipher and OID. The two key OIDs the DER parser needs to read a key are allowed. The non-crypto lists stay where they are (D8). |
| 3. An unknown code point is Unknown with `R-POLICY-UNKNOWN`, no crash | unit/crypto-policy acceptance 3 |
| 4. A profile or date switch changes status fields only; fresh install shows 2031-01-01; a picked date survives a restart | unit/crypto-policy acceptance 4; e2e/policy tests 1 to 3 |
| 5. The CI job opens a PR that adds a new IANA entry as `class: unknown` | unit/policy-refresh “a new IANA group and signature scheme are added as class unknown …”. Opening the PR needs “Allow GitHub Actions to create and approve pull requests”, which only Lars can turn on. |
| 6. The pack fails validation if a profile rule lacks a citation | unit/crypto-policy acceptance 6 |
| 7. An old recording keeps its result until the user re-evaluates | unit/crypto-policy acceptance 7; e2e/policy acceptance 7 |

### Summary-first panel

A redesign of the panel after user feedback: the outcome and two numbers first, the
details folded, the two bills of materials one click away, the recording file under
Advanced. No manifest permission, no dependency and no stored field was added; the
outcome and the CSP grade are worked out when a recording is opened. One setting was
added: `alwaysShowDetails`, off by default.

| Requirement | Status | Implemented in | Evidence |
| --- | --- | --- | --- |
| While recording: “Analysing”, the endpoint count, pages, requests, elapsed time, Stop | Tested | `panel/panel.js` (`mountLive`) | e2e/summary-first “while recording, the panel shows only …” |
| Outcome: Failed on any Red or Inconsistent endpoint; Passed when every endpoint was judged and is green; Inconclusive otherwise | Tested | `core/outcome.js` (`outcomeOf`), `core/inventory.js` (`summaryOf`) | unit/summary-first outcome tests; e2e/summary-first “after Stop: Failed …”, “… Passed …” |
| CSP grade per page: bad without an enforced policy or with a high or syntax finding; third-party frames listed, not counted | Tested | `core/csp/lens.js` (`cspGradeOf`, `counts.pages`) | unit/summary-first “CSP grade …”, “CSP grade per page …” |
| A grade never changes a colour or the outcome | Tested | the lens runs after classification and writes its own fields | unit/summary-first “frontend SBOM: … red colours do not change”; unit/csp-recording “a policy never changes a colour …” |
| Details folded behind the summary, searchable while folded; “Always show details” keeps them open | Tested | `panel/results.js` (disclosure, `hidden="until-found"`), `panel/settings.js`, `shared/storage.js` | e2e/summary-first “after Stop …”, “a tile opens the details …” |
| Each count opens the details at what it counts | Tested | `panel/summary.js` (tiles), `panel/results.js` (`reveal`) | e2e/summary-first “a tile opens the details at what it counts, with the focus there” |
| Export CBOM and Export SBOM directly from the summary | Tested | `panel/summary.js`, `panel/exporter.js` (`quickExport`) | e2e/summary-first “Export CBOM and Export SBOM save at once …” |
| Frontend SBOM: CycloneDX 1.7, scripts, stylesheets and frames, catalogue product and vendor, loaded-by dependencies, SRI and party, no versions or hashes, URLs redacted, notice | Tested | `core/export/sbom.js`, `background/service-worker.js` (`sbom`) | unit/summary-first “frontend SBOM …” (2 tests); e2e/summary-first export test validates the file |
| Recording file and other actions under Advanced | Tested | `panel/results.js` (`renderToolbar`) | e2e/summary-first “Advanced holds the recording file and the other formats” |
| WCAG 2.2 AA | Tested in part | `panel/panel.css`, `panel/summary.js` | e2e/summary-first “WCAG 2.2 AA: …” (text contrast in light and dark, 24 px targets, reflow at 320 px, no heading in a summary). Focus after a tile is tested; output with a real screen reader was not tested. |

### Trusted TLS interception

A change of rule after user feedback: interception by a product the user trusts is judged
by the handshake with that product; any other interception is yellow, to investigate. It
changes how certificate data is read (which certificates are interception), not the rule
engine: every request keeps its stored verdict and rule ID. Decisions taken with the user:
green or red from the handshake behind a trusted product; a fourth outcome, Needs
investigation; a private issuer across unrelated sites is yellow too; antivirus and security
gateways trusted by default. Two settings were added (`trustedInterceptionProducts`,
`trustedInterceptionIssuers`); no stored field changed.

| Requirement | Status | Implemented in | Evidence |
| --- | --- | --- | --- |
| Behind a trusted product: judged by the handshake, green or red | Tested | `core/data/tls-names.js` (`interceptionTrust`), `core/inventory.js` | unit/state “behind a trusted interception product …”; e2e/summary-first “interception by a product or proxy that is not trusted …” (after trusting the issuer) |
| Any other interception, and a private issuer across unrelated sites: Intercepted, yellow | Tested | `core/inventory.js`, `core/state.js`, `panel/panel.css` | unit/state “endpoints behind an interception product that is not trusted …”, “one private issuer across unrelated sites …”; e2e/summary-first |
| Outcome “Needs investigation” when nothing is red and something is Intercepted | Tested | `core/outcome.js`, `panel/summary.js` | unit/summary-first outcome tests; e2e/summary-first |
| Default list: antivirus and security gateways, BitSight; not debugging proxies or filters | Tested | `core/data/tls-names.js` (`kind`, `DEFAULT_TRUSTED_INTERCEPTION`) | unit/state “behind a trusted interception product …” |
| The user edits the list under Settings › Advanced | Tested | `panel/settings.js`, `shared/storage.js` | e2e/summary-first: untick, restore the default list, add an issuer |
| The gate judges with the same list | Tested | `core/gate/evaluate.js` (`trustedInterception`), `core/export/gate-bundle.js`, `gate/src/runner.mjs` | e2e/gate-policy and e2e/gate-simulate run with a policy that trusts the fixture CA; e2e/gate bundles exported from the extension carry it |
| Yellow meets WCAG 2.2 AA contrast | Tested | `panel/tokens.css` (`--warn`) | e2e/summary-first: contrast in light and dark with the yellow result on screen |

### Design system and verdict dial

Asked for by the product owner on 8 December 2026, with a mockup of the panel: one look
for every part of the panel, written down so that new parts are built the same way, and
the principles behind it. The rules for the outcome, the stored data and the permissions
did not change. Decided with the user: the arc of the dial is the endpoints by state, and
the bar that showed the same shares under it was removed.

| Requirement | Status | Implemented in | Evidence |
| --- | --- | --- | --- |
| Every colour, type size, weight, radius, shadow and duration is a token; the stylesheet uses the names | Tested | `panel/tokens.css`, `panel/panel.css` | unit/design-system “the stylesheet gives no colour…”, “every custom property the stylesheet uses…”, “every token is used…” |
| Every colour pair the system allows keeps its contrast in the light and the dark scheme: 4.5:1 for text, 3:1 for control boundaries, the focus ring and the dial | Tested | `panel/tokens.css` | unit/design-system “contrast: …”; e2e/panel and e2e/summary-first on the rendered panel |
| The design system is written down and stays in step with the code | Tested | [design-system.md](design-system.md) | unit/design-system “the design system document lists every token with its value…” |
| CX and UX principles, with requirements that can be checked | Built | [ux-principles.md](ux-principles.md) | A document. Each requirement names its test, or says that it is checked on review or not measured yet |
| The off state is a strip with the state in words and the one Start button; the recording bar has the same look | Tested | `panel/panel.js` (`mountIdle`, `renderBar`), `panel/panel.html` | e2e/panel “off state: one explicit start action…”, “start: the indicator shows the domain and the elapsed time…” |
| A dial shows the endpoints by state, red first; the needle rests on the colour that decides the outcome; the shares are drawn once | Tested | `panel/gauge.js`, `panel/summary.js` | unit/design-system “dial: …” (four tests); e2e/summary-first “the dial shows the endpoints by state…” |
| The counts by state stand under the outcome; a count above zero opens the list at those endpoints | Tested | `panel/summary.js` (`stateCounts`), `panel/results.js` (`reveal`) | e2e/summary-first “the dial shows the endpoints by state…” |
| The reason names the page verdict and the weakest link as facts | Tested | `panel/summary.js` (`verdictFacts`) | e2e/summary-first “after Stop: Failed…” |
| Forced colours and reduced motion | Built | `panel/panel.css` | All motion is inside `prefers-reduced-motion: no-preference`; the last block of the stylesheet draws lines and drawings with system colours. Not tested automatically |
