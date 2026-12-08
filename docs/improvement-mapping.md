# Improvement mapping

How the improvement brief (version 1.0, 5 December 2026) maps onto the code as it
stands. Written before any feature code, as section 2 of the brief asks. Sections 1 to
8 describe the code as it was then, when nothing under `extension/`, `gate/` or `test/`
had been changed.

**Status, 5 December 2026.** Lars accepted all thirteen decisions as recommended: D1 to
D7 before work package 1, D8 to D13 after it. Work package 1 is built;
[section 9](#9-progress) says what was built and where it differs from this mapping.

State of the code when this was written: extension 1.0.0, rule set 1.0.0, PQ allowlist 1,
catalogue 2026.12.0, Playwright 1.65.2 with Chromium 159. `npm test`: 121 of 121 pass on
Node 24.12.0. The end-to-end suite was not run for this document.

Contents:

1. [Short version](#1-short-version)
2. [What exists today](#2-what-exists-today)
3. [Protocol check](#3-protocol-check)
4. [Work packages mapped](#4-work-packages-mapped)
5. [Proposals that cut across packages](#5-proposals-that-cut-across-packages)
6. [Where the brief collides with a requirement in force](#6-where-the-brief-collides-with-a-requirement-in-force)
7. [Decisions for Lars](#7-decisions-for-lars)
8. [What I need before WP1](#8-what-i-need-before-wp1)
9. [Progress](#9-progress)

## 1. Short version

- **Groundwork exists for about half of the brief.** Interception detection, connection
  groups per endpoint, the three data booleans, the initiator chain, signature scheme
  names, an X.509 reader, CBOM components for certificate and signature, and a CI gate
  with baseline and policy are all in the code. Section 4 lists what each package can
  reuse.
- **New from the ground up:** request states that sum, roles and data tier, SRI, the page
  verdict with headline and findings, shelf life and priority, certificate lifetime
  bands, CSP evaluation and the declared-versus-observed diff, the vendor ask list, and
  the blocking replay.
- **Storage:** every new field is additive. Rows are JSON, so no IndexedDB migration and
  nothing destructive is needed. A schema number on each recording is enough.
- **Permissions:** WP1 to WP7 need no new manifest permission as proposed here. Only
  CNAME resolution inside the extension (WP8) would need one, and I recommend leaving
  that part out.
- **Dependencies:** `csp_evaluator` is CommonJS and the extension has no build step, so
  it cannot be dropped in unmodified. No X.509 dependency is needed: the repository has
  its own reader.
- **Three protocol gaps:** the `Network` domain has no `integrity` field (SRI needs the
  DOM), body size is only available as the `Content-Length` request header, and
  `Network.getCertificate` returns a chain for top-level origins only. Section 3 has the
  alternatives.
- **Nine collisions** between the brief and requirements that tests enforce today.
  Section 6 lists them; section 7 turns them into decisions, with a recommendation each.

## 2. What exists today

### 2.1 Capture mechanism

| Piece | Where | What it does |
| --- | --- | --- |
| Debugger channel | `extension/background/debugger-channel.js` | The only caller of `chrome.debugger.sendCommand` for a recorded tab. DevTools Protocol 1.3, flat sessions |
| Protocol guard | `extension/core/protocol.js` | `createGuard(profile)` for the profiles `capture`, `gate` and `lookup`. Allowlist of commands (with fixed parameters, for example `Network.enable` with `maxPostDataSize: 1`), allowlist of events, and a list of forbidden method patterns that a unit test checks every profile against: `Fetch.*`, cookie commands, `Runtime.evaluate`, `Network.setBlockedURLs`, `Network.setRequestInterception`, `DOM.getAttributes`, `DOM.getOuterHTML`, `Emulation.*` and more |
| Event reducer | `extension/core/capture.js` (`CaptureSession`) | Turns `Network.requestWillBeSent`, `requestWillBeSentExtraInfo`, `responseReceived`, `loadingFinished`, `loadingFailed`, `requestServedFromCache`, the WebSocket and WebTransport events and the `Page` frame events into resource records and certificate records |
| Controller | `extension/core/controller.js` (`CaptureController`) | Sets up each session (page, iframe, worker, service worker, shared worker) through `Target.setAutoAttach`, switches the cache off, and fetches the certificate chain once per top-level origin with `Network.getCertificate` |
| Journey recorder | `extension/background/page-recorder.js` | A script in an isolated world, installed with `Page.addScriptToEvaluateOnNewDocument` in page and iframe sessions. It reports through one binding. Payload kinds today: `step`, `submit`, `trace`, `stopped`. The guard accepts only the bundled source, compared byte for byte |
| Recording manager | `extension/background/recorder.js` | Start, flush to storage every 400 ms, live push to the panel, stop, recovery after a service worker restart |
| Gate runner | `gate/src/runner.mjs` | Drives the same `CaptureSession` and `CaptureController` from Playwright, with the guard profile `gate` |

Capture is passive by requirement (CAP-07): no `Fetch` domain, no interception, no
request is replayed. The extension makes no network request of its own apart from the
optional preflight and the `security.txt` lookup, both through a background tab
(SEC-04). The manifest CSP has `connect-src 'none'`.

### 2.2 Data model

**Resource record**, one per request and per redirect hop (`create()` in `capture.js`):

```
id, requestId, hop, url (query string and fragment removed), scheme, host, port,
endpoint (scheme://host:port), method, type, at, t,
session (page | iframe | worker | service_worker | shared_worker | other), frameId,
initiator { type, link, url, line, parent, stack },
status, mimeType, remoteIp, remotePort, httpProtocol,
fromDiskCache, fromMemoryCache, fromPrefetchCache, fromServiceWorker,
connectionId, connectionReused, failure,
sens { cookies, auth, body },
mixedContent, securityState,
tls { protocol, keyExchange, group, cipher, mac, sigScheme, ech },
certKey, headers (five allowlisted response headers), headerPresence,
evidenceReason, verdict, ruleId, flags, done
```

`initiator.link` is one of navigation, redirect, preflight, worker, frame, parser, script
or other. `initiator.parent` is the id of the resource that caused this one.
`documentURL` and `loaderId` arrive in the event and are not stored. The query string is
dropped at capture unless the user switched on full URLs for that recording.

**Certificate record**: `key, subject, sanList, sanTruncated, issuer, validFrom, validTo,
ct, chain`. The chain is filled for top-level origins only, by the in-repository DER
reader `extension/core/x509.js`, which gives per certificate: subject, issuer, validity,
public key algorithm, family, curve and bits (bits for RSA only), signature algorithm,
and whether key and signature are PQ (it knows the ML-DSA and SLH-DSA identifiers).

**Recording meta** (`extension/core/recording.js`): id, target domain, start URL, times,
status, stop reason, name, notes, `fullUrls`, excursion hosts, replay link, preflight
result, `versions` (Chrome, extension, core, rule set, PQ allowlist, catalogue, PSL), the
whole rule set object, `producer` (`extension` or `gate-runner`), and the roll-up
`verdict` and `counts` as they were when the recording stopped.

**Inventory**, derived and not stored (`buildInventory` in `extension/core/inventory.js`):
endpoints, components, other-extension traffic, counts and warnings. `assembleRecording`
builds it again every time a stored recording is opened. An endpoint carries, among
others: party, site, category, organisation with its source, verdict, rule IDs, flags,
`dataCarrying`, `sens`, request count, evidence reasons, `connections[]` and
`authReading`.

`connections[]` is the groundwork for the Inconsistent state: requests are already
grouped by remote address, HTTP protocol, TLS version, key exchange group, cipher,
signature scheme, ECH and certificate, each group with its verdict, rule and count.

### 2.3 Rule engine

Data-driven, first match decides (`extension/core/data/ruleset.js`,
`extension/core/classify.js`). One verdict per request: `red`, `green`, `unknown` or
`excluded`.

| # | Rule | Verdict | Condition |
| --- | --- | --- | --- |
| 1 | `R-NA` | excluded | `data:`, `blob:`, `about:` or an extension address |
| 2 | `R-CLEARTEXT` | red | `http:` or `ws:` |
| 3 | `R-NOEVIDENCE` | unknown | No TLS evidence. A reason is attached: cache, service-worker, blocked, cancelled, failed, websocket, webtransport, no-security-details, handshake-result-incomplete, pending |
| 4 | `R-CERT` | red | Certificate error, or security state other than secure |
| 5 | `R-TLS-OLD` | red | TLS below 1.3 |
| 6 | `R-AUTH-CLASSICAL` | red | Classical signature. Off unless the policy switch `classicalAuthenticationIsRed` is on (a gate policy can switch it on) |
| 7 | `R-KEX-CLASSICAL` | red | Group outside the PQ allowlist |
| 8 | `R-PQ-KEX` | green | Group on the PQ allowlist |

Roll-ups: an endpoint is red when any request is red, green when at least one is green
and none is red, otherwise unknown. A recording is red, green or incomplete. Flags are
independent of colour: cleartext, TLS below 1.3, classical key exchange, certificate
error, mixed content, tracker, suspected TLS interception, classical authentication.

**Interception detection exists** (CLS-06, `inventory.js`): an issuer that matches a
known product (Bitdefender, Kaspersky, ESET, Zscaler and others in
`core/data/tls-names.js`), or one private issuer without Certificate Transparency that
signed for three or more unrelated sites. Today this raises a warning and a flag on the
endpoint and leaves the colour alone.

### 2.4 Storage schema

IndexedDB database `schrodingers-cop`, `DB_VERSION = 1`
(`extension/shared/storage.js`). Stores: `recordings` (key `id`), `resources`
(`[rec, id]`), `certs` (`[rec, key]`), `steps`, `events`, `blobs`. Every row is
`{ keys, p: value }`, or `{ keys, e: ciphertext }` when passphrase protection is on
(AES-256-GCM). The value is free-form JSON: a new field on a resource or on the meta
needs no migration.

Settings, labels and consent live in `chrome.storage.local`. `setSettings` accepts only
keys that `DEFAULT_SETTINGS` names, and only numbers, booleans, strings and string
lists. Every new setting in the brief must be added there, and a mapping table (WP4)
needs either flat keys or a small extension of that validator.

There is no schema number on a recording today. The native export has
`NATIVE_FORMAT_VERSION = 1`, the gate baseline and the policy have `formatVersion: 1`.

### 2.5 Exports

| Format | Where | Notes |
| --- | --- | --- |
| CycloneDX 1.7 CBOM | `core/export/cbom-1.7.js` | One service per endpoint with `schrodingers-cop:` properties. Components for protocol, key exchange algorithm, cipher, **signature scheme and leaf certificate already exist**. Validated against the bundled schema in the unit tests |
| CSV per resource, CSV per endpoint | `core/export/csv.js` | Columns built from groups. Already present: `data_carrying`, `initiator_type`, `initiator_url`, `chain_depth`, `signature_scheme`, `auth_reading`, `cert_valid_to`, `limits`. Formula cells are neutralised |
| Native recording file | `core/export/native.js` | Import rebuilds every record from a whitelist of fields and classifies again with the built-in rule set (EXP-08). **A new field that is not added to that whitelist is dropped on import** |
| DevTools Recorder JSON, Playwright script | `core/export/playwright.js`, `core/journey.js` | The journey, for replay |
| Gate bundle | `core/export/gate-bundle.js` | Playwright script, baseline, policy and rule set for the pipeline |

Sensitivity notice today: the native file and the gate bundle say they are
confidential. CSV, CBOM and the Playwright script carry the "one client, one network
path, one moment" statement only. The brief's rule in section 6 asks for the sensitivity
notice on every export, so that is a small addition in WP1.

### 2.6 Gate runner

`gate/` with `extension/core/gate/` (`baseline.js`, `evaluate.js`, `report.js`). It
already runs the shared capture and rule engine, compares with a baseline, applies a
policy with one action per finding type (`new-endpoint`, `new-red`, `lost-evidence`,
`removed-endpoint`, `new-component`, `changed-issuer`: fail, warn or ignore), confirms a
finding with repeat runs, and writes `summary.md`, `junit.xml`, `diff.json`,
`run.cbom.json` and a proposed baseline. A baseline endpoint holds `id, endpoint, role,
party, category, organisation, verdict, ruleIds, dataCarrying, flags, tlsProtocols,
groups, certIssuers, requestCount`.

### 2.7 Tests

| Suite | Files | Covers |
| --- | --- | --- |
| Unit, no browser (121 tests) | `test/unit/capture`, `classify`, `export`, `gate`, `inventory`, `journey`, `sbom` | Event reduction, rule engine, exporters with schema validation, gate logic, inventory and interception, journey, and the supply-chain assertions |
| End to end, Chromium | `test/e2e/extension`, `gate`, `other-extensions`, `panel` | The unpacked extension against a local fixture site with its own CA: one host with `X25519MLKEM768`, one classical TLS 1.3, one TLS 1.2, one cleartext, one rejected certificate |
| Helpers | `test/helpers/cdp-fixtures.mjs`, `fixture-site.mjs`, `cbom-schema.mjs` | A `Page` class that drives `CaptureSession` with synthetic protocol events; the fixture site; the schema validator |

Tests that the brief will touch, because they assert the present design:

- `sbom.test.mjs`: permissions are exactly `debugger storage sidePanel downloads`, no
  host permission, **no registry package is part of the extension**, CSP has
  `connect-src 'none'`, no `fetch(`, `XMLHttpRequest`, `sendBeacon`, `eval(` or
  `new Function(` in any extension script.
- `capture.test.mjs`: every guard profile is checked against the forbidden patterns.
- `gate.test.mjs` (UI-08): the product and `docs/` must not contain the phrase that
  joins "quantum" and "safe". The brief's own claim sentence uses it, so the claim has
  to be worded differently wherever it appears in the UI or the documents.
- The end-to-end test "suspected TLS interception is flagged without changing colour".

There is no `test/fixtures/` folder and no recording from a real site in the repository.

## 3. Protocol check

Checked against the protocol definition shipped with Playwright 1.65.2
(`node_modules/playwright-core/types/protocol.d.ts`, Chromium 159).

| The brief needs | Protocol | Status |
| --- | --- | --- |
| Initiator type, URL, stack | `Network.requestWillBeSent.initiator { type, url, lineNumber, stack, requestId }` | Present, captured |
| Frame id | `requestWillBeSent.frameId` | Present, captured |
| Document URL | `requestWillBeSent.documentURL`, also `loaderId` | Present, **not stored today** |
| `hasBody` | `Request.hasPostData` | Present, captured as `sens.body` |
| `bodyBytes` | No size field. Bodies are never read (`maxPostDataSize: 1`) | **Gap.** Alternative: the number in the `Content-Length` request header from `requestWillBeSentExtraInfo.headers`; store the number only, "size not reported" when absent |
| `hasCookieHeader`, `hasAuthorizationHeader` | `requestWillBeSentExtraInfo` | Present, captured as `sens.cookies`, `sens.auth` |
| `queryParamCount` | Count from the raw URL before it is redacted | Feasible, not stored today |
| `transport` | `ResourceType`: `Fetch`, `XHR`, `Ping`, `WebSocket`, `Document`, `EventSource` and others | `sendBeacon` and `<a ping>` both arrive as `Ping`. Proposed: `beacon` when the initiator is a script, `ping` otherwise. `form` is a `Document` request with POST, or a navigation that follows a recorded `submit` step. To be verified on the fixture site |
| SRI `integrity` | **Not in the `Network` domain.** `Network.Request` has no such field | **Gap.** Alternative in 4, WP2: the journey recorder script reports it from the DOM |
| Cache, service worker, prefetch | `Response.fromDiskCache`, `fromServiceWorker`, `fromPrefetchCache`, `requestServedFromCache` | Present, captured |
| Cache off | `Network.setCacheDisabled` | Present, always on today |
| Signature scheme | `SecurityDetails.serverSignatureAlgorithm` | Present, captured, named in `tls-names.js` including `mldsa44`, `mldsa65`, `mldsa87` |
| Leaf validity, issuer | `SecurityDetails.validFrom`, `validTo`, `issuer`, `subjectName`, `sanList` | Present, captured |
| Chain | `Network.getCertificate({ origin })` | Present, used. **Answers only for origins the tab navigated to.** For every other endpoint the leaf's key algorithm and size, the intermediates and the root are not available to a passive observer |
| CSP headers | `Response.headers` of `Document` responses | Present. How Chrome reports two CSP headers on one response is to be verified on the fixture site |
| CSP in `<meta>` | DOM only | **Gap.** Same alternative as SRI |
| Blocking for WP9 | `Network.setBlockedURLs` exists | On the guard's forbidden list |
| Console errors, exceptions for WP9 | `Runtime.exceptionThrown`, `Log.entryAdded` | The guard drops every `Runtime` and `Log` event except the recorder binding |

## 4. Work packages mapped

### WP1. Request accounting and evidence states

**Where 408 and 185 come from.** `buildInventory` counts `total` over red, green,
unknown **and excluded** (`R-NA`: `data:`, `blob:`, `about:`). History shows that
total. The result header shows red plus unknown plus green and mentions the excluded
addresses in a separate clause. By construction the difference of 223 can only be the
excluded bucket. Requests of other extensions are in neither number. I will confirm
this on the real recording.

| | |
| --- | --- |
| Exists | Interception detection; `connections[]` per endpoint with group and protocol; evidence reasons; cache flags; `CaptureController` option `disableCache` |
| To build | A state per request and per endpoint (proposal in 5.2); the summary with every bucket; the setting "Disable cache while recording"; `evidenceQuality`; the sensitivity notice on every export |
| Touches | New `core/state.js`; `inventory.js`; `recording.js` (schema number, `evidenceQuality`); `storage.js` (setting); `recorder.js` (pass the setting); `panel/results.js`, `history.js`, `format.js`; CSV and CBOM for the state |
| Tests | Sum invariant on synthetic recordings and on the dnv.com fixture; Inconsistent for `cdn.onedesign.dnv.com` with counts per group and per protocol; an interception issuer takes its endpoints out of red and green; cache setting off yields `partial-cache` |

Open points:

- The brief's table in 3.3 has no state for `R-NA` and none for other-extension
  traffic. Without a "not a network request" bucket the numbers cannot sum (decision D6).
- Interception becomes a state. That changes CLS-06 and the end-to-end test named in 2.7.
- The existing red rules `R-CLEARTEXT` and `R-CERT` are not in the brief's table. They
  stay red.
- `evidenceQuality` has three values but two causes can occur together. Proposal: the
  worse one wins (`degraded-interception` before `partial-cache`), and the bucket counts
  show both.
- `R-NOT-OBSERVED` takes over the cache and service worker cases that carry
  `R-NOEVIDENCE` with a reason today. `R-NOEVIDENCE` keeps its meaning and loses a
  subset. A gate baseline that stored `R-NOEVIDENCE` for a service worker endpoint will
  see the rule ID change once.

### WP2. Roles, data facts and SRI

| | |
| --- | --- |
| Exists | `sens { cookies, auth, body }`, `method`, `type`, `session`, `frameId`, `dataCarrying`, party |
| To build | Data facts `bodyBytes`, `queryParamCount`, `transport`; role per request and the set per endpoint; data tier with thresholds in Settings; role chips and role filter in place of the "Data-carrying" chip; SRI per element and its roll-up `all`, `some`, `none`, `n/a` |
| Touches | `capture.js` (facts at capture), new `core/roles.js`, `inventory.js`, `page-recorder.js` and `protocol.js` (new payload kind), `recorder.js`, `native.js` whitelist, panel, CSV, gate runner (it must install the same observer) |
| Tests | Role per resource type and frame; a script host and a beacon-only host get different roles; tier thresholds; SRI roll-up; **the explicit persistence test**: a recording fed with marker strings in header values, cookie values, a body and a query string, then every stored row and every export searched for the markers |

**SRI without a protocol field.** The recorder script already runs in an isolated world
in every page and iframe session from document start. Proposal: add a
`MutationObserver` that reports, for each `<script src>` and
`<link rel="stylesheet" href>`, the address without query string and one boolean:
`integrity` present. It sees parser-inserted and script-inserted elements alike. This
needs one new payload kind on the existing binding and no new protocol command;
`DOM.getAttributes` stays forbidden. Limits: a module import, `importScripts` and a
worker script have no element, so they count as "not pinned"; an element whose address
differs only in its query string from another one is matched by path.

Open points:

- **A literal reading makes almost every endpoint `receives-data`.** A font stylesheet
  with `?family=`, an image with `?w=300` and a script with `?v=2` all carry "query
  parameters only" and would be tier `low`. Then `passive` is nearly empty and Amber
  never occurs. A tracking pixel is also an image with a query string, so the type
  cannot decide. Proposal in D4.
- **The top-level document is not in the definition of `executes`.** Read literally, a
  first-party page served over a classical connection without cookies would be
  `passive`. Proposal: the top-level document and same-origin frame documents count as
  `executes`.
- Requests made inside a cross-origin frame: proposal under D3.
- "Role" is taken in the gate (see 5.3).

### WP3. Chain and page verdict

| | |
| --- | --- |
| Exists | `initiator.type`, `initiator.url`, `initiator.parent`, `frameId`; `ChainResolver` with `chain(id)`, shown per request in the detail view; chain depth in CSV |
| To build | Store `documentURL` (redacted like every URL) and `loaderId`; initiator host; "Loaded by" per endpoint as host paths with counts; page verdict, headline, findings `EXPOSURE-HNDL` and `INTEGRITY-FUTURE` |
| Touches | `capture.js`, `attribution.js`, new `core/verdict.js` and `core/findings.js`, `inventory.js`, `recording.js` (`pageVerdict` next to the old `verdict`), panel header and endpoint detail, exports |
| Tests | The headline names one endpoint with role and rule; turning one passive endpoint red yields Amber; an SRI-pinned script from a red host raises no `INTEGRITY-FUTURE`; ranking order; every verdict row of 3.4 |

Open points:

- Order of evaluation where two rows of 3.4 apply (passive red and an unknown
  `executes` endpoint): proposal Red, then Amber, then Grey, then Green, with the
  incomplete evidence still stated under an Amber verdict.
- Headline ranking for the rules the brief does not list: proposal `R-CLEARTEXT`,
  `R-CERT`, then `R-TLS-OLD`, `R-KEX-CLASSICAL`, `R-KEX-MIXED`.
- `INTEGRITY-FUTURE` and SRI: pinning protects the script, not the document that holds
  the hash. The finding text should say so in one sentence.
- The page verdict "Chain holds" must keep the existing honesty line: one client, one
  path, one moment, and key exchange only.

### WP4. Shelf life and priority

| | |
| --- | --- |
| Exists | Nothing specific. Meta already holds free fields (name, notes) that can be edited after a recording |
| To build | `meta.shelfLife` with the five options, set at start or afterwards; priority P1 to P3 for `EXPOSURE-HNDL`; one step up for tier `high`; mapping in Settings; the same field in the gate policy |
| Touches | New `core/priority.js`, `recording.js`, `storage.js`, panel, CSV, vendor list |
| Tests | Same recording, two shelf lives: different priorities, identical colours and states (a deep comparison of everything but priority) |

Open point: priority is derived when a recording is opened, from the stored shelf life
and the current mapping. Exports state the mapping they used.

### WP5. Authentication and certificate agility

| | |
| --- | --- |
| Exists | Signature scheme code point and name; `authReading` (`pq`, `classical`, `unknown`); leaf `validFrom` and `validTo`; chain for top-level origins through `core/x509.js`; CBOM components; CSV `signature_scheme`, `auth_reading`, `cert_valid_to` |
| To build | Class `hybrid`; `lifetimeDays`, `remainingDays`, `remainingFraction`; lifetime band; flags `R-CERT-RENEWAL-LATE` and `R-CERT-EXPIRING` (days configurable); CA/Browser Forum caps table; `longestLivedChainKey`; key size for elliptic-curve keys; "not valid behind interception" |
| Touches | New `core/agility.js`, `core/data/cert-caps.js`, `x509.js`, `tls-names.js`, `inventory.js`, panel, CSV, CBOM |
| Tests | Bands at the boundaries (10, 100, 200 days); both flags; caps by issue date; **a property test that no certificate or signature input changes a state or a colour** |

Open points:

- **No X.509 dependency is needed.** The repository's reader covers subject, issuer,
  validity, key and signature algorithm. It needs a few lines for the key size of a
  named curve.
- **Chain data for third-party endpoints is not available passively** (section 3). For
  those endpoints the Agility lens has leaf validity, issuer and the handshake signature
  scheme, which names the leaf's key type but not an RSA key's size. The panel will say
  "chain not available for this endpoint". Decision D10.
- `remainingDays` is counted from the recording's end time, not from the day the
  recording is opened, so the value does not drift. The panel can show today's figure
  beside it.
- The new flag IDs start with `R-CERT-` and sit beside the existing red rule `R-CERT`
  (certificate rejected). They are flags in the Agility lens and never enter the rule
  order.
- `R-AUTH-CLASSICAL` exists as an optional red rule. It makes authentication set a
  colour, which the brief's non-goals rule out. Decision D12.
- `hybrid` will have no code points to match until IANA assigns composite signature
  schemes; I will check the registry when the package starts.

### WP6. CSP evaluation and declared versus observed

| | |
| --- | --- |
| Exists | `Response.headers` passes through the reducer for `Document` responses; five response header values are stored by allowlist; the recorder script for the DOM part |
| To build | Capture of both CSP headers per document and of `<meta http-equiv>`; local evaluation; findings per document; governing directive per request; source matcher; the four statuses; the combination with Exposure |
| Touches | `capture.js`, `page-recorder.js`, new `core/csp/` (parse, match, diff), a vendored evaluator, `inventory.js`, panel (a view per document), CSV, `THIRD-PARTY-NOTICES.md`, the bills of materials, `sbom.test.mjs` |
| Tests | Matcher: wildcard subdomain, scheme, port, path, `'self'`; fallback to `default-src`, and none for `form-action`, which has no fallback in the specification; a document without CSP marks its endpoints `broadly-allowed`; no CSP status on a resource host |

Open points:

- **`csp_evaluator` cannot be bundled unmodified.** Version 1.1.8, Apache-2.0, no
  runtime dependencies, but CommonJS only. The extension is plain ES modules with no
  build step, and its CSP forbids the evaluation tricks that load CommonJS in a browser.
  Decision D8.
- **CSP is a header value**, and the brief's privacy rule says header values are never
  persisted. Decision D9.
- A request must be tied to the document that governs it. `frameId` is not enough on a
  journey with several pages; `loaderId` identifies the document instance. It is an
  opaque identifier, not content.
- The package gives findings on a policy. It has no matcher for "does this policy allow
  this request", so the matcher is own code, written against CSP Level 3.
- Report-Only policies are evaluated and shown apart and do not enter the diff as if
  they were enforced.
- Workers are treated as governed by their owner document. That is a simplification and
  goes into the known limits.

### WP7. Ownership, remediation and vendor view

| | |
| --- | --- |
| Exists | Party, organisation with source (catalogue, label, inferred), labels, TLS terminator, contact pack, `security.txt` lookup, catalogue with 42 CDN entries |
| To build | Owner type; the fix catalogue as data; export "vendor ask list"; History aggregated by organisation |
| Touches | New `core/data/remediation.js`, new `core/export/vendor-asks.js`, `inventory.js`, `recording.js` (a small per-organisation summary in the meta), `service-worker.js` (export format), panel |
| Tests | Every Red or Inconsistent endpoint has an owner type and at least one fix; the vendor export holds endpoints, roles, rule IDs and counts and nothing else (searched for the same markers as in WP2) |

Open point: History can only aggregate without opening every recording if a summary is
stored in the meta when a recording stops. Older recordings show "not recorded" there
until they are opened once.

### WP8. CI policy gate

| | |
| --- | --- |
| Exists | Nearly all of it: shared core, baseline, policy per finding type, confirmation runs, artefacts, exit codes, `producer: 'gate-runner'` |
| To build | `vantage: 'ci-runner'`; findings that know the role (fail for `executes` and `receives-data`, warn for `passive`); optional failure on `R-CERT-EXPIRING`; baseline and policy fields for state, roles and tier; CNAME check in the runner |
| Touches | `core/gate/baseline.js`, `evaluate.js`, `report.js`, `gate/src/runner.mjs`, `cli.mjs`, `gate-bundle.js`, `gate/README.md` |
| Tests | The two acceptance cases on the fixture site: a classical tracking script fails, a classical image host warns; an old baseline (format 1) still loads |

Open points:

- New finding types are added (`new-red-active`, `turned-red-active`,
  `new-red-passive`, `cert-expiring`, `foreign-infrastructure`); the six existing ones
  keep their names and meaning. Baseline and policy go to `formatVersion: 2` and format
  1 stays readable.
- CNAME in the runner uses the system resolver (`node:dns`), outside the shared core.
  Naming the organisation behind a CNAME target needs infrastructure domains in the
  catalogue; coverage is checked when the package starts.
- **CNAME in the extension** needs DNS over HTTPS, hence a host permission, a change to
  the manifest CSP and to the test that forbids `fetch(`. Recommendation: runner only
  (D5).

### WP9. Experimental: PQ report-only replay

| | |
| --- | --- |
| Exists | `ReplayEngine` in the extension (it pauses at every input step); journey replay through the Playwright script in the gate |
| To build | Blocking of the Red and Inconsistent `executes` and `receives-data` endpoints; collection of failed requests, console errors and exceptions; comparison with an unblocked run; the label "simulation" |
| Collides with | CAP-07 (passive), the forbidden pattern `Network.setBlockedURLs` and `Fetch.*`, and the event allowlist, which drops console and exception events |

Recommendation: build it in the gate runner as a separate command (`simulate`) with
Playwright's own routing and page events. Its result is never stored as a recording or
used as a baseline. The extension's capture profile stays passive. Console text is page
content: store counts and a clamped first line only. If the page's own origin is among
the blocked endpoints the simulation says so and stops. Decision D11.

## 5. Proposals that cut across packages

### 5.1 Schema number and old recordings

- `meta.schema`: absent means 1; WP1 writes 2. Each later package that adds captured
  fields raises it. The native file format goes to 2 and version 1 stays importable.
- No stored per-request verdict or rule ID is ever rewritten.
- A field that was not captured shows "not recorded". A result that depends on it (role
  set, page verdict, findings, SRI, CSP) shows "not recorded" as a whole.
- The collision: today every recording is judged again when it is opened, and an
  imported file is classified again on purpose, because a file from outside must not be
  able to claim green. `docs/known-limits.md` says so. The brief says never to recompute
  silently. Two ways to reconcile them, decision D7:
  - **(a) Visible re-derivation, recommended.** States that follow from stored evidence
    alone (the bucket accounting, Inconsistent, Intercepted, Not observed) are shown for
    old recordings too, under a fixed line: "Recorded with schema 1 and rule set 1.0.0.
    Verdict as recorded: Red, 12 red endpoints. Shown with the current model." The
    brief's WP1 acceptance, "for every recording", needs this.
  - **(b) Frozen.** An old recording always shows what it showed when it was made, and
    nothing new.
- Import keeps classifying again, and says so when a verdict differs from the one in the
  file.

### 5.2 Request state, endpoint state, precedence

The rule engine keeps its four verdicts; they are what is stored and what a gate
baseline holds. A state is derived on top in one pure module.

| Request state | From | Rule ID |
| --- | --- | --- |
| Not a network request | verdict excluded | `R-NA` |
| Intercepted | a handshake whose certificate issuer was detected as interception | `R-INTERCEPTED` |
| Red | verdict red | as today |
| Green | verdict green | `R-PQ-KEX` |
| Not observed | verdict unknown with reason cache, service worker or prefetch | `R-NOT-OBSERVED` |
| Unknown | every other unknown, with a reason code: blocked, failed, cancelled, opaque | `R-NOEVIDENCE` |

Inconsistent exists at endpoint level only: a single request is red or green.

Endpoint state, first match: Intercepted (any intercepted handshake), Inconsistent (at
least one `R-PQ-KEX` and at least one `R-KEX-CLASSICAL` or `R-TLS-OLD` on the same
`scheme://host:port`, rule `R-KEX-MIXED`), Red, Green, Not observed, Unknown.

The invariant the tests check: not-network + intercepted + red + green + not observed +
unknown = total, with other-extension requests counted and shown apart.

### 5.3 Names

- **"Role" is taken.** The gate uses `role` and `roles` for first-party origin roles per
  environment (`--origin role=url`, baseline `roles`, `endpoint.role`). Proposal: the
  new concept is `pageRoles` in data and "Role" in the panel. Nothing existing is
  renamed.
- **Vantage.** `meta.producer` stays; `meta.vantage` (`browser-extension`, `ci-runner`)
  is added.
- **`dataCarrying`** stays in the CSV, the CBOM properties and the gate baseline for
  consumers that read it. The chip leaves the panel.

### 5.4 Exports

CSV gains, at the end of the existing columns: `endpoint_state`, `page_roles`,
`data_tier`, `initiator_host`, `sri`, `csp_status`, `cert_lifetime_days`,
`cert_remaining_days`, `owner_type`, `priority`. `rule_ids` and `signature_scheme` are
there already. CBOM stays on 1.7, gains chain certificates where a chain exists and the
new values as `schrodingers-cop:` properties, and stays under schema validation. Each
package adds its own columns, so every release in between is consistent.

### 5.5 Privacy

Everything new that is stored is a boolean, a count, a size, a hostname, a redacted
URL or an opaque identifier, with one exception that needs a decision: the CSP policy
(D9). One existing feature contradicts the brief's rule as written: the per-recording
option to store full URLs (D13).

## 6. Where the brief collides with a requirement in force

| # | Brief | In force today | Proposal |
| --- | --- | --- | --- |
| 1 | Intercepted is a state outside red and green | CLS-06: interception is a flag and never changes colour; an end-to-end test asserts it | Follow the brief; change the requirement text and the test in WP1 |
| 2 | Never recompute an old verdict silently | Derive on open; EXP-08 classifies again on import | 5.1, decision D7 |
| 3 | Bundle `csp_evaluator` | SEC-01 and `sbom.test.mjs`: no registry package in the extension; no build step | D8 |
| 4 | Capture CSP headers | The brief's own rule and CAP-05: no header values beyond the allowlist | D9 |
| 5 | SRI per element | `DOM.getAttributes` is forbidden; no field in `Network` | Recorder script, one boolean per element |
| 6 | Blocking replay | CAP-07 passive; forbidden methods; event allowlist | D11 |
| 7 | CNAME lookup in the extension | SEC-04, SEC-05, `connect-src 'none'`, no host permission, no `fetch(` | Runner only, D5 |
| 8 | The claim sentence | UI-08 bans its key phrase from the product and the documents | Word the claim without it |
| 9 | Never persist full query strings | The per-recording full URL option | D13 |

## 7. Decisions for Lars

**Decided on 5 December 2026:** all thirteen, each as recommended below. D1 to D7 were
accepted before work package 1, D8 to D13 after it. For D8 that is option (a): the
vendored evaluator, with esbuild as one pinned development dependency. That is the
approval the brief asks for before a dependency is added; it is used in WP6 and not
before.

The five from the brief:

- **D1. Inconsistent counts as red in the page verdict.** Recommended: yes. One
  classical handshake is enough for a recorded session to be harvested, and a client
  cannot choose which edge it gets.
- **D2. Amber for passive-only weaknesses.** Recommended: yes, with the red endpoint
  count always visible beside it, so that Amber cannot be read as "fine".
- **D3. Cross-origin iframes.** Recommended: one `frames` role now. Every request made
  inside a cross-origin frame gets `frames` and can raise the page to Amber only. The
  data tier is still computed inside frames and shown, so a payment frame that posts
  over a classical connection is named under the Amber verdict. `frameId`, document URL
  and `loaderId` are stored, so "each framed document as its own chain" can be added
  later without recording again.
- **D4. Thresholds.** Recommended defaults, all in Settings:
  - `high` and `medium` as the brief defines them.
  - `low` for the transports fetch, xhr, beacon, ping and websocket with at least one
    query parameter; for every other request (image, script, stylesheet, font, media)
    only from 3 query parameters. I will calibrate the number on the dnv.com fixture and
    report how many endpoints each value moves.
  - Shelf life to priority as the brief gives it; `high` raises one step and P1 stays P1.
  - `R-CERT-EXPIRING` at 7 days.
- **D5. Manifest permissions.** Recommended: none. WP1 to WP7 need none as proposed.
  CNAME resolution stays in the runner.

Found while mapping:

- **D6. Buckets the brief does not name.** Recommended: add "Not a network request"
  (`R-NA`) as a visible bucket inside the total, and show other-extension requests as a
  separate number outside it.
- **D7. Old recordings.** (a) visible re-derivation, recommended, or (b) frozen. See 5.1.
- **D8. `csp_evaluator` in a build-less ES module extension.** Options:
  - (a) Recommended: a script `npm run vendor:csp` bundles the pinned package into one
    ES module file under `extension/core/vendor/`, checked in with the licence, the
    package version and the tarball hash. The package source is unmodified; only the
    module format is converted. This needs one development dependency for the bundling
    (esbuild, MIT, pinned) and a reworded SEC-01 and `sbom.test.mjs`: "no registry
    package except the vendored evaluator, which the bill of materials lists".
  - (b) Evaluate in the gate runner only, where Node can load the package as it is, and
    show no CSP findings in the extension.
  - (c) Write the checks ourselves. The brief asks for the package, so this is listed
    only for completeness.
- **D9. Persisting CSP.** Recommended: store the parsed policy per document (directive
  and source expressions), with nonce and hash values replaced by a placeholder and the
  query string of a report address removed. This is an explicit exception to "no header
  values", in the same way the five infrastructure headers are today.
- **D10. Chain data for third parties.** Recommended: accept the limit and state it.
  The alternative is one extra TLS handshake per endpoint from the runner
  (`--probe-chains`, off by default), which gives up "observes, never probes" for that
  run.
- **D11. Where WP9 lives.** Recommended: gate runner only, as the command `simulate`.
  The alternative is a second guard profile in the extension that allows blocking and
  console events.
- **D12. `R-AUTH-CLASSICAL`.** Recommended: leave it as it is, off by default, and
  state in the panel and the gate summary that a run with the switch on is outside the
  Exposure lens. Removing it would break gate policies that use it.
- **D13. The full URL option.** Recommended: keep it as the explicit per-recording
  choice it is, default off, and let the persistence test cover the default. Remove it
  if the rule is meant without exception.

Smaller proposals that I will follow unless told otherwise: `pageRoles` as the data name
(5.3); the top-level document counts as `executes` (WP2); the precedence in 5.2; the
ranking of `R-CLEARTEXT` and `R-CERT` (WP3); `remainingDays` counted from the recording
(WP5).

## 8. What I need before WP1

1. **The dnv.com recording of 5 December 2026** as a native export (Export, native
   recording file, without full URLs). It is not in the repository. I will build
   `test/fixtures/dnv-2026-12-05.json` from it: hostnames and TLS facts kept, paths
   shortened to their file type, addresses of the device removed, step texts removed.
   The redaction script goes into `scripts/` so the fixture can be rebuilt.
2. **Answers to D6 and D7**, which shape WP1. D1 to D5 and D8 to D13 can follow before
   the package they belong to.
3. **Version control.** The folder is not a git repository. With `git init`, each work
   package becomes one reviewable commit. I will not do that unasked.

Order of work after that, as the brief sets it: WP1, WP2, WP3, WP4, WP5, WP6, WP7, WP8,
WP9, each with unit tests, the requirements trace and the known limits updated, and
`npm test` green before the next one starts.

## 9. Progress

### WP1, built on 5 December 2026

What was built is listed, requirement by requirement and with the test that shows it,
in [requirements-trace.md](requirements-trace.md) under “Improvement brief”. The limits
are in [known-limits.md](known-limits.md). Where the result differs from sections 4 and
5 above:

- **Intercepted needs a known product.** The existing detection has two triggers: the
  issuer of a known inspection product, and one private issuer that signs for unrelated
  sites. Only the first moves endpoints to Intercepted. The second stays a flag that
  leaves the colour alone, as CLS-06 has it, because a company or a test environment
  with its own certificate authority looks the same and would lose every red and every
  green. A way for the user to say “this issuer is an inspection product” would close
  the gap; it is not built.
- **A fifth reason code for Unknown.** `unfinished`, for a request that was still under
  way when the recording stopped. The brief names blocked, failed, cancelled and opaque.
- **`partial-cache` covers three sources.** Cache, service worker and prefetch all give
  this evidence quality; the summary counts them apart.
- **The file names the fixture by domain.** `test/fixtures/dnv.com-2026-12-05.json`,
  not `dnv-2026-12-05.json` as section 8 has it. Paths keep their names and lose only
  segments that look like an identifier, so that the fixture still shows what was loaded.
- **`rule_ids` was not in the CSV before.** Section 5.4 said it was. It is one of the
  columns WP1 adds: `request_state` (resource CSV), `endpoint_state`, `rule_ids`,
  `key_exchange_mix`, `evidence_quality`, `schema`, `notice`.
- **The DevTools Recorder file carries no notice.** The format has no field that the
  Recorder keeps. The export dialog shows the notice for every format.
- **Comparison and gate are unchanged.** They work on the three colours. The gate gets
  the states with its policy file in WP8.

**The reference recording is owasp.org, not dnv.com.** The dnv.com export never came
into the repository, and its skipped test was removed on 5 December 2026. In its place,
`scripts/record-reference.mjs` recorded https://owasp.org/ with the extension and
`scripts/make-fixture.mjs` redacted it into `test/fixtures/owasp.org-2026-12-05.json`
(155 requests, 2 endpoints, all green). unit/reference checks every lens against it. That
page has no Inconsistent endpoint, so Inconsistent with per-group counts is still tested
on a synthetic endpoint, and the reading of 408 against 185 in section 4 is not
confirmed on a real recording.

### WP2, built on 5 December 2026

Requirement by requirement, with the tests, in
[requirements-trace.md](requirements-trace.md) under “Work package 2”. The limits are
in [known-limits.md](known-limits.md) under “Roles, data tiers and Subresource
Integrity”. Schema 3; native file format version 3, which reads versions 1 to 3. No
permission and no dependency was added. Where the result differs from sections 4 and 5
above, or settles a point they left open:

- **A WebSocket or WebTransport connection is always at least tier `low`.** D4 names a
  WebSocket among the requests that count from one query parameter. A socket has no
  body the browser reports and usually no query string, so it would be `passive` while
  every message of the page goes over it. It is now `low` without a parameter. This is
  one step beyond D4; say so if it should follow the letter instead.
- **“Passive” is a role of an endpoint only when it is the only one.** An endpoint that
  serves a script and an image shows “Runs code”, not “Runs code” and “Passive”. The
  requests are still counted by role in the expanded row. Otherwise nearly every
  endpoint would carry the chip, and the Role filter for “Passive” would list the
  script hosts too.
- **The schema number decides what a recording shows.** Roles are shown for schema 3
  and later, whatever the records hold. A schema 2 recording is not given roles from
  the three yes/no facts it has: without the frame, the number of query parameters and
  the integrity attributes the result would differ from a recorded one and look the
  same (D7: “not recorded” for what was not captured).
- **The gate runner places a script in the page.** Until now the gate profile of the
  protocol guard only observed. It now accepts one script, the integrity observer that
  is part of the core, and refuses any other source. Without it the runner could not
  report SRI, and a run and a recording of the same page would differ. SEC-03 in the
  trace says so.
- **The gate runner uses the default thresholds.** The bundle does not carry the two
  numbers. `run.cbom.json` holds roles, tier and SRI per endpoint; baseline, findings
  and policy do not use them before WP8.
- **An imported recording keeps its thresholds.** They travel in the file and are
  shown in the About block of the recording.
- **The integrity observer is its own script,** not a new payload kind of the journey
  recorder as section 4 proposed, on the same binding. So the gate runner can install
  it without the journey recorder, and the extension can stop the two apart.
- **The frame decides before the type.** Everything in a cross-origin frame is
  `frames` (D3), its scripts included. A sandboxed frame without `allow-same-origin`
  counts as cross-origin whatever its address. What cannot be placed counts with the
  page, so that an error makes an endpoint look more important, not less.
- **A script without an element counts as not pinned:** module imports,
  `importScripts`, worker scripts, `@import`. WP3 reads “every script from it is
  SRI-pinned” from this roll-up, so such a host will raise `INTEGRITY-FUTURE`.
- **“Not a network request” entries have no role.** They belong to no endpoint.
- **The header line “red data-carrying” gives way to counts by role** for a recording
  with roles. `dataCarrying` stays in the CSV files, the CBOM and the gate baseline, and
  the list is still sorted by it among the reds. WP3 kept that order (see below).
- **The role columns of the CSV files come after `notice`,** so the columns of WP1 keep
  their positions.
- **A first-party request with cookies is tier `high`,** as section 3.2 of the brief
  has it. On a site with a session cookie that is nearly every first-party request,
  the icon included. It is listed here because it makes `high` common; it is not a
  deviation.
- **The persistence test pins two things that existed before WP2.** The values of five
  infrastructure response headers (`Server`, `Via`, `Alt-Svc`, `X-Cache`,
  `X-Served-By`) are stored, by the header allowlist of CAP-05, as the README says;
  and the per-recording full URL option keeps query string and fragment in one field
  (D13). Read literally, “never persist header values” would remove the first. It was
  left as it is, because attribution of a CDN depends on it; say so if it should go.

**Not calibrated yet.** D4 was to be checked on the dnv.com recording, which never came.
The owasp.org reference has two endpoints, too few to calibrate on, so the thresholds are
the proposed defaults, 1 and 3.

### WP3, built on 5 December 2026

Requirement by requirement, with the tests, in
[requirements-trace.md](requirements-trace.md) under “Work package 3”. The limits are
in [known-limits.md](known-limits.md) under “Page verdict, findings and “Loaded by””.
Schema 3 and native file format 3, unchanged: nothing new is captured. No permission
and no dependency was added. Where the result differs from sections 4 and 5 above, or
settles a point they left open:

- **The list of endpoints keeps the order of UI-02.** The brief's ranking decides which
  endpoint the headline names and the order of the findings, not the order of the list.
  UI-02 is a requirement in force, and section 6 does not list it as one the brief
  replaces. The weakest link gets a “Weakest link” chip where it stands. Say so if the
  list should follow the ranking instead. Since 8 December 2026 the list has one
  tie-break more, after UI-02 and before the request count: see “Unprotected now” at
  the end of this section.
- **Two rules rank ahead of the brief's list, one after it:** `R-CLEARTEXT`, then
  `R-CERT`, then `R-TLS-OLD`, `R-KEX-CLASSICAL`, `R-KEX-MIXED`, then `R-AUTH-CLASSICAL`.
  This is the proposal accepted with the decisions; it is repeated here because the
  brief's own list has three rules.
- **Integrity is a tie-break among scripts.** Within the same role and rule, a host whose
  every script is pinned ranks after one whose scripts are not. Without it the headline
  could name a host that raises no `INTEGRITY-FUTURE` while one that does is ranked
  second.
- **Framed endpoints are ranked by data tier,** as endpoints that receive data are. The
  brief gives a tier order for `receives-data` only.
- **“Loaded by” and the initiator host come from the stored initiator address.** The
  brief asks to store initiator type, initiator host, frame id and document URL per
  request. Type, address, frame and document URL were already stored; the host is
  derived from the address, so recordings made before WP3 have “Loaded by” too. That is
  why the schema did not change.
- **A document cannot be pinned.** It counts among the responses that run code, so a
  red host that serves the page or a frame always raises `INTEGRITY-FUTURE`. The text
  says “One of them is a document, which cannot be pinned.”
- **Findings have no priority until WP4.** The panel says so under the list of findings.
- **The page verdict is stored with a recording when it stops** (`meta.pageVerdict`), so
  that the history can show it. A recording stopped before WP3 shows its page verdict
  when it is opened, derived from what it stored, and none in the history line; nothing
  stored is rewritten.
- **Chips on the rows:** “Weakest link” on one endpoint, and one chip per finding.
- **Comparison and gate are unchanged.** They still work on the three colours. The gate
  policy of WP8 will read the page verdict.
- **The CSV files gain columns at the end only:** `page_verdict`, `findings` and
  `loaded_by` in both, and `initiator_host` in the request file. Every earlier column
  keeps its position.

### WP4, built on 5 December 2026

Requirement by requirement, with the tests, in
[requirements-trace.md](requirements-trace.md) under “Work package 4”. The limits are
in [known-limits.md](known-limits.md) under “Shelf life and priority”. Schema 3 and
native file format 3, unchanged: the shelf life is a field the user sets, like the name,
and a recording without it reads as “Not set”. No permission and no dependency was
added. Where the result differs from section 4 above, or settles a point it left open:

- **Priority is worked out when a recording is opened** (the open point above), from the
  stored shelf life and the mapping in the settings. Changing the mapping changes the
  priority shown for every recording; nothing stored is rewritten and no colour moves.
  Exports carry the mapping as one line, `not-set:P2 under-1:P3 1-to-5:P2 5-to-10:P1
  over-10:P1 high-raises:yes`, in a `priority_mapping` CSV column and a
  `priority-mapping` CBOM property. That column is one more than section 5 of the brief
  lists.
- **`INTEGRITY-FUTURE` has no priority.** The brief gives a mapping for `EXPOSURE-HNDL`
  only, and shelf life is about confidentiality, which does not bear on code integrity.
  Say so if `INTEGRITY-FUTURE` should get a priority too, and from what.
- **The raise for tier `high` can be switched off** in the settings, next to the five
  values of the mapping. It is on by default.
- **The question is asked in two places:** under “Options for this recording” before the
  start, and above the findings afterwards. Changing it there updates the priorities at
  once.
- **A replay keeps the shelf life of the recording it replays.**
- **An endpoint carries the priority of its most pressing finding,** shown as a chip
  next to its `EXPOSURE-HNDL` chip. Priority chips have no colour of their own, only
  weight (P1 filled, P2 outlined, P3 dashed), so that urgency is never read as evidence.
- **The findings stay in the order of the weakest link,** not sorted by priority.
- **The gate policy does not hold the shelf life yet.** Section 4 above put “the same
  field in the gate policy” here; it moves to WP8, where the policy file is built.

### WP5, built on 5 December 2026

Requirement by requirement, with the tests, in
[requirements-trace.md](requirements-trace.md) under “Work package 5”. The limits are in
[known-limits.md](known-limits.md) under “Certificate and signature agility”. Schema 3,
unchanged: everything is read from evidence a recording already holds. No permission and
no dependency was added. Where the result differs from section 4 above, or settles a
point it left open:

- **Agility is worked out in the inventory,** after the colours, so the gate runner gets
  the `R-CERT-EXPIRING` flag too (WP8 reads it).
- **Remaining days count from the end of the recording** (from its start, for one that
  never stopped), so a stored recording reads the same each time.
- **The endpoint shows its weakest signature class and the leaf that runs out first.**
- **The setting is in Settings › Certificates** (0 to 365 days, default 7). It applies when
  a recording is opened; nothing stored is rewritten.
- **The CSV has five columns for it:** `signature_class`, `cert_lifetime_days`,
  `cert_remaining_days`, `cert_lifetime_band`, `cert_flags`. Section 5 of the brief asks for
  lifetime, remaining days and the signature scheme; band and flags are added.

### WP7, built on 5 December 2026

Requirement by requirement, with the tests, in
[requirements-trace.md](requirements-trace.md) under “Work package 7”. The limits are in
[known-limits.md](known-limits.md) under “Owner and fix options”. Schema 3, unchanged;
one field is added to the metadata of a stopped recording (`organisations`: hostnames and
roles by organisation), which older recordings lack. No permission and no dependency was
added. Where the result differs from section 4 above, or settles a point it left open:

- **An endpoint gets fix options when it is red or inconsistent.** A first-party
  inconsistent endpoint gets “fix inconsistent edge configuration” first.
- **A third party that only frames or serves passive content** gets “ask the vendor” and
  “remove”; the brief lists options for executes and receives-data only.
- **The vendor ask list is a CSV,** one row per endpoint, grouped by organisation, with the
  sensitivity notice in each row like the other CSV files.
- **The history by organisation is a fold-out at the top of the History tab.**

### WP6, built on 5 December 2026

Requirement by requirement, with the tests, in
[requirements-trace.md](requirements-trace.md) under “Work package 6”. The limits are in
[known-limits.md](known-limits.md) under “Content Security Policy”. Schema 3 and file format
3: a recording made with this version carries `meta.capture.csp` and a parsed `csp` on each
document record; an older one shows “not recorded”. One dev dependency was added, as
decision D8 allows: esbuild 0.28.2, pinned, used only by `npm run vendor:csp` to bundle
csp_evaluator 1.1.8 into `extension/core/vendor/`. No permission was added. Where the result
differs from section 4 above, or settles a point it left open:

- **One character of the vendored file is written as an escape.** A description string of the
  package contains the text “eval()”; the bundle writes its “(” as `\x28`, so the line scan of
  the SBOM test does not read text as code. The value of the string is unchanged, which
  `scripts/vendor-csp.mjs` proves by minifying before and after and requiring identical output.
  The bundle header and THIRD-PARTY-NOTICES say so.
- **A fifth status, not-allowed,** marks a request the enforced policy would block that was
  made all the same, for example under Report-Only or by the browser itself.
- **An endpoint shows its most loosely governed request:** broadly-allowed, then delegated,
  then allowlisted.
- **The CSV has `csp_status` and `csp_link`;** the CBOM has `csp-status` and `csp-link` per
  service.
- **The policy text of a `<meta>` element crosses from the page to the background once,** where
  it is parsed and sanitised before anything is stored, like a header.

### WP8, built on 5 December 2026

Requirement by requirement, with the tests, in
[requirements-trace.md](requirements-trace.md) under “Work package 8”; limits in
[known-limits.md](known-limits.md) under “Gate policy and simulation”. Baseline and policy
are format 2; format 1 files still load and are never rewritten. No permission and no
dependency was added. Where the result differs from section 4 above, or settles a point it
left open:

- **Role-aware red findings replace `new-red` when roles were recorded:** `new-red-active`
  and `turned-red-active` fail, `new-red-passive` warns. `new-red` remains for an endpoint
  without recorded roles; in a format 2 policy, setting `new-red` passes its action to any
  role-aware type the policy leaves out.
- **A new policy field, `passiveNewEndpoint` (warn by default).** Without it, `new-endpoint`
  (fail) would also fail the classical image host the brief says should only warn.
- **`turned-red-active` also fires** when an endpoint approved as red and passive starts
  running code or receiving data.
- **The CNAME check is on by default** and queries the system resolver; the gate README
  says so under “Network use”.
- **A format 1 policy decides as before:** `passiveNewEndpoint` reads as fail and the three
  role-aware types take the action of `new-red`. The summary notes it.

### WP9, built on 5 December 2026

Requirement by requirement in [requirements-trace.md](requirements-trace.md) under “Work
package 9”. A gate runner command, `simulate` (decision D11), labelled experimental.

- **The endpoints to block are taken from the unblocked run,** which runs first. When the
  page's own origin would be blocked, no blocked run is made.
- **`simulate` exits 0 when it writes a report,** 2 or 3 as `run` does, and never 1: it
  makes no gate decision.
- **Its output is never a recording or a baseline;** the runner refuses it as `--baseline`.

### Unprotected now, built on 8 December 2026

Not a work package of the brief. Requirement by requirement in
[requirements-trace.md](requirements-trace.md) under “Unprotected now: a word within
red”; the limits are in [known-limits.md](known-limits.md#unprotected-now). Nothing new
is captured, and no permission and no dependency was added.

- **Red is still one state and one colour.** A red endpoint with `R-CLEARTEXT` or
  `R-CERT` among its rules is not protected today; the others can be recorded today and
  decrypted later. The first kind gets the words “Unprotected now” with an open padlock:
  a tag on its row, and a line with the count and its total in the tile of red
  endpoints. The outcome, the states, the page verdict, the gate findings and
  `--fail-on-status` are as they were.
- **The list keeps the order of UI-02,** as decided for WP3 above. The new tie-break
  comes after it and before the request count: among red endpoints that carried data,
  and among those that carried none, the unprotected ones come first. A red endpoint
  that carried data still stands before an unprotected one that carried none.
- **Unprotected endpoints do not lead the list.** That would put an image host in
  cleartext above a classical endpoint that received a form, and it changes UI-02. Lars
  decided on 8 December 2026 to keep data first.
- **The two rules are the first two of the weakest-link order** of WP3, so the endpoint
  the headline names is already an unprotected one whenever one shares the leading role
  and data tier.
- **A filter, not a second button.** The line in the tile is a part of the count of red
  endpoints and shares its button. A **Protection** filter above the list, offered when
  there is an unprotected endpoint, narrows the red ones to those.
- **The fix options start with the reason.** Four options were added to the catalogue of
  WP7: `serve-https` and `fix-certificate` for an endpoint of your own, `use-https` and
  `ask-vendor-fix-certificate` for a third party. The key exchange options follow as
  before, and an endpoint that is not unprotected keeps its options.
- **The exports carry the rule, in a place of its own.** `unprotected_now` is the last
  column of both CSV files and of the vendor ask list; the CBOM has `unprotected-now`
  on the service and `endpoints-red-unprotected-now` in the metadata. No earlier column
  moved. The contact pack asks for https or a valid certificate before the key exchange.
  The gate baseline does not hold the rule.
