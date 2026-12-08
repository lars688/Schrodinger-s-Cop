# Known limits

Schrödinger’s Cop records whether the connections of a site used post-quantum
cryptography (PQC) for their key exchange, and exports a Cryptography Bill of Materials
(CBOM). This page says what it cannot see or do in version 1.1.0, and what was not
verified when it was built. Read it before you rely on a recording or send one to a
supplier.

## What a recording is

A recording is the result one browser negotiated on one network path at one moment.

- **Green** shows that the endpoint agreed a PQC hybrid key exchange with this
  browser. It says nothing about authentication: certificates on the public web are
  still classical, and the extension flags that separately.
- **Red** shows that this path did not get a PQC key exchange. The cause can be the
  server, a TLS-inspecting proxy, antivirus software that intercepts TLS, or a browser
  policy that switches the hybrid groups off. The preflight check and the “suspected
  TLS interception” flag exist to tell these apart, and neither is proof.
- **Unknown** means the browser gave no TLS evidence for the request. It is not a
  verdict on the endpoint. The row says what happened to the requests (cancelled,
  blocked, failed, not finished) and repeats the error the browser reported. It cannot
  say who stopped a request: an ad blocker, a privacy extension, security software and
  the page itself all look the same from here. The panel names the likely causes only
  when the browser reported `ERR_BLOCKED_BY_CLIENT` or a blocked response.
- **Inconsistent** means one endpoint negotiated a PQC group on some connections and a
  classical group, or TLS below 1.3, on others in the same recording. It counts as red.
  The counts per group and protocol are what was seen in this recording; they are not
  the share of the endpoint's servers that are behind. A second recording can show
  other numbers, or only one side.
- **Intercepted** (yellow) means the certificate was issued by a product that terminates
  TLS on the device or the network and is not on the user's trusted list, or by one
  private issuer that signed unrelated sites. The handshake the browser saw was with that
  product, so the endpoint is neither red nor green. The products recognised are listed in
  [tls-names.js](../extension/core/data/tls-names.js); a product that is not there and
  signs fewer than three unrelated sites is not recognised, and its endpoints keep the
  colour of the handshake with the product.
- **Behind a trusted interception product the colour describes the browser's leg only.**
  Green there means the browser negotiated PQC key exchange with the product. The
  product's own connection to the site is never seen, so it can be classical while the
  endpoint shows green. The **Via <product> (trusted)** chip and the interception flag
  say so on the row. Trust is a decision of the user about the product, not evidence
  about the site.
- **The trusted list is matched by issuer name.** A certificate whose issuer name merely
  contains a trusted product's name, or a line of “Other trusted certificate issuers”,
  is trusted. Keep those lines specific.
- **The History list keeps the outcome a recording had when it stopped.** A change to
  the trusted list applies to a recording when it is opened, re-evaluated or exported.
- **Not observed** means no request to the endpoint showed a handshake and at least
  one was answered without a connection: from a cache, by a service worker or from a
  prefetch. It says nothing about the endpoint.
- The states are worked out when a recording is opened, from the verdict and the facts
  stored per request. Nothing stored is rewritten. The history list shows the verdict
  and the counts a recording was stopped with; the opened recording shows the current
  model and says so when it was made with an earlier schema.
- A recording covers what was opened and used while it ran, and nothing else. A page
  that was not opened, a script that loads after a click that was not made, and a
  request that goes out only for signed-in users are not in it. The panel counts pages
  and endpoints while it records and states the coverage afterwards; it cannot know
  how much of a site there is.
- “Pages opened” counts addresses without query string and fragment: documents the tab
  loaded, and views a single-page application put under a path of their own. An
  application that keeps its views in the fragment (`/#/orders`) or under one address
  counts as one page however much of it was used. Recordings made before this count
  existed show documents only.

The extension observes. It never probes a server, so it cannot say what a server would
negotiate with another client. WebRTC and DNS traffic are invisible to it.

## Evidence the browser does not give

| Case | What you see | Why |
| --- | --- | --- |
| Secure WebSocket (`wss:`) and WebTransport | Unknown, reason “Chrome does not expose the TLS details of a WebSocket handshake” | The DevTools Protocol carries no security details on a WebSocket handshake. If the page also loads something over HTTPS from the same endpoint, the endpoint gets its verdict from that. |
| A response answered by a service worker | Not observed (`R-NOT-OBSERVED`), reason “Answered by a service worker” | The page never opened a connection. The request the service worker itself made is captured as its own resource, with evidence. |
| A response from a cache | Not observed (`R-NOT-OBSERVED`), reason “Served from a cache” | With **Disable cache while recording** on (the default) the HTTP cache and the memory cache are off, but a prefetch or the back/forward cache can still answer. With the setting off, whatever the browser already holds is answered from the cache. |
| Failed, blocked or cancelled request | Unknown, with the failure reason | No connection was completed. |
| A request that had not finished when the recording stopped | Unknown, reason code `unfinished` | The improvement brief names four reason codes (blocked, failed, cancelled, opaque). This fifth one keeps a request that was still under way apart from one the browser gave no details for. |
| A cleartext request that the browser blocked as mixed content | Red, R-CLEARTEXT | Rule 2 (cleartext) comes before rule 3 (no evidence), as the specification orders them. The resource shows that it was blocked. |
| TLS 1.3 without a reported key exchange group | Unknown, reason “Chrome reported the handshake without a key exchange group” | The extension does not guess. |
| First requests of a shared worker | Missing | Chrome does not auto-attach to shared workers. The extension looks for them every 2.5 seconds and attaches then; requests made before that are not seen. |
| Public key and signature algorithms of a certificate | Only for the origins the tab itself loaded as its top-level document | `Network.getCertificate` answers for those only. For every other endpoint the recording holds subject, alternative names, issuer, validity and the server signature scheme, which the browser reports per response. |
| Encrypted Client Hello | Shown where Chrome reports it | Older Chrome versions do not report the field. |

## Lifecycle

- One recording at a time, on one tab. New tabs and popups opened from the recorded tab
  are logged as events with their host and are not recorded.
- Opening DevTools on the recorded tab ends the recording. Chrome allows one debugger
  per tab.
- The extension does not run in Incognito windows (`"incognito": "not_allowed"`).
- Leaving the target domain stops the recording at the first response of the other
  site. The navigation that left is removed from the recording, from its first hop to a
  host outside the target domain and the excursion hosts on, together with a certificate
  only those requests used. The browser does not say whether the page or the user
  started a navigation, so a redirect hop to another site on the way out is never
  counted as a request of the recorded site, also when a link of the site caused it.
  Hops to the recorded site’s own hosts before it stay.
- If the debugging banner is dismissed with **Cancel**, the recording stops with the
  reason “debugger cancelled”. The journey recorder script that was placed in the page
  stays there until the next navigation. It can no longer report anything, because its
  channel went with the debugger.
- A recording that was cut off is closed at the next start of the extension. When the
  browser crashed, up to 400 ms of captured data (one write interval) can be missing.
  With passphrase protection the next start finds storage locked: the recording is
  marked as cut off at once and is closed, with its reason, when you unlock.
- Cookies and credentials are reported by the browser in an event of their own that
  carries no hop number. In a redirect chain the extension matches these events to the
  hops in order and leaves out the hops the browser says have none (a redirect answered
  from the cache). Chrome versions that do not say so can put the flag one hop off.
- Retention runs when the extension starts and at most once an hour while the panel is
  in use, not at the exact moment a recording passes the limit. An imported recording
  counts from the day it was imported.
- Deleting a recording removes its rows, and nothing is written for it afterwards. A
  build before this one could leave rows behind: the capture of a tab can hand over a
  last step or event while a recording is stopping, and that write was queued after the
  stop, so it could land after the recording was deleted. Such a row was shown nowhere,
  and retention never reached it, because retention walks the list of recordings. Rows
  like that are deleted when the extension next starts.

## Attribution

- The catalogue of products and vendors is a seed list written for this product
  (version in [catalogue.js](../extension/core/data/catalogue.js)). It is not
  exhaustive, and the category of a vendor is a judgement. Anything it does not know is
  shown as “unattributed”, which you can label.
- A request started by code inside a first-party bundle is attributed to the bundle
  file. Reading source maps to name the packages inside a bundle (ATT-07, a “Could” in
  the specification) is not built.
- The organisation behind an endpoint comes from the catalogue or your label. The TLS
  terminator is named only when a response header in the allowlist or the certificate
  gives it away.
- “Suspected TLS interception” fires when the issuer of a certificate is a known
  inspection product, or when one issuer that is not a public certificate authority
  signs for three or more unrelated registrable domains without Certificate
  Transparency. Unless the product or the issuer is trusted (Settings › Advanced), its
  endpoints are Intercepted. A test environment or a company with its own private CA
  looks the same as a proxy, so such a CA is yellow until the user adds it to “Other
  trusted certificate issuers”.
- “Evidence quality” has three values and two causes can occur together. Interception
  is reported before a cache (`degraded-interception` before `partial-cache`); the
  table of states shows both counts. `partial-cache` also covers requests answered by
  a service worker or from a prefetch. `degraded-interception` also covers endpoints
  judged through a trusted interception product, which are not Intercepted; an issuer
  the user trusts that is no known product counts as their own CA and degrades nothing.

## Roles, data tiers and Subresource Integrity

A role says what an endpoint does in the page. It changes no verdict.

- **A role is read from what the browser reports, not from what the code does.** “Runs
  code” means a script or a document was loaded in the page or in a frame of its
  origin. “Receives data” means a request carried an Authorization header, a form,
  cookies or a body, or enough query parameters (see below). Whether a script reads a
  form field, or what a query parameter holds, is not looked at, and no value is stored.
- **“Passive” is shown only when it is the only role.** An endpoint that serves a script
  and an image is “Runs code”. The expanded row counts its requests by role, the
  passive ones too.
- **Query parameters alone are a threshold, not a finding.** By default one query
  parameter makes a fetch, XHR, beacon or ping tier `low`, and three make any other
  request tier `low`. A font stylesheet with three parameters is then “Receives data”,
  and a tracking pixel with two is “Passive”. The two numbers are in **Settings › Data
  tiers** and are stored with each recording; they have not been calibrated on a real
  recording yet. An imported recording keeps the numbers it was made with.
- **A WebSocket or WebTransport connection is always at least tier `low`.** It is a
  channel in both directions and the browser reports no body for it, so the thresholds
  do not apply. This goes one step beyond the wording of the brief.
- **A first-party request with cookies is tier `high`,** as the brief has it. On a site
  with a session cookie that is nearly every first-party request, the icon included.
- **Body size is the Content-Length header of the request.** A body sent without that
  header (a stream) has `hasBody` and no size. Frames sent over a WebSocket are not
  counted.
- **Everything inside a cross-origin iframe has the role “Framed”,** the frame's own
  scripts and requests too. The data tier is still worked out and shown. A frame counts
  as cross-origin when its origin (scheme, host and port) differs from that of the top
  document, so `shop.example.com` inside `www.example.com` is cross-origin. A sandboxed
  frame without `allow-same-origin` is cross-origin whatever its address. The browser
  says so when the document of the frame commits; a recording that stops between the
  request for that document and that moment has the document placed by its address.
- **What cannot be placed counts with the page.** A WebSocket names no frame and is
  placed with the session it was opened in. A worker, a shared worker and a service
  worker belong to no frame: they are placed by the origin of their script, against the
  origin of the top document. A request whose frame the browser never described counts
  as made in the page. This errs towards “Runs code” and “Receives data”, not towards
  “Framed”.
- **“Not a network request” entries have no role.** They reached no endpoint.
- **Subresource Integrity is read from the element, not from the browser's check.** The
  DevTools Protocol does not say whether a response was checked against a hash. A small
  observer in the page reports, for each `<script src>` and `<link rel="stylesheet">`,
  the kind of element, the address without query string, and whether an `integrity`
  attribute with a SHA-256, SHA-384 or SHA-512 hash is present. It never reports the
  hash. Consequences:
  - A script loaded without such an element counts as **not pinned**: a module import,
    `importScripts`, the script of a worker or service worker, a stylesheet loaded by
    `@import`, an element inside a shadow root.
  - Element and request are matched by address without query string, over the whole
    recording. Two elements with the same path and different query strings are one
    address, and one element without the attribute makes every request to that address
    not pinned.
  - The observer reads the attribute a moment after the element appears. An attribute
    that a script removes or adds within that moment can be missed.
  - At most 10,000 addresses are remembered per recording. Scripts beyond that count as
    not pinned.
  - A pinned script that the browser refused because its hash did not match still
    counts as pinned: the element carried the attribute.
- **`n/a` means the endpoint served no script and no stylesheet** in this recording, not
  that integrity does not matter for it.

## Page verdict, findings and “Loaded by”

- **The page verdict adds no evidence.** It reads the colours of the endpoints through
  their roles, so it has every limit of both: one browser, one network path, one
  moment, and roles that err towards “Runs code” and “Receives data”. Green, “Chain
  holds”, says so in its own text: it covers key exchange only.
- **Red and Amber come before Grey.** A page with a red passive endpoint and an endpoint
  that runs code but could not be judged is Amber; the Amber text then adds how many
  endpoints that run code or receive data could not be judged.
- **A framed endpoint raises the page to Amber at most** (decision D3), even when the
  frame sends data. Its data tier is shown in the headline and on its row.
- **The weakest link is one endpoint.** The ranking of section 3.4 decides: role, data
  tier, rule, request count. Two rules were added ahead of the brief's list, `R-CLEARTEXT`
  and `R-CERT`, and `R-AUTH-CLASSICAL` comes last. An Inconsistent endpoint is named under
  `R-KEX-MIXED`. Among scripts with the same rule, a host whose every script is pinned
  ranks after one that is not. When everything is equal the host name decides, which
  says nothing about risk.
- **The list keeps its order.** Endpoints are still sorted as UI-02 has it: red first,
  red endpoints that carried data first. Where that leaves two endpoints level, the one
  that is [unprotected now](#unprotected-now) comes first, then the one with more
  requests. The weakest link is marked with a chip where it stands.
- **`INTEGRITY-FUTURE` counts every response that runs code from the endpoint.** A
  document cannot carry an integrity attribute, so a red host that serves a page or a
  frame of the page always raises it. A script without an element (a module import, a
  worker) counts as not pinned, as above. Pinning protects the script, not the document
  that holds the hash: if the page itself comes over a weak connection, its hashes can
  be changed with it.
- **`EXPOSURE-HNDL` is raised at every data tier,** `low` included. The tier is in its
  text.
- **The findings are listed in the order of the weakest link,** not by priority. See the
  next section for priority.
- **“Loaded by” is built from the initiator the browser names.** For a request made by
  the parser that is the document; for one made by a script it is the script at the top
  of the stack. A script that inserts a `<script>` element is the initiator of that
  script, so a tag manager's fan-out shows. Consequences:
  - A request the browser names no initiator for (the top-level document, many
    redirects, some requests from callbacks) shows “the top-level document itself, or
    a request the browser named no initiator for”.
  - The path follows requests of the same recording. Where the initiator was not
    recorded (it came from the cache before the recording, or from another tab), the
    path stops there.
  - The path is a list of hosts, not of addresses: hosts that follow one another are
    merged. At most ten ways are shown per endpoint; the rest are counted. The CSV row
    of an endpoint and its CBOM service carry the most common way only.
- **Recordings made before this version.** A recording with roles (schema 3) that was
  stopped before the page verdict existed shows it when it is opened, derived from what
  it stored. Its line in the history has no page verdict, because nothing stored is
  rewritten. A recording without roles shows “Page verdict: not recorded”.

## Unprotected now

- **It is a word within red, not a state.** A red endpoint whose rules include
  `R-CLEARTEXT` or `R-CERT` has the tag “Unprotected now”. Red is still one state and
  one colour: the count of red endpoints, the dial, the outcome, the page verdict, the
  comparison of two recordings, the gate findings and `--fail-on-status` do not read
  it.
- **A red endpoint that carried data still comes before an unprotected one that carried
  none.** UI-02 is a requirement in force and puts data-carrying red endpoints first.
  The unprotected ones come first only where UI-02 leaves two endpoints level. The
  owner of the requirement decided on 8 December 2026 that it stays so: data first.
- **A cleartext request the browser blocked is counted too.** A request over http that
  Chrome blocked as mixed content is red under `R-CLEARTEXT`, as the table under
  “Evidence the browser does not give” says, so its endpoint is counted and tagged
  although nothing was sent. The resource in the open row shows that it was blocked.
- **`R-CERT` covers two things.** The browser rejected the certificate, or it did not
  report the connection as secure. The tag says “certificate problem” for both.
- **An endpoint is named by scheme, host and port,** so the same host over http and
  over https is two endpoints, and only the first is unprotected.
- **One request is enough.** A red endpoint has the tag when any of its requests fell
  under one of the two rules, so one certificate error among many other connections
  to the endpoint tags it.
- **The line in the tile is not a button of its own.** It is a part of the count of red
  endpoints and shares its button: the tile opens the red endpoints. The **Protection**
  filter above the list, offered when there is an unprotected endpoint, narrows them to
  those. A press on a count of the summary sets that filter back to All.
- **The exports carry the rule, not the words.** The CSV files and the vendor ask list
  have a last column `unprotected_now`, and the CBOM a property `unprotected-now` on the
  service: each holds `R-CLEARTEXT` or `R-CERT` for an unprotected endpoint and is empty,
  or absent in the CBOM, for every other. The CBOM also counts them
  (`endpoints-red-unprotected-now`). A gate baseline does not hold it, so the gate
  decides as before. The rows of the endpoint CSV follow the order of the list, so two
  red rows can have changed places against a file written by an earlier version.
- **The first fix option is about the reason; the catalogue cannot know more.** An
  endpoint without encryption is told to serve, or to be loaded by, an https address,
  and one with a certificate problem to serve a certificate the browser accepts. The
  key exchange options follow, as before. Whether a vendor offers https at all, and
  what is wrong with a certificate (its dates, its name, its issuer or its chain), is
  not known to the catalogue.
- **A contact pack for an unprotected endpoint asks for the reason first.** Its subject
  names it (“No encryption on …”, “Certificate problem on …”), and the request for a
  hybrid key exchange comes second.
- **A stored recording shows the words when it is opened,** because they are worked out
  from what it stored. The count in the stored metadata of a recording stopped before
  this version is missing; the panel does not read it from there.

## Shelf life and priority

- **The shelf life is your answer, not a measurement.** The extension cannot tell how
  long the data of a journey must stay confidential. It takes the answer you give for
  the recording and does not check it. “Not set” gives P2 by default, so an unanswered
  question does not make a finding look less urgent.
- **Only `EXPOSURE-HNDL` has a priority.** The brief gives a mapping for it alone. An
  `INTEGRITY-FUTURE` finding is about code that can be changed in transit by someone who
  can break the key exchange at the time of the visit; how long data must stay
  confidential does not bear on it.
- **One shelf life for the whole recording.** A journey that carries a password and a
  page view gets one answer for both. The data tier, which is per endpoint, is the only
  thing that sets endpoints of one recording apart: with the default mapping, tier
  `high` raises the priority one step.
- **The priority is worked out when a recording is opened,** from its shelf life and the
  mapping in the settings at that moment. Changing the mapping changes the priority every
  recording shows, old ones included; colours, states and findings stay as they are.
  Exports carry the mapping they used (`priority_mapping` in the CSV files,
  `priority-mapping` in the CBOM), so two files made under different mappings can be
  told apart.
- **An endpoint shows its most pressing priority.** An endpoint has at most one
  `EXPOSURE-HNDL` finding, so this is the priority of that finding.
- **A replay keeps the shelf life of the recording it replays.** The same journey
  carries the same data.
- **A recording without roles has no findings,** so no priority. Its shelf life can
  still be read in its “Versions and limits” block, but the question is shown only above
  the findings.
- **The gate does not use priority yet.** The gate policy of work package 8 will.

## Certificate and signature agility

- **Agility never changes a colour.** Lifetime, remaining days, signature class, the CA
  key reading and the three `R-CERT-` flags are read after every colour is set and live
  in fields of their own. The flags are not rules: they never enter the rule order and
  never make anything red.
- **The chain is read for the top-level document only.** For every other endpoint the
  panel says “chain not available for this endpoint” (decision D10); the signature scheme
  of the handshake is then the evidence.
- **Remaining days count from the end of the recording,** not from today. An old
  recording therefore shows the days that were left when it was made.
- **Hybrid signatures are recognised by name.** Composite ML-DSA schemes have no IANA
  code points yet; a scheme name that joins ML-DSA with a classical algorithm reads as
  hybrid, and a code point this build does not know reads as unknown.
- **The lifetime cap is the CA/Browser Forum schedule for publicly trusted certificates.**
  A private CA is not bound by it, so “longer than the cap” is a hint, not a fault.
- **Behind interception nothing is read:** the certificate and the handshake belong to
  the intercepting product.
- **`R-CERT-CA-KEY` reports an announcement, not a weakness.** It says that a CA key
  above a certificate comes under a rule a browser vendor published, with the date in that
  rule. It does not say the key is broken, and nobody has published that it is. The vendor
  can move the date or widen the rule; the reading changes only when the policy pack does.
- **Most endpoints are matched by issuer name.** The browser gives the chain for the
  top-level document only. For every other endpoint the extension has the name of the
  issuer and nothing else, and it looks that name up in the chains of the recording and
  in the `caKeys` list of the policy pack. Two CA certificates can share a name and have
  different keys, and a CA can reissue a certificate of the same name with another key.
  The row says “matched by issuer name” for that reason. Check the chain the server sends
  before you act on it.
- **The list of CA names in the pack is short.** It holds the issuing CAs that were read
  from live handshakes when the rule was added, each with the fingerprint of the
  certificate it was read from. An issuer that is not on it reads as “not read”, never as
  clear.
- **A chain with the leaf alone reads nothing.** A server that sends no CA certificate
  shows no CA key, so its endpoint is matched by issuer name like one without a chain.
- **Whether a chain ends in a root of the Chrome Root Store is not observed.** The rule
  covers such chains only. A private CA with the same kind of key is flagged all the same,
  although the rule leaves it out; the row gives the scope of the rule.
- **The block itself is not observed yet.** Until Chrome 164 ships the rule, a blocked
  certificate cannot be recorded. From then on the browser refuses the connection, and the
  endpoint is red under `R-CERT` like any certificate error.
- **An older recording has no CA key reading.** It was stamped with a pack that had no
  such rule, and it keeps that reading until it is re-evaluated. The stamp of a new
  recording keeps the trust programs and, of the CA keys, only those whose name is an
  issuer the recording saw.

## Content Security Policy

- **A policy never changes a colour,** nor the outcome of a recording. The status of a
  request says what the policy of its document allowed; the weak-link labels combine that
  with the Exposure state.
- **Pages get a CSP grade; hosts do not.** This replaces the rule of work package 6 that
  nothing got a grade. A page of the site (a top-level document or a first-party frame) is
  **bad** with no enforced policy, or with a high-severity or syntax finding from CSP
  Evaluator on an enforced policy, and **good** otherwise. The grade is coarse on purpose:
  a policy with only medium findings, such as a missing `object-src`, grades good, and a
  policy that is strict but allowlists a weak host also grades good. The finding and the
  weak-link labels carry that detail.
- **A page is a document as recorded,** not a distinct address. The same address opened
  twice counts twice. Frames of other parties are graded and listed but not counted: the
  site does not control their policy.
- **The matcher is this extension's own code,** written against CSP Level 3, not Chrome's
  implementation. Edge cases can differ from what Chrome enforced: IP-literal host sources
  other than 127.0.0.1 never match, and port 80 matches its https upgrade on 443.
- **Which document governs a request** is read from the loader of the request, then from
  its initiator chain, then from the top-level document of that moment. A framed document
  is judged under the policy of the document around it. A worker is judged under the
  policy of the document that started it; its own policy is not read.
- **Redirects are not followed.** A source path is compared with the address as recorded,
  while CSP3 ignores the path after a redirect.
- **A nonce or hash counts as “delegated”** without checking that the element carried that
  nonce or a matching integrity attribute: the recording cannot see either.
- **Latent hosts compare scheme, host and port only.** A host reached under another
  directive, or on another path, is not latent.
- **Nonce and hash values are replaced before anything is stored,** so the evaluator's
  checks on nonce length and characters cannot run on a stored policy.
- **CSP Evaluator 1.1.8 judges a policy on its own.** It knows only the bypass lists built
  into that version, and its findings say “may be bypassable”, not “exploitable”.
- **Report-Only policies are evaluated and shown, never counted as enforced.** A request
  they would block can appear with status not-allowed under Report-Only.
- **A `<meta>` policy is taken from the element as the page observer sees it,** wherever it
  is in the document. The browser honours it only in the head and only for what loads after
  it; the recording does not tell those apart.
- **The gate runner does not read policies yet.** It installs the same observer, but CSP
  plays no part in a gate decision.

## Owner and fix options

- **The owner type follows the attribution.** An endpoint the catalogue or a label does not
  name is “unattributed”, even when a person would know its owner.
- **The fix options are a fixed catalogue,** chosen by owner and role. They say what can be
  done, not what will work for a given vendor: “pin with SRI” helps only where the vendor
  publishes versioned files, and it is left out where every script is pinned already.
  For an endpoint that is [unprotected now](#unprotected-now) the first option is about
  that: https, or a certificate the browser accepts.
- **The vendor ask list holds hostnames, roles, rule IDs, findings and counts.** No address
  path, no query string and no payload. It still tells a reader which vendors a site uses,
  so it carries the sensitivity notice.
- **The history by organisation covers recordings stopped with this version or later.**
  Older recordings are counted as “not recorded” there; they are not opened and worked out
  again.

## Gate policy and simulation (work packages 8 and 9)

- **Roles come from the run.** A format 1 baseline has none, so the roles of the run
  decide, and every foreign-infrastructure host is reported until a proposed baseline is
  committed.
- **`passiveNewEndpoint` relaxes only `new-endpoint`.** A passive host that later starts
  running code is caught by `turned-red-active` only if the baseline recorded its roles.
- **The CNAME check sees what the runner's resolver answers,** which can differ by region
  or with split DNS. It is on by default and queries the system resolver; `--dns-server`
  picks another and `--no-cname-check` switches it off. The organisation comes from the
  catalogue, otherwise from the registrable domain. A host that cannot be resolved is named
  in a note, not judged.
- **`cert-expiring` depends on the certificate lens** and is off by default.
- **`cert-ca-key` is reported on every run** until the certificate changes, whether the
  baseline has the endpoint or not: a date in the future is not something a baseline can
  approve. It warns by default. `--fail-on-status` does not read it: that option is about
  the key exchange under a profile.
- **“No observed breakage” covers only this journey in this run.** Code paths the journey
  does not reach, timing effects and server-side breakage go unseen.
- **`simulate` blocks with Playwright routing.** Requests a service worker answers are not
  intercepted, routing turns the HTTP cache off, and a blocked WebSocket is closed after
  opening rather than refused.
- **`simulate` runs the journey 2 to N+2 times.** In pre-deploy mode, risky steps run each
  time.
- **Console text and exceptions are kept as counts plus one first line of up to 200
  characters,** so the evidence may not explain the cause.

## Cryptographic policy pack (work package 10)

- **A status is a reading of a document, not an assessment.** "Status under NIST IR 8547
  on 2031-01-01: Deprecated" means the pack's rule for that profile says so, with the
  section it cites. It says nothing about compliance, and no score is derived from it.
- **Colour comes from the class only.** A profile or date switch changes the status
  fields, never a colour, a verdict or the gate's colour comparison.
- **The pack classifies only what the code knew before it (decision D1).** Every other
  IANA entry is `unknown` until a person reviews it. A handshake with such a group shows
  Unknown under `R-POLICY-UNKNOWN`, not red (decision D3).
- **X25519Kyber768Draft00 is a hybrid that does not count** (decision D2). It stays red
  under `R-KEX-CLASSICAL`, as it did before.
- **`eu-roadmap` assumes high-risk use cases** (decision D4). The roadmap's dates for
  other uses are later; the pack does not encode them.
- **X25519 and X448 take the dates of NIST IR 8547 Table 4** (decision D5). That table
  names elliptic-curve key agreement in general; the pack notes that it reads the two
  curves into it.
- **IANA's "Recommended" column is kept as a separate field.** It is an IETF endorsement
  and decides no class.
- **The extension never fetches a pack.** A newer pack arrives with a new build. The
  weekly CI job proposes registry changes as a pull request; nothing is classified
  without review.
- **A recording keeps the pack that judged it** until you re-evaluate it. It stores an
  excerpt of that pack: the entries it observed and the profiles. An excerpt that fails
  validation is ignored and the bundled pack is used. Re-evaluating judges every request
  again with this build's rule set and pack; it cannot be undone.
- **An imported file is judged with the bundled pack,** as its rule set is. The pack
  version it came with is shown as its source pack.
- **BSI TR-02102 and NCSC UK profiles are not in the pack yet** (decision D11).

## Traffic from other extensions

Other extensions in the browser send requests from the pages you visit. They are kept
out of the result for the site and listed apart. The rule, and what it cannot tell:

- A request counts as an extension's when its address is inside the extension
  (`chrome-extension://…`), when every script on its call stack belongs to one
  extension, or when the request that caused it was an extension's: a script that an
  extension added to the page, and whatever that script loads.
- In doubt a request stays with the site. A call stack that holds a script of the
  extension and a script of the page stays with the site, because many extensions wrap
  functions of the page and would otherwise take over its requests. The component
  shown for such a request is the nearest script of the page.
- Chrome reports no call stack for some requests, for example an image that an
  extension added through `innerHTML` after a timer. Those cannot be told apart from
  the site's own and count for the site.
- Requests an extension makes from its own background worker never show up on the tab,
  so the recording has no line for them. The list shows what an extension sent from
  the recorded pages, not everything it sends.
- The PDF viewer that is part of Chrome has an extension address too. It is treated as
  the browser: what it loads counts for the site. Other parts of Chrome built the same
  way are not on that list and would be shown as an extension.
- An extension is named by its ID. Reading its name needs the `management` permission,
  which the specification does not allow (SEC-04). **Show this extension in Chrome**
  opens `chrome://extensions/?id=…`, where Chrome shows the name.
- Security software that changes pages without an extension, by rewriting the HTML on
  its way to the browser, adds scripts that look like the site's own. Their requests
  count for the site. The “suspected TLS interception” notice is the sign that such a
  product is in the path; record again with its HTTPS scanning switched off, or from
  a device without it.
- The native recording file holds every request, the extensions' included, so that an
  import shows the same warning and the same list. Every other export holds the site
  only.
- A recording made with an earlier build is judged again when it is opened, so the
  rule applies to old recordings too. An exported CBOM or CSV from before is not
  changed.

## Journey recording

- No typed text is stored: no input values, no character keys, and no text of an
  element that can be edited in place (a rich-text editor) or of an element that holds
  one. For any other element you click, up to 120 characters of its visible text and
  its accessible name are stored, because selectors need them. If a page shows text you
  typed earlier as ordinary content and you click on it, that text is in the journey.
- The Enter key is one step. The click the browser makes from it, on the focused button
  or link or on the default button of a form, is not stored as a second step. Enter in
  a text field of a form and Enter on a submit button count as a form submission, so
  replay asks first and the script export leaves the step out unless you include
  steps with side-effect risk.
- A click on a label is one step; the click the browser passes on to its control is
  not stored.
- A focus step is stored only when it follows a key or pointer input of the user. A
  scroll step is stored whoever scrolled: a scroll bar gives the page no pointer event,
  so a scroll by a script cannot be told from one by the user. A run of scroll steps is
  kept as one.

## Replay

- Replay needs a tab that shows a page of the target domain, or an empty tab. On a tab
  that shows another site it does not start, because starting reloads the tab.
- Replay types nothing. It pauses at every input step and waits for you.
- Steps inside a child frame are handed to you; the replay acts on the top-level
  document only.
- The pointer trace is stored with the recording and exported. Replay moves the pointer
  to each click target, and does not play the whole trace back, so content that loads
  only on hover elsewhere may not load.
- A step that navigated in the source recording and does not navigate in the replay is
  counted as “diverged” in the fidelity report. The replay carries on.

## CBOM, SBOM and other exports

- The CBOM is CycloneDX 1.7. The mapper sits behind a version switch
  ([cbom.js](../extension/core/export/cbom.js)); a 2.0 mapper does not exist yet.
- The frontend SBOM is CycloneDX 1.7 and lists scripts, stylesheets and framed documents
  as observed requests. It has **no versions and no hashes**: response bodies are never
  stored, so neither can be read, and its metadata says so. Product and vendor come from
  the endpoint catalogue, which names the host, not the file; a script on a shared CDN is
  named by its CDN unless the catalogue knows the path. The dependency tree follows the
  loader of each request; a resource whose loader was not recorded hangs off the target
  domain. Top-level page documents are listed in the metadata, not as components.
  Requests of other extensions and addresses that are not http or https are left out.
- The outcome of a recording (Failed, Passed, Inconclusive) is worked out from the states
  of the endpoints when the recording is opened. It is not stored and is not in the CSV
  files or the gate bundle; the CBOM carries the page verdict as before.
- The Playwright export is two files: `journey.ts`, which the gate runner imports, and
  `journey.spec.ts`, a thin `@playwright/test` wrapper around it. The tests run
  `journey.ts` through the gate runner against two base URLs. `journey.spec.ts` was not
  run under `@playwright/test`, which is not a dependency of this repository.
- Journey navigation addresses are complete in local storage and lose query string and
  fragment in every export.
- An imported recording file is rebuilt field by field. Of response headers it keeps the
  five values and the presence marks that a recording captures, and drops every other
  header a file may hold.
- An imported recording is classified again with the rule set of this extension. The
  rule set inside the file is not used; when its version differs, the recording says so.
- The exported script looks for the element of a step only in the document it was
  recorded in: the top-level document, or frames of the origin the step was recorded in.
  A step whose frame is gone fails; it is not tried somewhere else.
- Every export says that a recording is sensitive: the CBOM in its metadata, both CSV
  files in a last column, the native file in a field of its own, the Playwright script
  in its header comment. The Chrome DevTools Recorder file has no place for such a text
  that the Recorder would keep, so there the notice is shown in the export dialog only.
- The state columns of the CSV files are added after the existing columns, so a sheet
  that reads the earlier columns by position still works. `endpoint_verdict` and
  `verdict` keep the three colours; `endpoint_state` and `request_state` carry the
  state.
- The role columns of the CSV files come after the `notice` column, for the same
  reason: `page_roles`, `data_tier` and `sri` per endpoint, and per request the role,
  the tier, the transport, the data facts, the frame and whether the element was
  pinned. They are empty for a recording made before schema 3. `data_carrying` keeps its
  place and its meaning in the CSV files, the CBOM and the gate baseline, although the
  panel no longer shows that chip for a recording with roles.
- The chain columns follow the role columns in both CSV files: `page_verdict`,
  `findings` and `loaded_by`, and in the request file `initiator_host` after them. The
  priority columns of work package 4 come last: `shelf_life`, `priority` and
  `priority_mapping`. The shelf life travels in the native recording file; a value the
  build does not know is read as “not set”. `page_verdict` and
  `findings` are empty for a recording without roles, as the role columns are; the CBOM
  says “not recorded”. In the CBOM the page verdict, its headline, the weakest link and
  the count of findings are properties of the metadata component; `weak-rule`,
  `findings` and `loaded-by` are properties of each service. An imported recording
  file gets its page verdict from what it holds; a page verdict written in the file is
  not read.
- The CA key columns come after every column the two CSV files had: `ca_key_status`,
  `ca_key` and `ca_key_rule`. They are empty for a recording read with a pack that has no trust
  program and for an endpoint that presented no certificate. The vendor ask list gained
  `cert_flags` and `ca_key` after its `notice` column, and now also lists a third-party
  endpoint that is green when its certificate is under a CA key with a block date.
- `unprotected_now` is the last column of both CSV files and of the vendor ask list. It
  holds `R-CLEARTEXT` or `R-CERT` for a red endpoint that is
  [unprotected now](#unprotected-now) and is empty otherwise. The `fix_options` column
  can hold four options more: `serve-https`, `use-https`, `fix-certificate` and
  `ask-vendor-fix-certificate`.
- The native recording file is format version 3. This build reads versions 1, 2 and 3.
  A build from before version 3 refuses a version 3 file.
- The comparison of two recordings and the gate still work on the three colours. An
  endpoint that was Red and is now Inconsistent is red in both and shows no change of
  verdict; an Intercepted endpoint appears as unknown. A gate run behind an inspection
  product therefore reports “gave no TLS evidence” for an endpoint the baseline has as
  red or green, where earlier builds judged the handshake with the product. The gate
  learns the states with its policy file (work package 8 of the improvement brief).

## Recordings made with an earlier schema

- A recording carries a schema number from schema 2 on. One without a number is
  schema 1.
- A schema 1 recording is shown with the current model: its requests are read into the
  states from the verdict, the rule ID and the cache and service worker facts that
  schema 1 already stored. A notice above the result gives the verdict and the counts
  as recorded. What schema 1 did not capture, such as whether the cache was off, is
  shown as “not recorded”.
- The states Inconsistent and Not observed can be read from a schema 1 recording in
  full. Intercepted can be read as far as the issuer of the certificate was stored,
  which it was.
- Roles, data tiers and integrity attributes exist from schema 3 on. A recording made
  with schema 1 or 2 shows “Role not recorded” on every endpoint and keeps the
  “Data-carrying” chip and the count of red data-carrying endpoints it was made with.
  Roles are not worked out afterwards for such a recording: the frame a request was
  made in, the number of query parameters and the integrity attributes were not
  captured, and a role guessed without them would look like a recorded one. The schema
  number of the recording decides this, not what its records happen to hold.
- Schema 4 (work package 10) adds the policy stamp. A recording made with schema 3 or
  earlier is stamped with the bundled pack the first time it is opened, keeping its stored
  rule set, so its colours do not change.

## Data at rest

- Every row of a recording (meta data, resources, certificates, steps, events) is
  encrypted with AES-256-GCM before it is stored, with a random 96-bit nonce per row.
- Without a passphrase the key is the **device key**: a random AES-256 key that the
  extension generates once with the Web Crypto API, as a key that script cannot export,
  and keeps in its own IndexedDB database. It lies in the same browser profile as the
  rows it encrypts, and a copy of the whole profile holds the key as well as the rows.
  So the device key protects a recording against casual reading of the profile files,
  and it answers the Chrome Web Store’s request for strong encryption at rest. It does
  **not** protect against someone who can run code as you. The passphrase is what
  protects against that.
- With passphrase protection the rows are encrypted under a key derived from the
  passphrase instead (PBKDF2-SHA-256, 600,000 iterations, a random 128-bit salt). The
  salt and a verifier are kept in `chrome.storage.local`; the passphrase and the key
  are not. The unlocked key is held in `chrome.storage.session`, in memory, until the
  browser closes or the extension is reloaded or updated.
- Switching passphrase protection on re-encrypts every row from the device key to the
  passphrase key. Switching it off re-encrypts every row back to the device key. No row
  is written unencrypted.
- A build from before the device key stored recordings unencrypted when no passphrase
  was set. Such rows still open, and they are encrypted under the device key at the
  first start of the extension after the update.
- A few fields of each recording are **not** encrypted, with or without a passphrase,
  so that retention and the clean-up after a crash work while locked: its ID, its start
  time, its import time, its state, and the tab it ran on. For a recording that was cut
  off while locked, the reason it stopped is readable too, until the unlock closes it.
- Labels, settings and the first-run confirmation live in `chrome.storage.local` and
  are **not** encrypted. A label holds the endpoint address and what you typed for
  vendor, category and contact.
- There is no passphrase recovery. **Settings › Delete all data** needs no passphrase
  and removes everything, the device key included. **Delete all recordings** on the
  History tab keeps the device key.

## Network requests the extension makes itself

Two, both in a background tab that is closed at once:

- The preflight check before a recording, when it is switched on. The default address
  is `https://cloudflare.com/cdn-cgi/trace`, a public endpoint that negotiates
  `X25519MLKEM768`. It is a third party that sees the request. Change it to a host you
  control, or switch the check off, in the first-run notice or in the settings.
- The `security.txt` lookup, only when you press the button in a contact pack. It asks
  the host of the endpoint (on the port of the endpoint first, when that is not 443)
  and then its registrable domain.

Both are loads in a real browser tab, because the extension has no host permission and
intercepts no request. So a redirect is followed to wherever it leads, and after a
document has loaded the browser may ask the same host for `/favicon.ico` before the tab
is closed (seen in the tests, not on every run). The preflight closes its tab at the
first response. The lookup has to wait for the text; if the address answers with a web
page instead of a text file, the browser can start loading parts of that page in the
moment before the tab closes.

## Gate runner

- It drives Playwright’s Chromium build, not desktop Chrome. Both come from the same
  source, but an enterprise policy or a local trust store can make them negotiate
  differently. The preflight of the runner tells you when it cannot negotiate PQ at all
  (exit code 3).
- To read TLS evidence the runner opens a DevTools port on the loopback interface for
  the length of the run. Another process on the same machine could connect to it. Run
  the gate on a build agent you trust, as you would any browser test.
- A clean pipeline browser meets the consent banner that a recording in your own
  profile never saw. Record gate journeys in a fresh browser profile.
- The runner writes nothing inside the bundle and refuses an output folder there. The
  browser profile of a run is a folder beside the output folder (the temporary folder of
  the system when that place cannot be written). It holds the session of the test
  account and is removed when the run ends; a run that is killed leaves it behind.
- The runner places one script in the pages it visits: the integrity observer that the
  extension uses too, in a world of its own, removed when the run ends. Without it the
  run could not say which scripts were pinned. The runner takes no other script and
  evaluates nothing in the page through the DevTools port; the journey itself is run by
  Playwright, as before.
- The runner works out roles and data tiers with the default thresholds, not with the
  numbers set in the extension. `run.cbom.json` holds them per endpoint. The baseline
  and the findings do not use them yet (work package 8 of the improvement brief).
- `ruleset.json` in the bundle decides the verdicts of the gate. A rule set that is not
  the one built into the runner is named in a note in every summary; nothing stops it.
- An allowlisted host that is red passes only while the approved baseline holds a red
  endpoint of the same group with the same weakness and scheme. A host of the group
  that is red for a new reason fails as a new red endpoint.
- Run the gate on a build agent that is not shared with jobs you do not trust. The
  journey inputs are in the environment of the process, and the DevTools port above is
  open to the machine while the run lasts.
- [gate/Dockerfile](../gate/Dockerfile) was written and not built. Build it and run one
  gate with it before you depend on the image.

## Not verified

These are implemented and could not be exercised in the automated tests:

- Inconsistent on a real site. The reference recording is owasp.org (5 December 2026,
  2 endpoints, 155 requests, in [test/fixtures](../test/fixtures/)), where every
  handshake negotiated X25519MLKEM768. Inconsistent is shown on a synthetic endpoint with
  a mix of groups, not on a real one. The reference reflects that page on that day: a
  new recording with `scripts/record-reference.mjs` and `scripts/make-fixture.mjs`
  can change its numbers, and [reference.test.mjs](../test/unit/reference.test.mjs) then
  has to be updated with them.
- The state Intercepted with a real product. It is tested with synthetic protocol
  events that carry the issuer name of such a product; no inspection product was
  installed in the test browser.

- Real extensions. The separation of extension traffic is tested with two extensions
  generated for the test: one calls a vendor from its content script and adds a vendor
  script to the page, the other calls a host with PQC key exchange. Grammarly,
  Bitdefender and other products were not installed in the test browser.

- The stop reasons “debugger cancelled” (the banner’s Cancel button), “DevTools opened”
  and the start refusal “policy blocked”. A headless test browser has no banner, no
  DevTools window and no enterprise policy.
- Chrome 125, the declared minimum. The tests ran on the Chromium 159 build that
  Playwright 1.65.2 installs, on Windows 11. macOS, Linux and other Chromium browsers
  were not tested.
- The real side panel container. The tests open the same panel page in a tab.
- The 10 % load-time target on a real site. On the local fixture, which answers in a
  few milliseconds, a recording added about 10 ms per page load (29 % of a 36 ms
  load). With 20 ms or 60 ms of emulated latency per request the difference was within
  measurement noise (0 % to 1 %). `node scripts/measure-overhead.mjs [rounds] [latency]`
  repeats the measurement on the fixture; no reference page on the real web was
  measured.
- Uninstalling. Chrome deletes the storage of an extension when it is removed; no test
  removes the extension.
- Screen readers. Roles, names and keyboard operation are tested, and text contrast is
  measured in both colour schemes. Nobody listened to the panel with a screen reader.
