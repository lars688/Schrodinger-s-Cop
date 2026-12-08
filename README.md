# Schrödinger’s Cop

[![Tests](https://github.com/lars688/Schrodinger-s-Cop/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/lars688/Schrodinger-s-Cop/actions/workflows/test.yml?query=branch%3Amain)
[![CodeQL](https://github.com/lars688/Schrodinger-s-Cop/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/lars688/Schrodinger-s-Cop/actions/workflows/codeql.yml?query=branch%3Amain)
[![Chrome Web Store](https://img.shields.io/chrome-web-store/v/klhabocmbgnlabklohifabojppomkdbj?label=Chrome%20Web%20Store)](https://chromewebstore.google.com/detail/klhabocmbgnlabklohifabojppomkdbj)
[![GitHub stars](https://img.shields.io/github/stars/lars688/Schrodinger-s-Cop?style=flat)](https://github.com/lars688/Schrodinger-s-Cop/stargazers)

**Post-quantum cryptography (PQC) readiness for websites: see which connections use PQC
key exchange, export a CBOM (Cryptography Bill of Materials), and gate your CI/CD
pipeline on PQC regressions.**

Schrödinger’s Cop is a Chrome extension that records the PQC readiness of one domain as
you browse it. It lists every endpoint the browser reached, names the component that made
each request, and gives each connection a PQC verdict with the evidence behind it.

- **Red**: the connection did not use a PQC hybrid key exchange (such as
  `X25519MLKEM768`, ML-KEM with X25519), or it was not protected at all.
- **Green**: PQC key exchange observed.
- **Unknown**: no TLS evidence was available for the request.

Three more states say why an endpoint could not be judged, or that it was judged two
ways: **Inconsistent**, **Intercepted** and **Not observed**. See
[How a PQC verdict is reached](#how-a-pqc-verdict-is-reached).

Green means “PQ key exchange observed” on the connections this browser made. It says
nothing about authentication, which is flagged separately, and nothing about what a
server would negotiate with another client.

One client, one network path, one moment: a recording shows what one browser
negotiated when it was recorded, not everything a server supports.

What you get:

- **A PQC inventory of the site**: every endpoint and its owner (first party or vendor),
  with the key exchange group, TLS version and certificate it negotiated.
- **A CBOM**: a CycloneDX 1.7 Cryptography Bill of Materials of every endpoint, with
  verdicts, findings and policy status, plus a frontend SBOM of what the page loaded.
- **Snapshots in time**: keep a recording and compare it with a later one, to see what
  moved towards PQC and what fell back.
- **A PQC gate for CI/CD**: a command-line runner and a GitHub Action that replay a
  journey, write a CBOM per run and fail the build on a new endpoint or a new red.
- **PQC migration status** under a profile you pick (NIST IR 8547 or the EU PQC roadmap).

> **🧩 Now in the Chrome Web Store.** Install the PQC checker in one click:
> [**Add Schrödinger’s Cop to Chrome**](https://chromewebstore.google.com/detail/klhabocmbgnlabklohifabojppomkdbj).
> Free, and nothing leaves your device unless you export it.
>
> **⭐ Like it? Please [star the repository](https://github.com/lars688/Schrodinger-s-Cop).**
> Stars help other people looking for a PQC and CBOM tool find it.

> **New here? Start with the [wiki](https://github.com/lars688/Schrodinger-s-Cop/wiki).**
> This README is the reference: complete, and dense. The wiki is the easier read, with
> screenshots, sketches, use cases and step-by-step PQC how-tos:
>
> - [Quick start](https://github.com/lars688/Schrodinger-s-Cop/wiki/Quick-Start): install the extension and make your first PQC recording in five minutes
> - [Reading the colours](https://github.com/lars688/Schrodinger-s-Cop/wiki/Reading-the-Colours): what green, red and yellow mean for PQC, and what decides them
> - [Snapshots and compare](https://github.com/lars688/Schrodinger-s-Cop/wiki/Snapshots-and-Compare): keep a recording and its CBOM as a snapshot in time and see what changed since
> - [Build your own pipeline](https://github.com/lars688/Schrodinger-s-Cop/wiki/Build-Your-Own-Pipeline): turn a recording into a PQC gate in the CI/CD pipeline of your own site
> - [Track your maturity](https://github.com/lars688/Schrodinger-s-Cop/wiki/Track-Your-Maturity): follow your site’s PQC migration over weeks and months
> - [Interceptors](https://github.com/lars688/Schrodinger-s-Cop/wiki/Interceptors): why a TLS-inspecting proxy hides whether the server offers PQC
> - [Use cases](https://github.com/lars688/Schrodinger-s-Cop/wiki/Use-Cases) and the [FAQ](https://github.com/lars688/Schrodinger-s-Cop/wiki/FAQ)
>
> The [user guide](docs/README.md) covers every feature, and [support](docs/support.md)
> says where to get help.

The repository holds three parts that share one core library:

| Part | Folder | What it is |
| --- | --- | --- |
| Extension | [extension/](extension/) | Manifest V3, plain ES modules, no build step |
| Core library | [extension/core/](extension/core/) | Capture, attribution, classification, comparison, exporters |
| Gate runner | [gate/](gate/) | Command-line tool for pipelines: runs an exported journey and fails the build on a new endpoint or a new red. See [gate/README.md](gate/README.md) |

## Install the extension

### Easiest: from the Chrome Web Store

1. Open [Schrödinger’s Cop in the Chrome Web Store](https://chromewebstore.google.com/detail/klhabocmbgnlabklohifabojppomkdbj)
   in Chrome 125 or later on a desktop computer.
2. Choose **Add to Chrome**, then **Add extension**.
3. Pin the extension and click its icon. The side panel opens.

Chrome keeps the store version up to date by itself. If you find the cop useful, please
[⭐ star the repository](https://github.com/lars688/Schrodinger-s-Cop): it helps others
find a PQC checker.

The other two ways below load the extension in developer mode, for a build from `main`
or one of your own. They need no Google developer account and no payment. A copy loaded
this way is a separate extension from the store version, with its own recordings, so
keep only one of them installed.

### From one downloaded file

1. Download the built extension:
   [dist/schrodingers-cop-extension-1.0.0.zip](https://github.com/lars688/Schrodinger-s-Cop/raw/main/dist/schrodingers-cop-extension-1.0.0.zip).
   On the file page in GitHub, the **Download raw file** button does the same.
2. Unzip it. On Windows: right-click the file, **Extract All…**. On macOS: double-click it.
   You get a folder with `manifest.json` directly inside it. Keep this folder: Chrome loads
   the extension from it every time it starts, so do not delete or move it afterwards.
3. Open `chrome://extensions` in Chrome 125 or later.
4. Switch on **Developer mode** (top right).
5. Choose **Load unpacked** and pick the unzipped folder.
6. Pin the extension and click its icon. The side panel opens.

The [dist/](dist/) folder is rebuilt and committed with every change to the extension, so
the archive always matches the source on `main`. Its files are the same as those in
[extension/](extension/), plus the licence.

### From a copy of the repository

If you cloned the repository or used **Code › Download ZIP**, follow the same steps but
pick the [extension/](extension/) folder at step 5: the folder that has `manifest.json`
directly inside it, not the project folder above it and not `dist/`. A `git pull` then
updates it; choose the reload arrow on the extension's card in `chrome://extensions`
afterwards.

### Updating and troubleshooting

The store version updates itself. To update an installation from the archive, download the new archive, unzip it over the
same folder, and choose the reload arrow on the extension's card. Recordings are kept as
long as the extension is not removed.

Use **Load unpacked**, not **Pack extension**. Packing is not needed to try the
extension, and Chrome on Windows and macOS does not install a packed `.crx` from
outside the Chrome Web Store. “Manifest file is missing or unreadable” means the chosen
folder has no `manifest.json` at its top level: pick the folder one level further in.
Chrome may show a banner about developer-mode extensions at start-up; that is expected
for any extension installed this way.

Chrome warns that the extension can “access the page debugger backend” and “read and
change all your data on all websites”. That is the wording for the `debugger`
permission, which is the only way to read the TLS result of each connection. The
extension asks for `debugger`, `storage`, `sidePanel` and `downloads`, and for no host
permission.

## Record a domain’s PQC readiness

1. Open the site you want to check in a tab.
2. Open the side panel and read the first-run notice. Confirm it once.
3. Choose **Start recording this tab**.

4. **Use the site.** Go through the main pages and do what a visitor does: sign in,
   search, fill in a form, start a checkout.
5. Choose **Stop** when new pages no longer add endpoints to the list.

The domain of the tab becomes the target domain. The tab reloads with the HTTP cache
off, so that every connection is observed, and Chrome shows a banner saying the
extension started debugging the browser. The cache stays on when you switch off
**Disable cache while recording** in the settings; a request answered from it is then
counted as Not observed. The panel fills in as you go: reds first, reds that received
cookies, credentials or a request body before other reds, then the endpoints that
could not be judged, then green. Each row says what the endpoint does in the page:
see [What an endpoint does in the page](#what-an-endpoint-does-in-the-page).

A recording covers only what you open and use while it runs. A page you do not open is
not checked, and neither is a script that loads only after a click you did not make.
While it records, the panel counts the pages opened and the endpoints seen and names
the endpoints a new page added. A stopped recording states its coverage: pages opened
and journey steps.

The recording stops when you choose **Stop**, when the tab leaves the target domain,
when the tab or the browser closes, when you cancel the debugging banner, or when a
configured ceiling is reached. The stop reason is stored with the recording. The
extension is off after every recording, after installation and after a browser start:
no debugger is attached and nothing about the pages you visit is stored.

### Read the result

While the recording runs, the panel shows one card: **Analysing** with the domain, the
number of endpoints detected so far, pages, requests, elapsed time, and **Stop
recording**. When it stops, the panel leads with a summary and folds everything else away:

| Outcome | When |
| --- | --- |
| **Failed** | Any endpoint is Red or Inconsistent |
| **Needs investigation** | Nothing is red, but some endpoints are Intercepted (yellow): a product that is not on the trusted list terminated TLS. See [TLS interception](#tls-interception-trusted-or-to-investigate) |
| **Passed** | Every endpoint was judged, and every one is green |
| **Inconclusive** | Nothing is red or intercepted, but some endpoints could not be judged |

Under the outcome are two numbers: the red endpoints (or, when there are none, the
intercepted endpoints, the endpoints not judged or the green ones) and the pages of the site with a bad
[Content Security Policy](#content-security-policy) (or the good ones). Each number is a
button that opens the details at that list. A third number, **Certificates with a block
date**, shows only when an endpoint presented a certificate under a CA key that a browser
vendor plans to block from a set date. **Export CBOM** and **Export SBOM** save the
two bills of materials straight away. **Details** holds the endpoint list, the CSP section,
the policy pack, the journey and the log; the browser's find-in-page searches it even while
it is folded. **Advanced** holds the recording file, more export formats, Replay, Compare,
name and notes, and Delete. **Settings › Results › Always show details** keeps the details
open.

### What is captured

- Every request of the tab, its frames and its workers: address without query string
  and fragment, method, type, status, time, initiator, remote address, protocol.
- The TLS result of each connection: protocol version, key exchange group, cipher,
  server signature scheme, certificate details, Certificate Transparency compliance.
- Three yes/no facts per request: cookies were sent, an Authorization header was sent,
  a body was present. Two numbers: the size of the body as the request stated it, and
  how many query parameters the address had.
- Where each request was made: in the page, in a frame of its origin, or in a frame of
  another origin.
- For each script and stylesheet element: its address without query string, and whether
  it carries an integrity attribute.
- Your journey: navigation, clicks, scrolling, named keys, and which fields were
  filled, so the journey can be replayed. With each step, the label of the element: up
  to 120 characters of its visible text and of its accessible name, and the selectors
  that find it again. If a page shows personal data as ordinary text and you click on
  it, that text is in the journey.

### What is never captured

- Request and response bodies, cookie values, header values (apart from `Server`,
  `Via`, `Alt-Svc`, `X-Cache` and `X-Served-By`, and the mere presence of a few CDN
  request-ID headers).
- Typed characters, field values, anything in a password field.
- Query strings and fragments, unless you switch on full URLs for one recording. Only
  the number of query parameters is kept.
- The text of an element that can be edited in place.
- The hash in an integrity attribute.
- Page content beyond what is listed above: no page text other than the labels of the
  elements you click or focus, no images and no screenshots.
- Other tabs, other windows, Incognito windows.

[docs/privacy.md](docs/privacy.md) is the privacy policy. It also says what the
extension does in the recorded tab and which two requests it can make itself.

### Traffic from other extensions

Other extensions in the same browser, such as a grammar checker, a password manager or
the browser part of a security product, send requests of their own from the pages you
visit. Those requests are not part of the site. They are left out of the verdict, the
endpoint list, the comparison and the exports, and are listed apart under **Traffic
from other extensions**, by extension ID. The panel says so in a notice.

When such traffic ran without PQC key exchange, the panel shows it as a **risk** at the
top: it comes from your browser, not from the site. Remove the extension, or ask your
IT department to find out why the traffic exists. **Show this extension in Chrome**
opens Chrome's page for that extension, with its name and the Remove button, and
**Save this list as a text file** writes the evidence to hand over. The rule that
decides what counts as extension traffic, and what it cannot tell, is in
[docs/known-limits.md](docs/known-limits.md).

Nothing leaves the device unless you export it. There is no telemetry. The extension
makes two kinds of network request of its own, both visible in the panel: the optional
preflight check before a recording, and a `security.txt` lookup when you ask for one.

## How a PQC verdict is reached

The first rule that matches decides. The rule that fired and the observed values are
shown with every resource.

| # | Condition | Verdict | Rule |
| --- | --- | --- | --- |
| 1 | `data:`, `blob:`, `about:` or extension address | Excluded | R-NA |
| 2 | `http:` or `ws:` | Red | R-CLEARTEXT |
| 3 | No TLS evidence | Unknown | R-NOEVIDENCE |
| 4 | Certificate error, or security state other than secure | Red | R-CERT |
| 5 | TLS below 1.3 | Red | R-TLS-OLD |
| 6 | TLS 1.3 or QUIC with a key exchange group outside the PQ allowlist | Red | R-KEX-CLASSICAL |
| 7 | Key exchange group on the PQ allowlist | Green | R-PQ-KEX |

PQ allowlist, version 1: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`.
The rule set and the allowlist are data ([extension/core/data/ruleset.js](extension/core/data/ruleset.js));
their versions are stored with every recording.

An unknown endpoint says on its row why it is unknown: its requests were cancelled,
blocked, failed, or had not finished, with the error the browser reported. Unknown is
not a finding about the endpoint. A tracker that an ad blocker or a security product
stopped shows up this way.

Each request is in exactly one state, and so is each endpoint. The panel shows them in
one table whose columns add up to the endpoint total and the request total. Requests
of other browser extensions are a number of their own outside that table.

| State | Counts as | When | Rule ID shown |
| --- | --- | --- | --- |
| Red | Red | At least one request to the endpoint was red, and the endpoint is neither Inconsistent nor Intercepted | the rule of the request |
| Inconsistent | Red | The endpoint negotiated a PQC group on some connections and a classical group, or TLS below 1.3, on others. The row gives the count per group and protocol | R-KEX-MIXED |
| Intercepted (yellow) | Neither: investigate | The certificate was issued by a product that terminates TLS on the device or the network and is not on the trusted list, or by one private issuer that signed unrelated sites (a proxy, probably). The handshake seen was with that product | R-INTERCEPTED |
| Not observed | Neither | No request showed a handshake, and at least one was answered without a connection: from a cache, by a service worker or from a prefetch | R-NOT-OBSERVED |
| Unknown | Neither | No request showed a handshake and none was answered locally. Each request has a reason: blocked, failed, cancelled, opaque or unfinished | R-NOEVIDENCE |
| Green | Green | PQC key exchange observed, and no red request | R-PQ-KEX |
| Not a network request | Neither | `data:`, `blob:` and `about:` addresses. They are part of the request total and belong to no endpoint | R-NA |

The verdict and the rule ID of a request are stored as the table of rules above gives
them. The state is worked out from them when a recording is opened, so a recording
made before the states existed shows them too, under a notice that gives the verdict
it was recorded with. Each recording also states its evidence quality: clean, degraded
by interception, or partial because requests were answered without a connection.

A recording is red when any endpoint is red or inconsistent, green when every endpoint
is green, and incomplete otherwise. This verdict of the endpoints is shown under the
[page verdict](#the-page-verdict), which reads the same colours through the roles. Flags are independent of colour: cleartext HTTP,
TLS below 1.3, classical key exchange, certificate error, mixed content, tracker
category, suspected TLS interception, classical authentication.

### TLS interception: trusted or to investigate

Antivirus products and security gateways such as Zscaler inspect HTTPS by terminating
it: the browser's handshake is with the product, which then makes its own connection to
the site. The browser never sees that second connection. The extension recognises the
certificate issuers of about 35 products and keeps a **trusted list** under
**Settings › Advanced › Trusted TLS interception**:

- **Behind a trusted product** the endpoint is judged by the handshake the browser made
  with that product, like any other connection: green with PQC key exchange, red without.
  The row carries a **Via <product> (trusted)** chip, the interception flag stays, and
  certificate details read “not valid behind interception”. Green there means the leg
  from the browser to the product used PQC key exchange; what the product negotiated
  with the site is not seen.
- **Behind anything else** the endpoint is **Intercepted**, shown in yellow, and counts as
  neither red nor green. This covers products that are not on the list and a private
  certificate authority that signs certificates for three or more unrelated sites
  without Certificate Transparency. Find out what terminates TLS; if it is expected,
  tick the product or add the issuer under **Other trusted certificate issuers** (part
  of the issuer name, one per line, such as your organisation's proxy CA).

By default antivirus and endpoint security (Bitdefender, Kaspersky, ESET, Norton,
Sophos and others) and security gateways and cloud proxies (Zscaler, Netskope,
Fortinet, Palo Alto Networks, Cisco, Cloudflare Gateway, BitSight and others) are
trusted. Debugging proxies (mitmproxy, Fiddler, Charles, Burp Suite), caching proxies
and content filters are not. A change to the list applies to every recording when it
is next opened; the History list keeps the result a recording had when it stopped. The
gate bundle carries the list in `policy.json` (`trustedInterception`), so the pipeline
judges the same way.

## What an endpoint does in the page

Every endpoint has one or more roles and a data tier, shown as chips on its row. They
change no verdict. They say what a weak connection to that endpoint puts at risk: the
code of the page, data that leaves it, or neither.

| Role | Chip | When |
| --- | --- | --- |
| `executes` | Runs code | A script, a worker script or a document loaded in the page or in a frame of its origin |
| `receives-data` | Receives data | A request that carried data, see the tiers below |
| `frames` | Framed | A document in an iframe of another origin, and everything loaded inside that frame. The browser keeps such a frame apart from the page |
| `passive` | Passive | Nothing of the above: images, fonts, media, stylesheets without data. Shown only when it is the only role of the endpoint |

| Data tier | When |
| --- | --- |
| high | An Authorization header, a form submission, or cookies sent to a first-party endpoint |
| medium | A request body, or cookies sent to a third party |
| low | Query parameters only: from one parameter on a fetch, XHR, beacon or ping, and from three on any other request. A WebSocket or WebTransport connection is always at least low |

The two numbers for “query parameters only” are in **Settings › Data tiers** and are
stored with each recording. An endpoint that served scripts or stylesheets also says
how many of them were loaded with a Subresource Integrity attribute: all, some or none
pinned. The summary counts the endpoints by role, the **Role** filter narrows the list
to one role, and an expanded row lists the requests by role with what each carried, as
yes or no, a count or a size, never a value.

A recording made before roles existed shows “Role not recorded” and keeps the
“Data-carrying” chip it was made with: a red endpoint that received cookies, an
Authorization header or a request body. What the roles cannot tell is in
[docs/known-limits.md](docs/known-limits.md).

## The page verdict

A page is only as strong as the weakest connection that runs code in it or receives data
from it. The page verdict reads the colours of the endpoints through their roles and
leads the results. The first line that applies decides:

| Page verdict | When |
| --- | --- |
| Red: Broken chain | An endpoint that runs code or receives data is Red or Inconsistent |
| Amber: Weak passive links | Only framed or passive endpoints are Red or Inconsistent |
| Grey: Evidence incomplete | No endpoint is red, but one that runs code or receives data could not be judged |
| Green: Chain holds | Every endpoint that runs code or receives data negotiated PQC key exchange |

The line under it names the **weakest link**: one endpoint, with its role and the rule
that made it red, for example “Weakest link: static.example-cdn.test runs code in the
page with the classical key exchange group X25519 (R-KEX-CLASSICAL).” Endpoints that run
code come first, then those that receive data (high tier first), then framed, then
passive; within a role the rule decides (`R-CLEARTEXT`, `R-CERT`, `R-TLS-OLD`,
`R-KEX-CLASSICAL`, `R-KEX-MIXED`), then the number of requests. The row of that endpoint
carries a **Weakest link** chip. The count of red endpoints stays right under the page
verdict, so Amber is never read without it.

Two findings are listed under the verdict and on the rows. They change no colour.

| Finding | When |
| --- | --- |
| `EXPOSURE-HNDL` | An endpoint that receives data is Red or Inconsistent: what it receives can be recorded today and decrypted later |
| `INTEGRITY-FUTURE` | An endpoint that runs code is Red or Inconsistent, unless every script from it is pinned with Subresource Integrity. Pinning protects the script, not the document that holds the hash |

An expanded row shows **Loaded by**: the hosts on the way from the page to the requests of
that endpoint, such as `www.example.com → www.googletagmanager.com → this endpoint`, so
the fan-out of a tag manager shows. Each request names its initiator. The page verdict,
the weakest link, the findings and the paths are in the CSV and CBOM exports. A recording
made before roles existed shows “Page verdict: not recorded”. The limits are in
[docs/known-limits.md](docs/known-limits.md).

### Shelf life and priority

Each recording asks one question: **How long must the data in this journey stay
confidential?** Answer it under **Options for this recording** before the start, or above
the findings afterwards. The answer gives every `EXPOSURE-HNDL` finding a priority:

| Shelf life | Priority | With data tier high |
| --- | --- | --- |
| Under 1 year | P3 | P2 |
| 1 to 5 years, or not set | P2 | P1 |
| 5 to 10 years, or over 10 years | P1 | P1 |

The mapping can be changed in **Settings › Priority**. Priority never changes a colour:
colours show evidence, priority shows urgency. `INTEGRITY-FUTURE` has no priority. The
shelf life, the priority of each endpoint and the mapping used are in the CSV and CBOM
exports, and the shelf life travels in the recording file.

### Certificates and signatures

An expanded row shows **Certificate and signature agility**: the signature scheme of the
handshake (classical, PQ, hybrid or unknown), the lifetime of the leaf certificate and its
band (short-lived up to 10 days, automated-likely up to 100, standard up to 200,
long-lived), the days that were left when the recording ended, the CA/Browser Forum cap
that applied, and the chain where the browser gave one. Three flags can show:
`R-CERT-RENEWAL-LATE` (less than a third of the lifetime left), `R-CERT-EXPIRING`
(fewer days left than set in **Settings › Certificates**, 7 by default) and
`R-CERT-CA-KEY`. None of it changes a colour. Behind interception it says “not valid
behind interception”.

`R-CERT-CA-KEY` marks a certificate issued under a certificate authority (CA) key that a
browser vendor has announced it will block from a set date. The first such rule is from
the Chrome Root Program: from 15 March 2027, Chrome plans to block certificates that chain
to a root in the Chrome Root Store through a CA certificate with an ECDSA P-256 key. The
extension reads the CA key from the chain where the browser gives one, and matches the
name of the issuer against the policy pack otherwise; the row says which. It reports the
announcement, not a broken key, and a green endpoint that is flagged stays green. See
[A CA key with a block date](docs/features.md#a-ca-key-with-a-block-date).

### Content Security Policy

The **Content Security Policy** section lists each document of the recording with its
policies (enforced or Report-Only, from the header or a `<meta>` element), the findings of
CSP Evaluator, which runs inside the extension, and the hosts the policy allows that the
journey never used. Each endpoint shows what the policy says about its requests:
allowlisted, delegated (through a nonce or hash) or broadly allowed. A red endpoint the
policy names is an **accepted weak link**; one it does not restrict is an **unmanaged weak
link**. Nonce and hash values are replaced before anything is stored.

Each page of the site, a top-level document or a frame of the site, gets a grade:

| CSP grade | When |
| --- | --- |
| **Bad** | No enforced policy (none at all, or Report-Only only), or an enforced policy with a high-severity or syntax finding from CSP Evaluator |
| **Good** | Any other enforced policy |

Frames of other parties are listed with their policy but not counted. A grade is about
the policy the page sent, not a judgement of the site; hosts get no grade. A policy and
its grade never change a colour or the outcome.

### Owners and fixes

A red or inconsistent endpoint names its owner (first party, a vendor, or unattributed) and
the options from a fixed catalogue: for the first party, enable hybrid key exchange
(X25519MLKEM768) or fix an inconsistent edge; for a third party that runs code, pin with
SRI, self-host or remove; for one that receives data, route it through a first-party
endpoint, reduce the payload, ask the vendor or remove. The **Vendor ask list** export
groups these endpoints by organisation, with hostnames, roles, rule IDs and request
counts and no payload. The History tab has a **By organisation** view across recordings.

### The PQC gate in CI/CD, and the simulation

The gate runner replays an exported journey in a pipeline, writes a CBOM of every run
(`run.cbom.json`) and compares the run with a PQC baseline. It labels its readings
`vantage: ci-runner`. A new or newly red endpoint that
runs code or receives data fails the gate; a passive one, such as an image host, only
warns. `R-CERT-EXPIRING` can be made to fail, and `R-CERT-CA-KEY` warns unless told otherwise. First-party hosts that resolve through a CNAME
to another organisation's infrastructure are reported. The experimental `simulate` command
blocks red endpoints that run code or receive data, replays the journey, and marks each
blocked endpoint “breaks” or “no observed breakage”, with evidence. See
[gate/README.md](gate/README.md).

On GitHub Actions, this repository is the action. [action.yml](action.yml) sets up Node.js,
installs the packaged runner in [dist/schrodingers-cop-gate/](dist/schrodingers-cop-gate/)
with its Chromium, runs the gate, adds `summary.md` to the job summary and fails the step
when the runner fails. Its outputs carry the counts of the run and one CSV line for a
trend file. Pin it to a full commit SHA you reviewed:

```yaml
- uses: lars688/Schrodinger-s-Cop@<commit-sha>
  with:
    bundle: pq-gate
    environment: staging
  env:
    SCC_INPUT_1_EMAIL: ${{ secrets.PQ_GATE_TEST_EMAIL }}
```

The wiki page [Build your own pipeline](https://github.com/lars688/Schrodinger-s-Cop/wiki/Build-Your-Own-Pipeline) has a complete
workflow: pull requests against staging, nightly against production, and the trend.

### Cryptographic policy pack and PQC migration status

What the extension knows about key exchange groups, signature schemes, ciphers, protocol
versions and certificate algorithms lives in one reviewed file,
[policy/policy-pack.json](policy/policy-pack.json). Each entry has a class (classical, PQ,
hybrid, symmetric or unknown); the colour comes from the class alone. Each profile, NIST IR
8547 by default or the EU PQC roadmap, gives a status (acceptable, deprecated, disallowed or
not assessed) on a projection date, 2031-01-01 by default, and cites the section of the
document it reads. The recording view shows the status under the profile you pick on the
date you pick. A status never changes a colour, and it is not a claim that a site meets a
rule.

A recording keeps the pack that judged it. When a newer pack is bundled, the recording
says so, and **Re-evaluate** judges it again with today's rules and pack. A group the pack
does not classify shows as Unknown under `R-POLICY-UNKNOWN`. The exports and the gate
bundle carry the pack version, profile and date; the gate runner can fail on a status
(`--fail-on-status`). A weekly workflow proposes registry changes as a pull request, adding
each new IANA entry as unknown for review. See [policy/README.md](policy/README.md).

## What else the panel does

- **History**: recordings by domain, newest first, with name and notes, storage used,
  delete one or all, retention (90 days unless changed), import.
- **Settings**: ceilings on requests and steps, the preflight address, risk patterns,
  retention, **Disable cache while recording** (on unless changed), the two thresholds
  of the data tiers, the mapping from shelf life to priority, and **Delete all data**, which returns the extension to its state
  after installation and needs no passphrase.
- **Export**: choose the format and its options, then save. The dialog names the file
  it will write and shows the warnings that apply; a preview of the file is one click
  away and is not required. Formats: the CBOM, the frontend SBOM, CSV per resource,
  CSV per endpoint, the native recording file (optionally encrypted), Chrome DevTools
  Recorder JSON, a Playwright script, and the gate bundle.
- **CBOM (Cryptography Bill of Materials)**: CycloneDX 1.7 JSON with the cryptography
  every endpoint used (key exchange groups, cipher suites, signature schemes, certificates),
  the PQC verdict, the findings and the policy status. Feed it to any tool that reads
  CycloneDX to add the site’s PQC posture to your cryptographic inventory.
- **Frontend SBOM**: CycloneDX 1.7 JSON listing every script, stylesheet and framed
  document the site loaded, with product and vendor from the catalogue, first or third
  party, whether it was pinned with Subresource Integrity, and what loaded it as the
  dependency tree. It has no versions or hashes, because response bodies are never
  stored; the file says so. Files are named by target domain, the local start time of the
  recording and what they hold, for example `example.com_2026-12-04_10-05_cbom.cdx.json`
  ([all names](docs/features.md#file-names)). URLs are exported without query string
  unless you ask otherwise; CSV cells that a spreadsheet would run as a formula are neutralised.
  A recording is sensitive data: the CBOM, the SBOM, both CSV files, the native file and
  the Playwright script say so in the file, and the dialog says so for every format.
- **Compare** two recordings of one domain: endpoints added, removed and changed, with
  verdict transitions, TLS and certificate changes and component changes.
- **Replay** a recorded journey on the same domain as a new, linked recording. The
  replay pauses at every input step, because it holds nothing to type, and asks before
  a step that submits a form or matches a risk pattern. It ends with a fidelity report.
- **Labels**: vendor, category and contact for an endpoint the catalogue does not know.
  A label is kept across recordings and never changes a verdict.
- **Contact pack**: an evidence summary to send to a third party, with a `security.txt`
  lookup on request.
- **Encryption at rest**: stored recordings are encrypted with AES-256-GCM, under a
  device key kept in the browser profile or, with **passphrase protection**, under a key
  derived from your passphrase. Labels and settings are not encrypted.

## Develop and test

```
npm ci
npx playwright install chromium
npm test              # 293 unit tests, no browser
npm run test:e2e      # 139 end-to-end tests in Chromium, about five minutes
npm run build         # dist/: extension archive and packaged gate runner; commit dist/ with the change
npm run test:dist     # the gate tests again, against the packaged runner in dist/
npm run sbom          # refresh the bills of materials, after any change under extension/ or gate/
npm run policy:bundle # rebundle the policy pack after editing policy/policy-pack.json
npm run policy:refresh -- --dry-run   # what the weekly registry refresh would change
```

Requires Node.js 22.18 or later. The end-to-end tests start a local fixture site with
its own certificate authority: one host that negotiates `X25519MLKEM768`, one limited
to classical TLS 1.3, one limited to TLS 1.2, one in cleartext and one with a rejected
certificate. They load the unpacked extension into Chromium, drive the side panel, and
start the gate runner as a separate process. One test file generates two small
extensions and loads them beside this one, to check that their traffic is kept apart
from the site. No test touches a real site.

On GitHub, a change that only touches documentation (the wiki, `docs/` and the Markdown
files at the top of the repository) skips the tests and the CodeQL scan;
[scripts/docs-only.mjs](scripts/docs-only.mjs) decides which paths count. The required
test checks still report success, so such a pull request does not wait for them.

One unit test reads a redacted copy of a real recording and is skipped while the file
is missing. To build it, export the recording as a native file without full URLs and
run `node scripts/make-fixture.mjs <export.json>`. The script keeps hostnames, TLS
results and certificates, and removes the journey, the name and notes, identifiers in
paths and the remote addresses. Read the result once before you keep it.

| Folder | Content |
| --- | --- |
| [extension/background/](extension/background/) | Service worker, recording manager, replay engine, the one wrapper around `chrome.debugger` |
| [extension/panel/](extension/panel/) | Side panel |
| [extension/shared/](extension/shared/) | Storage (IndexedDB) and passphrase encryption |
| [extension/core/](extension/core/) | Shared core, also used by the gate runner |
| [gate/](gate/) | Gate runner |
| [action.yml](action.yml), [action/](action/) | The GitHub Action that runs the packaged gate runner |
| [scripts/](scripts/) | Build, bills of materials, Public Suffix List update, icons, the images for the store listing, the user guide and the wiki, overhead measurement, the builder of redacted test fixtures |
| [test/](test/) | Unit tests, end-to-end tests, the fixture site |
| [policy/](policy/) | The cryptographic policy pack, its schema and the registry files it was built from |
| [wiki/](wiki/) | The wiki: how-tos, use cases, screenshots and sketches |
| [docs/](docs/) | The user guide, the requirements trace, known limits and the mappings of the improvement brief and WP10 |
| [third_party/](third_party/) | CycloneDX schema (tests only) and the Public Suffix List source |

Where to change things:

- A rule: [extension/core/data/ruleset.js](extension/core/data/ruleset.js). Bump its version.
- A class, a status or a profile: [policy/policy-pack.json](policy/policy-pack.json), then `npm run policy:bundle`. Bump `packVersion`. The PQ allowlist is derived from it.
- The component catalogue: [extension/core/data/catalogue.js](extension/core/data/catalogue.js). Bump its version.
- The debugger commands the extension may send: [extension/core/protocol.js](extension/core/protocol.js). Nothing else reaches `chrome.debugger.sendCommand` for a recorded tab.
- The Public Suffix List: `npm run update:psl`.

## Documents

- [The wiki](https://github.com/lars688/Schrodinger-s-Cop/wiki): the easiest way in. PQC
  how-tos with pictures: snapshots and Compare, your own PQC gate in a CI/CD pipeline,
  tracking your PQC maturity over time, and why TLS interceptors need care. Its source is in
  [wiki/](wiki/).
- [docs/README.md](docs/README.md): the user guide. [Purpose](docs/purpose.md),
  [getting started](docs/getting-started.md), [how to read the outcome](docs/outcome.md),
  [every feature](docs/features.md), [privacy](docs/privacy.md), the
  [disclaimer](docs/disclaimer.md) and [support](docs/support.md).
- [docs/requirements-trace.md](docs/requirements-trace.md): every requirement of the
  specification, where it is implemented, and which test covers it.
- [docs/known-limits.md](docs/known-limits.md): what the product cannot see or do, and why.
- [docs/improvement-mapping.md](docs/improvement-mapping.md): how the improvement brief
  of 5 December 2026 maps onto the code, the decisions taken, and what is built so far.
- [gate/README.md](gate/README.md): the gate runner.
- [SECURITY.md](SECURITY.md): how to report a vulnerability in the extension or the gate
  runner in private, and what is in scope.
- [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md): licences of bundled data and of
  development dependencies.

## Licence

MIT. See [LICENSE](LICENSE). The build copies the licence into the extension archive
and into the packaged gate runner.

The software is provided as it is, without warranty of any kind. A result is an
observation, not a security assessment, a certification or legal advice, and the
project is not affiliated with any organisation it names. See the
[disclaimer](docs/disclaimer.md).
