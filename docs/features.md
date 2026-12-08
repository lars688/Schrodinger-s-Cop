# Features: PQC key exchange checks and CBOM export

[User guide](README.md) › Features

Everything the side panel does, from the post-quantum cryptography (PQC) verdict of each
connection to the Cryptography Bill of Materials (CBOM) export. The panel has four tabs:
**Record**, **History**, **Compare** and **Settings**.

- [Recording](#recording)
- [The summary](#the-summary)
- [The endpoint list](#the-endpoint-list)
- [What an endpoint does in the page](#what-an-endpoint-does-in-the-page)
- [The evidence on one endpoint](#the-evidence-on-one-endpoint)
- [Shelf life and priority](#shelf-life-and-priority)
- [Certificates and signatures](#certificates-and-signatures)
- [Content Security Policy](#content-security-policy)
- [Policy pack: status under a PQC transition timeline](#policy-pack-status-under-a-pqc-transition-timeline)
- [TLS interception](#tls-interception)
- [Traffic from other extensions](#traffic-from-other-extensions)
- [CBOM, SBOM and other exports](#cbom-sbom-and-other-exports)
- [History](#history)
- [Compare](#compare)
- [Replay](#replay)
- [Labels and contact packs](#labels-and-contact-packs)
- [Settings](#settings)
- [The gate runner, for pipelines](#the-gate-runner-for-pipelines)
- [Accessibility](#accessibility)

## Recording

One recording at a time, on one tab. The Record view starts with a strip that says
whether the recorder is on. When it is off the strip reads “Recording is off. No debugger
is attached.” and holds **Start recording this tab**, which reloads the tab with the
cache off and attaches to it; **Stop** ends it. While it runs, the panel shows the
**Analysing** card with the domain, the endpoints detected so far, pages, requests and
elapsed time, and a bar at the top with its own **Stop** button on every tab of the panel.

The recording also keeps your **journey**: navigation, clicks, scrolling, named keys and
which fields got focus, with the label of each element you clicked (up to 120 characters
of its visible text and accessible name), so that it can be replayed and exported as a
test. It never keeps what you typed.

The steps are in [Getting started](getting-started.md#record-a-site).

## The summary

After Stop: a dial with the endpoints by state, the outcome (**Failed**, **Needs
investigation**, **Passed** or **Inconclusive**), the count of endpoints in each state,
the reason with the weakest link, the count of red endpoints, the count of pages with a
bad CSP, and **Export CBOM** and **Export SBOM**. Each count opens the details at the
list behind it. **How this is judged** explains the rules in place.

When a red endpoint is not protected today, because it was reached without encryption
or has a certificate problem, the count of red endpoints has a line under it that says
how many: “1 of 6 unprotected now: no encryption”.

What each outcome means is in [Read the outcome](outcome.md).

## The endpoint list

Under **Details**. One row per endpoint: a host, with its port when that is not the
default. Reds come first, then the endpoints that could not be judged, then green.
Among the red ones, those that received data come first; where that leaves two level,
one that is unprotected now comes before one that is not.

Each row shows the state, the host, the organisation that operates it when the built-in
catalogue or one of your labels knows it, and chips for its findings, its roles, its
data tier, the rule that decided, the key exchange group and the number of requests.

A red endpoint with no encryption (`R-CLEARTEXT`) or a certificate problem (`R-CERT`)
has the tag **Unprotected now**, with an open padlock. It is still Red, in the same
red: the tag adds no state and changes no count and no outcome. Its first fix option is
about the reason: serve it, or load it, over https, or serve a certificate the browser
accepts. The CSV files and the vendor ask list say which rule it is in a last column,
`unprotected_now`, and the CBOM in the property `unprotected-now`. See
[Unprotected now](outcome.md#unprotected-now).

Above the list:

- a table of endpoints and requests by state, whose columns add up to the totals
- filters for **State**, **Party** (first or third), **Role**, **Category** and
  **Component**, and a search by host or organisation
- a **Protection** filter when a red endpoint is unprotected now: it narrows the list to
  those endpoints

## What an endpoint does in the page

Every endpoint has one or more roles and a data tier. They say what a weak connection to
that endpoint puts at risk: the code of the page, data that leaves it, or neither.

| Chip | When |
| --- | --- |
| **Runs code** | It served a script, a worker script or a document loaded in the page or in a frame of the same origin |
| **Receives data** | A request to it carried data, see the tiers below |
| **Framed** | It served a document in an iframe of another origin, or something loaded inside that frame. The browser keeps such a frame apart from the page |
| **Passive** | Nothing of the above: images, fonts, media, stylesheets without data |

| Data tier | When |
| --- | --- |
| high | An Authorization header, a form submission, or cookies sent to a first-party endpoint |
| medium | A request body, or cookies sent to a third party |
| low | Query parameters only |

An endpoint that served scripts or stylesheets also says how many were loaded with a
**Subresource Integrity** attribute: all, some or none pinned.

The roles are worked out from facts: yes or no, a count or a size. The values themselves
are never stored.

## The evidence on one endpoint

Open a row to see why it has its colour and what you can do.

| Section | Content |
| --- | --- |
| **Rule and observed values** | The rule that decided, with the TLS protocol, key exchange group, cipher, server signature scheme, authentication, Encrypted Client Hello, HTTP protocol, remote address and the number of requests and connections |
| **Role and data** | Each role with the requests behind it, the data tier, and the Subresource Integrity count |
| **Findings** | `EXPOSURE-HNDL` and `INTEGRITY-FUTURE`, with the priority |
| **Loaded by** | The hosts on the way from the page to this endpoint, so the fan-out of a tag manager shows |
| **Flags** | Cleartext, TLS below 1.3, classical key exchange, certificate error, mixed content, tracker category, suspected TLS interception, classical authentication |
| **Attribution** | Party, organisation and category |
| **Initiating components** | The first-party code or the third-party component that caused the requests |
| **Owner and fix options** | Who can fix it, and the options from a fixed catalogue. For an endpoint that is unprotected now, the first option is https or a certificate the browser accepts |
| **Content Security Policy** | What the policy of the page says about the requests to this endpoint |
| **Certificate and signature agility** | Signature scheme, certificate lifetime and how much of it is left, and the CA keys above the certificate read against the block dates browser vendors announced |
| **Policy status** | The status of each algorithm under the profile and date you picked |
| **Certificate** | Subject, issuer, validity, alternative names |
| **Contact pack** | An evidence summary to send to the party that runs the endpoint |
| **Resources** | Every request to the endpoint, with its own verdict and initiator |

## Shelf life and priority

Each recording asks one question: **How long must the data in this journey stay
confidential?** Answer it under **Options for this recording** before the start, or
above the findings afterwards. The answer gives every `EXPOSURE-HNDL` finding a priority:

| Shelf life | Priority | With data tier high |
| --- | --- | --- |
| Under 1 year | P3 | P2 |
| 1 to 5 years, or not set | P2 | P1 |
| 5 to 10 years, or over 10 years | P1 | P1 |

Colours show evidence; priority shows urgency. The mapping can be changed in
**Settings › Priority**.

## Certificates and signatures

For each endpoint: whether the signature scheme of the handshake is classical, PQ or
hybrid, the lifetime of the certificate and its band (short-lived up to 10 days,
automated-likely up to 100, standard up to 200, long-lived), and the days that were left
when the recording ended. Three flags can show: `R-CERT-RENEWAL-LATE` (less than a third
of the lifetime left), `R-CERT-EXPIRING` (fewer days left than set in
**Settings › Certificates**, 7 unless changed) and `R-CERT-CA-KEY`.

### A CA key with a block date

`R-CERT-CA-KEY` marks an endpoint whose certificate was issued under a certificate
authority (CA) key that a browser vendor has announced it will block from a set date.
The rules are data in the [policy pack](../policy/README.md), each with its vendor, its
date, what it covers and its source. The pack holds one: the Chrome Root Program plans to
block, from 15 March 2027, certificates with an ECDSA P-256 CA key in their chain.

| The row says | Meaning |
| --- | --- |
| **Affected, read from the chain** | The browser gave the chain, and a CA certificate in it has such a key |
| **Affected, matched by issuer name** | No chain for this endpoint. Its issuer has the name of a CA certificate with such a key, seen in another chain of the recording or listed in the policy pack |
| **Clear** | Every certificate of the endpoint was read, and no rule applies to a CA key above it |
| **Not read** | No chain, and the key of the issuer is not known. Nothing is said about the certificate |

The flag never changes a colour or the outcome, and it is not a claim that a key is
broken. When at least one endpoint is affected, the summary shows a third number,
**Certificates with a block date**, the endpoint list gets a **Certificate flag** filter,
and the fix options name the certificate: replace it on an endpoint of your own, ask the
vendor on a third-party one. The CSV files carry `ca_key_status`, `ca_key` and
`ca_key_rule` after the columns they had, the CBOM carries the same as properties, and
the vendor ask list carries `cert_flags` and `ca_key`.

A recording keeps the reading of the pack it was evaluated with. One made before the pack
held this rule shows no reading until you press **Re-evaluate** under **Policy pack**.

## Content Security Policy

The **Content Security Policy** section lists each document of the recording as one row:
a badge and its URL. Red rows come first, then grey, then green:

- **Bad CSP** (red): a page of the site with a bad grade.
- **Not counted** (grey): a frame of another party. Its policy is graded, but it is not
  the site's.
- **Good CSP** (green): a page of the site with a good grade.

Open a red or grey row to see why it has that colour, its policies (enforced or
Report-Only, from the header or a `<meta>` element), the findings of CSP Evaluator,
which runs inside the extension, and the hosts a policy allows that the journey never
used. A green row has nothing to explain and does not open.

Each page of the site gets a grade, [Good or Bad](outcome.md#the-csp-grade). Each
endpoint shows what the policy says about its requests. A red endpoint the policy names
is an **accepted weak link**: the site chose to trust it. One the policy does not
restrict is an **unmanaged weak link**.

Nonce and hash values are replaced before anything is stored.

## Policy pack: status under a PQC transition timeline

What the extension knows about key exchange groups, signature schemes, ciphers, protocol
versions and certificate algorithms comes from one reviewed file, the policy pack. Under
**Details › Policy pack** you pick:

- a **policy profile**: NIST IR 8547, or the EU PQC roadmap
- a **projection date**: 1 January 2031 unless changed

The endpoint details then show each algorithm as acceptable, deprecated, disallowed or
not assessed **under that profile on that date**, with the section of the document it
was read from. This is a reading of the profile. It is not a claim that a site meets a
rule.

A recording keeps the pack that judged it. When the extension carries a newer pack, the
recording says so, and **Re-evaluate** judges it again.

## TLS interception

Antivirus products and security gateways inspect HTTPS by terminating it: your browser’s
handshake is with the product, which then makes its own connection to the site. The
browser never sees that second connection. The extension recognises the certificate
issuers of about 35 such products.

- **Behind a product on your trusted list**, an endpoint is judged by the handshake your
  browser made with the product. The row carries a **Via … (trusted)** chip. Green there
  means the leg from your browser to the product used PQC key exchange.
- **Behind anything else**, the endpoint is **Intercepted**, shown in yellow. It counts
  as neither red nor green, and the outcome is **Needs investigation**. This also covers
  one private certificate issuer that signed three or more unrelated sites, which is
  what a proxy looks like.

Antivirus and security gateways are trusted unless you change it. Debugging proxies,
caching proxies and content filters are not. The list, and a box for your organisation’s
own proxy issuer, are under **Settings › Advanced › Trusted TLS interception**.

## Traffic from other extensions

Other extensions in your browser, such as a grammar checker or a password manager, send
requests of their own from the pages you visit. Those are not part of the site. They are
kept out of the outcome, the endpoint list, the comparison and the exports, and listed
apart by extension ID.

When such traffic ran without PQC key exchange, the panel shows it as a risk of its own:
it comes from your browser, not from the site.

## CBOM, SBOM and other exports

**Export CBOM** and **Export SBOM** on the summary save at once. **Advanced › More export
formats…** opens a dialog that names the file it will write and shows the warnings that
apply; a preview is one click away.

| Format | What it is for |
| --- | --- |
| **CBOM (CycloneDX JSON)** | Cryptography Bill of Materials, CycloneDX 1.7: the cryptography every endpoint used, its key exchange groups included, with verdicts, findings and policy status |
| **Frontend SBOM (CycloneDX JSON)** | Every script, stylesheet and framed document the site loaded, with product and vendor, first or third party, whether it was pinned, and what loaded it. It has no versions or hashes, because response bodies are never stored; the file says so |
| **CSV, one row per resource** | Every request, for a spreadsheet |
| **CSV, endpoint summary** | One row per endpoint |
| **Vendor ask list (CSV)** | Weak third-party endpoints grouped by organisation: hosts, roles, rule IDs, request counts and fix options. No payload |
| **Recording file** | The recording itself, to import in another browser. Can be encrypted with a passphrase |
| **Playwright test script** | The journey as a test you can run |
| **Chrome DevTools Recorder JSON** | The journey for the Recorder panel of DevTools |
| **Pipeline gate bundle** | The journey, the approved baseline and the policy, for the gate runner |

### File names

Every file starts with the domain you recorded and the date and time the recording
started, in your local time, as the panel shows it. Then comes what the file holds. So
all the files of one recording sort together in your downloads folder:

| Export | File name |
| --- | --- |
| CBOM | `example.com_2026-12-04_10-05_cbom.cdx.json` |
| Frontend SBOM | `example.com_2026-12-04_10-05_sbom.cdx.json` |
| CSV, one row per resource | `example.com_2026-12-04_10-05_resources.csv` |
| CSV, endpoint summary | `example.com_2026-12-04_10-05_endpoints.csv` |
| Vendor ask list | `example.com_2026-12-04_10-05_vendor-asks.csv` |
| Recording file | `example.com_2026-12-04_10-05_recording.json`, or `…_recording-encrypted.json` with a passphrase |
| Chrome DevTools Recorder JSON | `example.com_2026-12-04_10-05_devtools-recorder.json` |
| Playwright test script | a folder `example.com_2026-12-04_10-05_playwright` |
| Pipeline gate bundle | a folder `example.com_2026-12-04_10-05_gate-bundle` |
| Comparison | `example.com_2026-12-04_10-05_vs_2026-12-05_14-30_comparison.csv` (or `.json`) |
| Contact pack | `example.com_2026-12-04_10-05_contact-pack_cdn.vendor.net.txt` |
| Traffic from other extensions | `example.com_2026-12-04_10-05_other-extensions.txt` |

`.cdx.json` is the usual ending for a CycloneDX file, which tools that read bills of
materials recognise. The exact start time, in UTC, is inside every file. When a file of
that name already exists, Chrome adds a number to the new one.

Addresses are exported without query strings unless you ask otherwise. Cells that a
spreadsheet would run as a formula are neutralised. **A recording is sensitive data**:
every export says so, in the file or in the dialog.

## History

Recordings by domain, newest first, with name and notes. Storage used, delete one or
all, import a recording file. Recordings are removed after 90 days unless you change the
retention. A **By organisation** view lists the third parties whose endpoints were weak
across your recordings.

## Compare

Two recordings of one domain side by side: endpoints added, removed and changed, with
the change of verdict, the TLS and certificate changes and the component changes. Use it
to check a fix, or to see what a release added.

## Replay

Runs a recorded journey again on the same domain as a new recording linked to the first.
The replay pauses at every input step, because the recording holds nothing to type, and
asks before a step that submits a form or matches one of your risk patterns. It ends with
a report of how closely the replay followed the original.

## Labels and contact packs

- A **label** gives an endpoint the catalogue does not know a vendor, a category and a
  contact. It is kept across recordings and never changes a verdict.
- A **contact pack** is an evidence summary for one endpoint, to send to the party that
  runs it. On request it looks up the `security.txt` of that host to find where to send
  it.

## Settings

| Section | What you set |
| --- | --- |
| **Results** | **Always show details**: keep the details open under the summary |
| **Recording** | Ceilings on requests and journey steps (25,000 and 2,000 unless changed); **Disable cache while recording** (on unless changed); whether the journey keeps a sampled pointer trace; **risk patterns**: text that marks a journey step as a side-effect risk, so that Replay asks first and the Playwright export leaves it out |
| **Data tiers** | The two thresholds for “query parameters only” |
| **Priority** | The mapping from shelf life to priority |
| **Certificates** | The number of days for `R-CERT-EXPIRING` |
| **Preflight check** | On or off, the address it opens, and a button to run it now |
| **History** | After how many days a recording is deleted (90 unless changed; 0 keeps them), and the storage used |
| **Exports and comparison** | The CSV delimiter, the CBOM format version, and whether Compare treats hashed file names as the same file |
| **Policy pack** | The profile and the default projection date |
| **Advanced** | Trusted TLS interception |
| **Passphrase protection** | Stored recordings are encrypted with AES-256-GCM, under a key kept in the browser profile. With a passphrase the key is derived from it instead and is not kept in the profile. Labels and settings are not encrypted, and there is no passphrase recovery |
| **Delete all data** | Returns the extension to its state after installation. Needs no passphrase |

## The gate runner, for pipelines

A command-line tool in the same repository. It runs an exported journey with Playwright
on Chromium, reads the TLS evidence of every connection, and compares the result with an
approved baseline. A new or newly red endpoint that runs code or receives data fails the
build; a passive one warns. It shares its rules with the extension, so the same site
gets the same verdicts in both. See the [gate runner README](../gate/README.md).

## Accessibility

The panel is built and tested to WCAG 2.2 AA: every control works from the keyboard,
contrast holds in the light and the dark colour scheme, targets are at least 24 pixels,
and nothing scrolls sideways at a width of 320 pixels. A state is never shown by colour
alone: each has an icon, a word and a colour. The dial is a picture of the outcome and
the counts next to it; a screen reader reads those and skips the picture. The panel
follows the light or dark scheme, the forced colours and the reduced-motion setting of
your system.

Next: [Privacy](privacy.md)
