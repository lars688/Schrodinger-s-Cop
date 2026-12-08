# Chrome Web Store Listing — Schrödinger’s Cop

> Last Updated: 2026-12-08

Version 1.0.0 is published; 1.1.0 is not submitted yet. This file collects what the
Chrome Developer Dashboard asks for, taken from `extension/manifest.json` and the code.
Fields marked TODO need a decision by the publisher.

## Store Listing

**Extension Name** (from `name` in `extension/manifest.json`)
Schrödinger’s Cop

Proposed, so that a search for what it does finds it: `Schrödinger’s Cop: Post-Quantum Readiness Check` (47 of 75 characters). `short_name` stays `Schrödinger’s Cop`. Not applied yet.

**Short Description** (132 characters at most)
The store takes this from `description` in `extension/manifest.json` and shows it in search results and above the detailed description. It is not typed in the dashboard.

In the manifest now (128 characters):
Records the post-quantum readiness of one domain as you browse it: which endpoints your browser reached without PQ key exchange.

Proposed (130 characters), not applied yet. It leads with what a person searches for and names PQC and TLS:
Check a site’s post-quantum (PQC) readiness: see every server it reaches and which TLS connections lack post-quantum key exchange.

A change to either line is a change to the manifest: run `npm run build`, then `npm test`, and commit `dist/` with it.

**Detailed Description** (6,922 of 16,000 characters)

Paste the block as it is: the store shows plain text and keeps the line breaks.

```text
Find out whether a website is ready for post-quantum cryptography (PQC) by using it the way a visitor does.

Schrödinger’s Cop watches one browser tab while you browse a site. It lists every server the site made your browser reach, your own and your vendors’, and shows which connections used a post-quantum key exchange. That is what protects traffic against “harvest now, decrypt later”: recording it today and decrypting it once quantum computers can break the classical kind.

THE RESULT
• One outcome when you stop: Failed, Needs investigation, Passed or Inconclusive, with a dial of the endpoints by state and the count of each.
• The reason in a few short facts, and the weakest link: the one endpoint to look at first.
• Red endpoints that are not protected even today, because they were reached without encryption or have a certificate problem, carry the tag “Unprotected now” and are counted apart.
• Every count is a button that opens the list behind it.

EVERY ENDPOINT, WITH THE EVIDENCE
• TLS version, key exchange group (for example X25519MLKEM768, a hybrid with ML-KEM, formerly Kyber), cipher, signature scheme, Encrypted Client Hello and certificate.
• What it does in the page: runs code, receives data, sits in a frame, or only serves images and fonts. It also says how sensitive the data it received was, and how many of its scripts are pinned with Subresource Integrity (SRI).
• Which hosts loaded it, so the fan-out of a tag manager shows.
• Who operates it, with options for a fix, and a contact pack with the evidence to send to that party. The pack can look up where to send it in the host’s security.txt.
• Labels of your own for hosts the built-in catalogue does not know.
• Filters by state, party, role, category, component and protection, and a search by host or organisation.

PRIORITY AND TIMELINES
• Say how long the data in your journey must stay confidential, and every “harvest now” finding gets a priority from P1 to P3.
• The status of each algorithm under the NIST IR 8547 and EU transition timelines, on a date you choose. An older recording can be judged again when the extension carries a newer policy pack.
• Certificate lifetime, with flags for late renewal, near expiry, and a certificate authority (CA) key that a browser plans to block from an announced date.

CONTENT SECURITY POLICY
A Content Security Policy (CSP) grade for each page: red, grey for a frame of another party, or green. A red row shows why, with the findings of CSP Evaluator, which runs inside the extension, and the hosts a policy allows that your journey never used.

YOUR NETWORK AND YOUR BROWSER
• A notice when antivirus software or a security gateway inspects your HTTPS traffic, so that your own network is not mistaken for the site. Products on your trusted list are judged by the handshake your browser made with them.
• Requests that your other extensions send from the page are kept apart from the site’s and listed by extension ID.

EXPORTS
• Two bills of materials in one click, both CycloneDX JSON: a cryptographic one (CBOM) and a software one (SBOM) of the site’s scripts, stylesheets and frames.
• CSV lists of requests and endpoints, a vendor ask list grouped by organisation, the recording as a file (encrypted with a passphrase if you like), a Playwright test, a Chrome DevTools Recorder file, and a bundle for the open-source gate runner that fails a build when a new weak endpoint appears.
• Each file is named by the domain and the start time, so the files of one check sort together in your downloads.

HISTORY, COMPARE AND REPLAY
• Recordings by domain, with names and notes, and a view of the third parties that were weak across all of them.
• Compare two recordings of one domain to check a fix or to see what a release added.
• Replay a recorded journey as a new recording. It pauses where you typed, because typed text is never kept, and asks before a step that submits a form.

EASY TO READ
Built and tested to WCAG 2.2 AA: it works from the keyboard, follows your light or dark scheme, and never shows a state by colour alone.

WHO IT IS FOR
Site owners and developers who need a cryptographic inventory of what their pages load. Security, risk and audit teams who plan the move to quantum-safe (quantum-resistant) encryption. Anyone who manages third-party scripts, tags and vendors.

HOW TO USE IT
1. Open the site you want to check in a tab.
2. Click the extension icon to open the side panel, then press Start recording this tab. The tab reloads so that every connection is seen.
3. Use the parts of the site that matter: sign in, search, fill in a form, start a checkout.
4. Press Stop to see the result.

WHAT A RESULT MEANS
It shows what your browser negotiated on your network at that moment, for the pages you opened. Green means PQ key exchange was observed. It says nothing about authentication, which is still classical on the public web and is flagged separately. No status is a claim that a site meets a standard.

PRIVACY
Nothing is recorded until you press Start, and only in the one tab you chose. A recording stays on your device: none of it is sent to the developer or to anyone else, and there is no telemetry and no account. It is stored encrypted with AES-256-GCM, under a key from your passphrase if you set one. Request and response bodies, cookie values and typed text are never stored, and query strings only if you switch that on. Your steps are kept so that they can be replayed, with the label of each element you click. A file leaves your device only when you export it. Before a recording, an optional check opens one address (a public Cloudflare page unless you change it) to see what your browser can negotiate. You can switch it off.

PERMISSIONS
At install, Chrome warns that the extension can “access the page debugger backend” and “read and change all your data on all websites”. That is the wording for the one permission that lets an extension read how a connection was encrypted. It is used on the tab you chose, from Start until you stop, and a banner in the browser says so while it runs. The extension does not intercept, block or rewrite requests, and it does not alter what a page shows. Starting reloads the tab, and a replay repeats your own steps only when you ask for one.

PLEASE NOTE
Only check sites you are entitled to test. The extension is provided as is, without warranty. A result is an observation, not a security assessment, a certification or legal advice. This is an independent project, not affiliated with or endorsed by any organisation named here.

HELP
User guide: https://github.com/lars688/Schrodinger-s-Cop/tree/main/docs
Privacy policy: https://github.com/lars688/Schrodinger-s-Cop/blob/main/docs/privacy.md
Disclaimer: https://github.com/lars688/Schrodinger-s-Cop/blob/main/docs/disclaimer.md
Questions and problems: https://github.com/lars688/Schrodinger-s-Cop/issues
Open source under the MIT licence.
```

How it is written to be found:
- The first two paragraphs say what it does in the words people search with: post-quantum cryptography, PQC, key exchange, “harvest now, decrypt later”.
- Other terms each appear once or twice, where they describe a feature: TLS, ML-KEM and Kyber, X25519MLKEM768, Encrypted Client Hello, CBOM, SBOM, CycloneDX, Content Security Policy (CSP), CSP Evaluator, Subresource Integrity (SRI), NIST IR 8547, security.txt, Playwright, DevTools Recorder, WCAG 2.2 AA, quantum-safe, quantum-resistant, cryptographic inventory, third-party scripts.
- No search term is used five times or more. The word “quantum” occurs five times, in four different terms (post-quantum twice, quantum computers, quantum-safe, quantum-resistant), so add no sixth. Everyday words for what the extension works with (recording, endpoint, encrypted) recur because each feature needs them; they are not a keyword list. The store's spam FAQ advises keeping one keyword under five uses, and against general background that is not about the extension.
- Each heading groups features the way the panel does: the result, one endpoint, priority and timelines, CSP, your network, exports, history. A feature added to the panel gets its line under the heading where it shows.
- It does not repeat the short description, which the store already shows above it.
- No site is called compliant, and nothing is promised that the panel does not do. Check the counts again after an edit.
- The PRIVACY, PERMISSIONS and PLEASE NOTE paragraphs say only what the code does. They are part of what the store compares with the privacy form and the privacy policy, so change them together.

**Category**
Developer Tools

**Single Purpose**
Shows how ready a website is for post-quantum cryptography. The text for the dashboard is under [Privacy tab](#privacy-tab) below.

**Primary Language**
English

## Graphics & Assets

The files are in `store-assets/`, which is not tracked by git. `node scripts/make-store-assets.mjs`
makes them again; run it after a change to the side panel, so the screenshots show the
panel as it is. The script records a made-up shop that it serves on this machine, never a
real site, and checks that every screenshot shows the panel pixel for pixel as captured.

| Dashboard field | Dimensions | Status | File to upload |
|-----------------|-----------|--------|----------------|
| Store icon | 128×128 PNG | ✅ Ready | `store-assets/icon-128.png` |
| Global promo video | YouTube URL | Leave empty | None made |
| Screenshot 1 | 1280×800, 24-bit PNG | ✅ Ready | `store-assets/screenshot-1-result.png` |
| Screenshot 2 | 1280×800, 24-bit PNG | ✅ Ready | `store-assets/screenshot-2-endpoints.png` |
| Screenshot 3 | 1280×800, 24-bit PNG | ✅ Ready | `store-assets/screenshot-3-evidence.png` |
| Screenshot 4 | 1280×800, 24-bit PNG | ✅ Ready | `store-assets/screenshot-4-csp.png` |
| Screenshot 5 | 1280×800, 24-bit PNG | ✅ Ready | `store-assets/screenshot-5-recording.png` |
| Small promo tile | 440×280, 24-bit PNG | ✅ Ready | `store-assets/promo-small-440x280.png` |
| Marquee promo tile (optional) | 1400×560, 24-bit PNG | ✅ Ready | `store-assets/promo-marquee-1400x560.png` |

The store icon is the 96 px artwork with 16 px of transparent padding on each side, as
the store's image guidelines ask. The icon inside the extension,
`extension/icons/icon-128.png`, fills the whole square and is not the one to upload here.
Screenshots and tiles have no alpha channel. Upload the screenshots in this order: the
store shows the first one most.

### Screenshot Notes

Each screenshot is the side panel, 420 px wide, next to a heading and three points:
1. The result of a recording that failed: the strip that says the recorder is off, the dial with the endpoints by state, “Failed”, the counts of red and green endpoints, and the reason with the weakest link. The two tiles (three when a certificate has a block date) and the export buttons are further down the panel and not in this picture.
2. The endpoint list open at the red endpoints, with the role chips and the rule that made each one red.
3. One endpoint open: the rule that decided and the observed TLS values, then its roles.
4. The Content Security Policy section: a red, grey or green badge for each document, red first, with a red row opened to show why and the findings of CSP Evaluator.
5. A recording in progress: “Analysing” with the live count of endpoints.

Light scheme only. Dark versions are optional and not made.

### Additional fields

| Dashboard field | Value |
|-----------------|-------|
| Official URL | Leave empty. The list holds only sites verified in Google Search Console for this account (“No registered URLs found”), and a GitHub repository cannot be verified there. |
| Homepage URL | https://github.com/lars688/Schrodinger-s-Cop |
| Support URL | https://github.com/lars688/Schrodinger-s-Cop/blob/main/docs/support.md |

The homepage is the repository; its README links to the user guide in `docs/`. The support
page answers the common questions and sends people to the issue tracker. Both links, and
the privacy policy below, show the new pages only once `docs/` is pushed to `main` and the
repository is public.

## Privacy tab

The texts below are for the **Privacy** tab of the dashboard. Each field takes 1,000
characters at most. Paste each block as it is.

The store compares these fields with the code, the listing and the privacy policy, and
treats a difference as a violation. Every sentence below was checked against the code on
2026-12-05: the allowlist in `extension/core/protocol.js`, the recorder in
`extension/background/page-recorder.js`, the lookups in `extension/background/lookup.js`
and the storage in `extension/shared/storage.js`. Check them again when one of those
files changes.

### Single purpose description

```text
Schrödinger’s Cop has one purpose: to show how ready a website is for post-quantum cryptography.

While the user records one browser tab, the extension lists every server that the site makes the browser reach, and shows for each connection whether a post-quantum key exchange was used.

Everything else serves that one result: the evidence for each connection (TLS version, key exchange group, cipher, certificate), what each server does in the page, the Content Security Policy and Subresource Integrity of the recorded pages as context, exports of the result (bills of materials, CSV), a comparison of two recordings, and a replay of the recorded steps so that the same check can be repeated.

A recording starts only when the user presses Start, covers the one tab they chose, and ends when it is stopped. Results are kept on the user’s device.
```

## Permissions Justification

### debugger justification

```text
Only the DevTools Protocol lets an extension read how a connection was encrypted: TLS version, key exchange group, cipher and certificate.

The extension attaches when the user presses Start, to the tab they chose and that site’s workers, and detaches when the recording stops. Chrome’s debugging banner shows throughout. A fixed allowlist of commands lets it:
• read request metadata and TLS details of that tab;
• reload it once with the HTTP cache off, so every connection is seen;
• place its own bundled script in an isolated world, to note the user’s steps (clicks, scrolling, named keys, labels of clicked elements, never typed text) and which scripts carry an integrity attribute;
• repeat those steps when the user starts a replay.

It also attaches briefly to a background tab it opens itself, for the optional preflight check and a security.txt lookup the user asks for.

It excludes commands that intercept or rewrite requests, run other script, or read cookies or site storage.
```

### storage justification

```text
chrome.storage.local keeps the extension’s own state on the user’s device: the settings (such as the retention period and the address of the optional preflight check), the labels the user adds to endpoints, the first-run confirmation and, when the user turns on passphrase protection, the salt and verifier needed to check the passphrase.

chrome.storage.session holds the unlocked passphrase key while the browser is open, so that the passphrase is not asked for again when the service worker restarts, and a marker that the service worker has already run. It is cleared when the browser closes.

The recordings are in the extension’s own IndexedDB database on the same device. Their content is encrypted with AES-256-GCM: under a random key that the extension generates and keeps in that database or, with passphrase protection, under a key derived from the passphrase. Nothing is synced or sent to anyone. “Delete all data” in the settings removes all of it, that key included.
```

### sidePanel justification

```text
The side panel is the extension’s whole interface. There is no popup and no options page. It opens when the user clicks the toolbar icon and stays next to the site while the user browses it. That is why a side panel is needed: the user starts and stops a recording there, watches the list of servers grow while using the site in the same window, and then reads the result beside the page it describes.
```

### downloads justification

```text
Saves a file to the user’s downloads folder only when the user presses an export button: the cryptographic bill of materials (CBOM), the software bill of materials (SBOM), CSV lists, the recording file, a vendor ask list, a gate bundle, a report or a test script.

Each file is produced inside the extension from a stored recording and handed to chrome.downloads.download as a local blob. The extension downloads nothing from the internet, and it does not read, list, open or remove the user’s other downloads.
```

### Host permissions

None. The manifest declares no host permission and no content script. While a recording
runs, the extension places its own bundled recorder script in the recorded tab through
the `debugger` permission; the debugger justification says so.

## Privacy & Data Use

### Remote code

**Are you using remote code?** Select **No, I am not using remote code**.

Every script the extension runs is in the package. The manifest's content security
policy is `script-src 'self'` with `connect-src 'none'`, and there is no `eval`, no
`new Function` and no `fetch` in the extension's own code. The recorder script that is
placed in the recorded tab is a file of the package, and `extension/core/protocol.js`
refuses any other source.

### Data usage

**Does the extension collect user data?** In the store's sense, yes. Nothing is
transmitted to the developer or to anyone else, but the store's User Data FAQ counts
data that is handled on the user's device only, and it must be declared. So tick the
boxes for what a recording holds, and do not answer “none”.

| Box in the form | Tick? | What the extension handles, on the device only |
|-----------------|-------|-----------------------------------------------|
| Personally identifiable information | No | Not asked for and not looked for. See the note under the table |
| Health information | No | |
| Financial and payment information | No | |
| Authentication information | No | Only yes/no facts that a cookie or an Authorization header was sent, never their values. Nothing in a password field. The passphrase of the optional protection is never stored, only a salt and a verifier |
| Personal communications | No | |
| Location | No | The remote address of a request is the server's, not the user's. The response of the preflight check is not read |
| Web history | **Yes** | The addresses and times of the pages and requests of the recorded tab, without query strings unless the user switches full URLs on |
| User activity | **Yes** | Network monitoring of the recorded tab. Clicks, scrolling, named keys, which field got focus and a sampled trace of pointer positions (can be switched off). Never typed characters |
| Website content | **Yes** | The label of each element the user clicks or focuses (up to 120 characters of visible text and accessible name), the addresses of scripts, stylesheets and frames, and the Content Security Policy of each page |

Note on personal data: the label of a clicked element is page text. When a page shows a
name or an address as ordinary text and the user clicks on it, that text is in the
journey. The Website content box covers it, and the privacy policy and the first-run
notice say so in those words. If the review team asks for the Personally identifiable
information box as well, tick it: over-declaring is safe, under-declaring is not.

Two requests the extension makes itself, both visible to the user and described in the
privacy policy:
- An optional preflight check before a recording opens one configurable address in a background tab (default `https://cloudflare.com/cdn-cgi/trace`) to see which key exchange the browser negotiates. The user can turn it off or change the address in the first-run notice and in the settings. The answer is not read, only the handshake.
- A `security.txt` lookup, only when the user presses its button in a contact pack.

### Data Use Certification

Tick all three. Each is true as the code stands, because no data leaves the device:
- [x] I do not sell or transfer user data to third parties, outside of the approved use cases
- [x] I do not use or transfer user data for purposes that are unrelated to my item's single purpose
- [x] I do not use or transfer user data to determine creditworthiness or for lending purposes

They stop being true the day the extension gains telemetry, crash reporting, an account
or any upload. Change the form, the privacy policy and the first-run notice before such
a change ships, not after.

## Privacy Policy

**Privacy Policy URL**
https://github.com/lars688/Schrodinger-s-Cop/blob/main/docs/privacy.md

The text is `docs/privacy.md`. Keep it in step with the table above and with `docs/known-limits.md` (“Data at rest”, “Network requests the extension makes itself”).

The policy carries the Limited Use statement the store asks for, in the store's own
words, and the homepage (the repository README) links to it in one click. The
disclaimer is `docs/disclaimer.md`: no warranty, a result is an observation, the user's
responsibility, no affiliation.

## Publisher responsibility

This section is a checklist, not legal advice. Accurate statements and a disclaimer
lower the risk of a claim or a takedown. They cannot remove it, and nothing in this file
makes the publisher free of liability.

What is in place:
- The dashboard texts, the listing, the privacy policy and the first-run notice say the same thing, and each was checked against the code on 2026-12-05. The detailed description was written again for 1.1.0 on 2026-12-08 from `docs/features.md`, and each feature it names was checked in the panel code.
- The extension sends no data to the publisher, so the publisher holds no user data, runs no server and has nothing to breach or hand over.
- The MIT licence disclaims warranty and liability. It is in the package and in the repository.
- The disclaimer and the first-run notice say that a result is an observation and not a security assessment, a certification or legal advice, and that the user may only record sites they are entitled to test. The user confirms the notice before the first recording.
- No status calls a site compliant. Screenshots show a made-up shop, never a real site.
- Bundled third-party code and data carry their licences: `THIRD-PARTY-NOTICES.md`.
- **Encryption at rest.** The store's User Data FAQ says personal or sensitive user data should be stored at rest with strong encryption. Every row of a recording is encrypted with AES-256-GCM before it is stored: under a key derived from the passphrase when the user sets one, and otherwise under a random device key that the extension generates once, as a key that script cannot export, and keeps in its own IndexedDB. The device key lies in the same browser profile as the recordings. So it protects against casual reading of the profile files, and it answers the store's request for strong encryption at rest. It does not protect against someone who can run code as the user; the passphrase is what protects against that. The privacy policy and the passphrase hint in the settings say the same. Not encrypted: the labels, the settings, and a few fields of each recording that clean-up needs while locked (ID, start time, import time, state, tab and, for a recording cut off while locked, why it stopped).

What only the publisher can decide or declare:
- [ ] **Trader or non-trader.** The dashboard asks for this declaration under the EU Digital Services Act, and it is the publisher's own statement. A trader acts for purposes of a trade, business, craft or profession, and a trader's name, address, phone number and email are shown on the listing. Declare what is true for this publication.
- [ ] **Publisher name and contact email.** Both are public. An address made for this purpose keeps a private one off the listing.
- [ ] **Publish as a person or through a company.** A legal entity as publisher is the usual way to keep claims away from a private person. Whether that is worth it here is a question for an adviser, not for this file.
- [ ] **Legal review**, if the extension is offered commercially, to consumers at scale, or as part of a paid service.

What must stay true after every change:
- A change to what is captured, stored or sent changes four texts together: the Privacy tab fields above, `docs/privacy.md`, the first-run notice in `extension/panel/panel.js`, and the PRIVACY and PERMISSIONS paragraphs of the description.
- A new permission needs its own justification here before the upload.
- A claim that cannot be checked in the code does not go into the listing.

## Distribution

**Visibility**: TODO (Public / Unlisted / Private)
**Regions**: TODO

**Store URL**: https://chromewebstore.google.com/detail/klhabocmbgnlabklohifabojppomkdbj
(item ID `klhabocmbgnlabklohifabojppomkdbj`)

The store listing is the install route the README, the wiki and the user guide give
first. The GitHub repository still carries `dist/schrodingers-cop-extension-<version>.zip`
for a build from `main` loaded with **Load unpacked** in developer mode; that archive is
also what is uploaded to the store. An unpacked copy has another extension ID than the
store version, so its recordings are separate.

## Developer Info

**Publisher Name**
TODO

**Contact Email**
TODO (displayed publicly)

**Support URL / Email**
https://github.com/lars688/Schrodinger-s-Cop/blob/main/docs/support.md (questions and answers, then the issue tracker at https://github.com/lars688/Schrodinger-s-Cop/issues)

**Homepage URL**
https://github.com/lars688/Schrodinger-s-Cop

## Version History

| Version | Date | Changes | Status |
|---------|------|---------|--------|
| 1.1.0 | 2026-12-08 | Content Security Policy section: one row per document with a red (Bad CSP), grey (Not counted, a third-party frame) or green (Good CSP) badge, sorted red, grey, green. Red and grey rows open to say why and to show the policies, CSP Evaluator findings and latent hosts. Side panel on a design system (`docs/design-system.md`, `docs/ux-principles.md`): one set of tokens for colour, type, space and motion; a strip at the top of the Record view with the state of the recorder and the Start button; a dial on the summary with the endpoints by state, red first, and the count of each state under the outcome, each opening the list at its endpoints; the reason as a short list of facts with the weakest link. No change to permissions, to what is stored or to how an outcome is decided; the screenshots were made again. Certificate flag `R-CERT-CA-KEY`: an endpoint whose certificate was issued under a CA key that a browser vendor announced it will block from a set date (policy pack 2026.12.1 holds the Chrome Root Program rule for ECDSA P-256 CA keys, from 15 March 2027). The CA key is read from the chain of the top-level document and matched by issuer name elsewhere; the row says which. A third number on the summary, “Certificates with a block date”, shows only when there is one; a Certificate flag filter on the endpoint list; fix options for the certificate; three new last columns in the CSV files and two in the vendor ask list; the same as CBOM properties. The flag never changes a colour or the outcome. Nothing new is captured or stored beyond the pack excerpt a recording already keeps, and no permission changed. “Unprotected now”: a red endpoint that was reached without encryption (`R-CLEARTEXT`) or has a certificate problem (`R-CERT`) gets a tag with an open padlock and those words on its row, and the tile of red endpoints says how many there are, for example “1 of 6 unprotected now: no encryption”. Red stays one state and one colour, and no outcome, count of a state or gate finding changes; where the order of the list ranks two red endpoints alike, the unprotected one comes first. A Protection filter above the endpoint list, shown only when there is such an endpoint, narrows the list to them. Their fix options start with the reason (four new options: `serve-https`, `use-https`, `fix-certificate`, `ask-vendor-fix-certificate`), and a contact pack asks for it first. The CSV files and the vendor ask list gain a last column, `unprotected_now`, and the CBOM the properties `unprotected-now` and `endpoints-red-unprotected-now`; no earlier column moved. Fixed: after Re-evaluate with a newer policy pack, the third number on the summary now shows at once. Layout: the third number stands beside the two when the panel is wide enough, about 550 px, and under them in a narrower panel; the numbers of a row share its whole width. Nothing new is captured or stored for any of it, and no permission changed. The screenshots were made again and differ only in the time of the recording, because the shop they record has no such endpoint; the files kept are the earlier ones. Store listing: the detailed description now names every feature of the panel, grouped as the panel shows them, and its privacy paragraph says that recordings are stored encrypted. | Not submitted |
| 1.0.0 | 2026-12-05 | First version: recording, verdicts, roles, CSP lens, certificate agility, policy pack (NIST IR 8547, EU roadmap), CBOM and other exports, replay, compare, pipeline gate bundle. Summary-first side panel: Failed, Passed or Inconclusive with red endpoint and bad CSP counts, details folded, direct CBOM and frontend SBOM export, recording file under Advanced. Trusted TLS interception: behind antivirus or a security gateway on the trusted list (editable under Settings › Advanced) endpoints are judged by their handshake; any other interception is yellow and the outcome is Needs investigation. The first-run notice names the labels of clicked elements that a journey keeps, says what the extension does in the recorded tab, and carries the no-warranty note. Export files are named by the recorded domain, the local start time and what they hold, for example `example.com_2026-12-04_10-05_cbom.cdx.json`. | Published |

## Review Notes

### Known Issues / Limitations
- At install, Chrome warns that the extension can “access the page debugger backend” and “read and change all your data on all websites”. That is Chrome’s wording for the `debugger` permission; the first-run notice in the panel explains it before any recording.
- While a recording runs, Chrome shows a banner that the extension is debugging the browser. Cancel on it stops the recording.
- Starting a recording reloads the tab with the HTTP cache switched off.
- While a recording runs, the extension places its own bundled recorder script in the recorded tab through the debugger, in an isolated world. Replay sends clicks, scrolling and named keys to the tab, only after the user starts and confirms it, and never types text.
- The preflight check and the `security.txt` lookup attach the debugger for a moment to a background tab the extension opens itself.
- Incognito is not allowed (`"incognito": "not_allowed"`). Minimum Chrome version 125.
- Upload only the `extension/` folder (or the archive `npm run build` writes to `dist/`), never the repository root.

### Rejection History
None.
