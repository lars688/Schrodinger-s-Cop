# Chrome Web Store Listing — Schrödinger’s Cop

> Last Updated: 2026-12-05

Not submitted yet. This file collects what the Chrome Developer Dashboard asks for, taken
from `extension/manifest.json` and the code. Fields marked TODO need a decision by the
publisher.

## Store Listing

**Extension Name**
Schrödinger’s Cop

**Short Description** (132 characters at most)
Records which servers a site makes your browser reach while you use it, and whether each connection used post-quantum key exchange.

**Detailed Description**

Check how ready a website is for post-quantum cryptography by using it the way a visitor does.

Open the site, press Start recording, and use the site: sign in, search, fill in a form, start a checkout. Schrödinger’s Cop records every server the page reaches and whether each connection used a post-quantum hybrid key exchange. When you stop, you see at a glance whether the recording failed, passed or was inconclusive, how many servers were reached without post-quantum key exchange, and how many pages of the site sent no content security policy or a weak one. One click opens the details behind each number.
Each server shows what it does in the page, who operates it, the certificate it presented and how its content security policy treats it.
A cryptographic bill of materials (CycloneDX CBOM) and a software bill of materials of the site’s scripts, stylesheets and frames (CycloneDX SBOM) export in one click.
The status of each algorithm under the NIST IR 8547 and EU post-quantum transition timelines, on a date you choose.
Recordings can be compared, replayed and exported as a Playwright test or a pipeline gate.

How to use it:
1. Open the site you want to check in a tab.
2. Open the side panel and press Start recording. The tab reloads so that every connection is seen.
3. Use the parts of the site that matter.
4. Press Stop to see the result.

Privacy: recording is off until you start it, and covers one tab. Everything stays on your device. Nothing is sent anywhere, and there is no telemetry. Request and response bodies, cookie and header values, typed text and query strings are never stored. A file leaves your device only when you export it.

Only record sites you are entitled to test.

TODO: support and feedback line (see Developer Info).

**Category**
Developer Tools

**Single Purpose**
Records which servers a site makes the browser reach while the user uses it, and whether each connection used post-quantum key exchange.

**Primary Language**
English

## Graphics & Assets

| Asset | Dimensions | Status | Filename |
|-------|-----------|--------|----------|
| Store Icon | 128×128 PNG | ✅ Ready | `extension/icons/icon-128.png` |
| Screenshot 1 | 1280×800 or 640×400 | ⬜ Not created | |
| Screenshot 2 | 1280×800 or 640×400 | ⬜ Not created | |
| Screenshot 3 | 1280×800 or 640×400 | ⬜ Not created | |
| Small Promo Tile | 440×280 | ⬜ Not created | |
| Marquee Promo Tile | 1400×560 | ⬜ Not created | |

### Screenshot Notes

The summary-first side panel is in place, so these can be taken now. Use the local test site, never a real site, and a panel about 420 px wide placed on a 1280×800 canvas:
1. The result of a recording that failed: “Failed”, the red endpoint count, the bad CSP count and the Export CBOM and Export SBOM buttons.
2. The same recording after choosing the red endpoint count: the endpoint list open at the red endpoints, one endpoint expanded.
3. A recording in progress: “Analysing” with the live count of endpoints.
Dark mode versions are optional.

## Permissions Justification

| Permission | Type | Justification |
|------------|------|---------------|
| `debugger` | permissions | The only way to read the TLS result of each connection (key exchange group, cipher, protocol and certificate) of the tab the user chose to record. The extension attaches only to that tab, only between Start and Stop, and sends only a fixed list of read-only DevTools Protocol commands. It never changes requests or page content. |
| `storage` | permissions | Keeps recordings, settings and labels on the user’s device, so that results can be opened, compared and exported later. |
| `sidePanel` | permissions | The whole interface is the side panel, opened from the toolbar icon, so it stays next to the site while the user uses it. |
| `downloads` | permissions | Saves the exports the user asks for (CBOM, SBOM, CSV, recording file, test scripts) to the downloads folder. |
| (none) | host_permissions | The extension has no host permissions and injects no content script. |

## Privacy & Data Use

### Data Collection

**Does the extension collect user data?** No. Nothing is transmitted to the developer or to anyone else.

The extension processes and stores the following on the user’s device only, while a recording the user started is running:

| Data Type | Collected? | Transmitted Off-Device? | Purpose | Shared with Third Parties? |
|-----------|-----------|------------------------|---------|---------------------------|
| Personally identifiable info | No | No | | No |
| Health info | No | No | | No |
| Financial info | No | No | | No |
| Authentication info | No. Only yes/no facts that a cookie or an Authorization header was sent; never their values. | No | | No |
| Personal communications | No | No | | No |
| Location | No | No | | No |
| Web history | Stored locally only: addresses without query strings of the recorded tab’s requests. | No | The recording the user asked for | No |
| User activity | Stored locally only: clicks, scrolling and which field got focus, never typed characters. | No | Replaying the journey | No |
| Website content | No. Bodies are never stored. | No | | No |

Two network requests the extension makes on its own, both visible to the user and switchable:
- An optional preflight check before a recording opens one configurable address in a background tab (default `https://cloudflare.com/cdn-cgi/trace`) to see which key exchange the browser negotiates. The user can turn it off or change the address.
- A `security.txt` lookup, only when the user presses its button in a contact pack.

### Data Use Certification
- [x] Data is NOT sold to third parties
- [x] Data is NOT used for purposes unrelated to the extension's core functionality
- [x] Data is NOT used for creditworthiness or lending purposes

## Privacy Policy

**Privacy Policy URL**
TODO: not published yet. The privacy section of `README.md` and `docs/known-limits.md` (“Data at rest”, “Network requests the extension makes itself”) hold the facts to base it on.

## Distribution

**Visibility**: TODO (Public / Unlisted / Private)
**Regions**: TODO

Until there is a Chrome Web Store developer account, the extension is distributed from the
GitHub repository: `dist/schrodingers-cop-extension-<version>.zip` is committed, and the
README tells people to unzip it and use **Load unpacked** in developer mode. The same
archive is what would be uploaded to the store.

## Developer Info

**Publisher Name**
TODO

**Contact Email**
TODO (displayed publicly)

**Support URL / Email**
https://github.com/lars688/Schrodinger-s-Cop/issues

**Homepage URL**
https://github.com/lars688/Schrodinger-s-Cop

## Version History

| Version | Date | Changes | Status |
|---------|------|---------|--------|
| 1.0.0 | 2026-12-05 | First version: recording, verdicts, roles, CSP lens, certificate agility, policy pack (NIST IR 8547, EU roadmap), CBOM and other exports, replay, compare, pipeline gate bundle. Summary-first side panel: Failed, Passed or Inconclusive with red endpoint and bad CSP counts, details folded, direct CBOM and frontend SBOM export, recording file under Advanced. | Draft |

## Review Notes

### Known Issues / Limitations
- At install, Chrome warns that the extension can “access the page debugger backend” and “read and change all your data on all websites”. That is Chrome’s wording for the `debugger` permission; the first-run notice in the panel explains it before any recording.
- While a recording runs, Chrome shows a banner that the extension is debugging the browser. Cancel on it stops the recording.
- Starting a recording reloads the tab with the HTTP cache switched off.
- Incognito is not allowed (`"incognito": "not_allowed"`). Minimum Chrome version 125.
- Upload only the `extension/` folder (or the archive `npm run build` writes to `dist/`), never the repository root.

### Rejection History
None.
