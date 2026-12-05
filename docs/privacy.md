# Privacy

[User guide](README.md) › Privacy

Last updated: 5 December 2026. This page is the privacy policy of the Schrödinger’s Cop
Chrome extension.

## In short

- Recording is **off** until you start it, covers **one tab**, and is off again after
  every recording.
- Everything is stored **on your device**. Nothing is sent to the developer or to anyone
  else. There is no telemetry, no analytics and no account.
- A file leaves your device only when **you export it**.

## What a recording stores

Only while a recording you started is running, and only for the tab you recorded:

- **Every request** of the tab, its frames and its workers: the address without query
  string and fragment, method, type, status, time, initiator, remote address and
  protocol.
- **The TLS result of each connection**: protocol version, key exchange group, cipher,
  server signature scheme, certificate details and Certificate Transparency compliance.
- **Three yes/no facts per request**: cookies were sent, an Authorization header was
  sent, a body was present. And two numbers: the size of the body as the request stated
  it, and how many query parameters the address had.
- **Where each request was made**: in the page, in a frame of its origin, or in a frame
  of another origin.
- **For each script and stylesheet element**: its address without query string, and
  whether it carries an integrity attribute.
- **Your journey**: navigation, clicks, scrolling, named keys such as Enter, which fields
  got focus, and a sampled trace of pointer positions, so that the journey can be
  replayed. The pointer trace can be switched off under **Settings › Recording**.
- **The Content Security Policy** of each document, with nonce and hash values replaced.

## What is never stored

- Request and response bodies.
- Cookie values and header values. The exceptions are five infrastructure headers
  (`Server`, `Via`, `Alt-Svc`, `X-Cache` and `X-Served-By`), the Content Security Policy
  as described above, and the mere presence of a few CDN request-ID headers.
- Typed characters, field values, and anything in a password field.
- Query strings and fragments, unless you switch on **Keep full URLs** for one
  recording. Otherwise only the number of query parameters is kept.
- The hash in an integrity attribute, and any other attribute or content of the page.
- Anything about other tabs, other windows and Incognito windows.

## Where it is stored, and for how long

In the browser’s own storage for this extension, on your device.

- Recordings are deleted after **90 days** unless you change that under
  **Settings › History**.
- You can delete one recording, or all of them, from the History tab.
- **Settings › Delete all data** removes every recording, every label, the settings and
  the first-run confirmation. Removing the extension from Chrome also deletes
  everything.
- **Passphrase protection** (optional) encrypts stored recordings with AES-256-GCM. A
  few fields of each recording stay readable so that clean-up works while locked: its
  ID, its start time, its import time, its state and the tab it ran on. Labels and
  settings are not encrypted. There is no passphrase recovery.

## Requests the extension makes on its own

Two, both visible in the panel, both in a background tab that is closed at once:

1. **The preflight check** before a recording, when it is switched on. It opens one
   address to see which key exchange your browser can negotiate. The address is
   `https://cloudflare.com/cdn-cgi/trace` unless you change it. That is a third party,
   and like any website you open it sees the request and your IP address. Switch the
   check off, or point it at a host you control, in the first-run notice or under
   **Settings › Preflight check**.
2. **A `security.txt` lookup**, only when you press its button in a contact pack. It asks
   the host of the endpoint you are looking at, and then its registrable domain.

The extension makes no other request. It has no host permission, injects no content
script, and loads no remote code.

## Exports

An export is a file in your downloads folder. Nothing is uploaded. Exports list where
data travels over weak connections, so every export carries a sensitivity notice: treat
them as confidential, and think before you send one to someone else.

## The permissions, and why

| Permission | Why |
| --- | --- |
| `debugger` | The only way to read the TLS result of each connection. Used on the one tab you record, between Start and Stop, through a fixed list of read-only commands. It never changes a request or a page |
| `storage` | Keeps recordings, settings and labels on your device |
| `sidePanel` | The whole interface is the side panel |
| `downloads` | Saves the exports you ask for to your downloads folder |

## Data use

The extension does not sell or transfer user data, does not use it for anything other
than showing you the recording you asked for, and does not use it to determine
creditworthiness or for lending. Its use of information follows the Chrome Web Store
User Data Policy, including the Limited Use requirements.

## Changes and contact

Changes to this page are made in the repository, where its history is public. Questions:
open an issue at <https://github.com/lars688/Schrodinger-s-Cop/issues>.

The technical detail behind this page is in [Known limits](known-limits.md), under “Data
at rest” and “Network requests the extension makes itself”.

Next: [Support](support.md)
