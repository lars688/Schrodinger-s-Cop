# Privacy

[User guide](README.md) › Privacy

Last updated: 5 December 2026. This page is the privacy policy of the Schrödinger’s Cop
Chrome extension, which records whether the connections of a site used post-quantum
cryptography (PQC) for their key exchange.

## In short

- Recording is **off** until you start it, covers **one tab**, and is off again after
  every recording.
- Everything a recording holds is stored **on your device**. None of it is sent to the
  developer or to anyone else. There is no telemetry, no analytics and no account.
- A file leaves your device only when **you export it**.
- The extension itself opens an address in two cases only: the optional preflight check
  and a `security.txt` lookup you ask for. Both are described
  [below](#requests-the-extension-makes-on-its-own).

The developer never receives your data, so the developer cannot see it, hand it over,
restore it or delete it for you. You control it on your device.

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
- **The label of each element you click or focus**: up to 120 characters of its visible
  text and of its accessible name, and the selectors that find it again. Replay and the
  test exports need them. For a field, only its label and its kind are kept, never its
  value. **If a page shows a name, an address or other personal data as ordinary text
  and you click on it, that text is in the journey.**
- **The Content Security Policy** of each document, with nonce and hash values replaced.
- **The result of the preflight check**, when it is on: the address that was opened and
  the key exchange group and protocol that were negotiated. The content of the response
  is not read.

You can also add things yourself: a name and notes for a recording, and a label for an
endpoint (vendor, category, contact). They are stored as you typed them.

## What is never stored

- Request and response bodies.
- Cookie values and header values. The exceptions are five infrastructure headers
  (`Server`, `Via`, `Alt-Svc`, `X-Cache` and `X-Served-By`), the Content Security Policy
  as described above, and the mere presence of a few CDN request-ID headers.
- Typed characters, field values, and anything in a password field.
- Query strings and fragments, unless you switch on **Keep full URLs** for one
  recording. Otherwise only the number of query parameters is kept.
- The text of an element that can be edited in place, such as a rich-text editor.
- The hash in an integrity attribute.
- Page content beyond what is listed above: no page text other than the labels of the
  elements you click or focus, no images and no screenshots.
- Anything about other tabs, other windows and Incognito windows.

The extension does not look for personal data, and it does not need any. A recording is
still a record of what you did on a site, so treat it like your browsing history.

## Where it is stored, and for how long

In the browser’s own storage for this extension, on your device, inside your Chrome
profile. It is not synced to your Google account or to other devices.

- **Recordings are encrypted** with AES-256-GCM before they are stored. Without a
  passphrase the key is a random one that the extension generates on your device and
  keeps in the same Chrome profile as the recordings. That protects the recordings
  against casual reading of the profile files. It does not protect them against someone
  who can run code as you on the device: passphrase protection is what protects against
  that.
- Recordings are deleted after **90 days** unless you change that under
  **Settings › History**.
- You can delete one recording, or all of them, from the History tab.
- **Settings › Delete all data** removes every recording and the key they are encrypted
  under, every label, the settings, the passphrase protection and the first-run
  confirmation. Removing the extension from Chrome also deletes everything.
- **Passphrase protection** (optional) encrypts the stored recordings under a key
  derived from your passphrase instead. That key is not kept in the profile: it is held
  in memory until the browser closes, and you enter the passphrase again after that.
  There is no passphrase recovery.
- **Not encrypted**, with or without a passphrase: a few fields of each recording, so
  that clean-up works while the recordings are locked (its ID, its start time, its
  import time, its state, the tab it ran on and, for a recording that was cut off while
  locked, why it stopped), and your labels and settings.

## Requests the extension makes on its own

Two, both visible in the panel, both in a background tab that is closed at once:

1. **The preflight check** before a recording, when it is switched on. It opens one
   address to see which key exchange your browser can negotiate. The address is
   `https://cloudflare.com/cdn-cgi/trace` unless you change it. That is a third party,
   and like any website you open it sees the request and your IP address. Switch the
   check off, or point it at a host you control, in the first-run notice or under
   **Settings › Preflight check**.
2. **A `security.txt` lookup**, only when you press its button in a contact pack. It asks
   the host of the endpoint you are looking at, and then its registrable domain. That
   host sees the request and your IP address, like any site you open. From the answer
   the extension uses the contact, policy, expiry and language lines, and nothing else.

Chrome may show its debugging banner for the moment each of these takes, because the
extension reads the answer through the `debugger` permission.

The extension makes no other request. It has no host permission and loads no remote
code: every script it runs is in the package.

## What the extension does in the recorded tab

It observes. It does not intercept, block or rewrite a request, and it does not alter
what a page shows. Three things it does do, so that nothing here is left unsaid:

- **Starting a recording reloads the tab with the HTTP cache switched off**, so that
  every connection is observed. With the cache off, the browser fetches everything
  again while the recording runs.
- **While a recording runs, the extension places its own script in the recorded tab**
  and its frames. The script is part of the package and runs apart from the page’s own
  scripts. It
  notes the journey and which script and stylesheet elements carry an integrity
  attribute. The manifest declares no content script, and nothing is placed in any
  other tab.
- **A replay repeats your recorded steps** in the tab: navigation within the same
  domain, clicks, scrolling and named keys. It runs only when you start it and confirm
  it, types nothing, and stops at every step that needs input from you.

## Exports

An export, such as the Cryptography Bill of Materials (CBOM), is a file in your downloads
folder. Nothing is uploaded. Exports list where data travels over weak connections, so
every export carries a sensitivity notice: treat them as confidential, and think before
you send one to someone else.

## The permissions, and why

| Permission | Why |
| --- | --- |
| `debugger` | The only way an extension can read the TLS result of each connection. Used on the one tab you record, from Start until the recording stops, and for a moment on the background tab that the extension opens itself for the preflight check or a `security.txt` lookup. Only a fixed list of commands is sent: to read request facts and TLS details, to reload the tab with the cache off, to place the extension’s own recorder script, and to repeat your steps in a replay. Commands that intercept or rewrite requests, run other script, read cookies or site storage, or take screenshots are refused by the extension itself |
| `storage` | Keeps the settings, your labels, the first-run confirmation and the passphrase parameters on your device. The unlocked passphrase key is held for the browser session only. The recordings, and the key they are encrypted under when no passphrase is set, are in the extension’s own database (IndexedDB) on the same device |
| `sidePanel` | The whole interface is the side panel |
| `downloads` | Saves the exports you ask for to your downloads folder. Nothing is downloaded from the internet |

## Data use

The extension does not sell or transfer user data, does not use it for anything other
than showing you the recording you asked for, and does not use it to determine
creditworthiness or for lending. The use of information received from Google APIs will
adhere to the Chrome Web Store User Data Policy, including the Limited Use requirements.

## No warranty

The extension is provided as it is, without warranty, under the MIT licence. A result is
an observation, not a security assessment and not legal advice. See the
[Disclaimer](disclaimer.md).

## Changes and contact

Changes to this page are made in the repository, where its history is public. Questions:
open an issue at <https://github.com/lars688/Schrodinger-s-Cop/issues>.

The technical detail behind this page is in [Known limits](known-limits.md), under “Data
at rest” and “Network requests the extension makes itself”.

Next: [Support](support.md)
