# Support

[User guide](README.md) › Support

Answers to common questions about Schrödinger’s Cop, the Chrome extension that shows
which connections of a site used post-quantum cryptography (PQC) for their key exchange,
and how to report a problem.

## Where to look first

| You want to | Read |
| --- | --- |
| Install it and make a first recording | [Getting started](getting-started.md) |
| Understand Failed, Passed and the colours of a PQC check | [Read the outcome](outcome.md) |
| Find a feature | [Features](features.md) |
| Know what is stored | [Privacy](privacy.md) |
| Know what a recording cannot show | [Known limits](known-limits.md) |
| Know what you can rely on | [Disclaimer](disclaimer.md) |

## Common questions

### Chrome warns that the extension can “read and change all your data on all websites”

That is Chrome’s wording for the `debugger` permission, which is the only way to read
the TLS result of a connection. The extension uses it on the one tab you record, from
Start until the recording stops, through a fixed list of commands, and it refuses the
ones that intercept or rewrite requests. It asks for no host permission.
[Privacy](privacy.md#what-the-extension-does-in-the-recorded-tab) lists what it does in
the tab.

### A banner says the extension “started debugging this browser”

Expected while a recording runs. It goes away when the recording stops. **Cancel** on the
banner stops the recording.

### My tab reloaded when I started

Expected. The tab reloads with the cache switched off, so that every connection is
observed. Start the recording before you fill in a form, not in the middle of it.

### The recording stopped by itself

A recording stops when the tab leaves the target domain, when the tab or the browser
closes, when the banner is cancelled, when DevTools is opened on the tab, or when a
ceiling from **Settings › Recording** is reached. The reason is shown at the top of the
result.

### Many endpoints are Unknown

Something stopped the requests before a connection was made, most often an ad blocker
or a privacy extension. The row says what happened to the requests. Record again in a
browser profile without those extensions.

### Endpoints are yellow, and the outcome is Needs investigation

Something on your device or network terminates TLS and is not on your trusted list: a
debugging proxy, a content filter, or a company proxy with its own certificate
authority. Find out what it is. If it is expected, add it under
**Settings › Advanced › Trusted TLS interception**. See
[TLS interception](features.md#tls-interception).

### Everything is red, also sites I know support PQC key exchange

The cause is then probably on your side: antivirus software or a proxy that inspects
HTTPS, or a browser policy that switches the PQC hybrid key exchange groups off. Run the
check under **Settings › Preflight check**: it shows which key exchange your browser
negotiates with a server that is known to offer one.

### Some endpoints are Not observed

They were answered without a connection: from a cache, by a service worker or from a
prefetch. Keep **Disable cache while recording** on, and record again.

### A WebSocket endpoint is Unknown

Chrome does not expose the TLS details of a WebSocket handshake. If the page also loads
something over HTTPS from the same endpoint, the endpoint gets its verdict from that.

### Where did my export go?

To your downloads folder. The panel names the file it wrote. Every file starts with the
domain you recorded and the time the recording started, for example
`example.com_2026-12-04_10-05_cbom.cdx.json` for the Cryptography Bill of Materials
(CBOM). See [File names](features.md#file-names).

### I forgot my passphrase

There is no recovery. **Settings › Delete all data** needs no passphrase and removes
everything, the protection included.

### Does it work in Incognito, or on a phone?

No. Desktop Chrome 125 or later, in a normal window.

## Report a problem or ask for a feature

Open an issue: <https://github.com/lars688/Schrodinger-s-Cop/issues>

Help is given when time allows, without a service level: see the
[Disclaimer](disclaimer.md).

A vulnerability in the extension or the gate runner is the exception: do not open an
issue for it. Report it in private, as the [security policy](../SECURITY.md) describes.

For a problem, please include:

- the version of the extension (**Settings › About**) and of Chrome (`chrome://version`)
- your operating system
- what you did, what you expected, and what happened instead
- the stop reason and any message the panel showed

**Do not attach a recording or an export of a site without thinking twice.** They show
where data travels over weak connections, and an issue is public. A screenshot of the row
in question, or the hostname and the rule ID, is usually enough. Never post a recording of
a site that is not yours.
