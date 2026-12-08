# Getting started: check a website for PQC

[User guide](README.md) › Getting started

Install Schrödinger’s Cop and make your first recording: it shows which connections of a
site used post-quantum cryptography (PQC) for their key exchange.

## What you need

Chrome 125 or later on a desktop computer. The extension does not run in Incognito
windows.

## Install

- **From the Chrome Web Store**: open
  [Schrödinger’s Cop in the Chrome Web Store](https://chromewebstore.google.com/detail/klhabocmbgnlabklohifabojppomkdbj)
  and choose **Add to Chrome**. Chrome keeps it up to date.
- **From the archive**, to run a build from `main` or one of your own: follow
  [From one downloaded file](../README.md#from-one-downloaded-file) in the project README. It
  takes one download and needs no developer account.

Pin the extension, then click its icon. The side panel opens next to the page and stays
there while you browse.

### What Chrome says at install

Chrome warns that the extension can “access the page debugger backend” and “read and
change all your data on all websites”. That is Chrome’s wording for the `debugger`
permission. It is the only way an extension can read the TLS result of a connection. The
extension uses it on the one tab you record, from Start until the recording stops,
through a fixed list of commands. It does not intercept, block or rewrite a request, and
it does not alter what a page shows. What it does do in the tab (reload it with the
cache off, place its own recorder script, and repeat your steps when you ask for a
replay) is spelled out in [Privacy](privacy.md#what-the-extension-does-in-the-recorded-tab).

The extension asks for `debugger`, `storage`, `sidePanel` and `downloads`, and for no
host permission. Its manifest declares no content script.

## The first-run notice

The first time the panel opens it shows **Before the first recording**: what a recording
captures, what is left out, where it is stored, and what Chrome will show. Read it, tick
the box and choose **Confirm and enable recording**. Nothing is recorded until you start
a recording.

The notice also holds the **optional preflight check**. A recording can only show PQC
key exchange when your browser and network can negotiate it. With the check on, the
extension opens one address in a background tab before each recording and stores which
key exchange group was negotiated. You can switch it off or change the address there
and in **Settings › Preflight check**. See [Privacy](privacy.md).

## Record a site

1. Open the site you want to check in a tab.
2. Open the side panel. The strip at the top of the Record view says “Recording is off.
   No debugger is attached.” Choose **Start recording this tab** in it.
3. **Use the site.** Go through the main pages and do what a visitor does: sign in,
   search, fill in a form, start a checkout.
4. Choose **Stop** when new pages no longer add endpoints.

The domain of the tab becomes the target domain. Two things happen at the start:

- **The tab reloads** with the HTTP cache switched off, so that every connection is
  observed.
- **Chrome shows a banner** saying the extension started debugging the browser. That is
  expected. **Cancel** on the banner stops the recording.

<img src="images/panel-recording.png" alt="The side panel while it records the connections of a site for a PQC check: Analysing, the domain, 9 endpoints detected, pages, requests and elapsed time, and the Stop recording button" width="420">

While it records, the panel shows one card: **Analysing**, the domain, the number of
endpoints detected so far, pages, requests, elapsed time, and the endpoints the newest
page added. **Live details** opens the endpoint list while it fills.

### Options for one recording

Under **Options for this recording**, before the start:

- **How long must the data in this journey stay confidential?** The answer sets the
  priority of the findings about data that leaves the page. You can change it after the
  recording.
- **Keep full URLs, including query strings.** Off unless you switch it on. Query strings
  can hold tokens and personal data.

### When a recording stops

When you choose **Stop**, when the tab leaves the target domain, when the tab or the
browser closes, when you cancel the debugging banner, when DevTools is opened on the
tab, or when a ceiling from the settings is reached. The reason is stored with the
recording. After every recording the extension is off again: no debugger is attached and
nothing about the pages you visit is stored.

## Get a recording you can rely on

A recording covers what you open and use while it runs, and nothing else.

- **Walk the journeys that matter.** The landing page alone misses what the checkout and
  the account pages load.
- **Answer the cookie banner as your visitors would.** Scripts that load only after
  consent are seen only when consent is given.
- **Sign in if the site has an account area.** Requests that go out only for signed-in
  users are otherwise missing.
- **Mind your own browser.** An ad blocker or a privacy extension stops requests, and
  those endpoints then show as Unknown. Antivirus software or a company proxy that
  inspects HTTPS changes what your browser negotiates; the panel says so when it
  recognises it. A browser profile without other extensions gives the cleanest picture.
- **Record again from another network** when a result surprises you. One recording is
  one network path.

Only record a site you are entitled to test, and treat recordings and exports as
confidential: they show where data travels over weak connections. A result is an
observation, not a security assessment and not legal advice: see the
[Disclaimer](disclaimer.md).

Next: [Read the outcome](outcome.md)
