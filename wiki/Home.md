# Schrödinger’s Cop: check your website’s post-quantum cryptography (PQC) readiness and export a CBOM 🐈‍⬛👮

> Is this site ready for post-quantum cryptography? Until someone looks, it is both
> ready and not ready. The cop looks.

Welcome to the wiki! Schrödinger’s Cop is a Chrome extension, with a pipeline gate runner
and a GitHub Action beside it, that watches one browser tab while you use a website. For
**every server the site makes your browser reach**, it tells you whether that connection
used **PQC hybrid key exchange** (an ML-KEM hybrid such as `X25519MLKEM768`), and it
shows the evidence. One click exports what it saw as a **Cryptography Bill of Materials
(CBOM)** in CycloneDX 1.7, another click exports a frontend SBOM, and every pipeline run
writes its own `run.cbom.json`.

> **🧩 Get it from the Chrome Web Store:**
> [**Add Schrödinger’s Cop to Chrome**](https://chromewebstore.google.com/detail/klhabocmbgnlabklohifabojppomkdbj),
> then follow the [Quick start](Quick-Start.md) for your first PQC recording.
>
> **⭐ Find it useful? Please [star the repository](https://github.com/lars688/Schrodinger-s-Cop).**
> Every star helps other people looking for a PQC and CBOM tool find it.

This wiki is the friendly, hands-on companion to the
[user guide](https://github.com/lars688/Schrodinger-s-Cop/blob/main/docs/README.md). The
guide explains every button. The wiki shows you what to *do* with them: take snapshots,
compare them over time, put the PQC check in your own CI/CD pipeline, and watch your site
mature release by release.

![How the cop checks PQC readiness: you use the site, the browser tab reads the TLS result of every connection, each endpoint turns green for X25519MLKEM768 or red for classical key exchange, and you get an outcome and exports: CBOM, SBOM and gate bundle](images/how-it-works.svg)

## Why bother? Why PQC matters, in three sentences

1. **Harvest now, decrypt later.** Traffic recorded today can be decrypted once a large
   enough quantum computer exists. The part of TLS that is exposed is the key exchange.
2. **A website is not one server.** One page pulls in scripts, fonts, analytics, a
   payment widget and a chat frame, each over its own connection, many run by vendors.
3. **So readiness is a chain.** A page is only as strong as the weakest connection that
   runs code in it or receives data from it. The cop finds that weakest link for you.

## 🟢 The one thing to remember

**Green means you are doing well and you are on the right path.** Every green endpoint is
a connection that already negotiated PQC key exchange, and every green gate run
means nothing got worse since the last approved baseline.

**But being on the path is not the same as having arrived.** Most real sites start with
plenty of red, because much of it belongs to vendors who move at their own pace. Getting
to an all-green run takes months and many releases, not one sprint. That is normal, and
it is exactly why this wiki is about *tracking progress over time*, not about passing
once.

![The path to PQC readiness: a staircase of five steps, see it (inventory and CBOM), hold the line, fix your own, move vendors, chain holds](images/maturity-path.svg)

## Where to go next

| I want to… | Read |
| --- | --- |
| Install it and make my first PQC recording in five minutes | [Quick start](Quick-Start.md) |
| Understand what green, red and yellow mean | [Reading the colours](Reading-the-Colours.md) |
| Keep snapshots in time and compare them | [Snapshots and compare](Snapshots-and-Compare.md) |
| Put the PQC check in my own CI/CD pipeline | [Build your own PQC pipeline](Build-Your-Own-Pipeline.md) |
| Track how our PQC readiness matures over months | [Track your PQC maturity](Track-Your-Maturity.md) |
| Understand why antivirus and proxies muddy the picture | [Interceptors: a word of caution](Interceptors.md) |
| See how other roles use it | [Use cases](Use-Cases.md) |
| Get a quick answer | [FAQ](FAQ.md) |

## Three promises the cop keeps

- **It observes, it does not probe.** It reads what your browser negotiated on the
  connections the site caused anyway. No scanning of anyone’s servers.
- **Nothing leaves your device unless you export it.** No telemetry. Recordings are
  encrypted at rest. See the
  [privacy policy](https://github.com/lars688/Schrodinger-s-Cop/blob/main/docs/privacy.md).
- **It is honest about its limits.** One client, one network path, one moment. A result
  is an observation, not a certification, and no site is ever called compliant; policy
  readings are shown as “status under <profile>”. See
  [known limits](https://github.com/lars688/Schrodinger-s-Cop/blob/main/docs/known-limits.md).

> **About the pictures.** Every screenshot in this wiki shows the real side panel
> recording *Acme Shop*, a made-up shop served on the author’s machine. No real site
> was recorded. The sketches are drawn by hand… well, by script, in pencil style.
