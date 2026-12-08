# Quick start: your first PQC recording in five minutes

[Home](Home.md) › Quick start

In five minutes you will know which connections of your website already use
post-quantum cryptography (PQC) for their key exchange, and you will have a Cryptography
Bill of Materials (CBOM) to show for it. You need Chrome 125 or later on a desktop
computer. No account, no payment, no server.

## 1. Install the extension

Schrödinger’s Cop is in the Chrome Web Store.

1. Open [Schrödinger’s Cop in the Chrome Web Store](https://chromewebstore.google.com/detail/klhabocmbgnlabklohifabojppomkdbj).
2. Choose **Add to Chrome**, then **Add extension**.
3. Pin the extension and click its icon. The side panel opens.

Chrome keeps it up to date by itself.

<details>
<summary>Or load a build from <code>main</code> in developer mode</summary>

1. Download
   [dist/schrodingers-cop-extension-1.1.0.zip](https://github.com/lars688/Schrodinger-s-Cop/raw/main/dist/schrodingers-cop-extension-1.1.0.zip)
   and unzip it somewhere you will keep it.
2. Open `chrome://extensions` and switch on **Developer mode** (top right).
3. Choose **Load unpacked** and pick the unzipped folder (the one with `manifest.json`
   directly inside).
4. Pin the extension and click its icon. The side panel opens.

A copy loaded this way is a separate extension from the store version, with its own
recordings, so keep only one of them installed.

</details>

Chrome warns that the extension can “access the page debugger backend”. That is Chrome’s
wording for the `debugger` permission, the only way an extension can read the TLS result
of a connection. It is used on the one tab you record, and only while you record.

> 💡 **Tip:** use a separate Chrome profile with no other extensions for recordings. Ad
> blockers and privacy extensions stop requests, and those endpoints then show as
> Unknown instead of green or red.

## 2. Read the first-run notice

The first time the panel opens it explains what a recording captures and what it never
captures (no bodies, no cookie values, nothing you type). Tick the box and choose
**Confirm and enable recording**.

Leave the **optional preflight check** on if you can. It checks, before each recording,
that *your* browser and network can negotiate PQC key exchange at all. Without
it, a red result might be about your network rather than the site.

## 3. Record a journey

1. Open the site you want to check in a tab.
2. In the side panel choose **Start recording this tab**. The tab reloads with the cache
   off and Chrome shows a “started debugging” banner. That is expected.
3. **Use the site like a visitor:** the home page, a product page, search, sign in,
   start a checkout. The cop only sees what you open.
4. Watch the counter. When new pages stop adding endpoints, choose **Stop recording**.

![The side panel during a PQC recording: Analysing acme-shop.test, 9 endpoints detected, 3 pages, 20 requests, and the newest endpoints](images/live-recording.png)

## 4. Read the result and export your CBOM

When you stop, the panel leads with one outcome and two numbers. A third number,
**Certificates with a block date**, shows only when a certificate was issued under a CA
key that a browser plans to block from a set date.

![The result of the first PQC recording: a dial with a red and a green part, Failed, the weakest link is legacy.oldvendor.test over TLS 1.2, 6 red endpoints of 9, 2 of 3 pages with a bad CSP, and the Export CBOM and Export SBOM buttons](images/result-release-1.4.png)

- **The dial**: the endpoints by state, red first. The needle rests on the colour that
  decides the outcome, and the count of each state stands under it.
- **The outcome**: Failed, Needs investigation, Passed or Inconclusive.
- **The weakest link**: the one endpoint to look at first, with the rule that made it red.
- **Red endpoints** and **pages with a bad CSP**: each number is a button that opens the
  list behind it.
- **Export CBOM** and **Export SBOM**: your cryptographic and software bills of
  materials, one click each. The CBOM is a CycloneDX 1.7 file with the cryptography
  every endpoint used, its verdict and its policy status: a cryptographic inventory of
  the journey you recorded.

Don’t be discouraged by a red first result: most sites start there today. 6 of 9 red
is not a verdict on your team, it is your **starting line**. Now you know where it is.

## 5. Give it a name

Open **Advanced** under the result and choose **Name and notes…**. Call it after
what you recorded, for example `Release 1.4` or `Before CDN switch`. You will thank
yourself when you have ten of them. That is the start of
[Snapshots and compare](Snapshots-and-Compare.md).

## What next?

- Not sure what a colour means? → [Reading the colours](Reading-the-Colours.md)
- Want to do this every release, automatically? → [Build your own pipeline](Build-Your-Own-Pipeline.md)
- Everything is yellow or red on your work laptop? → [Interceptors](Interceptors.md)

Only record sites you are entitled to test, and treat recordings and exports as
confidential: they show where data travels over weak connections.
