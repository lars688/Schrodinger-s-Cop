# PQC snapshots in time, and how to compare them

[Home](Home.md) › Snapshots and compare

A recording is a **snapshot**: what one browser negotiated with every server of the site,
at one moment, including which connections already used post-quantum cryptography (PQC)
for their key exchange. On its own it tells you where you stand. Two of them tell you
whether you moved, and which way. Each snapshot can also be exported as a Cryptography
Bill of Materials (CBOM): a dated inventory of the cryptography the site used.

![PQC snapshots in time: four recordings of the same journey, one per release, with red endpoints (no PQC key exchange) falling from 6 to 0, and Compare between each pair](images/snapshots-timeline.svg)

## The habit in one line

> **Record the same journey, from the same kind of network, after every release, give
> it a name, and compare it with the one before.**

## How to take a good snapshot

1. **Use the same journey every time.** Same pages, same steps: home, products,
   checkout. Write the journey down in the notes the first time. Or let the extension
   repeat it for you with **Advanced › Replay…**, which runs your recorded journey again
   as a new, linked recording.
2. **Use the same vantage point.** Same browser profile without other extensions, same
   network. A recording from the office proxy and one from home are not comparable (see
   [Interceptors](Interceptors.md)).
3. **Name it after what changed.** **Advanced › Name and notes…**: `Release 1.5`,
   `After CDN switch`, `Vendor X fixed`. Put the date of the release and anything unusual
   in the notes.
4. **Keep it.** Recordings older than 90 days are deleted automatically. For a long-term
   history, set **Settings › Delete recordings after this many days** to `0`, or export
   each snapshot with **Advanced › Save recording file** and keep the files somewhere
   safe. They can be imported again in the History tab, also in another browser. Keep
   each snapshot’s CBOM (**Export CBOM**) beside it, and you have a CBOM per release.

> 🔒 A recording is sensitive: it shows where data travels over weak connections. Use
> **More export formats… › Recording file** with a passphrase when you store it outside
> the browser.

## Your snapshots in the History tab

The **History** tab lists every recording by domain, newest first, with the name you
gave it and a one-line summary.

![The History tab: three PQC recordings of acme-shop.test named Release 1.4, Release 1.5 and Office network, each with its state counts and stop reason](images/history.png)

Already here you can read a trend: *Release 1.4* had 6 red endpoints, *Release 1.5*
has 4. The *Office network* recording was made behind a proxy; it says “evidence
degraded by interception”, so it does not belong in the trend.

Open two of them and you see the progress at a glance:

| Release 1.4 | Release 1.5 |
| --- | --- |
| <img src="images/result-release-1.4.png" alt="Release 1.4: Failed, 6 red endpoints of 9, 3 green with PQC key exchange, weakest link legacy.oldvendor.test over TLS 1.2" width="380"> | <img src="images/result-release-1.5.png" alt="Release 1.5: still Failed, but 4 red endpoints of 9 and 5 green with PQC key exchange" width="380"> |

Still **Failed**, and still worth a smile: two more endpoints now use PQC key exchange.
You are on the right path.

## How to compare two snapshots and see your PQC progress

1. Open the **Compare** tab (or **Advanced › Compare…** on a result).
2. Pick the **target domain**, the **baseline (earlier)** and the recording it is
   **compared with (later)**.
3. Leave **Treat hashed file names as the same file** on, so that `app.3f9a1c.js` and
   `app.77b0e2.js` count as one script.
4. Choose **Compare**.

![The Compare tab: acme-shop.test Release 1.4 against Release 1.5. One endpoint added (reviews.widgetly.test, red), one removed (legacy.oldvendor.test), two changed from red to green with the key exchange group going from classical X25519 to the PQC hybrid X25519MLKEM768](images/compare.png)

### How to read it

| Section | What it tells you | In the example |
| --- | --- | --- |
| **Recording verdict** | Did the overall verdict move? | Still red: not done yet |
| **Endpoints added** | New servers the site now talks to | A new review widget, and it is red 😬 |
| **Endpoints removed** | Servers that are gone | The old TLS 1.2 vendor is gone 🎉 |
| **Endpoints changed** | Verdict, TLS and certificate changes | `pay.cardgate.test` and `static.fastcdn.test` went **Red → Green**: `X25519` → `X25519MLKEM768` 🎉 |
| **Components added / removed** | Scripts, frames and stylesheets | `stars.js` arrived through the products page |
| **Journey** | Were both journeys the same? | Same 3 steps, so the comparison is fair |

This is the shape of real progress: **two vendors fixed, one dropped, and one new
weak link sneaked in with a feature**. The overall verdict is still red, and that is
fine. You are clearly on the right path. The new widget is exactly what the
[pipeline gate](Build-Your-Own-Pipeline.md) would have caught before release.

### Share the comparison

**Export comparison as CSV** or **as JSON** at the bottom saves the diff, named after
both recordings, for example
`acme-shop.test_2026-12-04_10-05_vs_2026-12-05_14-30_comparison.csv`. Attach it to the
release ticket or the vendor conversation.

## Snapshot recipes

| Situation | Baseline (earlier) | Compared with (later) |
| --- | --- | --- |
| Did the release add weak links? | Last release | This release |
| Did our CDN / load balancer change work? | `Before CDN switch` | `After CDN switch` |
| Did the vendor really fix it? | The recording you sent them | A fresh one after their fix |
| Is it the site or my network? | Clean profile, home network | Same journey, office network |
| Quarterly report | First recording of the quarter | Last recording of the quarter |

## From manual snapshots to automatic ones

Manual snapshots are great to start with. Once you have a journey you like, let the
pipeline take a snapshot, with its own CBOM as `run.cbom.json`, on every build and every
night:
[Build your own pipeline](Build-Your-Own-Pipeline.md).
