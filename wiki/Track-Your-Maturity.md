# Track your PQC maturity over time

[Home](Home.md) › Track your maturity

Moving a whole website to post-quantum cryptography (PQC) for its key exchange is not a
ticket, it is a journey. Your own servers, your CDN, your load balancers, every vendor
script, every analytics beacon and every payment widget have to get there, each at its
own pace. This page shows how to
**see that journey**, celebrate each step, and notice when you slip.

## 🟢 Green means you are on the right path. Done takes time.

Keep two numbers apart, because they answer different questions:

| | Answers | Where you see it | Good looks like |
| --- | --- | --- | --- |
| **The gate result** | *Are we getting worse?* | Exit code, `pass` / `gate-failed` | Green on every run |
| **The run counts** | *How far is there still to go?* | Red and green endpoints in `summary.md` and `diff.json` | Red shrinking, release by release |

**A green gate means you are doing good and you are on the right path.** Nothing new and
weak got in, and everything you fixed stayed fixed. Keep it green and you are moving in the
right direction.

**An all-green run is the destination**, and it will take time before you are done. Many
of the endpoints that hold you back belong to vendors. You can ask, you can choose, you can
self-host, but you cannot flip their switch. Months and several releases are normal. Do
not let the remaining red take the joy out of the green you already earned.

![The path to PQC readiness: five steps, see it (inventory and CBOM), hold the line, fix your own (PQC on your own hosts), move vendors, chain holds; a green gate every week means you are on the right path, an all-green run is the goal, months and releases away](images/maturity-path.svg)

## A simple PQC maturity model

This model is a suggestion for talking about progress, not a feature of the tool. Each
step names the evidence in Schrödinger’s Cop that tells you that you reached it.

| Step | You can say | Evidence |
| --- | --- | --- |
| **1. See it** | “We know every server our key journeys reach, and which are weak.” | A named recording of each key journey; a Cryptography Bill of Materials (CBOM) and an SBOM exported and filed |
| **2. Hold the line** | “Nothing new and weak gets into production unnoticed.” | The gate bundle committed; the gate running on pull requests and nightly; a person approves baseline changes |
| **3. Fix your own** | “Every endpoint we operate negotiates PQC hybrid key exchange.” | No first-party endpoint is Red or Inconsistent; the **Owner** of every remaining red is a vendor |
| **4. Move vendors** | “Every weak vendor has been asked, and we track their answers.” | **Vendor ask list** export sent; the History tab’s **By organisation** view shrinking; reds that run code are pinned with SRI or replaced |
| **5. Chain holds** | “Everything that runs code in our pages or receives data from them negotiates PQC key exchange.” | Page verdict **Green: Chain holds** in the nightly run, and it stays there |

Most teams climb steps 1 and 2 in a week. Step 3 depends on your TLS stack and your
CDN. Step 4 is the long one. That is fine: from step 2 on, every week you stay green is a
week you did not go backwards.

## Collect the PQC trend automatically

The [pipeline](Build-Your-Own-Pipeline.md) already runs every night against production.
Pipeline artefacts expire, so add one line per night to a small CSV file that lives
forever. The gate action gives you that line as its `trend-row` output, with counts only
and no host names:

```text
date,environment,gate,endpoints,green,red,intercepted,unjudged,failing,warning
2026-12-06,production,pass,9,3,6,0,0,0,0
2026-12-06,production,gate-failed,9,5,4,0,0,2,2
```

Those two lines are real: they came from the two example runs on the
[pipeline page](Build-Your-Own-Pipeline.md#step-5-read-the-result).

**1. Create a branch for the trend, once.**

```powershell
git switch --orphan pq-trend
```

```powershell
Set-Content pq-trend.csv "date,environment,gate,endpoints,green,red,intercepted,unjudged,failing,warning"
```

```powershell
git add pq-trend.csv; git commit -m "Start the PQ trend"; git push -u origin pq-trend; git switch main
```

**2. Add a job to `pq-gate.yml`** that runs after the nightly gate, also when it failed.
The `gate` job of the [example workflow](Build-Your-Own-Pipeline.md#step-4-add-the-workflow)
already passes `trend-row` on as a job output:

```yaml
  trend:
    needs: gate
    if: always() && github.event_name == 'schedule' && needs.gate.outputs.trend-row != ''
    runs-on: ubuntu-latest
    permissions:
      contents: write             # only this job may push, and only to pq-trend
    steps:
      - uses: actions/checkout@v7
        with:
          ref: pq-trend

      - name: Add tonight to the trend
        env:
          ROW: ${{ needs.gate.outputs.trend-row }}
        run: |
          echo "$ROW" >> pq-trend.csv
          git config user.name "pq-trend bot"
          git config user.email "pq-trend@users.noreply.github.com"
          git add pq-trend.csv
          git commit -m "PQ trend $(date -u +%F)"
          git push
```

Not on GitHub Actions? [`examples/pq-trend-row.mjs`](examples/pq-trend-row.mjs) prints the
same line from a run’s `diff.json`: `node pq-trend-row.mjs gate-out/diff.json >> pq-trend.csv`.

Open `pq-trend.csv` on the `pq-trend` branch in GitHub and it renders as a table. Paste
it into a spreadsheet and you have your chart.

## What a good year can look like

An *illustrative* trend for a shop with 30 endpoints (made-up numbers, to show the shape):

```mermaid
%%{init: {"themeVariables": {"xyChart": {"plotColorPalette": "#C8372D, #1F8A6E"}}}}%%
xychart-beta
    title "Red and green endpoints, nightly run (example)"
    x-axis [Jan, Feb, Mar, Apr, May, Jun, Jul, Aug, Sep, Oct, Nov, Dec]
    y-axis "Endpoints" 0 --> 30
    bar [21, 21, 18, 15, 15, 12, 11, 11, 8, 6, 5, 3]
    line [9, 9, 12, 15, 15, 18, 19, 19, 22, 24, 25, 27]
```

*Bars: red endpoints. Line: green endpoints.* Notice the plateaus: those are the months
of waiting for vendors. A plateau with a green gate is still a good month.

## Reading the trend

| You see | It probably means | Do |
| --- | --- | --- |
| Red goes down after a release | A fix landed 🎉 | Approve the proposed baseline so it cannot regress |
| Red flat for weeks, gate green | Waiting for vendors | Send the **Vendor ask list**, check **By organisation** |
| `gate-failed` with a new endpoint | A feature brought a new vendor | Fix it or approve it consciously |
| `unjudged` climbs | The journey drifted, or something blocks requests | Re-record the journey; check the runner’s network |
| `intercepted` above 0 | Something on the CI network terminates TLS | See [Interceptors](Interceptors.md) |
| `gate` is `no-pq` or similar, all counts 0 | The runner could not negotiate PQC key exchange: exit code 3 | Fix the runner’s network before trusting any number |
| `endpoints` jumps | A redesign or a new tag manager | Compare the snapshots ([Snapshots and compare](Snapshots-and-Compare.md)) |

## Tell the story

Every quarter, take the **first and the last snapshot** of the quarter, compare them in
the extension, and export the comparison. Together with the trend line, that is a
one-slide progress report: *where we were, where we are, what is left, who we are
waiting for.* If someone asks what the site’s cryptography looks like today, attach the
CBOM of the last snapshot. Say “status under NIST IR 8547 on 2031-01-01”, never “compliant”: the
policy pack reads a profile, it does not certify a site.

Next: [Interceptors: a word of caution](Interceptors.md)
