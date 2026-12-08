# Build your own PQC pipeline

[Home](Home.md) › Build your own pipeline

You recorded a journey by hand. Now let a machine repeat it on **every pull request,
after every deployment and every night**, and fail the build when the site gains a new
weak link. That is what the **gate runner** does: it guards your site’s post-quantum
cryptography (PQC) readiness on every build, and writes a Cryptography Bill of Materials
(CBOM) of every run. It shares its rules with the extension, so the same site gets the
same verdicts in both.

![Your own PQC pipeline: record the journey, export the gate bundle, commit it, run it pre-deploy against staging, post-deploy against production and nightly; exit 0 ships, exit 1 means fix it or approve the proposed baseline; every run leaves summary.md, junit.xml, diff.json, a run.cbom.json CBOM and a proposed baseline](images/pipeline.svg)

## What you get: a PQC gate and a CBOM of every run

- ✅ A check that **fails the build** on a new endpoint, or a newly red one, that runs
  code in your pages or receives data from them.
- ⚠️ Warnings for the softer stuff: a new passive image host, a removed endpoint, a new
  script, a changed certificate issuer.
- 📄 A readable `summary.md` for the job summary, `junit.xml` for the test report, and
  `diff.json`, a CBOM of the run (`run.cbom.json`) and a proposed baseline as data.
- 🧭 A snapshot of production every night, which is the raw material for
  [tracking your maturity](Track-Your-Maturity.md).

## Step 1. Record the journey you want to protect

Record the journey that matters most: the one where your visitors’ data leaves the
page. Home, product, basket, sign-in, checkout. See [Quick start](Quick-Start.md). Use a
clean profile on a network without TLS inspection, because the baseline is the
reference every later run is held to.

> Steps that place orders, send forms or match one of your risk patterns are left out
> of the script by default and listed in its header. Keep it that way for production.

## Step 2. Export the gate bundle

Under the result choose **Advanced › More export formats…**, pick **Pipeline gate
bundle**, and name the **environment of this baseline** (the one you recorded:
usually `production`).

![The export dialog with Pipeline gate bundle chosen: environment production, 7 files will be written to the folder acme-shop.test_2026-12-06_12-28_gate-bundle, and a note that the baseline is approved by committing it](images/export-gate-bundle.png)

You get a folder such as `acme-shop.test_2026-12-06_12-28_gate-bundle` in your downloads:

| File | What it is |
| --- | --- |
| `journey.ts` | Your journey as a Playwright script. The base URL is a parameter, typed values are placeholders |
| `journey.spec.ts` | The same journey as a plain Playwright test, without the gate |
| `baselines/production.baseline.json` | The approved endpoints and their verdicts: the reference |
| `policy.json` | What fails, what warns, what is ignored; environments and roles; trusted interception |
| `ruleset.json` | The classification rules and PQ allowlist the baseline was judged with |
| `policy-pack.json` | The cryptographic policy pack, for the “status under <profile>” readings |
| `README.md` | The inputs to bind, the steps left out, and how to add environments |

## Step 3. Commit it next to your code

Rename the folder to something stable, for example `pq-gate/`, and commit it in the
repository of the site. Now a new third-party script and its baseline change land **in
the same pull request**, and a person reviews both.

```text
your-site/
├─ src/…
├─ pq-gate/
│  ├─ journey.ts
│  ├─ journey.spec.ts
│  ├─ policy.json
│  ├─ policy-pack.json
│  ├─ ruleset.json
│  ├─ README.md
│  └─ baselines/
│     └─ production.baseline.json
└─ .github/workflows/pq-gate.yml
```

**Inputs.** The script never holds what you typed. Each input step reads a placeholder
such as `SCC_INPUT_1_EMAIL`; the bundle’s `README.md` lists them. Store the values of a
*test* account in your pipeline’s secret store and pass them as environment variables.
An unbound placeholder stops the run with exit code 2; the runner never guesses.

**Staging.** A baseline belongs to one environment. To hold staging to the production
baseline, map the staging hosts to the same roles in `policy.json`:

```json
"environments": {
  "production": { "baseURL": "https://www.example.com", "roles": { "api": "https://api.example.com" } },
  "staging": { "baseURL": "https://www.staging.example.com", "roles": { "api": "https://api.staging.example.com" }, "baseline": "production" }
}
```

Or run `schrodingers-cop-gate propose --env staging` once and commit the reviewed result
as `baselines/staging.baseline.json`.

## Step 4. Add the workflow

This repository is also a **GitHub Action**. It sets up Node.js, installs the packaged
runner from [`dist/schrodingers-cop-gate`](https://github.com/lars688/Schrodinger-s-Cop/tree/main/dist/schrodingers-cop-gate)
with its Chromium, runs the gate, puts `summary.md` on the run page, and fails the step
exactly when the runner fails. Here is a complete workflow with all three moments in one
file:

```yaml
# .github/workflows/pq-gate.yml
name: PQ gate

on:
  pull_request:                 # before deployment: hold staging to the baseline
  schedule:
    - cron: '17 3 * * *'        # every night: snapshot production
  workflow_dispatch:

permissions:
  contents: read

jobs:
  gate:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    env:
      ENVIRONMENT: ${{ github.event_name == 'pull_request' && 'staging' || 'production' }}
    outputs:
      trend-row: ${{ steps.gate.outputs.trend-row }}
    steps:
      - name: Check out the site
        uses: actions/checkout@v7          # pin by SHA, as this repository does

      - name: Run the PQ gate
        id: gate
        # Pin the full commit SHA of lars688/Schrodinger-s-Cop that you reviewed.
        uses: lars688/Schrodinger-s-Cop@<commit-sha>
        with:
          bundle: pq-gate
          environment: ${{ env.ENVIRONMENT }}
          mode: ${{ github.event_name == 'pull_request' && 'pre-deploy' || 'scheduled' }}
          out: gate-out
        env:
          SCC_INPUT_1_EMAIL: ${{ secrets.PQ_GATE_TEST_EMAIL }}
          SCC_INPUT_2_PASSWORD: ${{ secrets.PQ_GATE_TEST_PASSWORD }}

      - name: Keep the artefacts
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: pq-gate-${{ env.ENVIRONMENT }}-${{ github.run_id }}
          path: gate-out
          retention-days: 30
```

| Input | Default | Meaning |
| --- | --- | --- |
| `bundle` | (required) | The folder of the gate bundle in your repository |
| `environment` | (required) | `staging`, `production`, …: which baseline to hold the run to |
| `mode` | `pre-deploy` | `post-deploy` and `scheduled` skip steps with side-effect risk |
| `command` | `run` | `propose` writes a proposed baseline only; `simulate` is experimental |
| `base-url` | from `policy.json` | Origin of the environment |
| `out` | `schrodingers-cop-gate-out` | Artefact folder, outside the bundle |
| `args` | | More runner options, **one per line**, for example `--confirmations` and `2` |
| `job-summary` | `true` | Put `summary.md` on the run page |
| `node-version` | `24` | Empty to keep the Node.js already on the runner (22.18 or later) |
| `install-browser` | `true` | `false` when the runner already has Playwright’s Chromium |

The step also has **outputs** you can use in later steps or jobs: `exit-code`, `outcome`,
`endpoints`, `green`, `red`, `intercepted`, `unjudged`, `failing`, `warning`, `out`, and
`trend-row`, one CSV line for [tracking your maturity](Track-Your-Maturity.md#collect-the-pqc-trend-automatically).

To check **production right after a deployment**, add the step at the end of your deploy
job with `environment: production` and `mode: post-deploy`. Post-deploy and scheduled
modes skip every step with side-effect risk, so production never gets a test order.

Not on GitHub? The runner is a plain command with exit codes, so it runs in GitLab CI,
Azure Pipelines, Jenkins or anything else: check out this repository at a reviewed
commit, run `npm ci --omit=dev` and `npx playwright install --with-deps chromium` in
`dist/schrodingers-cop-gate`, then
`node dist/schrodingers-cop-gate/bin/schrodingers-cop-gate.mjs run --bundle <dir> --env <name>`.
There is also a container image: `docker build -t schrodingers-cop-gate dist/schrodingers-cop-gate`,
then mount the bundle read-only. See the
[gate runner README](https://github.com/lars688/Schrodinger-s-Cop/blob/main/gate/README.md#pipeline-examples).

## Step 5. Read the result

The runner prints one line per finding and ends with an exit code:

| Exit code | Meaning | What to do |
| --- | --- | --- |
| **0** | Pass: nothing new and weak | Ship it 🚀 |
| **1** | Gate failed: a finding with the action `fail` | Fix it, or approve the change (step 6) |
| **2** | The journey could not complete (a selector changed, an input is not bound) | Re-record, or fix the selector in `journey.ts` |
| **3** | This runner cannot negotiate PQC key exchange; the journey was not run | Your CI network is in the way, see [Interceptors](Interceptors.md) |
| **4** | Runner or configuration error | Read the message |

This is a real **pass**, the runner against the release the baseline was made from:

![PQC gate summary, Pass: environment production, journey 4 of 4, preflight PQ negotiated with X25519MLKEM768, run verdict red with 6 red endpoints and 3 with PQ key exchange observed, no findings: the run matches the baseline](images/gate-pass-summary.png)

Look closely: **the gate passed, but the run verdict is red.** That is not a bug. The
gate asks *“did anything get worse than what we approved?”*, not *“are we done?”*. A
green gate means you are holding the line and are on the right path. The red run verdict
is your remaining distance; [Track your maturity](Track-Your-Maturity.md) shows how to
watch it shrink.

And this is a real **failure**, the next release, which added a review widget:

![PQC gate summary, Gate failed: 2 failing, 2 warning. reviews.widgetly.test is a new endpoint and runs code in the page while red (R-KEX-CLASSICAL); stars.js is a new component; legacy.oldvendor.test was not contacted](images/gate-fail-summary.png)

On the console it is one line each:

```text
Gate failed · environment production · run verdict red · 2 failing, 2 warning · journey 4/4
  FAIL https://reviews.widgetly.test:443 is not in the baseline (third party, unattributed, verdict red).
  FAIL https://reviews.widgetly.test:443 runs code in the page and is red (R-KEX-CLASSICAL); the baseline does not have this endpoint.
  WARN https://reviews.widgetly.test/stars.js is a component the baseline does not list.
  WARN https://legacy.oldvendor.test:443 is in the baseline and was not contacted in this run.
```

Notice what is **not** a finding: two vendors went from red to green in that release.
Improvements never fail the gate. They show up in the run counts (4 red instead of 6),
and you lock them in by approving a new baseline.

## Step 6. Fix it, or approve it

The runner **never changes a baseline**. A person decides.

- **Fix it**: ask the widget vendor for PQC hybrid key exchange, load it from your own
  host, or drop it. Push, and the gate goes green again.
- **Approve it**: the change is intended and you accept the risk for now. Download the
  run’s artefact, and commit `proposed-baseline.<env>.json` as
  `pq-gate/baselines/<env>.baseline.json` in a pull request. The reviewer sees exactly
  which endpoints and verdicts change.

> 🔁 **Ratchet the baseline after every improvement.** When a release turns endpoints
> green, approve the proposed baseline. From then on, *falling back* to red is a
> `turned-red-active` finding and fails the gate. Progress you make stays made.

## Tune the policy

Everything lives in `policy.json` under `findings`, each set to `fail`, `warn` or `ignore`:

| Finding | Default | Tip |
| --- | --- | --- |
| `new-red-active` | fail | The heart of the gate: new red code or data endpoints |
| `turned-red-active` | fail | Protects the endpoints you already fixed |
| `new-endpoint` | fail | Every new server needs a look; passive ones only warn (`passiveNewEndpoint`) |
| `new-red-passive` | warn | Red images and fonts raise the page to Amber at most |
| `lost-evidence`, `removed-endpoint`, `new-component`, `changed-issuer` | warn | Context for the reviewer |
| `cert-expiring` | ignore | Set `warn` or `fail` if you want certificate hygiene in the same gate |
| `cert-ca-key` | warn | A certificate under a CA key that a browser plans to block from a set date. Set `fail` once the date is close |
| `foreign-infrastructure` | warn | Your own host name that resolves to someone else’s CDN |

Other useful knobs: `confirmationRuns: 2` (a failure must repeat before it fails the
build, good against flaky third parties), `allowlist` for rotating CDN shards,
`shelfLife` to prioritise `EXPOSURE-HNDL` findings, and `trustedInterception`
([Interceptors](Interceptors.md)). The full reference is in the
[gate runner README](https://github.com/lars688/Schrodinger-s-Cop/blob/main/gate/README.md).

## Keep it safe

- Give the gate job **no secrets other than the test account** of the journey. While a
  run lasts, a DevTools port is open on the runner’s loopback interface.
- **Artefacts are confidential**, `run.cbom.json` included: they list where data travels
  over weak connections. Keep the retention short and the repository private where you
  can.
- **Review changes to `ruleset.json` like changes to the policy**: it decides the
  verdicts. Every summary notes when it differs from the runner’s built-in rule set.
- **Pin the action** to a commit SHA of this repository that you reviewed, and the other
  actions by SHA too.

Next: [Track your maturity](Track-Your-Maturity.md)
