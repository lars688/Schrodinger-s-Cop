# Schrödinger’s Cop gate runner

Runs a journey exported by the Schrödinger’s Cop extension with Playwright on Chromium,
reads the TLS evidence of every connection over the DevTools Protocol, and compares the
result with the approved baseline of the environment. It fails the build on a new
endpoint that runs code in the page or receives data from it, and on such an endpoint
that is red; a new or red endpoint that only serves passive content warns.

The runner and the extension share one core library (`core/`): the same capture, the
same attribution, the same classification rules. The same site gives the same verdicts
in both.

A run shows what one runner negotiated on one network path at one moment. It is a
regression check, not a statement about the whole site.

## Requirements

- Node.js 22.18 or later
- The pinned Playwright version and its Chromium (`npm ci`, then `npx playwright install chromium`)

Or use the container image built from the `Dockerfile` in this folder, which holds both.

## The gate bundle

The extension exports a gate bundle from a recording (Export, then "Gate bundle").
Commit it next to the product code, so a new dependency and its baseline change sit in
one review.

| File | Purpose |
| --- | --- |
| `journey.ts` | The recorded journey as a Playwright script. The base URL is a parameter. It holds no typed data. |
| `journey.spec.ts` | Runs the journey as a plain Playwright test, without the gate. |
| `baselines/<environment>.baseline.json` | The approved endpoint summary with verdicts. It names its source recording, date and environment. |
| `policy.json` | Which finding fails the gate, which warns, which is ignored. Environments, roles, allowlist. |
| `ruleset.json` | The classification rule set and PQ allowlist the baseline was judged with. |

## Usage

```
schrodingers-cop-gate run      --bundle <dir> --env <name> [--base-url <url>] [options]
schrodingers-cop-gate propose  --bundle <dir> --env <name> [--base-url <url>] [options]
schrodingers-cop-gate simulate --bundle <dir> --env <name> [--base-url <url>] [options]
```

`run` compares with `baselines/<env>.baseline.json`. `propose` runs the journey and
writes a proposed baseline; it compares with nothing. `simulate` is experimental and
reports only; see [Simulation](#simulation).

The runner uses the same rule engine as the extension. It labels what it records with
the vantage `ci-runner` (the extension's readings carry `browser-extension`), in the
proposed baseline, in `diff.json` and in the summary.

| Option | Meaning |
| --- | --- |
| `--bundle <dir>` | The gate bundle. Default: the current folder. |
| `--env <name>` | Environment under test, for example `staging`. |
| `--base-url <url>` | Origin of that environment. Falls back to `policy.json`. |
| `--origin <role=url>` | Origin of a further first-party host, by role. Repeatable. |
| `--mode <mode>` | `pre-deploy` (default), `post-deploy` or `scheduled`. The last two skip steps with side-effect risk. |
| `--out <dir>` | Folder for the artefacts. Default `./schrodingers-cop-gate-out`. It must lie outside the bundle; see below. |
| `--baseline <file>` | Baseline to compare with, instead of the one in the bundle. |
| `--policy <file>` | Policy file, instead of `policy.json` in the bundle. |
| `--confirmations <n>` | Number of runs a failing finding must repeat in before it fails the gate. |
| `--timeout <ms>` | Wait for an element or a navigation. Default 15000. |
| `--no-preflight` | Skip the check that this runner can negotiate PQ key exchange. |
| `--preflight-endpoint <url>` | Address for that check, instead of the one in `policy.json`. |
| `--no-cname-check` | Do not resolve the CNAME records of first-party host names. |
| `--dns-server <ip:port>` | Resolver for the CNAME check, instead of the system resolver. |
| `--headed` | Show the browser window. |
| `--channel <name>` | Playwright browser channel. Default: bundled Chromium. |
| `--chromium-arg <arg>` | Extra Chromium argument. Repeatable. |
| `--quiet` | Print the result line only. |

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Pass |
| 1 | Gate failed: at least one finding with the action `fail` |
| 2 | Journey could not complete, for example a selector no longer matches or an input is not bound |
| 3 | Runner cannot negotiate PQ key exchange; the journey was not run |
| 4 | Runner or configuration error |

Code 3 exists because a runner behind a TLS-inspecting proxy, or with PQ key exchange
switched off, would report every endpoint as red. That says something about the runner,
not about the site.

`simulate` judges nothing, so it never returns 1. It returns 0 when it wrote a report,
also when it stopped because the page's own origin would be blocked; 2 when the journey
cannot complete without blocking; 3 and 4 as above.

## Inputs

The script holds no typed data. Each input step reads a named placeholder such as
`SCC_INPUT_1_NAME`. Bind every placeholder as an environment variable of the same
name, from the secret store of the pipeline. An unbound placeholder stops the journey
with exit code 2; the runner never guesses a value. Input values are not written to
any artefact or log line.

## Findings and policy

The gate knows what each endpoint does in the page, as the extension does: it runs code
in the page (`executes`), receives data from it (`receives-data`), is framed (`frames`)
or serves passive content (`passive`). Red here means Red or Inconsistent. A red endpoint
that runs code or receives data breaks the chain, so it fails the gate. A red endpoint
that only serves passive content or a framed document raises the page to Amber at most,
so it warns.

| Finding | Default | Meaning |
| --- | --- | --- |
| `new-endpoint` | fail | An endpoint the baseline does not have |
| `new-red` | fail | An endpoint that is red now and was not red in the baseline, or a new endpoint that is red. Reported for an endpoint whose roles were not recorded; otherwise one of the next three is reported instead |
| `new-red-active` | fail | A new endpoint that runs code in the page or receives data from it, and is Red or Inconsistent |
| `turned-red-active` | fail | An endpoint in the baseline that runs code or receives data and is Red or Inconsistent now: it was not red, or it was approved as red only for passive content |
| `new-red-passive` | warn | A new or newly red endpoint that only serves passive content or a framed document |
| `lost-evidence` | warn | An endpoint with a verdict in the baseline that gave no TLS evidence in this run |
| `removed-endpoint` | warn | An endpoint in the baseline that was not contacted |
| `new-component` | warn | A component (script, frame, stylesheet, worker) the baseline does not list |
| `changed-issuer` | warn | A certificate from an issuer the baseline does not list for that endpoint |
| `cert-expiring` | ignore | An endpoint presented a certificate flagged `R-CERT-EXPIRING`. Off by default; set `warn` or `fail` to use it |
| `foreign-infrastructure` | warn | A first-party host name that resolves, through a CNAME, to another organisation's infrastructure, and that the baseline does not list |
| `cert-ca-key` | warn | An endpoint presented a certificate flagged `R-CERT-CA-KEY`: it was issued under a CA key that a browser vendor plans to block from a set date. The message names the key, how it was read (from the chain, or matched by issuer name), the browser and the date. It is reported on every run until the certificate changes, whether the baseline has the endpoint or not. Set `fail` to stop on it, `ignore` to leave it out |

Set each to `fail`, `warn` or `ignore` under `findings` in `policy.json`.

```json
{
  "format": "schrodingers-cop-policy",
  "formatVersion": 2,
  "findings": { "new-endpoint": "fail", "new-red-active": "fail", "new-red-passive": "warn", "cert-expiring": "fail" },
  "passiveNewEndpoint": "warn",
  "shelfLife": "5-to-10",
  "cnameCheck": true,
  "confirmationRuns": 2,
  "trustedInterception": { "products": ["Zscaler", "Bitdefender"], "issuers": ["Example Corp Inspection CA"] },
  "allowlist": [
    { "hosts": ["*.cdn-shards.example"], "reason": "Rotating shards of one approved CDN" }
  ],
  "environments": {
    "production": { "baseURL": "https://www.example.com", "roles": { "api": "https://api.example.com" } },
    "staging": { "baseURL": "https://www.staging.example.com", "roles": { "api": "https://api.staging.example.com" }, "baseline": "production" }
  }
}
```

- **Roles** name the first-party hosts, so `api.example.com` in production and
  `api.staging.example.com` in staging are the same endpoint to the comparison.
- **`baseline`** in an environment says whose baseline to compare with when the
  environment has none of its own. Baselines are otherwise per environment.
- **Allowlist** patterns treat a group of rotating hosts as one approved endpoint. A
  red host in such a group is still reported when the approved group held no red.
- **`trustedInterception`** names the TLS interception products whose handshakes are
  judged like any other, and parts of certificate issuer names trusted as well. Left
  out, the default list applies: antivirus and security gateways. Behind any other
  product, or a private issuer that signs unrelated sites, an endpoint is Intercepted
  and counts as unknown. A bundle exported from the extension carries the list of its
  settings.
- **Confirmation runs** repeat the journey when a run has a failing finding. Only a
  finding seen in every run fails the gate; the rest are reported as unconfirmed.
- **`passiveNewEndpoint`** is the strongest action a `new-endpoint` finding can have when
  the endpoint only serves passive content or a framed document. Default `warn`, so a new
  image host warns even though `new-endpoint` fails. Set `fail` to judge such endpoints
  like any other. It touches no other finding type: an action the policy gives a type is
  the action that type gets.
- **`shelfLife`** says how long the data in the journey must stay confidential:
  `not-set` (default), `under-1`, `1-to-5`, `5-to-10` or `over-10` years. It gives each
  EXPOSURE-HNDL finding of the run a priority, P1 to P3, in the summary and in
  `diff.json`, with the same mapping as the extension. `priorityMapping` changes the
  mapping, for example `{ "not-set": "P1", "highRaises": true }`. Priority never changes
  an action. A bundle exported from the extension carries the shelf life of its recording.
- **`cnameCheck`** switches the CNAME check on (default) or off. See below.
- **`new-red` passes its action down.** A policy that sets `new-red` and leaves out one
  of the three role-aware red types gives that type the same action.

### Format 1 files

Policies and baselines are format 2. Format 1 files still load and decide as before:

- A format 1 policy judges a new passive endpoint like any other (`passiveNewEndpoint`
  is `fail`), and the role-aware red types take the action of `new-red`. So a red image
  host fails the gate as it did. The summary says so in a note.
- A format 1 baseline holds no state, roles, data tier or infrastructure. They read as
  not recorded: a red endpoint is judged by the roles it has in this run, and every
  first-party host on foreign infrastructure is reported. Commit a proposed baseline to
  record them. The file itself is never rewritten.

### First party by name, third party by infrastructure

The runner asks the system resolver, or the one given with `--dns-server`, for the CNAME
chain of each first-party host name of the run. A chain that leaves the site, for example
`www.example.com` to `d1234.cloudfront.net`, is reported as `foreign-infrastructure`,
with the organisation behind it: named from the component catalogue where it knows the
domain, otherwise by its registrable domain. A proposed baseline lists such hosts; once
committed, the same host on the same organisation is approved. Host names that cannot be
resolved are named in a note. Only names are kept, no addresses.

The extension never resolves names (decision D5): that would need DNS over HTTPS, a host
permission and a looser content security policy. The check lives in the runner only.

## Artefacts

Written to `--out`:

| File | Content |
| --- | --- |
| `summary.md` | The result in plain language, for the pipeline summary page |
| `junit.xml` | One test case per finding type, for the test report of the pipeline |
| `diff.json` | The findings and the run as data |
| `run.cbom.json` | A CycloneDX 1.7 CBOM of the run. Each endpoint carries what it does in the page (`page-roles`: runs code, receives data, framed, passive), its `data-tier` and its `sri` roll-up, worked out as in the extension with the default thresholds. The findings use the roles |
| `proposed-baseline.<env>.json` | The run as a baseline (format 2), with the status `proposed`: endpoints with state, roles, data tier, chain findings and certificate flags, and the first-party hosts on foreign infrastructure |

`summary.md` and `diff.json` also give the vantage, the page verdict, the EXPOSURE-HNDL
findings with their priority, the result of the CNAME check, and the sensitivity notice.

The runner never changes a baseline. To approve a change, a person reviews the proposed
baseline and commits it as `baselines/<env>.baseline.json`. A journey that did not
complete proposes nothing.

The runner writes nothing inside the bundle. An output folder in the bundle, under any
spelling of the path, is a configuration error (exit code 4), so the artefacts cannot be
committed with the bundle by accident. Run the gate from the folder above the bundle, or
give `--out` a folder outside it: with the bundle as the current folder and no `--out`,
the default output folder would lie inside the bundle and the run is refused.

While a run lasts, the browser profile is a folder named
`.schrodingers-cop-gate-profile-…` beside the output folder. It holds the session of
the test account and is removed when the run ends. Where the folder above the output
folder cannot be written, as in the container example below, the temporary folder of the
system is used. If a run is killed, delete a profile folder that was left behind.

## Pipeline examples

Before deployment, against staging:

```yaml
- run: npx schrodingers-cop-gate run --bundle gate --env staging --base-url "$STAGING_URL" --out gate-out
  env:
    SCC_INPUT_1_EMAIL: ${{ secrets.TEST_USER_EMAIL }}
    SCC_INPUT_2_PASSWORD: ${{ secrets.TEST_USER_PASSWORD }}
```

After deployment and on a schedule, against production, without the steps that carry
side-effect risk:

```yaml
- run: npx schrodingers-cop-gate run --bundle gate --env production --mode post-deploy --out gate-out
```

With the container:

```
docker build -t schrodingers-cop-gate .
docker run --rm -v "$PWD/gate:/bundle:ro" -v "$PWD/gate-out:/out" \
  -e SCC_INPUT_1_EMAIL -e SCC_INPUT_2_PASSWORD \
  schrodingers-cop-gate run --bundle /bundle --env staging --base-url https://www.staging.example.com --out /out
```

The bundle is mounted read-only; the runner needs no write access to it.

## Simulation

`simulate` is experimental. It asks: what breaks if the red links are blocked?

1. It runs the journey once without blocking, and observes it as `run` does.
2. It takes the Red and Inconsistent endpoints that run code in the page or receive data
   from it. Passive and framed endpoints are not blocked.
3. If the page's own origin is among them, it says so and stops: blocking it would block
   the page. No blocked run is made.
4. Otherwise it runs the journey again with those endpoints blocked, through Playwright's
   own request routing (WebSockets are closed by Playwright's WebSocket routing), and
   compares that run with the first: did the journey stop, and are there more failed
   requests, console errors or uncaught exceptions?
5. If the blocked run shows breakage and more than one endpoint was blocked, each is
   blocked on its own in a further run, so the evidence names the one that breaks.

Each blocked endpoint is marked **Breaks** or **No observed breakage**, with the
evidence: blocked requests, the step the journey stopped at, and the counts.

The result is a simulation and says so in every artefact and on the result line. It is
written as `simulation.md` and `simulation.json` only: no recording, no CBOM, no diff and
no proposed baseline, and the runner refuses `simulation.json` as a baseline. The
observing connection stays passive; blocking is Playwright's. Console text and exception
messages are page content: only counts and one first line of at most 200 characters are
kept. Failed requests are kept as endpoint and error code.

The journey runs at least twice, and up to two more times than there are endpoints to
block. Steps with side-effect risk run each time in `pre-deploy` mode; use
`--mode post-deploy` to skip them.

## Network use

The runner makes the requests of the journey and one request for the preflight check
(`policy.json`, `preflight.endpoint`; switch it off with `--no-preflight`). With the
CNAME check on, it asks the system resolver, or the one given with `--dns-server`, for
the CNAME records of the first-party host names of the run (switch it off with
`--no-cname-check` or `cnameCheck: false`). It makes no other network call: no
telemetry, no update check, no upload of results.

## Security notes

- The runner starts Chromium with a DevTools port on the loopback interface, chosen by
  the browser, and connects only to `127.0.0.1`. A second connection observes; Playwright
  drives. Every command on the observing connection goes through the fixed allowlist of
  the core library: no cookie access, no request interception, and no script evaluation
  apart from one script that is part of the runner. That script, the integrity observer,
  runs in a world of its own in each page of the journey and reports which script and
  stylesheet elements carry an integrity attribute: the kind of element, its address
  without query string, and yes or no. The allowlist refuses any other source.
- Run the gate in a job without access to other secrets than the journey inputs. Any
  process on the same machine can reach a loopback DevTools port while the run lasts.
- Baselines, diffs and CBOMs list where data travels over weak connections. Treat the
  artefacts as confidential.
- `ruleset.json` in the bundle decides the verdicts, the PQ allowlist included. When it is
  not the rule set built into the runner, every summary says so in a note. Review a
  change to that file like a change to the policy.
- Text that comes from the page (element names in step descriptions, host names, error
  messages) is written to the log on one line with control characters removed, and to
  `summary.md` with Markdown syntax escaped.

## Troubleshooting

- `SCC_GATE_TRACE=1` prints the protocol traffic of the observing connection to standard
  error: method names and addresses without query string or fragment, no payloads. The
  paths of the addresses are in it, so keep a trace out of public logs.
- Exit code 3 on a runner you expect to work: check for a TLS-inspecting proxy and for
  an enterprise policy that disables post-quantum key agreement.
- Exit code 2 after a redesign: record the journey again in the extension and export a
  new bundle, or adjust the selectors in `journey.ts` by hand.

## Software bill of materials

`sbom/sbom.cdx.json` lists the components of the runner and `sbom/cbom.cdx.json` the
cryptography it uses itself, both in CycloneDX 1.7.
