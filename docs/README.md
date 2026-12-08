# Schrödinger’s Cop user guide: PQC checks and CBOM export

Schrödinger’s Cop is a Chrome extension that records which servers a website makes your
browser reach while you use it, and whether each connection used post-quantum
cryptography (PQC) for its key exchange. When you stop, it tells you whether the
recording failed, needs investigation, passed or was inconclusive, and shows the evidence
behind that. It exports what it saw as a Cryptography Bill of Materials (CBOM) and a
software bill of materials (SBOM) of the frontend.

## Start here

| Page | What it answers |
| --- | --- |
| [Purpose](purpose.md) | Why a website needs PQC key exchange, who the extension is for, and what it does not claim |
| [Getting started](getting-started.md) | Install it, read the first-run notice, make your first PQC recording |
| [Read the outcome](outcome.md) | Failed, Needs investigation, Passed, Inconclusive: what each means, the colours, the page verdict and what to do next |
| [Features](features.md) | Everything the side panel does, from the PQC verdict of each endpoint to the CBOM export, section by section |
| [Privacy](privacy.md) | What a recording stores, what it never stores, and where the data lives |
| [Disclaimer](disclaimer.md) | What you can and cannot rely on: no warranty, a result is an observation, your responsibility, no affiliation |
| [Support](support.md) | Common questions, and how to report a problem |

## In one minute

1. Open the site you want to check in a tab.
2. Open the side panel from the toolbar icon and press **Start recording this tab**.
3. Use the site the way a visitor does: sign in, search, fill in a form, start a checkout.
4. Press **Stop**.

<img src="images/panel-result.png" alt="The side panel after a recording: a dial with a red and a green part, Failed, 6 red and 3 green endpoints, the weakest link, 6 of 9 endpoints red because they were reached without PQC key exchange, 2 of 3 pages with a bad CSP, and the Export CBOM and Export SBOM buttons" width="420">

The pictures in this guide show a made-up shop served on the author’s machine, never a
real site.

## Reference

These documents go deeper. They are written for people who build on the extension or
need to know exactly what a recording can and cannot show.

| Document | Content |
| --- | --- |
| [Known limits](known-limits.md) | What the extension cannot see or do, and why. Read it before you rely on a recording or send one to a supplier |
| [Project README](../README.md) | The rule tables in full, the install steps for the archive, and how to develop and test |
| [Gate runner](../gate/README.md) | Run a recorded journey in a pipeline and fail the build on a new or newly red endpoint |
| [Policy pack](../policy/README.md) | Where the classes and statuses of the algorithms come from |
| [Requirements trace](requirements-trace.md) | Every requirement, where it is implemented and which test covers it |
| [CX and UX principles](ux-principles.md) | What the experience has to be: the principles, the requirements that can be checked, and the measures |
| [Design system](design-system.md) | How the side panel is built: tokens, components, patterns, words and accessibility rules |
| [Improvement mapping](improvement-mapping.md) and [WP10 mapping](wp10-mapping.md) | Design records of the later work packages |
