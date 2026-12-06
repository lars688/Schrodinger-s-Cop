# Schrödinger’s Cop gate: Pass

- Environment: production (https://www.acme-shop.test)
- Mode: pre-deploy
- Vantage: ci-runner
- Started: 2026-12-06T11:28:56.872Z; duration 3.6 s
- Journey: 4 of 4 step(s) completed
- Preflight: PQ negotiated (X25519MLKEM768) with https://api.acme-shop.test/
- Run verdict: Red; 9 endpoint(s): 6 red (2 data-carrying), 0 unknown, 3 with PQ key exchange observed
- Page verdict: red
- Baseline: environment production, from recording 2debaf05-1388-4c4f-8a66-cd46495eeeab of 2026-12-06T12:28:37.515+01:00
- Status under NIST IR 8547 on 2031-01-01 (policy pack 2026.12.0): key exchange of endpoints 6 deprecated, 3 acceptable; statuses do not fail the gate
- Versions: runner 1.0.0, rule set 1.1.0, PQ allowlist 1, policy pack 2026.12.0, catalogue 2026.12.0, Chromium 159.0.8154.6

## Findings

None. The run matches the baseline.

## Exposure and priority

Shelf life: Not set (policy shelfLife). Mapping: not-set:P2 under-1:P3 1-to-5:P2 5-to-10:P1 over-10:P1 high-raises:yes.

Endpoints that receive page data over a connection without PQ key exchange (EXPOSURE-HNDL). Priority shows urgency; it does not change the gate result.

| Priority | Endpoint | Data tier | Rule | Why |
| --- | --- | --- | --- | --- |
| P2 | https://pay.cardgate.test:443 | medium | R-KEX-CLASSICAL | P2: shelf life not set. |
| P2 | https://collect.metrics.test:443 | medium | R-KEX-CLASSICAL | P2: shelf life not set. |

> The CNAME check is switched off, so first-party hosts on another organisation’s infrastructure are not reported.

---
One client, one network path, one moment: this shows what one browser negotiated when it was recorded, not everything a server supports.
Confidential: a recording is sensitive data. It lists the endpoints a site talks to and where data travels over weak connections.
The runner never changes a baseline. If this change is intended, review the proposed baseline artefact and commit it.
