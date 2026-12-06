# Reading the colours: what your PQC results mean

[Home](Home.md) › Reading the colours

The cop uses few colours, and each one means one thing: has this connection moved to
post-quantum cryptography (PQC) for its key exchange, or not yet? Only the **key exchange
evidence** decides a colour. Certificates, CSP, Subresource Integrity, policy status,
priority and labels add context, but never change a colour or the outcome.

## The colours of an endpoint

| Colour | State | What it means | How you should feel |
| --- | --- | --- | --- |
| 🟢 Green | **Green** | PQ key exchange observed (for example `X25519MLKEM768`), and no red request | 🎉 Good. This connection is already protected against harvest-now-decrypt-later |
| 🔴 Red | **Red** | Classical key exchange, TLS below 1.3, a certificate error, or plain `http:` | 🛠️ Work to do. Look at the rule and the owner |
| 🔴 Red | **Inconsistent** | PQC on some connections, classical on others | 🛠️ Usually one edge or region lags behind |
| 🟡 Yellow | **Intercepted** | Something between you and the site terminated TLS and is not on your trusted list | 🔍 Investigate first. See [Interceptors](Interceptors.md) |
| ⚪ Grey | **Unknown** / **Not observed** | No TLS evidence: blocked, failed, cached, served by a service worker | 🤷 Not a finding. Record again, cleaner |

The rule that fired is always shown next to the values that were observed, so you never
have to take the colour on faith.

| Rule | Colour | Meaning in plain words |
| --- | --- | --- |
| `R-PQ-KEX` | Green | A PQC hybrid group (an ML-KEM hybrid such as `X25519MLKEM768`) was negotiated |
| `R-KEX-CLASSICAL` | Red | TLS 1.3, but a classical group such as `X25519` |
| `R-TLS-OLD` | Red | TLS 1.2 or older |
| `R-CERT` | Red | The certificate was rejected or the connection was not secure |
| `R-CLEARTEXT` | Red | `http:` or `ws:`: no encryption at all |
| `R-NOEVIDENCE` | Unknown | The browser gave no TLS result for it |
| `R-INTERCEPTED` | Yellow | TLS terminated by an untrusted interception product |

## The outcome of a recording

| Outcome | When |
| --- | --- |
| **Passed** | Every endpoint was judged, and every one is green |
| **Failed** | At least one endpoint is Red or Inconsistent |
| **Needs investigation** | Nothing is red, but some endpoints are Intercepted |
| **Inconclusive** | Nothing is red or intercepted, but some endpoints could not be judged |

## Not every red weighs the same

What an endpoint *does in the page* decides how much a red matters. The chips on each
row say it: **Runs code**, **Receives data**, **Framed** or **Passive**. A red analytics
endpoint that receives your visitors’ data is more urgent than a red image host.

| Page verdict | When |
| --- | --- |
| Red: **Broken chain** | Something that runs code or receives data is red |
| Amber: **Weak passive links** | Only framed or passive endpoints are red |
| Grey: **Evidence incomplete** | Nothing red, but an important endpoint could not be judged |
| Green: **Chain holds** | Everything that runs code or receives data negotiated PQC key exchange |

Two findings point at the real risk: `EXPOSURE-HNDL` (data that can be recorded today
and decrypted later) and `INTEGRITY-FUTURE` (code reaching the page over a weak
connection).

## 🟢 Green means you are on the right path to PQC

Each green endpoint is real progress you can point to. Celebrate them! Then keep three
things in mind:

- **Green is about key exchange.** It says nothing about authentication: certificates on
  the public web are still classical, and the cop flags that separately.
- **Green is for this browser, this network, this moment.** Another client or network
  can negotiate something else.
- **A green gate is not a green site.** The gate runner passes when nothing got *worse*
  than the approved baseline, even while the run is still red. That is by design: it
  keeps you on the path while you climb. The destination is an all-green run, and on a
  real site that takes time. See [Track your maturity](Track-Your-Maturity.md).

The full rule set and every state are in
[Read the outcome](https://github.com/lars688/Schrodinger-s-Cop/blob/main/docs/outcome.md)
in the user guide.
