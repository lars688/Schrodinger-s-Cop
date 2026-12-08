# Read the outcome of a PQC check

[User guide](README.md) › Read the outcome

A recording shows which connections of a site used post-quantum cryptography (PQC) for
their key exchange. When it stops, the panel leads with a summary and folds everything
else away.

<img src="images/panel-result.png" alt="The summary after a recording: a dial with a red and a green part and the needle on red, Failed, 6 red and 3 green endpoints, the weakest link, 6 of 9 endpoints red because they were reached without PQC key exchange, 2 of 3 pages with a bad CSP, Export CBOM and Export SBOM" width="420">

## The outcome

| Outcome | When | What to do |
| --- | --- | --- |
| **Failed** | At least one endpoint is Red or Inconsistent | Open the red endpoints, start with the weakest link |
| **Needs investigation** | Nothing is red, but some endpoints are Intercepted (yellow): something between your browser and the site terminated TLS, and it is not on your trusted list | Find out what intercepts. See [TLS interception](features.md#tls-interception) |
| **Passed** | Every endpoint was judged, and every one is green | Keep the recording as a baseline and compare later ones with it |
| **Inconclusive** | Nothing is red or intercepted, but some endpoints could not be judged | Open them to see why, then record again |

Above the outcome a **dial** shows the endpoints by state, red first: red, intercepted,
not judged, green. Each colour takes the share of the arc that its endpoints are of all
endpoints, and the needle rests on the colour that decides the outcome. One red endpoint
among hundreds still shows as a thin red part, with the needle on it.

Under the outcome the same counts stand as numbers: **Red**, **Intercepted**, **Not
judged** and **Green**. A count that is not zero is a button. It opens the endpoint list
at those endpoints.

Then the card says why in one sentence and names the **weakest link**: one endpoint, what
it does in the page, what was observed, and the rule that made it red.

## The two numbers

- **Red endpoints**, of how many. When there are none, the tile counts the intercepted
  endpoints, the ones not judged, or the green ones instead. When some of the red
  endpoints are not protected today, a line with an open padlock says how many, for
  example “2 of 6 unprotected now: 1 without encryption · 1 with a certificate
  problem”. See [Unprotected now](#unprotected-now).
- **Pages with a bad CSP**, of how many pages. When there are none, it counts the pages
  with a good one. See [the CSP grade](#the-csp-grade).

Each number is a button. It opens the details at the list it counts.

### A third number: certificates with a block date

A third number shows only when there is something to count: **Certificates with a block
date**, of how many endpoints presented a certificate. It counts the endpoints whose
certificate was issued under a certificate authority (CA) key that a browser vendor has
announced it will block from a set date. The line under the number names the vendor and
the date, and says how many days after the recording that is.

The first such rule is from the Chrome Root Program: from 15 March 2027, Chrome 164 and
later plan to block a TLS server certificate that chains to a root in the Chrome Root
Store when a CA certificate in its chain has an ECDSA P-256 key. The key of the
certificate itself does not count. The rule, its date and its source are data in the
[policy pack](../policy/README.md), not code.

- The number is about the **certificate**, not the key exchange. A green endpoint can be
  counted, and it stays green. The outcome above does not move.
- The extension reports what it observed and what the vendor announced. It does not say
  that such a key is broken.
- **Read from the chain** means the browser gave the chain and the CA key was read from
  it. **Matched by issuer name** means only the name of the issuer was seen, and a CA
  certificate with that name is in another chain of the recording or in the policy pack.
  A name match is a pointer, not proof: check the chain the server sends.
- **Not read** means neither was possible. It says nothing about the certificate.
- The rule covers certificates that chain to a root in the Chrome Root Store. A CA that
  your organisation added to its own devices is not covered, and the extension cannot
  tell the two apart.

The number opens the endpoint list at those endpoints. Each has the flag
`R-CERT-CA-KEY`, and its row says which key, how it was read, what was announced and
where it is written.

**Export CBOM** and **Export SBOM** save the Cryptography Bill of Materials (CBOM) and
the software bill of materials (SBOM) of the frontend to your downloads folder straight
away. **How this is judged** spells out the rules on the card itself.
**Details** holds the endpoint list, the CSP section, the policy pack, the journey and
the log. **Advanced** holds the recording file, more export formats, Replay, Compare,
name and notes, and Delete.

## The state of an endpoint

<img src="images/panel-endpoints.png" alt="The endpoint list: five red endpoints, each with its host, its role chips, the rule R-KEX-CLASSICAL that made it red and the classical key exchange group X25519 instead of a PQC one" width="420">

Every endpoint is in exactly one state.

| State | Counts as | Meaning |
| --- | --- | --- |
| **Red** | Red | At least one connection ran without PQC key exchange, or was not protected at all |
| **Inconsistent** | Red | The endpoint negotiated a PQC key exchange group on some connections and a classical one, or TLS below 1.3, on others. The row gives the count of each |
| **Intercepted** (yellow) | Neither | The certificate came from a product that terminates TLS on your device or network and is not on your trusted list. The handshake seen was with that product, not with the endpoint |
| **Not observed** | Neither | No request showed a handshake, and at least one was answered without a connection: from a cache, by a service worker or from a prefetch |
| **Unknown** | Neither | No request showed a handshake and none was answered locally. The row says why: blocked, failed, cancelled, opaque or unfinished |
| **Green** | Green | PQ key exchange observed, and no red request |

Unknown is not a finding about the endpoint. A tracker that an ad blocker stopped shows
up this way.

### How a connection gets its colour

The first rule that matches decides. The rule that fired is shown with every endpoint and
every resource, next to the values that were observed.

| # | Condition | Verdict | Rule |
| --- | --- | --- | --- |
| 1 | `data:`, `blob:`, `about:` or extension address | Excluded | `R-NA` |
| 2 | `http:` or `ws:` | Red | `R-CLEARTEXT` |
| 3 | No TLS evidence | Unknown | `R-NOEVIDENCE` |
| 4 | Certificate error, or a security state other than secure | Red | `R-CERT` |
| 5 | TLS below 1.3 | Red | `R-TLS-OLD` |
| 6 | TLS 1.3 or QUIC with a key exchange group outside the PQ allowlist | Red | `R-KEX-CLASSICAL` |
| 7 | Key exchange group on the PQ allowlist | Green | `R-PQ-KEX` |

The PQ allowlist is `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.

<img src="images/panel-evidence.png" alt="One endpoint open: the rule R-KEX-CLASSICAL, red because TLS 1.3 ran with the classical key exchange group X25519 and no PQC, with the cipher and signature scheme, then the roles of the endpoint" width="420">

### Unprotected now

Red endpoints are not all red for the same reason, and the reasons are not equally
urgent.

- Most are **encrypted, with a classical key exchange** (`R-KEX-CLASSICAL`, or
  `R-TLS-OLD` for TLS below 1.3). What they carry can be recorded today and decrypted
  later.
- Some are **not protected today**: they were reached without encryption
  (`R-CLEARTEXT`), or over a connection with a certificate problem (`R-CERT`). Nothing,
  or nothing trustworthy, protects what they carry now.

An endpoint of the second kind has the tag **Unprotected now**, with an open padlock,
on its row. Hover over the tag, or open the row, to read which of the two it is. The
tile of red endpoints counts them, with the total, and leaves the line out when there
are none. Such an endpoint needs https and a certificate the browser accepts before
its key exchange can be judged at all, so its first fix option says that. The
**Protection** filter above the endpoint list narrows the list to these endpoints.

The tag is a word within red, not a state of its own:

- The endpoint is Red, or Inconsistent, as before, in the same red, and is counted once
  among the red endpoints.
- The outcome, the dial, the page verdict and the gate do not read it.
- The exports name the rule in a place of its own: a last column `unprotected_now` in
  the CSV files and the vendor ask list, and the property `unprotected-now` in the CBOM.
- The list still puts red endpoints that received data first. Among those, and among
  the red endpoints that received none, the unprotected ones come first.
- A request over http that the browser blocked as mixed content counts too, although
  nothing was sent: the rule looks at the address.

## The page verdict

A page is only as strong as the weakest connection that runs code in it or receives data
from it. The page verdict reads the colours of the endpoints through what each endpoint
does in the page. It leads the details. The first line that applies decides:

| Page verdict | When |
| --- | --- |
| **Red: Broken chain** | An endpoint that runs code or receives data is Red or Inconsistent |
| **Amber: Weak passive links** | Only framed or passive endpoints are Red or Inconsistent |
| **Grey: Evidence incomplete** | No endpoint is red, but one that runs code or receives data could not be judged |
| **Green: Chain holds** | Every endpoint that runs code or receives data negotiated PQC key exchange |

The outcome on the summary card stays Failed for Amber: the count of red endpoints is
always shown with it.

### Findings

Two findings are listed under the page verdict and on the rows.

| Finding | When | Why it matters |
| --- | --- | --- |
| `EXPOSURE-HNDL` | An endpoint that receives data is Red or Inconsistent | What it receives can be recorded today and decrypted later |
| `INTEGRITY-FUTURE` | An endpoint that runs code is Red or Inconsistent, unless every script from it is pinned with Subresource Integrity | Code that reaches the page over that connection is not protected against a future attacker |

An `EXPOSURE-HNDL` finding gets a priority from P1 to P3. It comes from how long you
said the data must stay confidential and from the data tier of the endpoint. See
[Shelf life and priority](features.md#shelf-life-and-priority).

## The CSP grade

Each page of the site, a top-level document or a frame of the site, gets a grade for the
Content Security Policy it sent.

| Grade | When |
| --- | --- |
| **Bad** | No enforced policy (none at all, or Report-Only only), or an enforced policy with a high-severity or syntax finding from CSP Evaluator |
| **Good** | Any other enforced policy |

<img src="images/panel-csp.png" alt="The Content Security Policy section: a red, grey or green badge for each document, red first, and a red page opened to show why it is red, its policy and the findings of CSP Evaluator" width="420">

Frames of other parties are listed with a grey **Not counted** badge: their policy is
graded but not counted. The rows are sorted red, then grey, then green, and a red or grey
row opens to say why. A grade is about the policy the page sent, not a judgement of the
site.

## What changes the outcome, and what does not

Only the key exchange evidence decides a colour and the outcome. Everything else is
context that helps you decide what to do first:

- Certificates, signature schemes, their lifetimes, and a block date for the CA key
  above a certificate
- The Content Security Policy and its grade
- Subresource Integrity
- The status of an algorithm under a policy profile
- Priority, roles and data tiers
- The tag “Unprotected now” on a red endpoint
- Labels you add

None of them ever changes a colour or the outcome.

## What the outcome tells you, and what it does not

- It tells you what **this browser** negotiated on **this network** at **this moment**,
  for the pages **you opened**.
- **Passed** does not mean the site is safe, or that it meets a standard. It means every
  endpoint you reached used PQC key exchange. Authentication is still classical on the
  public web, and the extension flags it.
- **Failed** does not always point at the server. Antivirus software, a TLS-inspecting
  proxy or a browser policy that switches the hybrid groups off gives the same picture.
  The preflight check and the interception flag exist to tell these apart.
- No status is a claim of compliance. The policy pack shows the status of an algorithm
  **under a profile, on a date**.

[Known limits](known-limits.md) has the complete list.

## From outcome to action

1. **Open the red endpoints.** Reds come first in the list, and among them the ones that
   received cookies, credentials or a request body. In each of the two groups, the
   endpoints tagged **Unprotected now** come first: they have no encryption, or a
   certificate problem, today. The row with the **Weakest link** chip is the one the
   summary named.
2. **Read the owner and the fix options** on each row. For an endpoint that is
   unprotected now, the first option is about that: serve it, or load it, over https,
   or serve a certificate the browser accepts. For your own endpoints: enable
   PQC hybrid key exchange. For a third party that runs code: pin it with Subresource
   Integrity, host it yourself or remove it. For one that receives data: route it
   through an endpoint of your own, send less, ask the vendor or remove it.
3. **Send the vendors their list.** The **Vendor ask list** export groups the third-party
   endpoints a vendor has to act on by organisation: a weak key exchange, or a
   certificate under a CA key with a block date. A **contact pack** on a row gives an
   evidence summary for one endpoint.
4. **Record again and compare.** The Compare tab shows which endpoints were added,
   removed or changed between two recordings of the same domain.
5. **Keep it that way.** Export a gate bundle and let the
   [gate runner](../gate/README.md) fail the build when a new or newly red endpoint
   appears.

Next: [Features](features.md)
