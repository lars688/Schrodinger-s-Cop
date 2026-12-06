# Use cases: PQC readiness and the CBOM, role by role

[Home](Home.md) › Use cases

Six people, six questions about post-quantum cryptography (PQC) on their website, and
the shortest way to an answer for each, from a pipeline gate to a Cryptography Bill of
Materials (CBOM). Pick the one that sounds like you.

---

## 🧑‍💻 1. “Did my release add a weak link?”

**Who:** a developer or tech lead shipping a web app.
**Goal:** no new third party slips into production over a classical connection.

1. Record the checkout journey once, export the **gate bundle**, commit it as `pq-gate/`.
2. Add the [workflow](Build-Your-Own-Pipeline.md#step-4-add-the-workflow) on pull requests,
   against staging.
3. When it fails, read `summary.md`: the endpoint, its role, the rule.
4. Fix it, or approve the proposed baseline in the same pull request as the feature.

**Good looks like:** a green gate on every pull request, and baseline changes that are
reviewed with the code that caused them.

---

## 🛡️ 2. “Where do we stand on PQC, and are we getting better?”

**Who:** a CISO, security lead or architect who owns the PQC migration.
**Goal:** a trend, not a one-off score.

1. Run the gate every night against production ([pipeline](Build-Your-Own-Pipeline.md)).
2. Append the counts to `pq-trend.csv` ([how](Track-Your-Maturity.md#collect-the-pqc-trend-automatically)).
3. Each quarter, compare the first and last snapshot and export the comparison.
4. Report the [maturity step](Track-Your-Maturity.md#a-simple-pqc-maturity-model) you are on,
   the red that is left, and who owns it.

**Good looks like:** the gate green week after week, and the red count falling in steps.
Remember: green means you are on the right path. Done takes time.

---

## 🤝 3. “Which vendors do we need to chase?”

**Who:** vendor management, procurement, or a product owner with many integrations.
**Goal:** a clear, polite ask to each vendor, backed by evidence.

1. Record the journeys where vendors appear: product pages, chat, payment, analytics.
2. Export **Advanced › More export formats… › Vendor ask list (CSV)**: weak third-party
   endpoints grouped by organisation, with hosts, roles, rule IDs and request counts, no
   payload.
3. For one endpoint, open its row and use the **contact pack** (with an optional
   `security.txt` lookup) for an evidence summary to send.
4. Watch **History › By organisation** shrink as vendors deliver.

**Good looks like:** every weak vendor asked, with a date, and fewer organisations on the
list each quarter.

---

## 🌐 4. “Did our CDN / load balancer change actually work?”

**Who:** a platform or infrastructure engineer.
**Goal:** proof that the first-party edge now negotiates PQC hybrid key exchange everywhere.

1. Record the journey **before** the change and name it `Before edge change`.
2. Switch on PQC hybrid key exchange (for example `X25519MLKEM768`) at the edge.
3. Record the same journey again, `After edge change`.
4. **Compare** them: your hosts should move **Red → Green**, with the key exchange
   group going from `X25519` to `X25519MLKEM768`.

Watch for **Inconsistent**: some connections PQC, some classical. That is usually one
edge node, region or protocol (QUIC versus TCP) that lags behind.

**Good looks like:** no first-party endpoint red or inconsistent, which is
[maturity step 3](Track-Your-Maturity.md#a-simple-pqc-maturity-model).

---

## 📋 5. “We need a CBOM as evidence for an audit or a customer questionnaire.”

**Who:** compliance, risk, or a sales engineer answering a security questionnaire.
**Goal:** a factual, reproducible description of the cryptography the site uses.

1. Record the relevant journeys from a clean profile and network.
2. Export the **CBOM** (CycloneDX 1.7, the cryptography of every endpoint, with
   verdicts and policy status) and the **frontend SBOM**.
3. Keep the **recording file**, encrypted with a passphrase, as the raw evidence.
4. Describe policy readings as *status under NIST IR 8547 on a date*, never as
   “compliant”.

**Good looks like:** an answer that says what was observed, by which client, on which
network, at which moment. That honesty is what makes it credible.

---

## 🧭 6. “Why is everything red (or yellow) on my work laptop?”

**Who:** anyone recording from a corporate network.
**Goal:** know whether it is the site or the network.

1. Read the outcome. **Needs investigation** means an untrusted interceptor.
2. Record the same journey from a clean network (mobile hotspot, home) and **Compare**.
3. If only the corporate recording is red, the interceptor is the weak link, not the
   site. Read [Interceptors](Interceptors.md).

**Good looks like:** you know which leg you are judging, and your baselines are always
recorded without inspection.

---

Missing your use case? [Open an issue](https://github.com/lars688/Schrodinger-s-Cop/issues)
and describe it. See [support](https://github.com/lars688/Schrodinger-s-Cop/blob/main/docs/support.md).
