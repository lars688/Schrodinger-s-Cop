# FAQ: PQC readiness, the CBOM and the gate

[Home](Home.md) › FAQ

Quick answers about checking your website’s post-quantum cryptography (PQC) readiness
with Schrödinger’s Cop, and about the Cryptography Bill of Materials (CBOM) it exports.

**What does the cop check, exactly?**
Whether each connection of the site negotiated PQC hybrid key exchange: a classical
group combined with ML-KEM, such as `X25519MLKEM768`. That protects the traffic against
harvest-now-decrypt-later. It is about key exchange only: for now, almost every
certificate on the public web is classical, and the cop flags authentication separately.

**What is in the CBOM?**
The cryptography every endpoint of your recorded journey used, with its verdict and
policy status, as a CycloneDX 1.7 file. Choose **Export CBOM** on the result. The gate
runner writes one per run as `run.cbom.json`. Like every export, it is confidential.

**My first recording is mostly red. Did I do something wrong?**
No. Most sites start there today, because most of their vendors have not switched yet.
Your first recording is your starting line. Name it, keep it, and compare the next ones
with it. See [Track your maturity](Track-Your-Maturity.md).

**The gate passed, but the summary says the run verdict is red. Which is it?**
Both, and both are true. The gate passes when nothing got worse than the approved
baseline: you are on the right path. The run verdict says how far you still have to go.
See [Build your own pipeline](Build-Your-Own-Pipeline.md#step-5-read-the-result).

**How long until we are all green?**
It depends mostly on your vendors. Your own hosts can often switch in one change at the
edge; third parties take months. Track the trend and celebrate each step.

**Does green mean the site is quantum-safe?**
Green means PQC key exchange was observed on that connection, by this browser,
on this network, at that moment. It says nothing about authentication (certificates are
still classical on the public web), and it is not a certification.

**Why is an endpoint grey (Unknown)?**
The browser gave no TLS result for it: an ad blocker or security product blocked it, it
failed, or it was cancelled. The row says which. Record again from a clean profile.

**Why is everything yellow?**
Something between your browser and the site terminates TLS and is not on your trusted
list. Read [Interceptors](Interceptors.md) before you change the list.

**Can I compare recordings of two different domains?**
No. Compare works on two recordings of the same target domain. Use a consistent journey
so that the comparison is fair.

**How long are recordings kept?**
90 days by default. Set **Settings › Delete recordings after this many days** to `0` to
keep them until you delete them, or export the recording file. See
[Snapshots and compare](Snapshots-and-Compare.md#how-to-take-a-good-snapshot).

**Does the gate send anything anywhere?**
No telemetry, no upload. It makes the requests of the journey, one preflight request, and
(unless switched off) CNAME lookups of your first-party host names.

**Can the pipeline place real orders in production?**
Steps with side-effect risk are left out of the script by default, and `post-deploy` and
`scheduled` modes skip them even when included. Use a test account for every input.

**Our CI fails with exit code 3.**
The runner could not negotiate PQC key exchange with the preflight address, so it did not
run the journey. Usually a TLS-inspecting proxy on the CI network. See
[Interceptors](Interceptors.md).

**Is a recording sensitive?**
Yes. It lists where data travels over weak connections. Every export says so. Share it
like you would share a penetration test report.

**Where is the full reference?**
In the [user guide](https://github.com/lars688/Schrodinger-s-Cop/blob/main/docs/README.md),
the [gate runner README](https://github.com/lars688/Schrodinger-s-Cop/blob/main/gate/README.md)
and [known limits](https://github.com/lars688/Schrodinger-s-Cop/blob/main/docs/known-limits.md).
