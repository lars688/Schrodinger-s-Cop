# Purpose: why check a website for PQC

[User guide](README.md) › Purpose

## The problem

Encrypted traffic that is recorded today can be decrypted later, once a large enough
quantum computer exists. Post-quantum cryptography (PQC) is built to resist such a
computer. The part of a TLS connection that is exposed to this is the key exchange. A
connection that used a **PQC hybrid key exchange**, such as `X25519MLKEM768`, is
protected against it. A connection that used a classical key exchange is not, however
strong the rest of it is.

A website is not one server. A single page pulls in scripts, stylesheets, fonts,
analytics, a payment widget, a chat frame, each from a server of its own, and each of
those makes its own TLS connection. The site owner controls a few of them. The rest
belong to vendors.

So the question “is this site ready for PQC?” has no answer at the front door. A page
is only as strong as the weakest connection that runs code in it or receives data from
it.

## What the extension does about it

It watches one browser tab while you use a site, and answers:

- **Which servers did my browser reach?** Every endpoint, including the ones a tag
  manager or a vendor script pulled in.
- **Which connections used PQC key exchange?** Each endpoint is green, red, or in a
  state that says why it could not be judged.
- **What does each endpoint do in the page?** Runs code, receives data, sits in a
  frame, or only serves images and fonts. A weak connection matters more for the first
  two.
- **Who operates it, and what can be done?** First party or vendor, with the options
  for a fix.
- **What does the site consist of?** A Cryptography Bill of Materials (CBOM) and a
  software bill of materials (SBOM) of the frontend, in one click each.

It does this by observing, not by probing. It does not scan the servers of a site: it
reads what your browser negotiated on the connections the site caused anyway. The two
requests the extension can make itself, a check of your own browser before a recording
and a `security.txt` lookup you ask for, are described in [Privacy](privacy.md).

## Who it is for

- **Site owners and developers** who need an inventory of what their pages load and
  where the weak links are.
- **Security and risk teams** who track the move to PQC and need evidence per site, not
  a questionnaire. The CBOM gives that evidence as an inventory of the cryptography each
  connection used.
- **People who manage vendors**, who need a list of what to ask each third party for,
  with hostnames and rule IDs and no payload.
- **Testers and auditors** who want a repeatable journey, a comparison between two
  recordings, and a gate that fails a build when a new weak endpoint appears.

## What it does not claim

- **One client, one network path, one moment.** A recording shows what one browser
  negotiated when it was recorded. It does not show everything a server supports, and
  another network can give another result.
- **Green is about key exchange only.** It means “PQ key exchange observed”. It says
  nothing about authentication: certificates on the public web are still classical, and
  the extension flags that separately.
- **Only what you opened is checked.** A page you did not open and a script that loads
  after a click you did not make are not in the recording.
- **No site is called compliant.** The extension shows the status of each algorithm
  under a profile you pick (NIST IR 8547 or the EU PQC roadmap) on a date you pick. That
  is a reading of the profile, not a statement that a site meets a rule.
- **It is not a vulnerability scanner.** It does not test for flaws, and it does not
  intercept, block or rewrite requests or page content.
- **It is not an assessment or advice.** A result is an observation. It is not a
  security audit, a certification or legal advice.

The full list is in [Known limits](known-limits.md), and what you can rely on is in the
[Disclaimer](disclaimer.md).

## The name

Schrödinger’s cat is in both states until someone looks. So is a site: ready and not
ready, until the connections are observed. The cop looks. The icon is that cat on duty,
one eye open and one crossed out.

Next: [Getting started](getting-started.md)
