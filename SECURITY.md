# Security policy

This policy is about vulnerabilities in Schrödinger’s Cop itself: the extension in
[extension/](extension/), the gate runner in [gate/](gate/) and the built archive in
[dist/](dist/).

## Supported versions

Security fixes go into the latest version only: the one on `main`, whose number is in
[extension/manifest.json](extension/manifest.json). Earlier versions get no fixes.
Update to the latest version before you report.

## Report a vulnerability

Report it in private, through GitHub:

1. Open the [Security tab](https://github.com/lars688/Schrodinger-s-Cop/security) of the
   repository.
2. Choose **Report a vulnerability**.

The direct link is <https://github.com/lars688/Schrodinger-s-Cop/security/advisories/new>.
You need a GitHub account. Only you and the maintainer can see the report.

Do not open a public issue, a pull request or a discussion for a vulnerability.

Please include:

- the part it is in, the extension or the gate runner, and its version. The version of
  the extension is under **Settings › About**
- the version of Chrome (`chrome://version`) or of Node.js, and your operating system
- the steps to reproduce it, or a proof of concept
- what an attacker gains from it

Reproduce it on a site you own, or on the fixture site in [test/](test/). Do not send a
recording or an export of a site that is not yours.

## What happens next

The project has one maintainer and gives no service level: see the
[disclaimer](docs/disclaimer.md). The aim is:

- a reply within 7 days to say that the report has arrived
- a fix in a new version when the report is confirmed
- a published GitHub security advisory that names you as the reporter, unless you prefer
  not to be named

Please keep the details private until the fix is released, or until 90 days after your
report, whichever comes first.

The project pays no bounty.

## In scope

Report these here:

- The extension stores, shows or exports something that the
  [privacy policy](docs/privacy.md) says it does not, such as a header value, a cookie
  value, a body or a full query string.
- A web page, a response or an imported recording file runs script in the side panel, or
  makes the extension send a debugger command that is not on the fixed list in
  [extension/core/protocol.js](extension/core/protocol.js).
- A site can make its own result look better than what the browser observed.
- The encryption of stored recordings or the passphrase protection is weaker than
  [Data at rest](docs/known-limits.md#data-at-rest) says.
- An input to the gate runner runs code, or reads or writes a file it was not given.
- The archive in [dist/](dist/) does not match the source.

## Not a vulnerability in this project

- **A finding about a website.** A red endpoint, a weak certificate or a missing Content
  Security Policy is a result about that site. Tell the owner of the site: a
  [contact pack](docs/features.md#labels-and-contact-packs) is made for that.
- **A wrong verdict.** A wrong verdict or a wrong label is a bug. Open an
  [issue](https://github.com/lars688/Schrodinger-s-Cop/issues), unless a site can cause
  it on purpose: that case is in scope.
- **Chrome or a dependency.** Report a vulnerability in Chrome to the Chromium project,
  and one in a dependency to its maintainers, unless it can be exploited through this
  project.
- **Someone who already runs code as you on the device.** Without passphrase protection
  the key of the stored recordings is in the same Chrome profile as the recordings. That
  limit is stated in the [privacy policy](docs/privacy.md).
