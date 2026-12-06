# Disclaimer

[User guide](README.md) › Disclaimer

Last updated: 5 December 2026.

Schrödinger’s Cop shows which connections of a website used post-quantum cryptography
(PQC) for their key exchange, and exports what it saw, for example as a Cryptography Bill
of Materials (CBOM).

This page says in plain words what you can and cannot rely on. The binding text is the
[licence](../LICENSE). Where this page and the licence differ, the licence decides.

## No warranty

Schrödinger’s Cop is free, open-source software under the MIT licence. It is provided
“as is”, without warranty of any kind. As far as the law allows, its authors are not
liable for any claim, damage or loss that follows from the software, from a result it
shows, or from the use of either.

Some countries do not allow every one of these limits for consumers. Where that is so,
the limits apply only as far as the law of that country allows.

## A result is an observation

- A recording shows what **one browser** negotiated on **one network** at **one
  moment**, for the pages **you opened**. Another browser, network or day can give
  another result. [Known limits](known-limits.md) lists what a recording cannot show.
- A result is **not** a security assessment, a penetration test, an audit or a
  certification. **Passed** does not mean a site is secure. **Failed** does not mean
  the site is at fault: antivirus software, a proxy or a browser policy on your side can
  give the same picture.
- A result is **not legal, regulatory or compliance advice**. A status under a policy
  profile is a reading of a public document on a date. The document itself decides, and
  such documents change. No status is a claim that a site meets a rule.
- Owner names, vendor names, roles, priorities and fix options are derived from
  hostnames, certificates and what the page did. They are suggestions and can be wrong.

Check a result before you act on it, send it to a supplier, or say something in public
about a site that is not yours.

## Your responsibility

- **Only record a site you are entitled to test.** Starting a recording reloads the
  tab. A replay repeats the recorded steps on the live site, with your session: look at
  what a journey does before you replay it.
- **You decide what is recorded, kept and shared.** Recordings and exports stay on your
  device until you export them. They show where data travels over weak connections, and
  the journey keeps the labels of the elements you clicked, which can include personal
  data that a page showed. The developer never receives any of it. If you record for an
  organisation, or the pages show other people’s data, the data-protection rules that
  apply to you apply to these files too.
- **Follow the rules of your workplace** before you install an extension that uses the
  `debugger` permission on a work device.

## No affiliation

Schrödinger’s Cop is an independent project. It is not affiliated with, endorsed by or
sponsored by NIST, the European Union or any of its bodies, Google, Cloudflare, the
OWASP Foundation or CycloneDX, Microsoft, Mozilla, or any site, vendor or product that
appears in a recording or in the list of TLS-inspection products. Names and trademarks
belong to their owners and are used only to say what was observed or which document a
status comes from.

The default address of the optional preflight check is a public page operated by
Cloudflare. You can change the address or switch the check off. See
[Privacy](privacy.md).

## Support

Help is given through the [issue tracker](https://github.com/lars688/Schrodinger-s-Cop/issues)
when time allows. There is no service level and no promise of a fix, an update or
continued availability.

Next: [Support](support.md)
