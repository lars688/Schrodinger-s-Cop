# Cryptographic policy pack

`policy-pack.json` is the reviewed data the extension and the gate runner use to name and
judge the cryptography they observe: TLS key exchange groups, signature schemes, ciphers,
protocol versions, certificate algorithm OIDs and curves, plus the profiles that give each of
them a status. It also holds the dated rules browser vendors announced for CA keys
(`trustPrograms`) and the CA certificates known to have such a key (`caKeys`). `policy-pack.schema.json` is its JSON Schema. `sources/` holds the registry files
the IANA entries were taken from, with LF line endings; their sha256 and dates are recorded in
`sources[]` of the pack.

`keyBits` on a curve, and on the Ed25519 and Ed448 OIDs, is the public key size certificate
agility reports. The values were carried over unchanged from the code that held them before
the pack. They follow from the curve definitions: SEC 2 for the NIST and secp curves, RFC 5639
for the brainpool curves, and RFC 8032 §5.1.5 and §5.2.5 for the 32-byte and 57-byte EdDSA
public keys.

The extension never fetches policy data. The pack is bundled at build time into
`extension/core/data/policy-pack.generated.js` and read from there.

## Class and status

Every entry has a **class**: `classical`, `pq`, `hybrid`, `symmetric` or `unknown`. The class
alone decides the colour the extension shows. A class comes only from human review, recorded
in `review` (`by`, `date`, `basis`). An entry nobody has reviewed has `review: null` and
must be `unknown`; the schema enforces that. Only a `pq` or `hybrid` group may have
`kexCounts: true` (counts as PQ key exchange).

A **status** (`acceptable`, `deprecated`, `disallowed`, `not-assessed`) is what one profile
says about an entry at one date. Status never changes a colour. The extension shows it as
"Status under NIST IR 8547 on 2031-01-01: Deprecated", never as a pass or fail.

IANA's **Recommended** column (`iana.recommended`: Y, N, D or empty) is an IETF endorsement.
It is kept as a field of its own and is never read as a class.

## How profile rules are evaluated

A profile (for example `nist-ir-8547`) is a primary document and a list of rules. For one
observation at one date:

1. An entry the pack does not hold, or holds as `unknown`, is not assessed.
2. Otherwise the rules are read top to bottom. A rule applies when its `appliesTo` matches
   (kind, and any of class, family, names, kexCounts) and its `from` date, if any, has come.
3. The last rule that applies decides the status. When none applies, the status is
   `not-assessed`.

Every rule needs a citation with `document` and `section` (and optionally `table` and
`note`). The schema rejects a rule without one.

## Trust programs and CA keys

A browser vendor can announce a date from which its browser blocks certificates under a
kind of CA key. That is not a status under a profile: it is a decision of one vendor for
one product, with one date. It has a section of its own.

`trustPrograms[]` holds one entry per vendor program: `id`, `title`, `product` (the word
the panel uses, such as Chrome), `scope` (what the rule covers and what it leaves out, in a
sentence the panel shows), the `document` it comes from, and `rules`. A rule has:

- `appliesTo`: `kind` is `ca-key`, the only kind that is read, with `family` and `curve`
  lists. A CA certificate matches when its key is in every list the rule gives.
- `from`: the date in the announcement, `YYYY-MM-DD`.
- `status`: `disallowed`, the only value. The panel says “plans to block” before the date
  and names the date after it; it has no words for a softer stage, so the schema allows
  none.
- `citation`: `document` and `section`, and a `note` that gives the rule in a sentence.

`caKeys[]` lists CA certificates a rule applies to, for endpoints whose chain the browser
does not give. An entry has the `name` (the subject common name, which is what the browser
reports as the issuer of a certificate), the `organisation`, the `family` and `curve` of its
key, its `issuer`, the `sha256` fingerprint of the certificate it was read from, and a
`source` that says where and when it was read. Add an entry only from a certificate you
read yourself, with its fingerprint. One entry per name.

The extension matches by name, and says so: “matched by issuer name”. A name is not a key.
Remove an entry when its CA reissues under the same name with a key no rule applies to.

Neither section changes a colour. A pack without them is valid, so a recording stamped
with an older pack still reads. To add a program or change a date: edit the pack, add the
announcement to `sources[]`, bump `packVersion`, and run `node scripts/policy-validate.mjs`
and `node scripts/policy-bundle.mjs`. The registry refresh does not touch these sections.

## Versions

`packVersion` is `YYYY.MM.N`. Any change to the pack bumps it: in the same month N goes up by
one, in a new month it becomes `YYYY.MM.0` of that month. Set `published` to the date of the
change. `allowlist.version` is bumped separately, whenever the set of groups with
`kexCounts: true` changes.

## Registry refresh

`.github/workflows/policy-refresh.yml` runs `node scripts/policy-refresh.mjs` every Monday
(and on demand). The script fetches the IANA TLS Supported Groups and SignatureScheme CSVs,
the date of the IANA TLS registry, and the CycloneDX cryptography registry, then:

- adds each new assigned IANA entry as `class: "unknown"`, `review: null`, `cyclonedx: null`
  (groups also `aliases: []`, `kexCounts: false`);
- updates only the `iana` fields of an existing entry IANA changed; its class stays;
- keeps an entry IANA no longer lists, and reports it;
- updates `sources[]` and the files in `sources/`, bumps `packVersion`, rebundles;
- writes the pull request body listing all of this.

It never sets a class other than `unknown`. Local use: `npm run policy:refresh -- --dry-run`
prints what would change; `--offline <dir>` reads the four input files from a directory.

### Reviewing a refresh pull request

- [ ] For each new entry, classify it from a primary document (an RFC, a NIST FIPS or SP, the
      defining draft), or leave it `unknown` if no document settles it.
- [ ] For each entry you classify, set `review.by`, `review.date` and `review.basis` (document
      and section) and fill `cyclonedx` with names from the CycloneDX registry.
- [ ] Never derive a class from IANA's Recommended column.
- [ ] If the set of groups with `kexCounts: true` changes, bump `allowlist.version`.
- [ ] For changed IANA fields, check the class still holds. For a renamed group, consider
      adding the old name to `aliases`, since the extension looks groups up by name.
- [ ] For entries IANA no longer lists, decide whether to keep them.
- [ ] Run `node scripts/policy-bundle.mjs`, `node scripts/policy-validate.mjs` and `npm test`.

### Classifying an unknown entry

1. Find the document that defines the code point (the IANA Reference column points to it).
2. Decide the class from what the construction is: `classical` (RSA, ECDH, ECDSA, EdDSA and
   the like), `pq` (only a PQ algorithm, such as ML-KEM or ML-DSA), `hybrid` (a classical and a
   PQ part combined), `symmetric`. Leave it `unknown` when the document does not settle it.
3. For a group, set `kexCounts: true` only for a `pq` or `hybrid` group built on a standardised
   PQ algorithm, and bump `allowlist.version`.
4. Write `review` with your handle, the date and the basis, citing document and section.
5. Bump `packVersion` and `published` if the pull request does not already do so.

## Bundling

After any change to `policy-pack.json`:

```
node scripts/policy-bundle.mjs           # or: npm run policy:bundle
node scripts/policy-bundle.mjs --check   # fails when the bundled copy differs
```

`npm run build` stops when the bundled copy differs from the pack. Changes under `policy/`, the bundled file and
`extension/core/crypto-policy.js` need review by the code owner (`.github/CODEOWNERS`).
