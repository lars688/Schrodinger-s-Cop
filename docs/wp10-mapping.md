# WP10 mapping: where crypto is classified today, and how each place will read the policy pack

Status: written as step 1 of WP10 (§2.1 "Read before you build") on 5 December 2026 against
`main` at `262f8d4`. Lars approved it with decisions D1 to D11 the same day, and it is now
built. Differences from this plan: site T10 was missed and added; `meta.policy` became
`meta.cryptoPolicy` and holds an excerpt of the pack rather than a table of readings (§6);
re-evaluation judges every stored request again (`reevaluateRecording`); §8 (the
`/.well-known/crypto-agility.json` file) is not built.

## 1. Sources fetched and checked

All fetched on 5 December 2026. Nothing below is typed from memory.

| Source | Fetched from | Version seen | What was checked |
| --- | --- | --- | --- |
| IANA TLS Supported Groups | `iana.org/assignments/tls-parameters/tls-parameters-8.csv` | registry file updated 2026-11-05 | Columns `Value, Description, DTLS-OK, Recommended, Reference, Comment`. 63 assigned entries. |
| IANA TLS SignatureScheme | `.../tls-signaturescheme.csv` | same file date | Columns `Value, Description, Recommended, Reference, Comment`. 52 assigned entries. |
| IANA TLS Cipher Suites | `.../tls-parameters-4.csv` | same file date | Columns `Value, Description, DTLS-OK, Recommended, Reference, Comment`. Value is a byte pair such as `"0x13,0x01"`. |
| CycloneDX cryptography registry | `CycloneDX/specification` `schema/cryptography-defs.json` | `lastUpdated` 2026-02-24 | 104 algorithm families with `standard` and `variant` (`pattern`, `primitive`), 15 curve sets. **It carries no quantum class or status**, so the pack's `class` cannot come from it. |
| NIST IR 8547 (final) | `nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf` | October 2026 | §3.2.1 (hybrid key establishment), §4.1.1 Table 2 and 3, §4.1.2 Table 4 and 5, §4.1.3 Table 6, 7, 8 and footnote 4, §4 opening (TLS 1.3 by 2 January 2030). |
| EU PQC roadmap, Part 1 | `ec.europa.eu/newsroom/dae/redirection/document/117507` | Version 1.1, 11.06.2025 | §4 (hybrids, the end-2030 and end-2035 limits) and the timeline. |
| EU roadmap FAQ | `.../document/132120` | 15.04.2026 | §3.4: the workstream keeps no list of recommended algorithms. |

What the check found:

- Every group and signature scheme already in `extension/core/data/tls-names.js` matches IANA by value and name. The code's allowlist values `0x11EC`, `0x11EB` and `0x11ED` are IANA 4588, 4587 and 4589, reference RFC 10024.
- IANA now marks `X25519Kyber768Draft00` as **(OBSOLETE)** with `Recommended = D`. "D" (discouraged) is a third value, so the pack's `ianaRecommended` field must allow `Y`, `N`, `D` and empty, not a boolean.
- IANA lists groups the code does not know yet:
  - pure ML-KEM: `MLKEM512`, `MLKEM768`, `MLKEM1024` (512 to 514);
  - more hybrids: `SecP256r1MLKEM512`, `MLKEM512X25519`, `curveSM2MLKEM768`, `MLKEM1024X448`, `SecP256r1Kyber768Draft00 (OBSOLETE)`.

  Today all of them are red (`R-KEX-CLASSICAL`, not on the allowlist).
- Chrome reports a group by **name** (`X25519MLKEM768`, `P-256`), not by code point. The pack therefore needs an `aliases` field per group (for example `P-256` → `secp256r1`), checked against the names used in the code today.
- The CBOM's TLS 1.2 suite name is wrong for CBC suites: it gives `TLS_ECDHE_RSA_WITH_AES_128_CBC`, while IANA has `..._CBC_SHA`. This is an existing small error, and the pack's cipher table can fix it.

## 2. Every classification site today

"Reads" says how the site will read from the pack. `pack` means the bundled `policy/policy-pack.json` (§4), through `core/policy.js`.

### 2.1 Tables: data that moves into `policy/`

| # | Site | What it classifies today | Reads |
| --- | --- | --- | --- |
| T1 | `core/data/tls-names.js:7` `SIGNATURE_SCHEMES` | 25 code points → name, family, curve, `pq` true/false | `pack.signatureSchemes[]`, keyed by code point. `pq` becomes `class`. |
| T2 | `core/data/tls-names.js:36` `signatureScheme(code)` | Unknown code → `pq: null` | `policy.signatureScheme(code)`. Unknown → `class: unknown`. |
| T3 | `core/data/tls-names.js:46` `KEY_EXCHANGE_GROUPS` | 11 groups → family, hybrid, levels | `pack.groups[]`, keyed by IANA value, with `aliases`. |
| T4 | `core/data/tls-names.js:61` `normaliseGroupName`, `:65` `describeGroup` | Name lookup | Stays as the name normaliser. Lookup goes through `pack.groups[].aliases`. |
| T5 | `core/data/tls-names.js:70` `CIPHERS`, `:79` `describeCipher` | 6 ciphers → family, mode, levels | `pack.ciphers[]` with class `symmetric`. |
| T6 | `core/data/ruleset.js` `pqAllowlist` | The three RFC 10024 groups: the only input to green | **Derived** from the pack at load time: every group whose class is `pq` or `hybrid` and whose `kexCounts` is true (§5, D2). The `RULESET` shape stays, so rule set files and gate bundles stay valid. |
| T7 | `core/data/ruleset.js` `R-TLS-OLD` `tlsBelow: '1.3'` | The TLS version threshold | `pack.protocols[]` gives the class of each version. The rule's value is filled from the pack, and the condition stays. |
| T8 | `core/x509.js:5` `OID_NAMES`, `:28` `slhDsa()`, `:35` `CURVES` | Certificate key and signature OIDs → family, `pq` | `pack.oids[]`. The OIDs need one more verified source, the NIST CSOR register (see D9). |
| T9 | `core/agility.js:63` `signatureClass(code)` | Class of a signature, with a regex that guesses hybrid from the name | `policy.signatureScheme(code).class`. The regex goes, because the pack holds the class. |
| T10 | `core/agility.js:78` `CURVE_BITS` | Key size of 6 curves plus Ed25519 and Ed448 | **Missed in the first pass;** the acceptance 2 test found it. `keyBits` on `pack.curves[]` and on the two EdDSA `pack.oids[]` entries, same values, read through `packKeyBits`. |

### 2.2 Logic: code that keeps its place and reads classes instead of lists

| # | Site | Today | After |
| --- | --- | --- | --- |
| L1 | `core/classify.js:102` `tlsVersionNumber` | Parses "TLS 1.2" and "QUIC" (QUIC counts as 1.3) | Parsing stays in code. The meaning of each version comes from `pack.protocols`. |
| L2 | `core/classify.js:114` `allowlistSet`, `:128` `isPqGroup` | Set lookup in `ruleSet.pqAllowlist` | Unchanged against the derived allowlist (T6). A bundle that brings its own allowlist still wins, with the existing mismatch note. |
| L3 | `core/classify.js:138` `authenticationReading` | `signatureScheme().pq` and the chain's `pqSignature` and `pqPublicKey` | Reads `class` from T2 and T8. `hybrid` counts as `pq`, as the brief says, which changes nothing today because no hybrid code point exists. |
| L4 | `core/classify.js:162` `observedValues`, `:185` `test()` | Conditions `groupOnAllowlist`, `authentication`, `tlsBelow` | Gains `groupClass` for the new rule `R-POLICY-UNKNOWN` (§5). The existing conditions keep their meaning. |
| L5 | `core/classify.js:241` `classifyResource` | The rule engine | Unchanged. Status is added by `evaluate()` **after** the colour, and never feeds back into it. |
| L6 | `core/classify.js:329` `validateRuleSet` | Validates gate bundle rule sets | Accepts the new condition and rule. An old bundle without `R-POLICY-UNKNOWN` behaves as it does today. |
| L7 | `core/inventory.js:186–199, 401–414, 485` | Endpoint `authReading`, signature per connection | Unchanged logic. It gains `policy: {class, status, citation}` per key exchange, signature and cipher. |
| L8 | `core/inventory.js:629` `pqAllowlistVersion` | Version stamp | Becomes `packVersion`. `pqAllowlistVersion` is kept for old readers. |
| L9 | `core/inventory.js:901` | Hardcoded text "RFC 10024 defines X25519MLKEM768 …" | Generated from the pack's PQ and hybrid groups and their references. |
| L10 | `core/agility.js:163–184` signatures and `worstClass` | Order classical, unknown, hybrid, pq | Unchanged order. Classes come from T9. |
| L11 | `core/export/cbom-1.7.js:31, 43–61, 68–80, 88–103, 206, 369–370` | Family, curve, parameter set, security levels; properties `pq-allowlist`, `hybrid`, `authentication` | CycloneDX fields come from the pack's `cyclonedx` block per entry. New properties `policy-class`, `policy-status`, `policy-profile`, `policy-as-of`, `policy-pack`, `policy-citation`. The old properties stay. |
| L12 | `core/export/csv.js:113, 236` | Version line, scheme name | Version line adds the pack version, profile and date. New columns are appended at the end: `kex_class`, `kex_status`, `sig_status`, `cipher_status`, `policy_citation`. |
| L13 | `core/export/native.js:196–198, 262, 328` | Reads `pqPublicKey` and `pqSignature`; the source rule set | Also reads and writes the policy stamp (§6). |
| L14 | `core/recording.js:93` | Stamps `pqAllowlist` version | Also stamps `policy` (§6). |
| L15 | `core/gate/baseline.js:150`, `core/gate/report.js:32, 59` | Versions in the baseline and report | Add the pack version and profile. |
| L16 | `background/lookup.js:123` (preflight) | `isPqGroup` | Unchanged, through the derived allowlist. |
| L17 | `background/service-worker.js:259–260` | Versions and allowlist for the panel | Adds `policy: {packVersion, profiles, defaultProfile}`. |
| L18 | `gate/src/runner.mjs:20, 107–117, 255, 486, 532` | Bundle rule set, the PQ check on the document, versions | Reads `policy-pack.json` from the bundle if present (the bundle decides, as with `ruleset.json`, with a mismatch note). New options `--profile` and `--as-of` (§7). |
| L19 | `panel/panel.js:222` | Hint naming the allowlist groups | Generated from the derived allowlist, as today. |
| L20 | `panel/results.js:388–391, 1041` | Rule set notice and versions | Adds the pack and profile, the "status under <profile>" fields, the projection-date picker and Re-evaluate. |
| L21 | `panel/settings.js:111` | Shows the allowlist | Adds pack version, profile choice and the default projection date. |
| L22 | `core/ownership.js:30, 36` | Fix text naming `X25519MLKEM768` | This is advice text, not classification. It will read the pack's `advice.preferredGroup` (IANA `Recommended = Y` alone is not a reason to pick it; see §3). |

### 2.3 Lists that stay outside `policy/` (they are not crypto classification)

| File | Content | Reason |
| --- | --- | --- |
| `core/data/tls-names.js` | `PUBLIC_CA_PATTERNS`, `INTERCEPTION_ISSUER_PATTERNS`, `TLS_TERMINATORS`, `INFRA_HEADERS_*` | Heuristics about who sits on the path. |
| `core/data/cert-caps.js` | CA/Browser Forum certificate lifetime caps (WP5) | Certificate policy. It has its own version and source. |
| `core/data/vendors`, catalogue, PSL | Owners and domains | Not crypto. |

Acceptance criterion 2 ("no hardcoded lists remain outside `policy/`") is read here as lists that classify groups, signatures, ciphers, OIDs or TLS versions. **D8** asks you to confirm this reading.

## 3. Rules from the brief, and how the pack keeps them

- **`Recommended` is a separate field.** Each entry gets `iana: {value, name, recommended: 'Y'|'N'|'D'|'', reference}`. The schema has no path from `recommended` to `class`. A unit test checks that two entries with the same `class` can have different `recommended` values (for example `X25519MLKEM768` is Y and `SecP256r1MLKEM768` is N, both hybrid).
- **Every status cites the primary document.** A profile rule has `citation: {document, section, table?}`, and the schema requires it (acceptance 6).
- **Colour comes from `class` only.** `evaluate()` returns `status`, but the rule engine never reads it. A test switches profile and date over the whole corpus and checks that no colour or rule ID changes (acceptance 4).
- **Unknown resolves to `class: unknown`, `status: not-assessed`.** This applies to a name or code point that is not in the pack, or an entry with `class: unknown` that is waiting for review.
- **Wording.** The UI says "status under NIST IR 8547" and never "compliant". The existing wording check (`quantum[\s-]?(safe|secure|proof)`) also covers `policy/`. The EU roadmap uses one of those words, so citations name its section and never quote that sentence.

## 4. Proposed pack shape (for review, not final)

```text
policy/
  policy-pack.json          the pack, version "2026.12.0"
  policy-pack.schema.json   JSON Schema; ajv is already a devDependency
  sources/                  the IANA CSVs and cryptography-defs.json as fetched, with their dates
  README.md                 how to review a pack PR
```

```text
{ packVersion, generatedAt, sources: [{id, url, fetched, sha256}],
  groups:   [{ iana:{value,name,recommended,reference,comment}, aliases[], class, kexCounts, cyclonedx:{family,primitive,curve?,parameterSet?}, review:{by,date}|null, note? }],
  signatureSchemes: [ same shape, keyed by code point ],
  ciphers:  [ same shape, class "symmetric", keyed by Chrome name and IANA suite ],
  protocols:[{ name:"TLS 1.2", class:"classical"|..., pqKexPossible:false }],
  oids:     [{ oid, name, kind, class, cyclonedx:{family} }],
  profiles: [{ id:"nist-ir-8547", title, document:{title,url,version,date},
               rules:[{ appliesTo:{kind:"kex"|"signature"|"cipher"|"protocol", class?, family?, minClassicalBits?}, from?:"2031-01-01", status, citation:{section,table?} }] }] }
```

`evaluate(observation, profileId, asOfDate)` takes the **latest** rule whose `from` is on or before `asOfDate` for the matching entry, and returns `{class, status, citation, packVersion}`. If no rule matches, it returns `status: not-assessed` with no citation.

How the two first profiles read their documents (draft, for review):

| Kind, class | `nist-ir-8547` | `eu-roadmap` |
| --- | --- | --- |
| kex, classical (ECDH, FFDH) | Before 2031: acceptable. From 2031-01-01: deprecated. From 2036-01-01: disallowed. §4.1.2 Table 4 | From 2031-01-01: disallowed stand-alone for high-risk use cases (from 2036-01-01 for medium-risk). Part 1 §4 |
| kex, hybrid (ML-KEM inside) | acceptable. §3.2.1 and §4.1.2 after Table 5 | acceptable (hybrids recommended). Part 1 §4, FAQ §3.4 |
| kex, pq (ML-KEM) | acceptable. §4.1.2 Table 5 | not-assessed: the roadmap keeps no algorithm list (FAQ §3.4) |
| signature, classical (RSA, ECDSA, EdDSA) | deprecated after 2030, disallowed after 2035. §4.1.1 Table 2 | as kex, classical. Part 1 §4 |
| signature, pq (ML-DSA, SLH-DSA) | acceptable. §4.1.1 Table 3 | not-assessed |
| cipher, AES-128/256 | acceptable. §4.1.3 Table 6 | not-assessed (public-key roadmap) |
| cipher, 3DES (112-bit) | disallowed from 2030 ("will be disallowed in 2030"). §4.1.3 | not-assessed |
| cipher, ChaCha20-Poly1305 | not-assessed (not a NIST standard in Table 6 or 7) | not-assessed |
| SHA-1 signature schemes | disallowed in FIPS-validated modules after 2030. §4.1.3 footnote 4 | not-assessed |
| protocol, TLS below 1.3 | not-assessed. §4 only requires agencies to **support** TLS 1.3 by 2 January 2030; it does not deprecate 1.2 | not-assessed |

## 5. Day one: proving no behaviour change (§2.3)

The first commit after this mapping is **only** a golden test, made from today's code:

1. `test/fixtures/wp10-golden.json`, generated by `scripts/wp10-golden.mjs` from `main` before any change. Corpus:
   - the owasp.org fixture;
   - every TLS tuple used in `test/unit/*.test.mjs`;
   - a synthetic product of:
     - every group in the code, written as Chrome names it, plus `''`, an unknown name and the IANA names the code does not know;
     - `TLS 1.0`, `TLS 1.1`, `TLS 1.2`, `TLS 1.3` and `QUIC`;
     - every signature code point plus `0xfefe`;
     - certificate error or none;
     - security states.
2. For each item it records:
   - colour and rule IDs;
   - `signatureClass` and `authReading`;
   - the CBOM properties `pq-allowlist`, `hybrid` and `authentication`;
   - `algorithmFamily`, `ellipticCurve`, `parameterSetIdentifier` and the two security levels.
3. The pack refactor must reproduce the golden file exactly, **except** for a short list of agreed differences written in the test, each with the decision that allowed it:
   - **unknown group** (not in today's table) under TLS 1.3: red `R-KEX-CLASSICAL` becomes unknown `R-POLICY-UNKNOWN`. Acceptance 3 requires this. No existing fixture has such a group, so acceptance 1 still holds.
   - the CBC suite name fix (§1), if you want it.

To make that list as short as possible, pack 2026.12.0 classifies **exactly the 11 groups, 25 signature schemes, 6 ciphers, 17 named OIDs, the SLH-DSA OID range and 6 curve OIDs the code knows today**, with today's meaning. Every other IANA entry goes in as `class: unknown` with `review: null`, waiting for a reviewed PR (see D1).

## 6. Stamping and re-evaluation (acceptance 7)

Today a stored recording is classified again each time it is opened (`service-worker.js:104, 236`). A future pack that changes a class would therefore silently change old recordings. Proposal:

- At stop, `meta.policy = {packVersion, profileId, asOfDate, evaluatedAt, table}`. `table` maps each distinct observation key (group name, signature code, cipher, protocol) to `{class, status, citation}`. It is typically under 20 rows, it holds facts only, and it adds nothing the privacy rules forbid.
- `assembleRecording` classifies with the stamped table when present, and with the live pack only on **Re-evaluate**, which writes a new stamp.
- A recording made before WP10 has no stamp. On first open it is evaluated with the bundled pack and stamped. Because of §5 this shows what it shows today.
- The change is additive: `RECORDING_SCHEMA` 3 → 4 and `NATIVE_FORMAT_VERSION` 3 → 4, still reading 1 to 3. **Nothing is removed or rewritten** (rule 4: no destructive change, but you are told).
- Settings gain `policyProfile` (default `nist-ir-8547`) and `projectionDateDefault` (default `2031-01-01`). The date picked in the recording view is stored as `projectionDate` in `chrome.storage.local`, so it survives a restart. Changing profile or date recomputes statuses only. It needs no re-evaluate, because status never touches colour.

## 7. Build, CI, gate and exports

- **Bundling.** MV3 module workers and Node 24 both read JSON modules, but the unpacked extension used by the e2e tests loads `extension/` only. Proposal: `npm run policy:bundle` writes `extension/core/data/policy-pack.generated.js` from `policy/policy-pack.json`, and a unit test checks that the two match. This is the pattern already used for the vendored CSP evaluator. `npm run build` runs it. No live fetching from the extension.
- **Validation.** A unit test validates the pack against `policy-pack.schema.json` with `ajv`, which is already a devDependency. At runtime, `core/policy.js` checks the few required fields without a library. **No new dependency.**
- **CI.** `.github/workflows/policy-refresh.yml`, weekly:
  - it runs `node scripts/policy-refresh.mjs`, which fetches the three IANA CSVs and `cryptography-defs.json` and diffs them against `policy/sources/`;
  - it adds each new entry as `class: unknown`, `status` not set, `review: null`;
  - it opens a PR with `gh pr create` using `GITHUB_TOKEN` (acceptance 5).

  The repository has no `.github/` yet. Opening PRs from Actions needs the repository setting **"Allow GitHub Actions to create and approve pull requests"**, which only you can turn on (D6). The workflow uses `actions/checkout` and `actions/setup-node`, pinned by commit SHA.
- **Gate.**
  - `--profile <id>` and `--as-of <date>` add status to the report.
  - `--fail-on-status disallowed` (off by default) makes the gate fail when any endpoint's key exchange has that status under the chosen profile and date. Colour-based failing is unchanged.
  - A bundle may carry `policy-pack.json`. It then decides, with a note when it differs from the runner's pack.
- **Exports.** These are listed under L11 to L13. The existing notice that a recording is sensitive data stays on every export.
- **Manifest.** No new permission.

## 8. Decisions needed before feature code

| # | Question | My recommendation |
| --- | --- | --- |
| D1 | Pack 2026.12.0 classifies only what the code knows today (all other IANA entries `unknown`), with a reviewed 2026.12.1 PR classifying pure ML-KEM and the newer hybrids? Until then those show Unknown instead of today's red. | Yes. It keeps day one honest and puts every new class through review. |
| D2 | `X25519Kyber768Draft00` is a hybrid by construction, and today it is red (`classify.test.mjs:81`). "Hybrid counts as PQ" would make it green. Options: (a) `class: hybrid, kexCounts: false`, with a note citing IANA "OBSOLETE / D" and RFC 10024; (b) plain `hybrid`, green; (c) a new class `pre-standard`. | (a). It stays red with its true class, and `kexCounts` is one documented exception that needs a citation. |
| D3 | Unknown groups move from red to Unknown (`R-POLICY-UNKNOWN`), as acceptance 3 says. Confirm that this is the one intended colour change. | Yes. |
| D4 | `eu-roadmap` depends on risk tier (end-2030 for high, end-2035 for medium). Which does the profile assume? | High-risk, stated in the profile's title. Mapping from the extension's data tier would be automatic classification. |
| D5 | X25519 and X448 are not in SP 800-56A, which Table 4 of NIST IR 8547 cites. Does `nist-ir-8547` give them Table 4's dates, or `not-assessed`? | Table 4's dates, with a note. The IR's intent covers all quantum-vulnerable key establishment (§4.1.2, text after Table 4). |
| D6 | Who approves pack PRs, and is one reviewer enough? (open in the brief) Also: will you turn on "Allow GitHub Actions to create … pull requests"? | You as sole required reviewer through CODEOWNERS on `policy/`, plus the CI schema check. One reviewer is enough while the pack has one maintainer. |
| D7 | `RECORDING_SCHEMA` 4 and `NATIVE_FORMAT_VERSION` 4, additive only (§6). | Yes. |
| D8 | Acceptance 2: does "no hardcoded lists" exclude the non-crypto lists in §2.3? | Yes, exclude them. |
| D9 | The OIDs (T8) need a source beyond IANA and CycloneDX: the NIST CSOR register for ML-DSA and SLH-DSA, and RFC 8017, 5480, 8410 and 5758 for the rest. Fetch and verify these during the build step? | Yes, under the same rule 5. |
| D10 | Fix the CBC suite name in the CBOM (§1) as part of WP10? | Yes, as a listed golden difference. |
| D11 | BSI TR-02102 and NCSC UK come after this, as the brief says. | No change. |

§8 of the brief (`/.well-known/crypto-agility.json`) is not part of this work. Nothing will be built for it until you approve it.
