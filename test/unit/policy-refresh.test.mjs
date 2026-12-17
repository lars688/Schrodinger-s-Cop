// Unit tests of the policy pack refresh (WP10, acceptance 5): a new IANA entry enters the pack
// as class unknown, nothing is classified automatically, and existing classes never change.
// Works on copies of policy/: the real pack and sources are only read.
//
// The weekly refresh runs these tests on the pack and sources it has just changed, so no
// expectation may depend on their current version, dates or first unassigned code points.

import test from 'node:test';
import assert from 'node:assert/strict';
import Ajv from 'ajv';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { validatePack } from '../../extension/core/crypto-policy.js';
import {
  ianaUpdatedFromXml, mergeRegistry, nextPackVersion, parseCsv, parseGroupsCsv, parseSigsCsv, summaryMarkdown,
} from '../../scripts/policy-refresh.mjs';

const policy = (f) => readFileSync(new URL(`../../policy/${f}`, import.meta.url), 'utf8');
const PACK_TEXT = policy('policy-pack.json');
/** The real pack under a fixed version, so the version expected after a merge is fixed too. */
const pack = () => ({ ...JSON.parse(PACK_TEXT), packVersion: '2026.12.1' });
const schemaValidator = new Ajv({ allErrors: true, strict: false }).compile(JSON.parse(policy('policy-pack.schema.json')));
const schemaErrors = (p) => (schemaValidator(p) ? [] : schemaValidator.errors.map((e) => `${e.instancePath} ${e.message}`));

const STORED = {
  groupsCsv: policy('sources/tls-parameters-8.csv'),
  sigsCsv: policy('sources/tls-signaturescheme.csv'),
  ianaUpdated: '2026-11-05',
  cyclonedxText: policy('sources/cryptography-defs.json'),
};
// One made-up assigned row in each IANA registry, in a range IANA lists as unassigned and far
// from the values it assigns next (4592 is the next free group). The group says
// Recommended Y, which must not make it anything but unknown.
const FAKE_GROUP_ROW = '6680,TestOnlyGroup,Y,Y,[draft-test-only-group],Made up for a unit test';
const FAKE_SIG_ROW = '0x0750,testonly_sig_sha256,N,[draft-test-only-sig],';
const withRow = (csv, row) => `${csv.replace(/\n$/, '')}\n${row}\n`;
const FRESH = {
  ...STORED,
  groupsCsv: withRow(STORED.groupsCsv, FAKE_GROUP_ROW).replace(/\n/g, '\r\n'),
  sigsCsv: withRow(STORED.sigsCsv, FAKE_SIG_ROW),
  ianaUpdated: '2026-12-01',
};

test('unchanged inputs give no changes and keep the pack version', () => {
  const before = pack();
  const { pack: after, changes } = mergeRegistry(before, STORED, { today: '2026-12-20' });
  assert.equal(changes.any, false);
  assert.deepEqual(changes.added, []);
  assert.deepEqual(changes.changed, []);
  assert.deepEqual(changes.vanished, []);
  assert.deepEqual(changes.sources, []);
  assert.equal(after.packVersion, before.packVersion);
  assert.equal(after.published, before.published);
  assert.deepEqual(after, before);
  assert.match(summaryMarkdown(changes), /no changes/);
});

test('CRLF line endings alone are not a change', () => {
  const crlf = { ...STORED, groupsCsv: STORED.groupsCsv.replace(/\n/g, '\r\n'), sigsCsv: STORED.sigsCsv.replace(/\n/g, '\r\n') };
  assert.equal(mergeRegistry(pack(), crlf, { today: '2026-12-20' }).changes.any, false);
});

test('a new IANA group and signature scheme are added as class unknown, and nothing else changes class', () => {
  const before = pack();
  const frozen = structuredClone(before);
  const { pack: after, changes } = mergeRegistry(before, FRESH, { today: '2026-12-20' });

  assert.deepEqual(before, frozen, 'mergeRegistry does not change the pack passed in');
  assert.equal(changes.any, true);
  assert.deepEqual(changes.added.map((a) => [a.kind, a.value, a.name]), [['group', 6680, 'TestOnlyGroup'], ['signatureScheme', 0x0750, 'testonly_sig_sha256']]);
  assert.deepEqual(changes.changed, []);
  assert.deepEqual(changes.vanished, []);
  assert.equal(changes.cyclonedx, null);

  const group = after.groups.find((g) => g.iana.value === 6680);
  assert.deepEqual(group, {
    iana: { value: 6680, codePoint: '0x1A18', name: 'TestOnlyGroup', description: 'TestOnlyGroup', recommended: 'Y', reference: '[draft-test-only-group]', comment: 'Made up for a unit test' },
    aliases: [], class: 'unknown', kexCounts: false, cyclonedx: null, review: null,
  });
  const sig = after.signatureSchemes.find((s) => s.iana.value === 0x0750);
  assert.deepEqual(sig, {
    iana: { value: 0x0750, codePoint: '0x0750', name: 'testonly_sig_sha256', recommended: 'N', reference: '[draft-test-only-sig]', comment: '' },
    class: 'unknown', cyclonedx: null, review: null,
  });

  assert.equal(after.groups.length, before.groups.length + 1);
  assert.equal(after.signatureSchemes.length, before.signatureSchemes.length + 1);
  for (const list of ['groups', 'signatureSchemes']) {
    const values = after[list].map((e) => e.iana.value);
    assert.deepEqual(values, [...values].sort((a, b) => a - b), `${list} stay sorted by value`);
    for (const old of before[list]) {
      const now = after[list].find((e) => e.iana.value === old.iana.value);
      assert.deepEqual(now, old, `${list} ${old.iana.name} is unchanged`);
    }
  }
  for (const key of ['ciphers', 'protocols', 'oids', 'curves', 'caKeys', 'trustPrograms', 'profiles', 'allowlist', 'advice']) assert.deepEqual(after[key], before[key]);

  assert.equal(after.packVersion, '2026.12.2');
  assert.equal(after.published, '2026-12-20');
  const groupsSource = after.sources.find((s) => s.id === 'iana-tls-groups');
  assert.equal(groupsSource.fetched, '2026-12-20');
  assert.equal(groupsSource.registryUpdated, '2026-12-01');
  assert.match(groupsSource.sha256, /^[0-9a-f]{64}$/);
  assert.notEqual(groupsSource.sha256, before.sources.find((s) => s.id === 'iana-tls-groups').sha256);
  assert.deepEqual(after.sources.find((s) => s.id === 'cyclonedx-cryptography-defs'), before.sources.find((s) => s.id === 'cyclonedx-cryptography-defs'));
  assert.deepEqual(Object.keys(changes.files).sort(), ['sources/tls-parameters-8.csv', 'sources/tls-signaturescheme.csv']);
  assert.ok(!changes.files['sources/tls-parameters-8.csv'].includes('\r'), 'stored sources have LF line endings');

  assert.deepEqual(schemaErrors(after), []);
  assert.deepEqual(validatePack(after), []);

  const summary = summaryMarkdown(changes, { today: '2026-12-20' });
  assert.match(summary, /0x1A18 \(6680\) `TestOnlyGroup`: added as class unknown, needs review/);
  assert.match(summary, /0x0750 \(1872\) `testonly_sig_sha256`: added as class unknown, needs review/);
  assert.match(summary, /Never derive a class from IANA's Recommended column/);
  assert.match(summary, /bump `allowlist.version`/);
  assert.doesNotMatch(summary, /quantum[\s-]?(safe|secure|proof)/i);
});

test('changed IANA fields are updated and reported, vanished entries kept, classes untouched', () => {
  const before = pack();
  const groupsCsv = STORED.groupsCsv
    .replace('4588,X25519MLKEM768,Y,Y,[RFC 10024],', '4588,X25519MLKEM768,Y,Y,"[RFC 10024], [RFC 99999]",')
    .split('\n').filter((l) => !l.startsWith('4587,')).join('\n');
  assert.notEqual(groupsCsv, STORED.groupsCsv);
  const cdx = JSON.parse(STORED.cyclonedxText);
  cdx.lastUpdated = '2099-12-01T00:00:00Z';
  const { pack: after, changes } = mergeRegistry(before, { ...STORED, groupsCsv, cyclonedxText: JSON.stringify(cdx, null, 2) }, { today: '2027-01-04' });

  const mlkem = after.groups.find((g) => g.iana.value === 4588);
  assert.equal(mlkem.iana.reference, '[RFC 10024], [RFC 99999]');
  assert.equal(mlkem.class, before.groups.find((g) => g.iana.value === 4588).class);
  assert.equal(mlkem.kexCounts, before.groups.find((g) => g.iana.value === 4588).kexCounts);
  assert.deepEqual(changes.changed.map((c) => [c.value, c.fields.map((f) => f.field)]), [[4588, ['reference']]]);

  assert.deepEqual(changes.vanished.map((v) => v.value), [4587]);
  assert.deepEqual(after.groups.find((g) => g.iana.value === 4587), before.groups.find((g) => g.iana.value === 4587));

  const cdxBefore = before.sources.find((s) => s.id === 'cyclonedx-cryptography-defs').registryUpdated;
  assert.deepEqual(changes.cyclonedx, { from: cdxBefore, to: '2099-12-01' });
  assert.equal(after.sources.find((s) => s.id === 'cyclonedx-cryptography-defs').registryUpdated, '2099-12-01');
  assert.equal(after.packVersion, '2027.01.0', 'a new month starts at .0');
  const summary = summaryMarkdown(changes);
  assert.match(summary, /reference: `\[RFC 10024\]` → `\[RFC 10024\], \[RFC 99999\]`/);
  assert.match(summary, /0x11EB `SecP256r1MLKEM768` \(class .+\): kept in the pack/);
  assert.ok(summary.includes(`Registry changed: lastUpdated ${cdxBefore} → 2099-12-01`));
  assert.deepEqual(schemaErrors(after), []);
  assert.deepEqual(validatePack(after), []);
});

test('registry text cannot break out of the Markdown of the pull request body', () => {
  const changes = {
    any: true,
    packVersion: { from: '2026.12.0', to: '2026.12.1' },
    added: [{ kind: 'group', codePoint: '0x11F0', value: 4592, name: 'Odd`Name\\', recommended: 'Y', reference: 'see \\[RFC 1]\\ *x* <b>|\nnext' }],
    changed: [{ kind: 'group', codePoint: '0x11F1', name: '``Ticks', class: 'unknown', fields: [{ field: 'recommended', from: 'N', to: '`' }] }],
    vanished: [],
    cyclonedx: null,
    sources: [],
  };
  const summary = summaryMarkdown(changes);
  const line = (start) => summary.split('\n').find((l) => l.startsWith(start));
  // A code span is fenced by more backticks than the text holds, and keeps the text as it is.
  assert.match(line('- Supported Group 0x11F0'), /\(4592\) ``Odd`Name\\``: added/);
  assert.match(line('- Supported Group 0x11F1'), /^- Supported Group 0x11F1 ``` ``Ticks ``` \(class unknown/);
  assert.equal(line('  - recommended'), '  - recommended: `N` → `` ` ``');
  // Running text escapes the backslash as well as the markup after it, and stays on one line.
  assert.match(line('- Supported Group 0x11F0'), /reference: see \\\\\\\[RFC 1\\\]\\\\ \\\*x\\\* \\<b\\>\\\| next\.$/);
});

test('the script never sets a class other than unknown, even for a name that looks PQ', () => {
  const groupsCsv = withRow(STORED.groupsCsv, '6681,MLKEM768Lookalike,Y,Y,[RFC 10024],');
  const { pack: after } = mergeRegistry(pack(), { ...STORED, groupsCsv }, { today: '2026-12-20' });
  const added = after.groups.find((g) => g.iana.value === 6681);
  assert.equal(added.class, 'unknown');
  assert.equal(added.kexCounts, false);
  assert.equal(added.review, null);
});

test('CSV parsing: quoted fields, unassigned, reserved and range rows', () => {
  assert.deepEqual(parseCsv('a,"b, c","d ""e"""\n1,2,3\n'), [['a', 'b, c', 'd "e"'], ['1', '2', '3']]);
  const groups = parseGroupsCsv('Value,Description,DTLS-OK,Recommended,Reference,Comment\n0,Reserved,,,[RFC 8447],\n45-255,Unassigned,,,,\n25497,X25519Kyber768Draft00 (OBSOLETE),Y,D,[x],c\n');
  assert.deepEqual(groups, [{ value: 25497, codePoint: '0x6399', name: 'X25519Kyber768Draft00', description: 'X25519Kyber768Draft00 (OBSOLETE)', recommended: 'D', reference: '[x]', comment: 'c' }]);
  const sigs = parseSigsCsv('Value,Description,Recommended,Reference,Comment\n0x0000-0x0200,Reserved for backward compatibility,,[RFC 9846],\n0x080C-0x0819,Unassigned,,,\n0x081A,ecdsa_brainpoolP256r1tls13_sha256,N,[RFC 8734],\n');
  assert.deepEqual(sigs, [{ value: 0x081a, codePoint: '0x081a', name: 'ecdsa_brainpoolP256r1tls13_sha256', recommended: 'N', reference: '[RFC 8734]', comment: '' }]);
  assert.equal(parseGroupsCsv(STORED.groupsCsv).length, pack().groups.length);
  assert.equal(parseSigsCsv(STORED.sigsCsv).length, pack().signatureSchemes.length);
});

test('pack version and registry date helpers', () => {
  assert.equal(nextPackVersion('2026.12.0', '2026-12-31'), '2026.12.1');
  assert.equal(nextPackVersion('2026.12.4', '2026-12-01'), '2026.12.5');
  assert.equal(nextPackVersion('2026.12.4', '2027-01-01'), '2027.01.0');
  assert.equal(ianaUpdatedFromXml('<registry><title>TLS</title><created>2005-08-23</created><updated>2026-11-05</updated><registry><updated>2020-01-01</updated></registry></registry>'), '2026-11-05');
  assert.equal(ianaUpdatedFromXml('<registry/>'), null);
});

test('the CLI with --offline and --dry-run prints the summary and writes nothing', () => {
  const dir = mkdtempSync(join(tmpdir(), 'policy-refresh-'));
  try {
    writeFileSync(join(dir, 'tls-parameters-8.csv'), FRESH.groupsCsv);
    writeFileSync(join(dir, 'tls-signaturescheme.csv'), FRESH.sigsCsv);
    writeFileSync(join(dir, 'tls-parameters.xml'), '<?xml version="1.0"?>\n<registry id="tls-parameters"><updated>2026-12-01</updated></registry>\n');
    writeFileSync(join(dir, 'cryptography-defs.json'), FRESH.cyclonedxText);
    const script = fileURLToPath(new URL('../../scripts/policy-refresh.mjs', import.meta.url));
    const env = { ...process.env };
    delete env.GITHUB_OUTPUT;
    const out = execFileSync(process.execPath, [script, '--offline', dir, '--dry-run'], { encoding: 'utf8', env });
    assert.match(out, /TestOnlyGroup`: added as class unknown, needs review/);
    assert.match(out, /dry run: nothing written/);
    assert.equal(policy('policy-pack.json'), PACK_TEXT, 'the real pack is untouched');

    writeFileSync(join(dir, 'tls-parameters-8.csv'), STORED.groupsCsv);
    writeFileSync(join(dir, 'tls-signaturescheme.csv'), STORED.sigsCsv);
    assert.match(execFileSync(process.execPath, [script, '--offline', dir, '--dry-run'], { encoding: 'utf8', env }), /^no changes/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
