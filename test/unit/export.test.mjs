import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import Ajv from 'ajv';
import addFormats from 'ajv-formats';

import {
  ENDPOINT_CSV_HEADER, LIMITS_STATEMENT, RESOURCE_CSV_HEADER, cbomJson, comparisonFileName, csvCell, endpointCsv,
  exportFileName, exportNative, importNative, resourceCsv, resourceRows, toCbom, toCsv, assembleRecording, bundleFolderName,
} from '../../extension/core/index.js';
import { Page, CLASSICAL, TLS12, sampleSite, scriptInitiator } from '../helpers/cdp-fixtures.mjs';

const BOM = String.fromCharCode(0xfeff);

/** Minimal RFC 4180 reader for checking our own output. */
function parseCsv(text, delimiter = ',') {
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
  const body = text.startsWith(BOM) ? text.slice(1) : text;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (quoted) {
      if (ch === '"' && body[i + 1] === '"') { cell += '"'; i++; } else if (ch === '"') quoted = false; else cell += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === delimiter) { row.push(cell); cell = ''; } else if (ch === '\r' && body[i + 1] === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; i++; } else cell += ch;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows;
}

test('CSV columns follow section 8.3', () => {
  const spec = [
    'recording_id', 'target_domain', 'started_at', 'stopped_at', 'stop_reason', 'recording_verdict',
    'host', 'port', 'party', 'category', 'organisation', 'tls_terminator', 'endpoint_verdict', 'flags', 'data_carrying',
    'url', 'resource_type', 'method', 'status', 'requested_at', 'initiator_type', 'initiator_url', 'component', 'vendor', 'chain_depth',
    'http_protocol', 'tls_protocol', 'key_exchange_group', 'cipher', 'signature_scheme', 'auth_reading', 'cert_subject', 'cert_issuer', 'cert_valid_to', 'ech', 'remote_ip',
    'verdict', 'rule_id', 'evidence_reason', 'contact',
  ];
  assert.deepEqual(RESOURCE_CSV_HEADER.slice(0, spec.length), spec);
  const endpointSpec = [...spec.slice(0, 15), ...spec.slice(25, 36), 'request_count'];
  assert.deepEqual(ENDPOINT_CSV_HEADER.slice(0, endpointSpec.length), endpointSpec);
});

test('resource CSV: one row per resource, red first and green last, with metadata and limits in every row (EXP-02, EXP-03, EXP-07)', () => {
  const rec = sampleSite().recording();
  const text = resourceCsv(rec);
  assert.ok(text.startsWith(BOM), 'UTF-8 byte order mark for Excel');
  assert.ok(text.endsWith('\r\n'));
  const rows = parseCsv(text);
  const header = rows[0];
  assert.deepEqual(header, [...RESOURCE_CSV_HEADER]);
  const data = rows.slice(1).map((r) => Object.fromEntries(r.map((v, i) => [header[i], v])));
  assert.equal(data.length, rec.resources.length);
  const verdicts = data.map((d) => d.verdict);
  assert.deepEqual(verdicts, [...verdicts].sort((a, b) => ['red', 'unknown', 'green'].indexOf(a) - ['red', 'unknown', 'green'].indexOf(b)));
  assert.equal(verdicts[0], 'red');
  assert.equal(verdicts.at(-1), 'green');
  for (const d of data) {
    assert.equal(d.recording_id, 'rec-test-1');
    assert.equal(d.target_domain, 'example.com');
    assert.equal(d.recording_verdict, 'red');
    assert.equal(d.stop_reason, 'user');
    assert.equal(d.limits, LIMITS_STATEMENT);
    assert.equal(d.ruleset_version, '1.1.0');
    assert.match(d.started_at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?[+-]\d\d:\d\d$/, 'ISO 8601 with UTC offset');
  }
  const beacon = data.find((d) => d.url === 'https://www.google-analytics.com/collect');
  assert.equal(beacon.rule_id, 'R-KEX-CLASSICAL');
  assert.equal(beacon.key_exchange_group, 'X25519');
  assert.equal(beacon.tls_protocol, 'TLS 1.3');
  assert.equal(beacon.signature_scheme, 'ecdsa_secp256r1_sha256');
  assert.equal(beacon.auth_reading, 'classical');
  assert.equal(beacon.data_carrying, 'true');
  assert.equal(beacon.category, 'analytics');
  assert.equal(beacon.organisation, 'Google');
  assert.equal(beacon.component, 'Google Analytics');
  assert.equal(beacon.vendor, 'Google');
  assert.equal(beacon.chain_depth, '3');
  assert.equal(beacon.cert_subject, '*.google-analytics.com');
  assert.match(beacon.cert_valid_to, /^20\d\d-/);
  assert.equal(beacon.remote_ip, '203.0.113.10');
  assert.equal(beacon.method, 'POST');
});

test('acceptance: a URL with a token in the query appears without the token in every export (EXP-04)', () => {
  const page = sampleSite({ fullUrls: true });
  const rec = page.recording('example.com', { fullUrls: true, startUrl: 'https://www.example.com/?session=QUERY-SECRET-TOKEN' });
  assert.ok(rec.resources.some((r) => r.fullUrl?.includes('QUERY-SECRET-TOKEN')), 'the recording itself holds full URLs');
  const outputs = {
    resources: resourceCsv(rec),
    endpoints: endpointCsv(rec),
    cbom: cbomJson(rec),
    native: JSON.stringify(exportNative(rec)),
  };
  for (const [name, text] of Object.entries(outputs)) {
    assert.ok(!text.includes('QUERY-SECRET-TOKEN'), `${name} export leaks the query token`);
    assert.ok(!text.includes('GTM-ABC123'), `${name} export leaks a query value`);
  }
  // Full URLs only on request, and only because this recording holds them.
  assert.ok(resourceCsv(rec, { fullUrls: true }).includes('QUERY-SECRET-TOKEN'));
  // The CBOM describes endpoints, so it holds no resource URL in either mode.
  assert.ok(!cbomJson(rec, { fullUrls: true }).includes('QUERY-SECRET-TOKEN'));
  assert.ok(JSON.stringify(exportNative(rec, { fullUrls: true })).includes('QUERY-SECRET-TOKEN'));
  // A recording made without full-URL capture has nothing to opt in to.
  const plain = sampleSite().recording();
  assert.ok(!resourceCsv(plain, { fullUrls: true }).includes('QUERY-SECRET-TOKEN'));
});

test('acceptance: CSV opens in a spreadsheet without executing a formula (EXP-05)', () => {
  for (const [input, expected] of [
    ['=HYPERLINK("http://evil","x")', `"'=HYPERLINK(""http://evil"",""x"")"`],
    ['+1+1', `'+1+1`],
    ['-2+3', `'-2+3`],
    ['@SUM(A1)', `'@SUM(A1)`],
    ['\t=1', `'\t=1`],
    ['  =cmd|calc', `'  =cmd|calc`],
    ['plain', 'plain'],
    ['a,b', '"a,b"'],
    ['a;b', '"a;b"'],
    ['say "hi"', '"say ""hi"""'],
    ['line\r\nbreak', 'line break'],
  ]) assert.equal(csvCell(input), expected, JSON.stringify(input));
  assert.equal(csvCell(-5), '-5', 'numbers stay numbers');
  assert.equal(csvCell(null), '');
  assert.equal(csvCell(true), 'true');

  const page = new Page();
  page.document('https://www.example.com/');
  // Hostile strings arrive in page-controlled places: a certificate subject, a server header, a path.
  page.request('https://evil.example.net/=1+1', { tls: { subjectName: '=cmd|\' /C calc\'!A0', issuer: '@SUM(1)' }, responseHeaders: { server: '=HYPERLINK("http://x")' }, initiator: scriptInitiator('https://www.example.com/') });
  const rec = page.recording();
  for (const text of [resourceCsv(rec), endpointCsv(rec), resourceCsv(rec, { delimiter: ';' })]) {
    const rows = parseCsv(text, text.includes(';recording') || text.split('\r\n')[0].includes(';') ? ';' : ',');
    for (const row of rows) for (const cell of row) assert.ok(!/^\s*[=+\-@]/.test(cell) || /^-?\d+(\.\d+)?$/.test(cell), `cell starts with a formula trigger: ${cell}`);
  }
});

test('delimiter can be comma or semicolon (EXP-06)', () => {
  const rec = sampleSite().recording();
  const semi = endpointCsv(rec, { delimiter: ';' });
  const rows = parseCsv(semi, ';');
  assert.deepEqual(rows[0], [...ENDPOINT_CSV_HEADER]);
  assert.equal(rows.length, rec.inventory.endpoints.length + 1);
  assert.ok(rows.every((r) => r.length === ENDPOINT_CSV_HEADER.length));
  assert.equal(toCsv(['a'], [['x']], { delimiter: '|' }), `${BOM}a\r\nx\r\n`, 'anything else falls back to comma');
  assert.equal(toCsv(['a', 'b'], [[1, 'x']], { bom: false }), 'a,b\r\n1,x\r\n');
});

test('endpoint CSV summarises TLS evidence and request counts', () => {
  const rec = sampleSite().recording();
  const rows = parseCsv(endpointCsv(rec));
  const data = rows.slice(1).map((r) => Object.fromEntries(r.map((v, i) => [rows[0][i], v])));
  assert.equal(data[0].host, 'www.google-analytics.com', 'red first');
  assert.equal(data[0].request_count, '2');
  assert.equal(data[0].key_exchange_group, 'X25519');
  assert.equal(data[0].endpoint_verdict, 'red');
  assert.equal(data.at(-1).endpoint_verdict, 'green');
});

// ---- CBOM --------------------------------------------------------------------

const schemaDir = fileURLToPath(new URL('../../third_party/cyclonedx/', import.meta.url));
function cycloneDxValidator() {
  const ajv = new Ajv({ strict: false, allErrors: true, validateFormats: true });
  addFormats(ajv);
  ajv.addFormat('idn-email', true);
  ajv.addFormat('iri-reference', true);
  for (const name of ['spdx.schema.json', 'jsf-0.82.schema.json', 'cryptography-defs.schema.json']) {
    ajv.addSchema(JSON.parse(readFileSync(`${schemaDir}${name}`, 'utf8')));
  }
  return ajv.compile(JSON.parse(readFileSync(`${schemaDir}bom-1.7.schema.json`, 'utf8')));
}

test('acceptance: the CBOM validates against the official CycloneDX 1.7 schema (EXP-01)', () => {
  const validate = cycloneDxValidator();
  const variants = {
    sample: sampleSite().recording(),
    empty: new Page().recording(),
    mixed: (() => {
      const page = new Page();
      page.document('https://www.example.com/', { cookies: true, responseHeaders: { server: 'cloudflare' } });
      page.request('http://img.example.com/a.png', { type: 'Image' });
      page.request('https://old.vendor.net/x', { tls: TLS12 });
      page.request('https://quic.vendor.net/x', { tls: { protocol: 'QUIC', cipher: 'AES_128_GCM' }, httpProtocol: 'h3' });
      page.request('https://chacha.vendor.net/x', { tls: { ...CLASSICAL, cipher: 'CHACHA20_POLY1305', serverSignatureAlgorithm: 2052 } });
      page.request('https://nosig.vendor.net/x', { tls: { serverSignatureAlgorithm: undefined, keyExchangeGroup: 'SecP384r1MLKEM1024', cipher: 'AES_256_GCM' } });
      page.request('https://cached.vendor.net/x', { fromDiskCache: true });
      page.request('https://bad.vendor.net/x', { fail: { errorText: 'net::ERR_CERT_COMMON_NAME_INVALID' } });
      page.request('data:text/plain,hi');
      page.event('Network.webSocketCreated', { requestId: 'WSX', url: 'wss://live.example.com/s' });
      return page.recording();
    })(),
  };
  for (const [name, rec] of Object.entries(variants)) {
    const bom = toCbom(rec, { timestamp: '2026-12-04T09:00:00.000Z' });
    const ok = validate(bom);
    assert.ok(ok, `${name}: ${JSON.stringify((validate.errors ?? []).slice(0, 5), null, 1)}`);
    assert.equal(bom.bomFormat, 'CycloneDX');
    assert.equal(bom.specVersion, '1.7');
    assert.match(bom.serialNumber, /^urn:uuid:[0-9a-f-]{36}$/);
  }
});

test('CBOM maps the data model as section 8.2 describes', () => {
  const rec = sampleSite().recording();
  const bom = toCbom(rec, { timestamp: '2026-12-04T09:00:00.000Z' });
  assert.equal(bom.metadata.component.type, 'application');
  assert.equal(bom.metadata.component.name, 'example.com');
  const metaProps = Object.fromEntries([...(bom.metadata.component.properties ?? []), ...(bom.metadata.properties ?? [])].map((p) => [p.name, p.value]));
  assert.equal(metaProps['schrodingers-cop:recording-id'], 'rec-test-1');
  assert.equal(metaProps['schrodingers-cop:recording-verdict'], 'red');
  assert.ok(Object.values(metaProps).includes(LIMITS_STATEMENT));
  const tools = bom.metadata.tools.components.map((c) => c.name);
  assert.ok(tools.some((n) => /Cop/.test(n)));

  assert.equal(bom.services.length, rec.inventory.endpoints.length);
  const ga = bom.services.find((s) => s.name === 'www.google-analytics.com:443');
  assert.deepEqual(ga.endpoints, ['https://www.google-analytics.com:443/']);
  assert.equal(ga.provider.name, 'Google');
  const gaProps = Object.fromEntries(ga.properties.map((p) => [p.name, p.value]));
  assert.equal(gaProps['schrodingers-cop:verdict'], 'red');
  assert.equal(gaProps['schrodingers-cop:party'], 'third');
  assert.equal(gaProps['schrodingers-cop:category'], 'analytics');
  assert.equal(gaProps['schrodingers-cop:data-carrying'], 'true');
  assert.match(gaProps['schrodingers-cop:flags'], /classical-key-exchange/);
  assert.match(gaProps['schrodingers-cop:rule-ids'], /R-KEX-CLASSICAL/);

  const assets = bom.components.filter((c) => c.type === 'cryptographic-asset');
  const kinds = new Set(assets.map((c) => c.cryptoProperties.assetType));
  assert.deepEqual([...kinds].sort(), ['algorithm', 'certificate', 'protocol']);
  const protocol = assets.find((c) => c.cryptoProperties.assetType === 'protocol' && c.cryptoProperties.protocolProperties.cipherSuites?.[0]?.tlsGroups?.includes('X25519'));
  assert.equal(protocol.cryptoProperties.protocolProperties.type, 'tls');
  assert.equal(protocol.cryptoProperties.protocolProperties.version, '1.3');
  assert.ok(protocol.evidence.occurrences.length > 0);
  assert.ok(assets.some((c) => c.cryptoProperties.assetType === 'algorithm' && /MLKEM768/i.test(c.name)));
  assert.ok(assets.some((c) => c.cryptoProperties.assetType === 'certificate' && c.cryptoProperties.certificateProperties.issuerName === 'WE1'));

  // Dependencies run endpoint -> TLS configuration -> algorithms.
  const refs = new Set([...bom.components.map((c) => c['bom-ref']), ...bom.services.map((s) => s['bom-ref']), bom.metadata.component['bom-ref']]);
  const deps = new Map(bom.dependencies.map((d) => [d.ref, d.dependsOn ?? []]));
  for (const [ref, list] of deps) {
    assert.ok(refs.has(ref), `unknown ref ${ref}`);
    for (const target of list) assert.ok(refs.has(target), `unknown dependency ${target}`);
  }
  assert.ok(deps.get(ga['bom-ref']).includes(protocol['bom-ref']));
  assert.ok(deps.get(protocol['bom-ref']).length >= 2);
  assert.throws(() => toCbom(rec, { specVersion: '9.9' }), /No CBOM mapper/);
});

// ---- native file ---------------------------------------------------------------

test('native export and import round-trip, and import re-classifies instead of trusting the file (EXP-08, SEC-06)', () => {
  const rec = sampleSite().recording();
  const file = JSON.parse(JSON.stringify(exportNative(rec)));
  assert.equal(file.format, 'schrodingers-cop-recording');
  const back = importNative(JSON.stringify(file));
  assert.equal(back.meta.targetDomain, 'example.com');
  assert.equal(back.meta.imported, true);
  assert.equal(back.resources.length, rec.resources.length);
  const again = assembleRecording(back);
  assert.equal(again.inventory.verdict, rec.inventory.verdict);
  assert.deepEqual(again.inventory.endpoints.map((e) => [e.key, e.verdict]), rec.inventory.endpoints.map((e) => [e.key, e.verdict]));

  // A doctored file cannot smuggle in a verdict, a script or an oversized field.
  const forged = JSON.parse(JSON.stringify(file));
  const red = forged.resources.find((r) => r.verdict === 'red');
  red.verdict = 'green';
  red.ruleId = 'R-PQ-KEX';
  red.flags = [];
  red.mimeType = '<img src=x onerror=alert(1)>'.repeat(50);
  red.unexpected = { nested: 'x'.repeat(100000) };
  red.initiator.parent = red.id; // a cycle
  forged.meta.name = 'n'.repeat(5000);
  forged.resources.push('not an object', null, { url: 12 });
  const cleaned = importNative(forged);
  const same = cleaned.resources.find((r) => r.id === red.id);
  assert.equal(same.verdict, 'red');
  assert.equal(same.ruleId, 'R-KEX-CLASSICAL');
  assert.ok(same.flags.includes('classical-key-exchange'));
  assert.ok(same.mimeType.length <= 100);
  assert.equal(same.unexpected, undefined);
  assert.equal(same.initiator.parent, null);
  assert.ok(cleaned.meta.name.length <= 120);
  assert.equal(assembleRecording(cleaned).inventory.verdict, 'red');

  // A doctored rule set inside the file is not used either: a classical group stays red.
  const lenient = JSON.parse(JSON.stringify(file));
  lenient.meta.ruleSet.version = '9.9.9';
  lenient.meta.ruleSet.pqAllowlist.groups.push({ name: 'X25519' }, { name: 'P-256' }, { name: 'secp256r1' });
  lenient.meta.ruleSet.rules.unshift({ id: 'R-PQ-KEX', order: 0, verdict: 'green', when: { scheme: ['https', 'http', 'ws', 'wss'] } });
  const judged = importNative(lenient);
  assert.equal(judged.meta.versions.ruleSet, rec.meta.versions.ruleSet, 'the rule set of this build is the one on record');
  assert.equal(judged.meta.sourceRuleSet.version, '9.9.9', 'the version in the file is kept as information');
  assert.deepEqual(judged.ruleSet.pqAllowlist.groups.map((g) => g.name), ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024']);
  assert.deepEqual(
    assembleRecording(judged).inventory.endpoints.map((e) => [e.key, e.verdict, e.ruleIds]),
    rec.inventory.endpoints.map((e) => [e.key, e.verdict, e.ruleIds]),
    'every verdict is the one this build gives',
  );

  assert.throws(() => importNative('{nope'), /not valid JSON/);
  assert.throws(() => importNative({ format: 'other' }), /not a Schr/);
  assert.throws(() => importNative({ ...file, formatVersion: 99 }), /not supported/);
  assert.throws(() => importNative({ ...file, meta: {} }), /target domain/);
});

test('file names carry the target domain and a UTC timestamp (EXP-10)', () => {
  const meta = { targetDomain: 'example.com', startedAtMs: Date.UTC(2026, 11, 4, 9, 5, 7) };
  assert.equal(exportFileName(meta, 'cbom', 'json'), 'schrodingers-cop_example.com_20261204T090507Z_cbom.json');
  assert.equal(exportFileName({ ...meta, targetDomain: '../../etc/passwd' }, 'resources', 'csv'), 'schrodingers-cop_etc-passwd_20261204T090507Z_resources.csv');
  assert.equal(bundleFolderName(meta), 'schrodingers-cop-gate_example.com_20261204T090507Z');
  assert.match(comparisonFileName(meta, { ...meta, startedAtMs: meta.startedAtMs + 60000 }, 'csv'), /^schrodingers-cop_example\.com_20261204T090507Z_vs_20261204T090607Z_comparison\.csv$/);
});

test('resource rows keep hostile strings as data', () => {
  const page = new Page();
  page.document('https://www.example.com/');
  page.request('https://x.example.net/a"b,c', { tls: { issuer: 'CA, "Quoted" Inc' } });
  const { rows, header } = resourceRows(page.recording());
  const row = rows.find((r) => String(r[header.indexOf('url')]).includes('x.example.net'));
  assert.equal(row[header.indexOf('cert_issuer')], 'CA, "Quoted" Inc');
});

test('the file name of a contact pack is valid for any host (EXP-10)', async () => {
  const { contactFileName } = await import('../../extension/core/index.js');
  assert.equal(contactFileName('cdn.fastcdn.test'), 'schrodingers-cop_contact_cdn.fastcdn.test.txt');
  assert.equal(contactFileName('[2001:db8::1]'), 'schrodingers-cop_contact_2001-db8-1.txt');
  assert.equal(contactFileName('..' + String.fromCharCode(92) + '..' + '/evil host'), 'schrodingers-cop_contact_evil-host.txt');
  assert.equal(contactFileName(''), 'schrodingers-cop_contact_unknown.txt');
  for (const name of [contactFileName('a'.repeat(300)), contactFileName('CON'), contactFileName('x/../../y')]) assert.match(name, /^[a-z0-9._-]{1,120}$/);
});
