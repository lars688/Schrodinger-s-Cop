import test from 'node:test';
import assert from 'node:assert/strict';

import {
  RULESET, VERDICT, classifyResource, describeRule, isPqGroup, registrableDomain, publicSuffix, isWithinDomain,
  rollupEndpoint, rollupRecording, sortRank, tlsVersionNumber, validateRuleSet, authenticationReading, VERDICT_LABEL,
  resourceFlags, FLAG, endpointOf, redactUrl, normaliseUrl, isoWithOffset, utcStamp, matchesHostPattern,
} from '../../extension/core/index.js';

const res = (url, extra = {}) => ({ url, scheme: new URL(url).protocol.slice(0, -1), securityState: 'secure', ...extra });
const tls13 = (group) => ({ protocol: 'TLS 1.3', keyExchange: '', group, cipher: 'AES_128_GCM', sigScheme: 1027, ech: false });

test('public suffix list gives the registrable domain', () => {
  assert.equal(registrableDomain('www.example.com'), 'example.com');
  assert.equal(registrableDomain('a.b.example.co.uk'), 'example.co.uk');
  assert.equal(registrableDomain('shop.example.no'), 'example.no');
  assert.equal(registrableDomain('example.com'), 'example.com');
  assert.equal(publicSuffix('www.example.co.uk'), 'co.uk');
  // Private suffixes: two customers of one platform are different sites.
  assert.equal(registrableDomain('alice.github.io'), 'alice.github.io');
  assert.notEqual(registrableDomain('alice.github.io'), registrableDomain('bob.github.io'));
  // Wildcard and exception rules.
  assert.equal(registrableDomain('www.city.kawasaki.jp'), 'city.kawasaki.jp');
  assert.equal(registrableDomain('a.b.kawasaki.jp'), 'a.b.kawasaki.jp');
  // IP addresses and single labels are their own domain.
  assert.equal(registrableDomain('192.168.1.10'), '192.168.1.10');
  assert.equal(registrableDomain('localhost'), 'localhost');
  assert.equal(registrableDomain('app.localhost'), 'app.localhost');
});

test('isWithinDomain respects label boundaries', () => {
  assert.equal(isWithinDomain('www.example.com', 'example.com'), true);
  assert.equal(isWithinDomain('example.com', 'example.com'), true);
  assert.equal(isWithinDomain('notexample.com', 'example.com'), false);
  assert.equal(isWithinDomain('example.com.evil.net', 'example.com'), false);
});

test('rule 1: non-network schemes are excluded', () => {
  for (const url of ['data:text/plain,hello', 'blob:https://example.com/1', 'about:blank', 'chrome-extension://abc/x.js']) {
    const c = classifyResource(res(url));
    assert.equal(c.verdict, VERDICT.EXCLUDED, url);
    assert.equal(c.ruleId, 'R-NA');
  }
});

test('rule 2: cleartext is red (acceptance: cleartext image shows R-CLEARTEXT)', () => {
  const c = classifyResource(res('http://img.example.com/a.png', { securityState: 'insecure' }));
  assert.equal(c.verdict, VERDICT.RED);
  assert.equal(c.ruleId, 'R-CLEARTEXT');
  assert.equal(classifyResource(res('ws://example.com/socket')).ruleId, 'R-CLEARTEXT');
});

test('rule 3: no TLS evidence is unknown, never green or red', () => {
  assert.equal(classifyResource(res('https://example.com/a')).ruleId, 'R-NOEVIDENCE');
  // A cache hit and a service worker response carry stale security details at best.
  for (const flag of ['fromDiskCache', 'fromMemoryCache', 'fromServiceWorker', 'fromPrefetchCache']) {
    const c = classifyResource(res('https://example.com/a', { tls: tls13('X25519MLKEM768'), [flag]: true }));
    assert.equal(c.verdict, VERDICT.UNKNOWN, flag);
    assert.equal(c.ruleId, 'R-NOEVIDENCE', flag);
  }
  const failed = classifyResource(res('https://example.com/a', { failure: { errorText: 'net::ERR_CONNECTION_REFUSED' } }));
  assert.equal(failed.verdict, VERDICT.UNKNOWN);
});

test('rule 4: certificate errors and non-secure states are red', () => {
  const a = classifyResource(res('https://example.com/a', { failure: { errorText: 'net::ERR_CERT_AUTHORITY_INVALID' }, securityState: null }));
  assert.equal(a.ruleId, 'R-CERT');
  assert.equal(a.verdict, VERDICT.RED);
  const b = classifyResource(res('https://example.com/a', { tls: tls13('X25519MLKEM768'), securityState: 'insecure' }));
  assert.equal(b.ruleId, 'R-CERT');
});

test('rule 5: TLS below 1.3 is red (acceptance: TLS 1.2-only endpoint shows R-TLS-OLD)', () => {
  const c = classifyResource(res('https://old.example.com/', { tls: { protocol: 'TLS 1.2', keyExchange: 'ECDHE_RSA', group: 'P-256', cipher: 'AES_128_GCM', sigScheme: 2052 } }));
  assert.equal(c.verdict, VERDICT.RED);
  assert.equal(c.ruleId, 'R-TLS-OLD');
  assert.equal(c.observed.tlsProtocol, 'TLS 1.2');
});

test('rule 6: TLS 1.3 or QUIC with a classical group is red', () => {
  for (const [protocol, group] of [['TLS 1.3', 'X25519'], ['TLS 1.3', 'P-256'], ['QUIC', 'X25519'], ['TLS 1.3', 'X25519Kyber768Draft00']]) {
    const c = classifyResource(res('https://example.com/', { tls: { ...tls13(group), protocol } }));
    assert.equal(c.verdict, VERDICT.RED, `${protocol} ${group}`);
    assert.equal(c.ruleId, 'R-KEX-CLASSICAL');
  }
});

test('rule 7: TLS 1.3 or QUIC with an allowlisted group is green (acceptance: X25519MLKEM768 shows green with the group as evidence)', () => {
  for (const group of ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024']) {
    for (const protocol of ['TLS 1.3', 'QUIC']) {
      const c = classifyResource(res('https://example.com/', { tls: { ...tls13(group), protocol } }));
      assert.equal(c.verdict, VERDICT.GREEN, `${protocol} ${group}`);
      assert.equal(c.ruleId, 'R-PQ-KEX');
      assert.equal(c.observed.keyExchangeGroup, group);
      assert.equal(c.observed.groupOnAllowlist, true);
    }
  }
});

test('a TLS 1.3 handshake without a reported group is unknown, not green', () => {
  const c = classifyResource(res('https://example.com/', { tls: tls13('') }));
  assert.equal(c.verdict, VERDICT.UNKNOWN);
});

test('first matching rule decides', () => {
  // Cleartext wins over everything else, old TLS wins over the group.
  const c = classifyResource(res('https://example.com/', { tls: { protocol: 'TLS 1.2', group: 'X25519MLKEM768', cipher: 'x', sigScheme: null } }));
  assert.equal(c.ruleId, 'R-TLS-OLD');
});

test('allowlist is data: names, aliases and case', () => {
  assert.equal(isPqGroup('X25519MLKEM768'), true);
  assert.equal(isPqGroup('x25519mlkem768'), true);
  assert.equal(isPqGroup('X25519'), false);
  assert.equal(isPqGroup(''), false);
  const custom = JSON.parse(JSON.stringify(RULESET));
  custom.pqAllowlist.groups = [{ name: 'MLKEM1024' }];
  assert.equal(isPqGroup('X25519MLKEM768', custom), false);
  assert.equal(isPqGroup('MLKEM1024', custom), true);
  assert.equal(classifyResource(res('https://example.com/', { tls: tls13('X25519MLKEM768') }), custom).ruleId, 'R-KEX-CLASSICAL');
});

test('classical authentication is a flag by default and red behind the policy switch', () => {
  const r = res('https://example.com/', { tls: tls13('X25519MLKEM768') });
  const c = classifyResource(r);
  assert.equal(c.verdict, VERDICT.GREEN);
  assert.equal(c.observed.authentication, 'classical');
  assert.ok(resourceFlags(r, c).includes(FLAG.AUTH_CLASSICAL));

  const strict = JSON.parse(JSON.stringify(RULESET));
  strict.policy.classicalAuthenticationIsRed = true;
  const d = classifyResource(r, strict);
  assert.equal(d.verdict, VERDICT.RED);
  assert.equal(d.ruleId, 'R-AUTH-CLASSICAL');
});

test('authentication reading uses the signature scheme and the chain', () => {
  assert.equal(authenticationReading({ sigScheme: 1027 }, null), 'classical');
  assert.equal(authenticationReading({ sigScheme: null }, null), 'unknown');
  assert.equal(authenticationReading({ sigScheme: 0x0905 }, null), 'pq'); // ML-DSA-65
  const classicalLeaf = { chain: [{ pqSignature: true, pqPublicKey: false, selfSigned: false }] };
  assert.equal(authenticationReading({ sigScheme: 0x0905 }, classicalLeaf), 'classical');
  // The signature on a self-signed anchor is never checked.
  const anchor = { chain: [{ pqSignature: true, pqPublicKey: true, selfSigned: false }, { pqSignature: false, pqPublicKey: true, selfSigned: true }] };
  assert.equal(authenticationReading({ sigScheme: 0x0905 }, anchor), 'pq');
});

test('roll-up rules', () => {
  assert.equal(rollupEndpoint(['green', 'red', 'unknown']), 'red');
  assert.equal(rollupEndpoint(['green', 'unknown']), 'green');
  assert.equal(rollupEndpoint(['unknown', 'unknown']), 'unknown');
  assert.equal(rollupEndpoint([]), 'unknown');
  assert.equal(rollupRecording(['green', 'green']), 'green');
  assert.equal(rollupRecording(['green', 'unknown']), 'incomplete');
  assert.equal(rollupRecording(['green', 'red', 'unknown']), 'red');
  assert.equal(rollupRecording([]), 'incomplete');
});

test('sort rank: data-carrying red, red, unknown, green', () => {
  const ranks = [sortRank('red', true), sortRank('red', false), sortRank('unknown', false), sortRank('green', false)];
  assert.deepEqual(ranks, [...ranks].sort((a, b) => a - b));
  assert.equal(new Set(ranks).size, 4);
});

test('TLS version parsing', () => {
  assert.equal(tlsVersionNumber('TLS 1.3'), 1.3);
  assert.equal(tlsVersionNumber('TLS 1.2'), 1.2);
  assert.equal(tlsVersionNumber('TLS 1'), 1.0);
  assert.equal(tlsVersionNumber('QUIC'), 1.3);
  assert.ok(tlsVersionNumber('SSL 3') < 1);
  assert.equal(tlsVersionNumber('whatever'), null);
});

test('rule set is valid data with the section 7 rules in order', () => {
  assert.deepEqual(validateRuleSet(RULESET), []);
  const always = RULESET.rules.filter((r) => !r.enabledByPolicy).sort((a, b) => a.order - b.order).map((r) => r.id);
  assert.deepEqual(always, ['R-NA', 'R-CLEARTEXT', 'R-NOEVIDENCE', 'R-CERT', 'R-TLS-OLD', 'R-POLICY-UNKNOWN', 'R-KEX-CLASSICAL', 'R-PQ-KEX']);
  assert.deepEqual(RULESET.pqAllowlist.groups.map((g) => g.name), ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024']);
  assert.equal(RULESET.pqAllowlist.version, '1');
  assert.ok(describeRule('R-PQ-KEX').summary);
  assert.ok(validateRuleSet({ format: 'x' }).length > 0);
});

test('green is labelled as an observation', () => {
  assert.equal(VERDICT_LABEL.green, 'PQ key exchange observed');
});

test('URL helpers', () => {
  assert.deepEqual(endpointOf('https://Example.com/a?b=1'), { scheme: 'https', host: 'example.com', port: 443, key: 'https://example.com:443' });
  assert.equal(endpointOf('http://example.com:8080/').key, 'http://example.com:8080');
  assert.equal(endpointOf('wss://example.com/s').port, 443);
  assert.equal(redactUrl('https://user:pw@example.com/path/x?token=SECRET#frag'), 'https://example.com/path/x');
  assert.equal(redactUrl('data:image/png;base64,AAAA'), 'data:image/png');
  assert.ok(!redactUrl('blob:https://example.com/550e8400-e29b').includes('550e8400'));
  assert.equal(normaliseUrl('https://example.com/assets/app.3f9a1c2b7d.js?x=1', { foldHashes: true }), normaliseUrl('https://example.com/assets/app.99887766aa.js', { foldHashes: true }));
  assert.notEqual(normaliseUrl('https://example.com/assets/app.js', { foldHashes: true }), normaliseUrl('https://example.com/assets/other.js', { foldHashes: true }));
  assert.match(isoWithOffset(Date.UTC(2026, 11, 4, 9, 0, 0)), /^2026-12-0[34]T\d\d:\d\d:\d\d(\.\d+)?[+-]\d\d:\d\d$/);
  assert.equal(utcStamp(Date.UTC(2026, 11, 4, 9, 5, 7)), '20261204T090507Z');
  assert.equal(matchesHostPattern('a.ads.example.net', '*.ads.example.net'), true);
  assert.equal(matchesHostPattern('ads.example.net', '*.ads.example.net'), false);
  assert.equal(matchesHostPattern('evil.com/x.ads.example.net', '*.ads.example.net'), false);
});
