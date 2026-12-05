// Work package 8: the CNAME check of the gate runner, with a resolver that answers from a table.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { checkInfrastructure, cnameChain, foreignTarget, MAX_CHAIN } from '../../gate/src/infrastructure.mjs';

/** A resolver that knows a few CNAME records; any other name has none, or does not exist. */
function tableResolver(records, missing = []) {
  const asked = [];
  return {
    asked,
    async resolveCname(name) {
      asked.push(name);
      if (missing.includes(name)) throw Object.assign(new Error('not found'), { code: 'ENOTFOUND' });
      if (records[name]) return [records[name]];
      throw Object.assign(new Error('no data'), { code: 'ENODATA' });
    },
  };
}

const ep = (host, party = 'first') => ({ key: `https://${host}:443`, host, party });

test('a CNAME chain is followed to its end, with a limit and without loops', async () => {
  const resolver = tableResolver({ 'www.shop.example': 'shop.example.cdn.cloudflare.net.', 'shop.example.cdn.cloudflare.net': 'edge.cloudflare.net' });
  assert.deepEqual(await cnameChain('www.shop.example', resolver), { chain: ['shop.example.cdn.cloudflare.net', 'edge.cloudflare.net'], error: null, cut: false });
  assert.deepEqual(await cnameChain('plain.shop.example', resolver), { chain: [], error: null, cut: false });
  const loop = tableResolver({ 'a.example': 'b.example', 'b.example': 'a.example' });
  assert.deepEqual(await cnameChain('a.example', loop), { chain: ['b.example'], error: null, cut: false });
  const long = tableResolver(Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`h${i}.example`, `h${i + 1}.example`])));
  const cut = await cnameChain('h0.example', long);
  assert.equal(cut.chain.length, MAX_CHAIN);
  assert.equal(cut.cut, true);
  assert.equal((await cnameChain('gone.example', tableResolver({}, ['gone.example']))).error, 'ENOTFOUND');
});

test('first party by name, third party by infrastructure: the organisation is named from the catalogue (WP8)', async () => {
  const own = new Set(['shop.example']);
  assert.equal(foreignTarget(['assets.shop.example'], own), null, 'a CNAME inside the site is not foreign');
  assert.deepEqual(foreignTarget(['d1234.cloudfront.net'], own), { target: 'd1234.cloudfront.net', organisation: 'Amazon Web Services' });
  assert.deepEqual(foreignTarget(['shop.example.edgekey.net', 'e99.akamaiedge.net'], own), { target: 'e99.akamaiedge.net', organisation: 'Akamai' });
  assert.deepEqual(foreignTarget(['lb.hosting-unknown.test'], own), { target: 'lb.hosting-unknown.test', organisation: 'hosting-unknown.test' }, 'without a catalogue entry the registrable domain stands for the operator');

  const resolver = tableResolver({
    'www.shop.example': 'd1234.cloudfront.net',
    'api.shop.example': 'api-origin.shop.example',
    'static.shop-cdn.example': 'lb.hosting-unknown.test',
  }, ['old.shop.example']);
  const endpoints = [ep('www.shop.example'), ep('api.shop.example'), ep('static.shop-cdn.example'), ep('old.shop.example'), ep('www.google-analytics.com', 'third'), ep('203.0.113.7')];
  const result = await checkInfrastructure(endpoints, { targetDomain: 'shop.example', roles: { main: 'https://www.shop.example', static: 'https://static.shop-cdn.example' }, resolver });
  assert.equal(result.checked, 4, 'first-party host names only; no third party, no address');
  assert.deepEqual(result.unresolved, ['old.shop.example']);
  assert.deepEqual(result.foreign.map((f) => [f.id, f.host, f.target, f.organisation]), [
    ['role:static', 'static.shop-cdn.example', 'lb.hosting-unknown.test', 'hosting-unknown.test'],
    ['role:main', 'www.shop.example', 'd1234.cloudfront.net', 'Amazon Web Services'],
  ]);
  assert.ok(!resolver.asked.includes('www.google-analytics.com'));

  // A cache means each host is asked once per command, however many runs it has.
  const cache = new Map();
  await checkInfrastructure(endpoints, { targetDomain: 'shop.example', resolver, cache });
  const before = resolver.asked.length;
  await checkInfrastructure(endpoints, { targetDomain: 'shop.example', resolver, cache });
  assert.equal(resolver.asked.length, before);
});

test('name resolution stays in the runner; the shared core and the extension resolve nothing (decision D5)', () => {
  const root = new URL('../../', import.meta.url);
  for (const file of ['extension/core/gate/evaluate.js', 'extension/core/gate/baseline.js', 'extension/core/gate/report.js', 'extension/core/export/gate-bundle.js']) {
    const text = readFileSync(fileURLToPath(new URL(file, root)), 'utf8');
    assert.ok(!/node:dns|resolveCname|dns-query/.test(text), file);
  }
  const manifest = JSON.parse(readFileSync(fileURLToPath(new URL('extension/manifest.json', root)), 'utf8'));
  assert.ok(!(manifest.permissions ?? []).includes('dns'), 'no dns permission in the extension');
});
