// Unit tests of work package 4 of the improvement brief: shelf life and priority.
//
// Acceptance (brief, WP4): the same recording yields different priorities and identical
// colours under two shelf life settings.

import test from 'node:test';
import assert from 'node:assert/strict';

import {
  DEFAULT_PRIORITY_MAPPING, ENDPOINT_CSV_HEADER, PRIORITIES, RESOURCE_CSV_HEADER, SHELF_LIFE, SHELF_LIVES, applyPriority, assembleRecording,
  cbomJson, contactPack, createMeta, endpointRows, exportNative, importNative, normalisePriorityMapping, priorityMappingFromSettings,
  priorityMappingText, priorityOf, raisePriority, resourceRows, shelfLifeOf, summaryOf,
} from '../../extension/core/index.js';
import { CLASSICAL, Page, scriptInitiator } from '../helpers/cdp-fixtures.mjs';
import { cbomErrors } from '../helpers/cbom-schema.mjs';

const DOC = 'https://www.example.com/';
const column = (table, name) => table.header.indexOf(name);

/**
 * A page whose two receivers of data are red:
 *   www.example.com      the document with cookies: runs code, receives data (high), classical
 *   scripts.vendor.net   a script: runs code, classical
 *   collect.metrics.net  a beacon with a body: receives data (medium), classical
 *   img.photos.net       an image: passive, PQ
 */
function site() {
  const page = new Page();
  page.document(DOC, { cookies: true, tls: CLASSICAL });
  page.parserScript('https://scripts.vendor.net/lib.js', DOC, { tls: CLASSICAL });
  page.request('https://collect.metrics.net/hit', { type: 'Ping', method: 'POST', body: true, initiator: scriptInitiator('https://scripts.vendor.net/lib.js'), tls: CLASSICAL });
  page.request('https://img.photos.net/a.png', { type: 'Image', initiator: { type: 'parser', url: DOC } });
  return page;
}

const recordingWith = (shelfLife, priorityMapping) => site().recording('example.com', { integrityObserved: true, shelfLife }, { priorityMapping });
const priorities = (inventory) => Object.fromEntries(inventory.findings.map((f) => [`${f.id} ${f.host}`, f.priority]));

/** Everything of an inventory except what priority adds. */
function withoutPriority(inventory) {
  const { priority, ...rest } = inventory;
  return {
    ...rest,
    findings: rest.findings.map(({ priority: p, priorityReason, ...f }) => f),
    endpoints: rest.endpoints.map(({ priority: p, ...e }) => e),
  };
}

// ---- acceptance -------------------------------------------------------------------------

test('acceptance: the same recording yields different priorities and identical colours under two shelf life settings', () => {
  const short = recordingWith(SHELF_LIFE.UNDER_1);
  const long = recordingWith(SHELF_LIFE.FIVE_TO_10);

  // Different priorities.
  assert.deepEqual(priorities(short.inventory), {
    'INTEGRITY-FUTURE www.example.com': null,
    'EXPOSURE-HNDL www.example.com': 'P2', // under 1 year gives P3; data tier high raises it one step
    'INTEGRITY-FUTURE scripts.vendor.net': null,
    'EXPOSURE-HNDL collect.metrics.net': 'P3',
  });
  assert.deepEqual(priorities(long.inventory), {
    'INTEGRITY-FUTURE www.example.com': null,
    'EXPOSURE-HNDL www.example.com': 'P1', // P1 stays P1
    'INTEGRITY-FUTURE scripts.vendor.net': null,
    'EXPOSURE-HNDL collect.metrics.net': 'P1',
  });
  assert.notDeepEqual(priorities(short.inventory), priorities(long.inventory));
  assert.deepEqual(short.inventory.priority.counts, { P1: 0, P2: 1, P3: 1 });
  assert.deepEqual(long.inventory.priority.counts, { P1: 2, P2: 0, P3: 0 });

  // Identical colours, states, rules, page verdict, findings and counts: everything but priority.
  assert.deepEqual(withoutPriority(short.inventory), withoutPriority(long.inventory));
  assert.deepEqual(short.inventory.endpoints.map((e) => [e.host, e.verdict, e.state, e.ruleIds]), long.inventory.endpoints.map((e) => [e.host, e.verdict, e.state, e.ruleIds]));
  assert.equal(short.inventory.verdict, 'red');
  assert.equal(short.inventory.pageVerdict.verdict, long.inventory.pageVerdict.verdict);
  assert.deepEqual(short.inventory.resourceInfo, long.inventory.resourceInfo, 'every request has the same verdict and state');
  const { shelfLife: a, ...shortMeta } = short.meta;
  const { shelfLife: b, ...longMeta } = long.meta;
  assert.deepEqual([a, b], [SHELF_LIFE.UNDER_1, SHELF_LIFE.FIVE_TO_10]);
  assert.deepEqual(shortMeta, longMeta, 'the stored verdict and counts are the same');
});

test('priority is applied to a finished inventory and only adds fields', () => {
  const rec = recordingWith(SHELF_LIFE.NOT_SET);
  const plain = withoutPriority(rec.inventory);
  for (const life of SHELF_LIVES) {
    for (const highRaises of [true, false]) {
      const again = applyPriority(rec.inventory, { shelfLife: life, mapping: { ...DEFAULT_PRIORITY_MAPPING, highRaises } });
      assert.deepEqual(withoutPriority(again), plain, `${life}, high raises ${highRaises}`);
    }
  }
});

// ---- the mapping -----------------------------------------------------------------------

test('the mapping of the brief: under 1 year P3, 1 to 5 years and not set P2, 5 years and above P1; data tier high one step up', () => {
  const m = normalisePriorityMapping(DEFAULT_PRIORITY_MAPPING);
  const finding = (tier) => ({ id: 'EXPOSURE-HNDL', tier });
  const table = Object.fromEntries(SHELF_LIVES.map((life) => [life, ['high', 'medium', 'low'].map((tier) => priorityOf(finding(tier), life, m))]));
  assert.deepEqual(table, {
    'not-set': ['P1', 'P2', 'P2'],
    'under-1': ['P2', 'P3', 'P3'],
    '1-to-5': ['P1', 'P2', 'P2'],
    '5-to-10': ['P1', 'P1', 'P1'],
    'over-10': ['P1', 'P1', 'P1'],
  });
  assert.deepEqual(PRIORITIES.map(raisePriority), ['P1', 'P1', 'P2'], 'P1 stays P1');
  const flat = normalisePriorityMapping({ ...DEFAULT_PRIORITY_MAPPING, highRaises: false });
  assert.equal(priorityOf(finding('high'), SHELF_LIFE.UNDER_1, flat), 'P3', 'switched off, tier high changes nothing');
  assert.equal(priorityOf({ id: 'INTEGRITY-FUTURE', tier: 'high' }, SHELF_LIFE.OVER_10, m), null, 'the brief gives a priority for EXPOSURE-HNDL only');
  assert.equal(priorityMappingText(m), 'not-set:P2 under-1:P3 1-to-5:P2 5-to-10:P1 over-10:P1 high-raises:yes');
});

test('the mapping comes from the settings, and anything that is not P1, P2 or P3 falls back to the brief', () => {
  assert.deepEqual(priorityMappingFromSettings({}), normalisePriorityMapping(DEFAULT_PRIORITY_MAPPING));
  const custom = priorityMappingFromSettings({ priorityShelfUnder1: 'P1', priorityShelfOver10: 'P9', priorityShelf1to5: 3, priorityHighTierRaises: false });
  assert.deepEqual(custom, { 'not-set': 'P2', 'under-1': 'P1', '1-to-5': 'P2', '5-to-10': 'P1', 'over-10': 'P1', highRaises: false });

  const rec = recordingWith(SHELF_LIFE.UNDER_1, custom);
  assert.deepEqual(rec.inventory.findings.filter((f) => f.priority).map((f) => [f.host, f.priority]), [['www.example.com', 'P1'], ['collect.metrics.net', 'P1']]);
  assert.equal(rec.inventory.priority.mapping.highRaises, false);
  assert.match(rec.inventory.findings.find((f) => f.host === 'collect.metrics.net').priorityReason, /^P1: shelf life under 1 year\.$/);
});

test('the settings keep the mapping, and refuse a value that is not a priority', async () => {
  const local = {};
  globalThis.chrome = {
    storage: {
      onChanged: { addListener() {} },
      local: { get: async (key) => ({ [key]: local[key] }), set: async (items) => { Object.assign(local, items); } },
      session: { get: async () => ({}), set: async () => {}, remove: async () => {} },
    },
  };
  try {
    const store = await import('../../extension/shared/storage.js');
    assert.deepEqual(priorityMappingFromSettings(store.DEFAULT_SETTINGS), normalisePriorityMapping(DEFAULT_PRIORITY_MAPPING), 'the defaults are the mapping of the brief');
    let next = await store.setSettings({ priorityShelfUnder1: 'P2', priorityHighTierRaises: false });
    assert.equal(next.priorityShelfUnder1, 'P2');
    assert.equal(next.priorityHighTierRaises, false);
    next = await store.setSettings({ priorityShelfUnder1: 'urgent', priorityShelf5to10: 'p3' });
    assert.equal(next.priorityShelfUnder1, 'P2', 'the value before stays');
    assert.equal(next.priorityShelf5to10, 'P1');
  } finally {
    delete globalThis.chrome;
  }
});

// ---- the input per recording ------------------------------------------------------------

test('one shelf life per recording: not set unless chosen, kept in the recording file, and nothing else is taken', () => {
  assert.equal(createMeta({ targetDomain: 'example.com' }).shelfLife, SHELF_LIFE.NOT_SET);
  assert.equal(createMeta({ targetDomain: 'example.com', shelfLife: '5-to-10' }).shelfLife, '5-to-10');
  assert.equal(createMeta({ targetDomain: 'example.com', shelfLife: 'forever' }).shelfLife, SHELF_LIFE.NOT_SET);
  for (const value of [undefined, null, '', 'P1', 10, 'Over 10 years']) assert.equal(shelfLifeOf(value), SHELF_LIFE.NOT_SET);

  const rec = recordingWith(SHELF_LIFE.OVER_10);
  const file = exportNative(rec, { fullUrls: false });
  assert.equal(file.meta.shelfLife, SHELF_LIFE.OVER_10);
  const back = assembleRecording(importNative(JSON.stringify(file)));
  assert.equal(back.meta.shelfLife, SHELF_LIFE.OVER_10);
  assert.deepEqual(priorities(back.inventory), priorities(rec.inventory));
  file.meta.shelfLife = '<script>';
  assert.equal(importNative(JSON.stringify(file)).meta.shelfLife, SHELF_LIFE.NOT_SET);
  delete file.meta.shelfLife;
  assert.equal(importNative(JSON.stringify(file)).meta.shelfLife, SHELF_LIFE.NOT_SET, 'a file from before work package 4');
});

test('an endpoint has the priority of its most pressing finding, and the summary carries it', () => {
  const rec = recordingWith(SHELF_LIFE.UNDER_1);
  const summary = summaryOf(rec.inventory);
  const ep = (host) => summary.endpoints.find((e) => e.host === host);
  assert.equal(ep('www.example.com').priority, 'P2');
  assert.equal(ep('collect.metrics.net').priority, 'P3');
  assert.equal(ep('scripts.vendor.net').priority, null, 'INTEGRITY-FUTURE has no priority');
  assert.equal(ep('img.photos.net').priority, null);
  assert.equal(summary.priority.shelfLife, SHELF_LIFE.UNDER_1);
  assert.deepEqual(summary.priority.counts, { P1: 0, P2: 1, P3: 1 });
  assert.match(summary.findings.find((f) => f.host === 'www.example.com').priorityReason, /^P2: shelf life under 1 year gives P3, and data tier high raises it one step\.$/);
});

test('a recording made before roles existed has no findings, so no priority', () => {
  const rec = site().recording('example.com', { shelfLife: SHELF_LIFE.OVER_10 });
  const { tiers, ...meta } = rec.meta;
  const old = assembleRecording({
    meta: { ...meta, schema: 2, capture: { cacheDisabled: true } },
    resources: rec.resources.map(({ frame, facts, sri, documentUrl, loaderId, ...kept }) => structuredClone(kept)),
    certs: structuredClone(rec.certs),
  });
  assert.deepEqual(old.inventory.findings, []);
  assert.equal(old.inventory.priority.counts, null);
  assert.ok(old.inventory.endpoints.every((e) => e.priority === null));
  const bom = JSON.parse(cbomJson(old, { fullUrls: false }));
  assert.deepEqual(cbomErrors(bom), []);
  assert.equal(bom.metadata.component.properties.find((p) => p.name === 'schrodingers-cop:priorities').value, 'not recorded');
});

// ---- exports ----------------------------------------------------------------------------

test('exports carry the shelf life, the priority and the mapping that gave it', () => {
  const rec = recordingWith(SHELF_LIFE.ONE_TO_5);
  for (const header of [ENDPOINT_CSV_HEADER, RESOURCE_CSV_HEADER]) {
    const at = header.indexOf('shelf_life');
    assert.deepEqual(header.slice(at, at + 3), ['shelf_life', 'priority', 'priority_mapping']);
  }
  const endpoints = endpointRows(rec);
  const cell = (host, name) => endpoints.rows.find((row) => row[column(endpoints, 'host')] === host)[column(endpoints, name)];
  for (const row of endpoints.rows) {
    assert.equal(row[column(endpoints, 'shelf_life')], '1-to-5');
    assert.equal(row[column(endpoints, 'priority_mapping')], 'not-set:P2 under-1:P3 1-to-5:P2 5-to-10:P1 over-10:P1 high-raises:yes');
  }
  assert.equal(cell('www.example.com', 'priority'), 'P1');
  assert.equal(cell('collect.metrics.net', 'priority'), 'P2');
  assert.equal(cell('scripts.vendor.net', 'priority'), '');
  assert.equal(cell('collect.metrics.net', 'endpoint_verdict'), 'red', 'the colour column is unchanged');
  const resources = resourceRows(rec, {});
  const beacon = resources.rows.find((row) => row[column(resources, 'host')] === 'collect.metrics.net');
  assert.equal(beacon[column(resources, 'priority')], 'P2');

  const bom = JSON.parse(cbomJson(rec, { fullUrls: false }));
  assert.deepEqual(cbomErrors(bom), []);
  const target = Object.fromEntries(bom.metadata.component.properties.map((p) => [p.name.replace('schrodingers-cop:', ''), p.value]));
  assert.equal(target['shelf-life'], '1-to-5');
  assert.equal(target['priority-mapping'], 'not-set:P2 under-1:P3 1-to-5:P2 5-to-10:P1 over-10:P1 high-raises:yes');
  assert.equal(target.priorities, 'P1:1 P2:1 P3:0');
  const service = (host) => Object.fromEntries(bom.services.find((s) => s.name.startsWith(`${host}:`)).properties.map((p) => [p.name.replace('schrodingers-cop:', ''), p.value]));
  assert.equal(service('collect.metrics.net').priority, 'P2');
  assert.equal(service('scripts.vendor.net').priority, undefined);

  const pack = contactPack(rec.inventory, rec.inventory.endpoints.find((e) => e.host === 'collect.metrics.net').key, rec.meta).text;
  assert.match(pack, /^Finding EXPOSURE-HNDL \(priority P2\): /m);
});
