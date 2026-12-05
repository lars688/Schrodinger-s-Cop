// Shelf life and priority (improvement brief, work package 4).
//
// One input per recording: how long must the data in this journey stay confidential?
// The answer and a mapping in the settings give each EXPOSURE-HNDL finding a priority,
// P1 to P3. Priority is applied to a finished inventory and only adds fields: it never
// changes a colour, a state, a rule or a page verdict. Colours show evidence, priority
// shows urgency.
//
// The priority is derived when a recording is opened, from the shelf life stored with
// it and the mapping in the settings at that moment. Exports state the mapping they
// used.

import { CHAIN_FINDING } from './verdict.js';
import { TIER } from './roles.js';

export const SHELF_LIFE = Object.freeze({
  NOT_SET: 'not-set',
  UNDER_1: 'under-1',
  ONE_TO_5: '1-to-5',
  FIVE_TO_10: '5-to-10',
  OVER_10: 'over-10',
});

/** The options in the order the brief gives them. */
export const SHELF_LIVES = Object.freeze(Object.values(SHELF_LIFE));

export const SHELF_LIFE_LABEL = Object.freeze({
  'not-set': 'Not set',
  'under-1': 'Under 1 year',
  '1-to-5': '1 to 5 years',
  '5-to-10': '5 to 10 years',
  'over-10': 'Over 10 years',
});

export const SHELF_LIFE_QUESTION = 'How long must the data in this journey stay confidential?';

export const PRIORITIES = Object.freeze(['P1', 'P2', 'P3']);

/** What each priority means. The mapping can be changed in the settings; the text names the default. */
export const PRIORITY_EXPLANATION = Object.freeze({
  P1: 'Most urgent. By default: the data must stay confidential for five years or more, or for one to five years when it is of data tier high.',
  P2: 'Urgent. By default: the data must stay confidential for one to five years, or the shelf life is not set, or under a year at data tier high.',
  P3: 'Least urgent. By default: the data must stay confidential for less than a year.',
});

/** The findings that have a priority. The brief gives one for EXPOSURE-HNDL only. */
export const PRIORITISED_FINDINGS = Object.freeze([CHAIN_FINDING.EXPOSURE_HNDL]);

/** The mapping of the brief: under 1 year P3, 1 to 5 years and not set P2, 5 years and above P1; tier high one step up. */
export const DEFAULT_PRIORITY_MAPPING = Object.freeze({
  'not-set': 'P2',
  'under-1': 'P3',
  '1-to-5': 'P2',
  '5-to-10': 'P1',
  'over-10': 'P1',
  highRaises: true,
});

/** The settings that hold the mapping, one per shelf life, and the switch for tier high. */
export const PRIORITY_SETTING = Object.freeze({
  'not-set': 'priorityShelfNotSet',
  'under-1': 'priorityShelfUnder1',
  '1-to-5': 'priorityShelf1to5',
  '5-to-10': 'priorityShelf5to10',
  'over-10': 'priorityShelfOver10',
  highRaises: 'priorityHighTierRaises',
});

/** A shelf life as stored with a recording; anything else, or nothing, is “not set”. */
export function shelfLifeOf(value) {
  return SHELF_LIVES.includes(value) ? value : SHELF_LIFE.NOT_SET;
}

function priorityOrDefault(value, fallback) {
  return PRIORITIES.includes(value) ? value : fallback;
}

/** A complete mapping: every shelf life has P1, P2 or P3, and `highRaises` is a boolean. */
export function normalisePriorityMapping(mapping) {
  const m = mapping && typeof mapping === 'object' ? mapping : {};
  const out = {};
  for (const life of SHELF_LIVES) out[life] = priorityOrDefault(m[life], DEFAULT_PRIORITY_MAPPING[life]);
  out.highRaises = typeof m.highRaises === 'boolean' ? m.highRaises : DEFAULT_PRIORITY_MAPPING.highRaises;
  return out;
}

/** The mapping held by the settings of the extension. */
export function priorityMappingFromSettings(settings) {
  const s = settings ?? {};
  const m = {};
  for (const life of SHELF_LIVES) m[life] = s[PRIORITY_SETTING[life]];
  m.highRaises = s[PRIORITY_SETTING.highRaises];
  return normalisePriorityMapping(m);
}

/** One step more urgent; P1 stays P1. */
export function raisePriority(priority) {
  const i = PRIORITIES.indexOf(priority);
  return i > 0 ? PRIORITIES[i - 1] : priority;
}

/** The more urgent of two priorities, either of which may be null. */
export function morePressing(a, b) {
  if (!a) return b ?? null;
  if (!b) return a;
  return PRIORITIES.indexOf(a) <= PRIORITIES.indexOf(b) ? a : b;
}

/**
 * Priority of one finding, or null for a finding that has none.
 * @param {{id: string, tier?: string|null}} finding
 * @param {string} shelfLife
 * @param {object} mapping a normalised mapping
 */
export function priorityOf(finding, shelfLife, mapping) {
  if (!PRIORITISED_FINDINGS.includes(finding.id)) return null;
  const base = mapping[shelfLifeOf(shelfLife)];
  return mapping.highRaises && finding.tier === TIER.HIGH ? raisePriority(base) : base;
}

/** The mapping in one line, for exports: `not-set:P2 under-1:P3 … high-raises:yes`. */
export function priorityMappingText(mapping) {
  const m = normalisePriorityMapping(mapping);
  return [...SHELF_LIVES.map((life) => `${life}:${m[life]}`), `high-raises:${m.highRaises ? 'yes' : 'no'}`].join(' ');
}

/** Why a finding has the priority it has, in words. */
export function priorityReason(finding, shelfLife, mapping) {
  const priority = priorityOf(finding, shelfLife, mapping);
  if (!priority) return null;
  const life = shelfLifeOf(shelfLife);
  const base = mapping[life];
  const lifeText = life === SHELF_LIFE.NOT_SET ? 'shelf life not set' : `shelf life ${SHELF_LIFE_LABEL[life].toLowerCase()}`;
  return priority === base
    ? `${priority}: ${lifeText}.`
    : `${priority}: ${lifeText} gives ${base}, and data tier high raises it one step.`;
}

/**
 * The inventory with a priority on each finding that has one, on each endpoint (its most
 * pressing finding) and a count per priority. Nothing else changes.
 * @param {object} inventory a finished inventory
 * @param {{shelfLife?: string, mapping?: object}} [options]
 */
export function applyPriority(inventory, { shelfLife, mapping } = {}) {
  const life = shelfLifeOf(shelfLife);
  const m = normalisePriorityMapping(mapping);
  const findings = (inventory.findings ?? []).map((f) => {
    const priority = priorityOf(f, life, m);
    return { ...f, priority, priorityReason: priority ? priorityReason(f, life, m) : null };
  });
  const byEndpoint = new Map();
  for (const f of findings) if (f.priority) byEndpoint.set(f.endpoint, morePressing(byEndpoint.get(f.endpoint), f.priority));
  const endpoints = inventory.endpoints.map((ep) => ({ ...ep, priority: byEndpoint.get(ep.key) ?? null }));
  const rolesRecorded = inventory.counts?.findings != null;
  const counts = rolesRecorded ? Object.fromEntries(PRIORITIES.map((p) => [p, findings.filter((f) => f.priority === p).length])) : null;
  return { ...inventory, findings, endpoints, priority: { shelfLife: life, mapping: m, counts } };
}
