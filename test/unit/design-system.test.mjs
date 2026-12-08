// The design system of the side panel (docs/design-system.md). The tokens are well formed,
// the stylesheet takes its values from them, every colour pair the system allows keeps its
// contrast in both schemes, the document lists the tokens as they are, and the dial draws
// what the counts say.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';

import { gaugeModel } from '../../extension/panel/gauge.js';

const at = (path) => new URL(`../../${path}`, import.meta.url);
const read = (path) => readFileSync(at(path), 'utf8');
const withoutComments = (css) => css.replace(/\/\*[\s\S]*?\*\//g, '');

const tokensCss = withoutComments(read('extension/panel/tokens.css'));
const panelCss = withoutComments(read('extension/panel/panel.css'));
const panelScripts = readdirSync(at('extension/panel/')).filter((name) => name.endsWith('.js')).map((name) => read(`extension/panel/${name}`)).join('\n');
const doc = read('docs/design-system.md');

/** Every declaration of a stylesheet as [property, value]: the innermost blocks hold declarations only. */
function declarations(css) {
  const out = [];
  for (const block of css.matchAll(/\{([^{}]*)\}/g)) {
    for (const part of block[1].split(';')) {
      const colon = part.indexOf(':');
      if (colon > 0) out.push([part.slice(0, colon).trim(), part.slice(colon + 1).trim()]);
    }
  }
  return out;
}

const TOKEN_DECLARATIONS = declarations(tokensCss).filter(([property]) => property.startsWith('--'));
const TOKENS = new Map(TOKEN_DECLARATIONS);
const RULES = declarations(panelCss);
/** Custom properties a component sets for itself, in the stylesheet or from script. */
const LOCAL = new Set(RULES.map(([property]) => property).filter((property) => property.startsWith('--')));
if (panelScripts.includes("setProperty('--gauge-angle'")) LOCAL.add('--gauge-angle');

const HEX = '#[0-9a-f]{6}(?:[0-9a-f]{2})?';
const COLOUR = new RegExp(`^light-dark\\((${HEX}), (${HEX})\\)$`);
const isColour = (value) => /#|\b(?:rgba?|hsla?|light-dark)\(/.test(value) && !value.includes('var(');

test('tokens: one name, one value, and every colour is a light and a dark hex value', () => {
  assert.ok(TOKENS.size > 60, 'the tokens are read');
  assert.equal(TOKEN_DECLARATIONS.length, TOKENS.size, 'no token is declared twice');
  assert.match(tokensCss, /:root\s*\{\s*color-scheme:\s*light dark;/, 'both schemes are declared');
  for (const [name, value] of TOKENS) {
    if (isColour(value)) assert.match(value, COLOUR, `${name} is light-dark(#hex, #hex): the contrast checks read hex only`);
  }
  for (const [name, value] of TOKENS) {
    if (/^--font-(?!sans$|mono$)/.test(name)) assert.match(value, /^\d*\.?\d+rem$/, `${name} is in rem, so the font size set in the browser is kept`);
    if (/^--motion-/.test(name)) assert.match(value, /^\d+ms$/, `${name} is in milliseconds`);
  }
});

test('the stylesheet gives no colour, type size, weight, radius, shadow or duration a value of its own', () => {
  assert.doesNotMatch(panelCss, /#[0-9a-f]{3,8}\b/i, 'no hex colour');
  assert.doesNotMatch(panelCss, /\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color|color-mix|light-dark)\(/i, 'no colour function');
  const named = /\b(?:white|black|red|green|blue|yellow|orange|grey|gray|silver|navy|purple|pink|brown)\b/i;
  const paints = /^(?:color|background(?:-color)?|border(?:-.+)?|outline(?:-.+)?|fill|stroke|accent-color|scrollbar-color|box-shadow|text-decoration(?:-.+)?)$/;
  for (const [property, value] of RULES) {
    const rule = `${property}: ${value}`;
    const plain = value.replace(/var\(--[a-z0-9-]+(?:,[^)]*)?\)/g, '');
    if (paints.test(property)) assert.doesNotMatch(plain, named, `${rule} names no colour`);
    if (property === 'font-size') assert.match(value, /^(?:var\(--font-[a-z]+\)|inherit)$/, rule);
    if (property === 'font-weight') assert.match(value, /^var\(--weight-[a-z]+\)$/, rule);
    if (property === 'font-family') assert.match(value, /^var\(--font-(?:sans|mono)\)$/, rule);
    if (property.endsWith('radius')) assert.match(value, /^(?:(?:var\(--radius-[a-z]+\)|0|50%)(?: |$))+$/, rule);
    if (property === 'box-shadow') assert.match(value, /^(?:var\(--shadow-[a-z]+\)|none)$/, rule);
    assert.doesNotMatch(plain, /(?<![\w.-])\d*\.?\d+m?s\b/, `${rule} takes its duration from a token`);
  }
});

test('every custom property the stylesheet uses is a token or set by the component itself', () => {
  const used = new Set([...panelCss.matchAll(/var\(\s*(--[a-z0-9-]+)/g)].map((m) => m[1]));
  assert.ok(used.size > 50, 'the uses are read');
  for (const name of used) assert.ok(TOKENS.has(name) || LOCAL.has(name), `${name} is defined`);
  for (const name of LOCAL) assert.ok(!TOKENS.has(name), `${name} is local to a component, not a token given a second value`);
});

test('every token is used: by the stylesheet or by another token', () => {
  for (const name of TOKENS.keys()) {
    const use = `var(${name})`;
    assert.ok(panelCss.includes(use) || tokensCss.includes(use), `${name} is used`);
  }
});

test('the panel loads the tokens before the stylesheet', () => {
  const html = read('extension/panel/panel.html');
  const tokensAt = html.indexOf('href="tokens.css"');
  assert.ok(tokensAt > 0 && tokensAt < html.indexOf('href="panel.css"'));
});

// ---- contrast (WCAG 2.2: 1.4.3 for text, 1.4.11 for what is not text) ----

const channel = (v) => { const x = v / 255; return x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; };
const luminance = (hex) => {
  const n = Number.parseInt(hex.slice(1, 7), 16);
  return 0.2126 * channel(n >> 16) + 0.7152 * channel((n >> 8) & 255) + 0.0722 * channel(n & 255);
};
const contrast = (a, b) => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};
const schemes = (name) => {
  const m = COLOUR.exec(TOKENS.get(name) ?? '');
  assert.ok(m, `${name} is a colour token`);
  return { light: m[1], dark: m[2] };
};
function keeps(least, foregrounds, backgrounds) {
  for (const fg of foregrounds) {
    for (const bg of backgrounds) {
      const [f, b] = [schemes(fg), schemes(bg)];
      for (const scheme of ['light', 'dark']) {
        const ratio = contrast(f[scheme], b[scheme]);
        assert.ok(ratio >= least, `${fg} on ${bg}, ${scheme}: ${ratio.toFixed(2)}:1 is below ${least}:1`);
      }
    }
  }
}

const SURFACES = ['--canvas', '--bg', '--surface'];
const TINTS = ['--accent-bg', '--red-bg', '--warn-bg', '--unknown-bg', '--green-bg'];
const STATES = ['--red', '--warn', '--unknown', '--green'];

test('contrast: text keeps 4.5:1 on every background the system allows it on, light and dark', () => {
  keeps(4.5, ['--text', '--muted'], [...SURFACES, '--surface-2', ...TINTS]);
  keeps(4.5, ['--accent'], [...SURFACES, '--accent-bg']);
  keeps(4.5, ['--accent-text'], ['--accent', '--accent-hover']);
  keeps(4.5, ['--bg'], ['--text']);
  for (const state of STATES) keeps(4.5, [state], [...SURFACES, `${state}-bg`]);
});

test('contrast: control boundaries, the focus ring and the fills of the dial keep 3:1, light and dark', () => {
  keeps(3, ['--border-strong', '--focus', '--accent', '--brand'], [...SURFACES, '--accent-bg']);
  keeps(3, STATES.map((state) => `${state}-fill`), ['--bg', '--surface']);
  // A count that opens the list is a control: its boundary is the state colour on its tint.
  for (const state of STATES) keeps(3, [state], [`${state}-bg`]);
});

// ---- the document ----

test('the design system document lists every token with its value, and names nothing that does not exist', () => {
  // The first row that starts with a token is its row in the token tables; later tables only refer to it.
  const rows = new Map();
  for (const m of doc.matchAll(/^\| `(--[a-z0-9-]+)` \|.*$/gm)) if (!rows.has(m[1])) rows.set(m[1], m[0]);
  for (const [name, value] of TOKENS) {
    const row = rows.get(name);
    assert.ok(row, `${name} has a row in docs/design-system.md`);
    const colour = COLOUR.exec(value);
    for (const part of colour ? [colour[1], colour[2]] : [value]) assert.ok(row.includes(`\`${part}\``), `the row of ${name} gives ${part}`);
  }
  for (const m of doc.matchAll(/`(--[a-z0-9-]+)`/g)) assert.ok(TOKENS.has(m[1]) || LOCAL.has(m[1]), `${m[1]} in the document is a token`);
  // A class the document names is one the panel has: in the stylesheet or in the scripts that build the panel.
  const classes = new Set([...doc.matchAll(/`(?:button|details)?(\.[a-z][a-z0-9-]*)`/g)].map((m) => m[1]));
  assert.ok(classes.size > 30, 'the classes are read');
  for (const name of classes) {
    const word = name.slice(1);
    const inCss = new RegExp(`\\.${word}(?![a-z0-9-])`).test(panelCss);
    const inScript = new RegExp(`['" \`]${word}['" $\`]`).test(panelScripts);
    assert.ok(inCss || inScript, `${name} in the document is a class of the panel`);
  }
});

// ---- the dial ----

const widths = (model) => model.parts.map((p) => p.to - p.from);
const near = (a, b) => Math.abs(a - b) < 1e-6;

test('dial: the arc is the endpoints by state, red first, each with its share', () => {
  const model = gaugeModel({ outcome: 'failed', red: 18, unjudged: 2, green: 40 });
  assert.deepEqual(model.parts.map((p) => p.kind), ['red', 'unjudged', 'green']);
  assert.equal(model.parts[0].from, -90);
  assert.equal(model.parts.at(-1).to, 90);
  const [red, unjudged, green] = widths(model);
  assert.ok(near(unjudged, 6), 'a small share still takes 6 degrees');
  assert.ok(near(red / green, 18 / 40), 'the other parts share the rest by their counts');
  assert.ok(near(model.parts[1].from - model.parts[0].to, 2) && near(model.parts[2].from - model.parts[1].to, 2), 'two degrees between parts');
});

test('dial: the needle rests on the middle of the colour that decides the outcome', () => {
  const middle = (model, kind) => { const p = model.parts.find((part) => part.kind === kind); return (p.from + p.to) / 2; };
  const failed = gaugeModel({ outcome: 'failed', red: 1, intercepted: 2, unjudged: 3, green: 194 });
  assert.deepEqual(failed.parts.map((p) => p.kind), ['red', 'intercepted', 'unjudged', 'green']);
  assert.equal(failed.angle, middle(failed, 'red'));
  assert.equal(failed.angle, -87, 'one red endpoint among two hundred is still seen, and pointed at');
  const investigate = gaugeModel({ outcome: 'investigate', intercepted: 3, unjudged: 1, green: 6 });
  assert.equal(investigate.angle, middle(investigate, 'intercepted'));
  const inconclusive = gaugeModel({ outcome: 'inconclusive', unjudged: 2, green: 8 });
  assert.equal(inconclusive.angle, middle(inconclusive, 'unjudged'));
  const passed = gaugeModel({ outcome: 'passed', green: 9 });
  assert.deepEqual(passed.parts.map((p) => [p.kind, p.from, p.to]), [['green', -90, 90]]);
  assert.equal(passed.angle, 0, 'one colour fills the arc and the needle stands in its middle');
});

test('dial: a recording without endpoints has no parts, and the needle points straight up', () => {
  assert.deepEqual(gaugeModel({ outcome: 'inconclusive', empty: true, red: 0, green: 0 }), { parts: [], angle: 0 });
  assert.deepEqual(gaugeModel(null), { parts: [], angle: 0 });
});

test('dial: whatever the counts, the parts fill the half circle in order and none is too thin to see', () => {
  const order = ['red', 'intercepted', 'unjudged', 'green'];
  const outcomeOf = (c) => (c.red ? 'failed' : c.intercepted ? 'investigate' : c.unjudged ? 'inconclusive' : 'passed');
  const steps = [0, 1, 3, 40, 900];
  for (const red of steps) for (const intercepted of steps) for (const unjudged of steps) for (const green of steps) {
    const counts = { red, intercepted, unjudged, green };
    const total = red + intercepted + unjudged + green;
    if (!total) continue;
    const model = gaugeModel({ outcome: outcomeOf(counts), ...counts });
    const label = JSON.stringify(counts);
    assert.deepEqual(model.parts.map((p) => p.kind), order.filter((kind) => counts[kind] > 0), label);
    const sum = widths(model).reduce((a, b) => a + b, 0);
    assert.ok(near(sum, 180 - 2 * (model.parts.length - 1)), `${label}: the parts and their gaps fill 180 degrees`);
    assert.ok(widths(model).every((w) => w >= 6 - 1e-6), `${label}: no part is thinner than 6 degrees`);
    const deciding = model.parts.find((p) => p.decides);
    assert.ok(deciding && model.angle >= deciding.from && model.angle <= deciding.to, `${label}: the needle is on the deciding part`);
  }
});
