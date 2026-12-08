// The verdict dial of the summary card (design system: “Verdict gauge”). Its arc shows the
// endpoints by state, red first: each state gets the share of the arc that its endpoints
// are of all endpoints. The needle rests on the colour that decides the outcome. The dial
// is a picture of what the words and the counts next to it say: it is hidden from
// assistive technology, and nothing is read from it alone.

import { iconPaths, s } from './dom.js';

const CX = 120;
const CY = 118;
const RADIUS = 92;
/** Degrees between two parts of the arc. */
const GAP = 2;
/** The least a part takes, so that one endpoint among hundreds is still seen. */
const MIN = 6;
/** A part narrower than this has no room for its icon. */
const ICON_MIN = 16;

/** The states in the order of the arc, with the outcome each one decides. */
const PARTS = Object.freeze([
  Object.freeze({ kind: 'red', count: 'red', decides: 'failed', icon: 'red' }),
  Object.freeze({ kind: 'intercepted', count: 'intercepted', decides: 'investigate', icon: 'intercepted' }),
  Object.freeze({ kind: 'unjudged', count: 'unjudged', decides: 'inconclusive', icon: 'incomplete' }),
  Object.freeze({ kind: 'green', count: 'green', decides: 'passed', icon: 'green' }),
]);

/**
 * The arc and the needle, in degrees from straight up: -90 is the left end, 90 the right end.
 * @param {{outcome: string, red?: number, intercepted?: number, unjudged?: number, green?: number}} o
 *   the outcome of a recording, as outcomeOf gives it
 * @returns {{parts: {kind: string, icon: string, n: number, from: number, to: number, decides: boolean}[], angle: number}}
 *   parts is empty when no endpoint was reached; the needle then points straight up
 */
export function gaugeModel(o) {
  const parts = PARTS.map((p) => ({ kind: p.kind, icon: p.icon, n: Math.max(0, Number(o?.[p.count]) || 0), decides: p.decides === o?.outcome })).filter((p) => p.n > 0);
  if (!parts.length) return { parts, angle: 0 };
  // Small parts get the least width; the others share what is left by their counts.
  let room = 180 - GAP * (parts.length - 1);
  let weight = parts.reduce((sum, p) => sum + p.n, 0);
  const small = new Set();
  for (let changed = true; changed;) {
    changed = false;
    for (const p of parts) {
      if (small.has(p) || (p.n / weight) * room >= MIN) continue;
      small.add(p);
      room -= MIN;
      weight -= p.n;
      changed = true;
    }
  }
  let at = -90;
  for (const p of parts) {
    p.from = at;
    p.to = at + (small.has(p) ? MIN : (p.n / weight) * room);
    at = p.to + GAP;
  }
  parts.at(-1).to = 90;
  const deciding = parts.find((p) => p.decides);
  return { parts, angle: deciding ? (deciding.from + deciding.to) / 2 : 0 };
}

const round = (n) => String(Math.round(n * 100) / 100);

/** The point at an angle and a distance from the centre of the dial, as it is written in the drawing. */
function point(degrees, distance, dx = 0, dy = 0) {
  const a = (degrees * Math.PI) / 180;
  return [round(CX + distance * Math.sin(a) + dx), round(CY - distance * Math.cos(a) + dy)];
}

function arc(from, to, className) {
  const [x1, y1] = point(from, RADIUS);
  const [x2, y2] = point(to, RADIUS);
  return s('path', { class: className, d: `M${x1} ${y1}A${RADIUS} ${RADIUS} 0 0 1 ${x2} ${y2}` });
}

/**
 * @param {object} o the outcome of a recording, as outcomeOf gives it
 * @returns {SVGSVGElement}
 */
export function gauge(o) {
  const { parts, angle } = gaugeModel(o);
  const ticks = [];
  for (let d = -90; d <= 90; d += 10) {
    const [x1, y1] = point(d, RADIUS - 11);
    const [x2, y2] = point(d, RADIUS - (d % 30 === 0 ? 18 : 15));
    ticks.push(s('line', { class: 'gauge-tick', x1, y1, x2, y2 }));
  }
  const arcs = parts.length
    ? parts.map((p) => arc(p.from, p.to, `gauge-part gauge-part-${p.kind}`))
    : [arc(-90, 90, 'gauge-part gauge-part-none')];
  // Each part carries the shape its state has everywhere else, so no part is told by its colour alone.
  const glyphs = parts.filter((p) => p.to - p.from >= ICON_MIN).map((p) => {
    // A 16-unit icon drawn at 14, centred on the point.
    const [x, y] = point((p.from + p.to) / 2, RADIUS + 16, -7, -7);
    return s('g', { class: `gauge-glyph gauge-glyph-${p.kind}`, transform: `translate(${x} ${y}) scale(0.875)` }, iconPaths(p.icon).map((d) => s('path', { d })));
  });
  const needle = s('g', { class: 'gauge-needle' },
    s('path', { d: `M${CX - 3.5} ${CY}L${CX} ${CY - RADIUS + 8}L${CX + 3.5} ${CY}Z` }));
  // The angle is a custom property, set through the CSSOM: the stylesheet turns the needle and animates it.
  needle.style.setProperty('--gauge-angle', `${round(angle)}deg`);
  return s('svg', { class: 'gauge', viewBox: '0 0 240 132', 'aria-hidden': 'true', focusable: 'false', 'data-outcome': o.outcome, 'data-angle': round(angle) },
    arcs, ticks, glyphs, needle,
    s('circle', { class: 'gauge-hub', cx: CX, cy: CY, r: 7 }),
    s('circle', { class: 'gauge-pin', cx: CX, cy: CY, r: 2.5 }));
}
