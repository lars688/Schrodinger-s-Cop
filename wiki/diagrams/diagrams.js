// The concept sketches of the wiki, in the blueprint pencil style.
//   node diagrams.js <output folder>
const fs = require('fs');
const path = require('path');
const { Sketch, P, MONO } = require('./sketch');

const out = process.argv[2];
const save = (name, s, title) => fs.writeFileSync(path.join(out, name), s.svg(title));
const insight = (s, y, t) => s.text(s.w / 2, y, `Insight: ${t}`, { size: 21, anchor: 'middle', color: P.ink });
const header = (s, title, sub) => {
  s.text(60, 72, title, { size: 34, weight: 700 });
  s.text(60, 106, sub, { size: 20, color: P.graphite });
};
const rotated = (s, x, y, angle, t, { size = 20, color = P.ink, weight = 700 } = {}) => {
  s.parts.push(`<text x="0" y="0" transform="translate(${x} ${y}) rotate(${angle})" font-family="${MONO}" font-size="${size}" font-weight="${weight}" fill="${color}" text-anchor="middle">${t}</text>`);
};

// 1. How it works ------------------------------------------------------------------------
{
  const s = new Sketch(1400, 640, { seed: 3 });
  header(s, 'HOW THE COP LOOKS', 'One tab, one journey, one verdict per connection');

  s.node(190, 340, 'You use\nthe site', { box: true, boxColor: P.purple, color: P.purple, size: 22 });
  s.text(190, 420, 'sign in · search', { size: 17, anchor: 'middle', color: P.graphite });
  s.text(190, 445, 'basket · checkout', { size: 17, anchor: 'middle', color: P.graphite });
  s.arrow([[268, 340], [310, 336], [356, 340]], { color: P.purple });

  s.rect(360, 230, 250, 220, { strokeWidth: 2.2 });
  s.line(360, 270, 610, 270, { strokeWidth: 1.4 });
  for (const x of [380, 398, 416]) s.circle(x, 250, 9, { strokeWidth: 1.2, roughness: 0.5 });
  s.node(485, 330, 'Browser\ntab', { size: 22 });
  s.text(485, 400, 'reads the TLS result', { size: 16, anchor: 'middle', color: P.graphite });
  s.text(485, 422, 'of every connection', { size: 16, anchor: 'middle', color: P.graphite });

  const eps = [
    ['shop.test', 'pq', 'X25519MLKEM768'],
    ['api.shop.test', 'pq', 'X25519MLKEM768'],
    ['cdn.vendor.test', 'red', 'X25519'],
    ['pay.vendor.test', 'red', 'X25519'],
    ['legacy.test', 'red', 'TLS 1.2'],
  ];
  eps.forEach(([host, kind, group], i) => {
    const y = 190 + i * 75;
    const color = kind === 'pq' ? P.green : P.red;
    s.arrow([[612, 340], [700, (340 + y) / 2 + (y - 340) * 0.2], [778, y]], { color, dashed: kind !== 'pq', width: 2 });
    s.node(900, y, host, { box: true, boxColor: color, color, size: 18, minW: 240 });
    s.text(1030, y + 6, kind === 'pq' ? '✓' : '✗', { size: 24, color, weight: 700 });
    s.text(900, y + 40, group, { size: 15, anchor: 'middle', color: P.graphite });
  });

  s.arrow([[1060, 300], [1090, 260], [1120, 250]], { color: P.graphite });
  s.node(1245, 250, 'Outcome\nfailed: 3 of 5 red', { box: true, boxColor: P.red, color: P.red, size: 18 });
  s.arrow([[1060, 420], [1090, 450], [1120, 460]], { color: P.graphite });
  s.node(1245, 460, 'Exports\nCBOM · SBOM\ngate bundle', { box: true, boxColor: P.blue, color: P.blue, size: 18, minW: 250 });

  insight(s, 600, 'observe, don’t probe. The cop reads what your browser already negotiated.');
  save('how-it-works.svg', s, 'You use the site in one browser tab; the extension reads the TLS result of every connection, marks each endpoint green (post-quantum key exchange) or red, and gives an outcome plus CBOM, SBOM and gate bundle exports.');
}

// 2. Snapshots in time -------------------------------------------------------------------
{
  const s = new Sketch(1400, 640, { seed: 21 });
  header(s, 'SNAPSHOTS IN TIME', 'Record the same journey after every release, then compare');

  s.arrow([[90, 460], [700, 456], [1330, 460]], { color: P.graphite, width: 2.4 });
  const snaps = [
    { x: 230, label: 'JAN · RELEASE 1.4', red: 6 },
    { x: 530, label: 'MAR · RELEASE 1.5', red: 4 },
    { x: 830, label: 'JUN · RELEASE 1.6', red: 2 },
    { x: 1130, label: 'SEP · RELEASE 2.0', red: 0 },
  ];
  const unit = 22;
  const total = 9;
  snaps.forEach(({ x, label, red }, i) => {
    s.line(x, 448, x, 472, { strokeWidth: 2 });
    s.text(x, 505, label, { size: 18, anchor: 'middle' });
    const top = 440 - total * unit;
    if (total - red) s.hatchRect(x - 40, top + red * unit, 80, (total - red) * unit, P.green);
    if (red) s.hatchRect(x - 40, top, 80, red * unit, P.red);
    s.text(x, top - 14, red ? `${red} RED` : 'ALL GREEN', { size: 20, anchor: 'middle', weight: 700, color: red ? P.red : P.green });
    if (i < snaps.length - 1) {
      const nx = snaps[i + 1].x;
      s.arrow([[x + 50, 200], [(x + nx) / 2, 168], [nx - 50, 200]], { color: P.blue, width: 2 });
      s.text((x + nx) / 2, 155, 'COMPARE', { size: 17, anchor: 'middle', color: P.blue, weight: 700 });
    }
  });
  s.text(60, 548, 'Each bar: endpoints the journey reached. Red: no post-quantum key exchange. Green: PQ observed.', { size: 17, color: P.graphite });
  insight(s, 600, 'one snapshot is a moment; two snapshots are a story.');
  save('snapshots-timeline.svg', s, 'Four recordings of the same journey over a year, one per release. The red part of each bar shrinks from 6 to 0 endpoints; each pair of neighbouring recordings is compared.');
}

// 3. Your own pipeline -------------------------------------------------------------------
{
  const s = new Sketch(1400, 800, { seed: 41 });
  header(s, 'YOUR OWN PQ PIPELINE', 'Record once by hand, then let the gate watch every build');

  s.node(210, 200, 'Record the\njourney', { box: true, boxColor: P.purple, color: P.purple, minW: 230 });
  s.node(630, 200, 'Export the\ngate bundle', { box: true, boxColor: P.purple, color: P.purple, minW: 230 });
  s.node(1080, 200, 'Commit it next\nto your code', { box: true, boxColor: P.green, color: P.green, minW: 270 });
  s.arrow([[330, 200], [420, 196], [510, 200]], { color: P.purple });
  s.arrow([[750, 200], [850, 196], [940, 200]], { color: P.green });
  s.text(210, 268, 'extension', { size: 16, anchor: 'middle', color: P.graphite });
  s.text(630, 268, 'journey · baseline · policy', { size: 16, anchor: 'middle', color: P.graphite });
  s.text(1080, 268, 'reviewed like code', { size: 16, anchor: 'middle', color: P.graphite });

  const ci = [[250, 'Pre-deploy\nstaging'], [680, 'Post-deploy\nproduction'], [1100, 'Nightly\nschedule']];
  for (const [x, label] of ci) {
    s.node(x, 420, label, { box: true, boxColor: P.blue, color: P.blue, minW: 240 });
    s.arrow([[1080, 290], [(1080 + x) / 2, 330], [x, 375]], { color: P.blue, width: 1.8 });
  }
  s.text(700, 495, 'schrodingers-cop-gate run --bundle gate --env <name>', { size: 17, anchor: 'middle', color: P.graphite });

  s.node(330, 620, 'Exit 0: pass\nship it', { box: true, boxColor: P.green, color: P.green, minW: 240 });
  s.node(1000, 620, 'Exit 1: new or\nnewly red endpoint', { box: true, boxColor: P.red, color: P.red, minW: 300 });
  s.arrow([[600, 525], [470, 560], [380, 575]], { color: P.green });
  s.arrow([[800, 525], [900, 560], [960, 575]], { color: P.red, dashed: true });
  s.arrow([[1160, 620], [1360, 540], [1370, 300], [1225, 215]], { color: P.red, dashed: true });
  s.text(1352, 420, 'FIX IT, OR', { size: 16, color: P.red, anchor: 'end', weight: 700 });
  s.text(1352, 442, 'APPROVE THE', { size: 16, color: P.red, anchor: 'end', weight: 700 });
  s.text(1352, 464, 'PROPOSED', { size: 16, color: P.red, anchor: 'end', weight: 700 });
  s.text(1352, 486, 'BASELINE', { size: 16, color: P.red, anchor: 'end', weight: 700 });
  s.text(700, 705, 'Artefacts on every run: summary.md · junit.xml · diff.json · run.cbom.json · proposed baseline', { size: 17, anchor: 'middle', color: P.graphite });
  insight(s, 760, 'the runner never approves itself. A person commits the baseline.');
  save('pipeline.svg', s, 'Record the journey in the extension, export the gate bundle and commit it. The gate runs before deployment against staging, after deployment against production and on a nightly schedule. Exit 0 passes; exit 1 means a new or newly red endpoint, which you fix or approve by committing the proposed baseline.');
}

// 4. The path to green -------------------------------------------------------------------
{
  const s = new Sketch(1400, 810, { seed: 57 });
  header(s, 'THE PATH TO GREEN', 'Maturity is a staircase, climbed release by release');

  const x0 = 110;
  const w = 230;
  const tread = (i) => 610 - 85 * i;
  const pts = [[x0, 690]];
  for (let i = 0; i < 5; i++) { pts.push([x0 + w * i, tread(i)]); pts.push([x0 + w * (i + 1), tread(i)]); }
  pts.push([x0 + w * 5, 690]);
  s.polygon(pts, { strokeWidth: 2.4 });
  const steps = [
    ['1 SEE IT', 'inventory · CBOM', P.purple],
    ['2 HOLD THE LINE', 'baseline + gate', P.blue],
    ['3 FIX YOUR OWN', 'PQ on own hosts', P.green],
    ['4 MOVE VENDORS', 'vendor asks', P.green],
    ['5 CHAIN HOLDS', 'all endpoints green', P.green],
  ];
  steps.forEach(([title, sub, color], i) => {
    const cx = x0 + w * i + w / 2;
    s.hatchRect(x0 + w * i + 8, tread(i) + 6, w - 16, 14, color, { hachureGap: 6, roughness: 0.8 });
    s.text(cx, tread(i) - 18, title, { size: 21, anchor: 'middle', weight: 700, color });
    s.text(cx, tread(i) + 46, sub, { size: 16, anchor: 'middle', color: P.graphite });
  });

  s.line(1245, tread(4), 1245, 150, { strokeWidth: 2.2 });
  s.polygon([[1245, 150], [1330, 170], [1245, 190]], { stroke: P.green, fill: P.green, fillStyle: 'hachure', hachureGap: 5 });
  s.text(1255, 218, 'RUN GREEN:', { size: 18, weight: 700, color: P.green });
  s.text(1255, 240, 'THE GOAL', { size: 18, weight: 700, color: P.green });

  s.arrow([[150, 470], [560, 330], [990, 175]], { color: P.blue, width: 2.4 });
  rotated(s, 545, 312, -19.5, 'GATE GREEN EVERY WEEK = ON THE RIGHT PATH', { size: 19, color: P.blue });

  s.note(915, 450, 915, 480, 'vendors set\nthe pace', { size: 17 });

  s.line(x0, 725, x0 + w * 5, 725, { stroke: P.dim, strokeWidth: 1.6, roughness: 0.4 });
  s.line(x0, 715, x0, 735, { stroke: P.dim, strokeWidth: 1.6, roughness: 0.3 });
  s.line(x0 + w * 5, 715, x0 + w * 5, 735, { stroke: P.dim, strokeWidth: 1.6, roughness: 0.3 });
  s.text(x0 + w * 2.5, 755, 'TIME: MONTHS AND RELEASES, NOT ONE SPRINT', { size: 17, anchor: 'middle', color: P.graphite });
  insight(s, 792, 'a green gate every week beats a perfect score once.');
  save('maturity-path.svg', s, 'A staircase of five steps: see it, hold the line, fix your own hosts, move vendors, chain holds. A green gate every week means you are on the right path; an all-green run is the destination, months and releases away.');
}

// 5. The interceptor in the middle -------------------------------------------------------
{
  const s = new Sketch(1400, 680, { seed: 77 });
  header(s, 'THE INTERCEPTOR IN THE MIDDLE', 'Antivirus, company proxies and debugging proxies terminate TLS');

  s.node(190, 300, 'Your\nbrowser', { box: true, minW: 200 });
  s.node(700, 300, 'Interceptor', { box: true, boxColor: P.red, minW: 240, weight: 700 });
  s.text(700, 365, 'antivirus · proxy · gateway', { size: 16, anchor: 'middle', color: P.graphite });
  s.node(1210, 300, 'The site', { box: true, minW: 200 });

  s.line(292, 300, 578, 300, { stroke: P.green, strokeWidth: 3 });
  s.text(435, 280, 'LEG 1: SEEN', { size: 19, anchor: 'middle', weight: 700, color: P.green });
  s.text(435, 330, 'the handshake', { size: 16, anchor: 'middle', color: P.graphite });
  s.text(435, 352, 'the cop judges', { size: 16, anchor: 'middle', color: P.graphite });

  s.line(822, 300, 1108, 300, { stroke: P.red, strokeWidth: 3 }, '14 10');
  s.text(965, 280, 'LEG 2: NOT SEEN', { size: 19, anchor: 'middle', weight: 700, color: P.red });
  s.text(965, 345, '?', { size: 44, anchor: 'middle', weight: 700, color: P.red });

  // a key: the interceptor can read everything
  s.circle(700, 190, 34, { stroke: P.red, strokeWidth: 2.2 });
  s.line(717, 190, 770, 190, { stroke: P.red, strokeWidth: 2.2 });
  s.line(755, 190, 755, 205, { stroke: P.red, strokeWidth: 2 });
  s.line(767, 190, 767, 202, { stroke: P.red, strokeWidth: 2 });
  s.text(790, 196, 'HOLDS THE KEYS', { size: 17, color: P.red, weight: 700 });

  s.note(700, 330, 700, 410, 'decrypts all traffic, then makes\nits own connection with its own crypto', { size: 17 });

  s.text(110, 520, 'TRUSTED (on your list):', { size: 18, weight: 700, color: P.ink });
  s.text(420, 520, 'judged on leg 1 only, row shows “Via <product> (trusted)”', { size: 18, color: P.graphite });
  s.text(110, 556, 'NOT TRUSTED:', { size: 18, weight: 700, color: P.ink });
  s.text(420, 556, 'Intercepted (yellow), outcome “Needs investigation”', { size: 18, color: P.graphite });
  s.text(110, 592, 'IN CI:', { size: 18, weight: 700, color: P.ink });
  s.text(420, 592, 'the preflight check stops the gate with exit code 3', { size: 18, color: P.graphite });
  insight(s, 645, 'green behind an interceptor proves leg 1, never leg 2.');
  save('interceptor.svg', s, 'Your browser makes its TLS handshake with an interceptor (antivirus, proxy or gateway), which decrypts the traffic and makes its own, unseen connection to the site. The extension can only judge the first leg.');
}

console.log('ok');
