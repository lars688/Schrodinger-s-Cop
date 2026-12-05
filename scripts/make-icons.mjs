// Draws the extension icons as PNG files, with no image library.
// The mark: Schrödinger’s cat on duty. A cat under a police cap, one eye open and
// one eye crossed out, the right half of the face a shade paler: both states at once.
//
//   node scripts/make-icons.mjs
//
// The drawing is a stack of shapes in unit coordinates (0..1), sampled several times
// per pixel. The same input gives the same bytes, so the build stays reproducible.

import { deflateSync } from 'node:zlib';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const outDir = join(root, 'extension', 'icons');

const BLUE = [43, 89, 195];
const FUR = [247, 243, 235];
const FUR_PALE = [212, 220, 238];
const EAR = [240, 180, 172];
const EAR_PALE = [204, 176, 192];
const NAVY = [20, 27, 52];
const BAND = [38, 50, 92];
const VISOR = [9, 12, 26];
const GOLD = [245, 196, 81];
const NOSE = [222, 128, 128];
const WHITE = [255, 255, 255];

// ---- shapes -------------------------------------------------------------------------

const ellipse = (cx, cy, rx, ry) => (x, y) => ((x - cx) / rx) ** 2 + ((y - cy) / ry) ** 2 <= 1;

const polygon = (points) => (x, y) => {
  let inside = false;
  for (let i = 0, j = points.length - 1; i < points.length; j = i++) {
    const [xi, yi] = points[i];
    const [xj, yj] = points[j];
    if ((yi > y) !== (yj > y) && x < ((xj - xi) * (y - yi)) / (yj - yi) + xi) inside = !inside;
  }
  return inside;
};

const segment = (ax, ay, bx, by, halfWidth) => (x, y) => {
  const dx = bx - ax;
  const dy = by - ay;
  const t = Math.max(0, Math.min(1, ((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)));
  return Math.hypot(x - (ax + t * dx), y - (ay + t * dy)) <= halfWidth;
};

const roundedSquare = (r) => (x, y) => {
  const dx = Math.max(Math.abs(x - 0.5) - (0.5 - r), 0);
  const dy = Math.max(Math.abs(y - 0.5) - (0.5 - r), 0);
  return Math.hypot(dx, dy) <= r;
};

const star = (cx, cy, outer, inner, points = 5) => {
  const corners = [];
  for (let i = 0; i < points * 2; i++) {
    const radius = i % 2 ? inner : outer;
    const angle = (Math.PI * i) / points - Math.PI / 2;
    corners.push([cx + radius * Math.cos(angle), cy + radius * Math.sin(angle)]);
  }
  return polygon(corners);
};

const mirror = (shape) => (x, y) => shape(1 - x, y);
const both = (a, b) => (x, y) => a(x, y) && b(x, y);
const rightHalf = (x) => x > 0.5;

// ---- the drawing --------------------------------------------------------------------

/** Layers from back to front. Small sizes leave out what would only be noise. */
function layers(size) {
  const fine = size >= 48;
  const stroke = (unit) => Math.max(unit, 0.6 / size);
  const head = ellipse(0.5, 0.63, 0.33, 0.25);
  const earLeft = polygon([[0.185, 0.56], [0.2, 0.25], [0.43, 0.42]]);
  const earRight = mirror(earLeft);
  const innerLeft = polygon([[0.235, 0.49], [0.245, 0.335], [0.36, 0.425]]);
  const band = (x, y) => x >= 0.3 && x <= 0.7 && y >= 0.285 && y <= 0.345;
  const out = [
    [earLeft, FUR],
    [earRight, FUR_PALE],
    [innerLeft, EAR],
    [mirror(innerLeft), EAR_PALE],
    [head, FUR],
    [both(head, rightHalf), FUR_PALE],
  ];
  if (fine) {
    const whisker = stroke(0.006);
    for (const [y0, y1] of [[0.715, 0.685], [0.75, 0.78]]) {
      const left = segment(0.3, y0, 0.085, y1, whisker);
      out.push([left, NAVY], [mirror(left), NAVY]);
    }
  }
  // The cap: crown, band, peak and badge.
  out.push(
    [polygon([[0.3, 0.335], [0.262, 0.185], [0.36, 0.112], [0.64, 0.112], [0.738, 0.185], [0.7, 0.335]]), NAVY],
    [band, BAND],
  );
  if (fine) {
    // A chequered band, as on a police cap.
    out.push([(x, y) => band(x, y) && (Math.floor((x - 0.3) / 0.03) + Math.floor((y - 0.285) / 0.03)) % 2 === 0, FUR]);
  }
  out.push(
    [ellipse(0.5, 0.372, 0.255, 0.056), VISOR],
    [star(0.5, 0.2, fine ? 0.066 : 0.075, fine ? 0.03 : 0.045), GOLD],
  );
  // The face: one eye open, one crossed out.
  const eyeY = 0.615;
  if (fine) {
    out.push(
      [ellipse(0.385, eyeY, 0.07, 0.078), NAVY],
      [ellipse(0.385, eyeY, 0.056, 0.064), GOLD],
      [ellipse(0.385, eyeY, 0.02, 0.052), NAVY],
      [ellipse(0.366, eyeY - 0.03, 0.013, 0.013), WHITE],
    );
  } else {
    out.push([ellipse(0.385, eyeY, 0.068, 0.082), NAVY]);
  }
  const cross = fine ? 0.055 : 0.062;
  const crossWidth = stroke(fine ? 0.017 : 0.03);
  out.push(
    [segment(0.615 - cross, eyeY - cross, 0.615 + cross, eyeY + cross, crossWidth), NAVY],
    [segment(0.615 - cross, eyeY + cross, 0.615 + cross, eyeY - cross, crossWidth), NAVY],
    [polygon([[0.468, 0.715], [0.532, 0.715], [0.5, 0.752]]), NOSE],
  );
  if (fine) {
    const line = stroke(0.008);
    out.push(
      [segment(0.5, 0.75, 0.5, 0.778, line), NAVY],
      [segment(0.5, 0.778, 0.462, 0.803, line), NAVY],
      [segment(0.5, 0.778, 0.538, 0.803, line), NAVY],
    );
  }
  return out;
}

export function render(size) {
  const inside = roundedSquare(0.22);
  const stack = layers(size).reverse(); // front first
  const ss = 6; // samples per axis
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let py = 0; py < size; py++) {
    raw[py * (size * 4 + 1)] = 0; // filter: none
    for (let px = 0; px < size; px++) {
      let r = 0; let g = 0; let b = 0; let a = 0;
      for (let sy = 0; sy < ss; sy++) {
        for (let sx = 0; sx < ss; sx++) {
          const x = (px + (sx + 0.5) / ss) / size;
          const y = (py + (sy + 0.5) / ss) / size;
          if (!inside(x, y)) continue;
          const hit = stack.find(([shape]) => shape(x, y));
          const c = hit ? hit[1] : BLUE;
          r += c[0]; g += c[1]; b += c[2]; a += 1;
        }
      }
      const o = py * (size * 4 + 1) + 1 + px * 4;
      if (a) {
        raw[o] = Math.round(r / a);
        raw[o + 1] = Math.round(g / a);
        raw[o + 2] = Math.round(b / a);
      }
      raw[o + 3] = Math.round((a / (ss * ss)) * 255);
    }
  }
  return { size, raw };
}

// ---- PNG ----------------------------------------------------------------------------

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buffer) {
  let c = 0xffffffff;
  for (const byte of buffer) c = CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const head = Buffer.alloc(8);
  head.writeUInt32BE(data.length, 0);
  head.write(type, 4, 'latin1');
  const tail = Buffer.alloc(4);
  tail.writeUInt32BE(crc32(Buffer.concat([head.subarray(4), data])), 0);
  return Buffer.concat([head, data, tail]);
}

export function png(width, height, raw) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  mkdirSync(outDir, { recursive: true });
  for (const size of [16, 32, 48, 128]) {
    const file = join(outDir, `icon-${size}.png`);
    const { raw } = render(size);
    writeFileSync(file, png(size, size, raw));
    console.log(`wrote ${file}`);
  }
}
