// sketch.js: blueprint pencil-sketch diagrams as SVG, using rough.js (no DOM needed).
const rough = require('roughjs');

const P = {
  paper: '#FBFBF9', grid: '#E3E8EF', dim: '#B9C0CC', graphite: '#3B404C', ink: '#1F2430',
  purple: '#6A3FA0', green: '#1F8A6E', blue: '#2A7FC4', red: '#C8372D', navy: '#0B1E4F',
};
const MONO = "'Courier New', 'Liberation Mono', monospace";

class Sketch {
  constructor(w, h, { grid = true, seed = 7 } = {}) {
    this.w = w; this.h = h; this.seed = seed; this.parts = [];
    this.gen = rough.generator();
    this.parts.push(`<rect width="${w}" height="${h}" fill="${P.paper}"/>`);
    if (grid) {
      for (let x = 0; x <= w; x += 40) this.parts.push(`<line x1="${x}" y1="0" x2="${x}" y2="${h}" stroke="${P.grid}" stroke-width="${x % 200 ? 0.6 : 1.1}"/>`);
      for (let y = 0; y <= h; y += 40) this.parts.push(`<line x1="0" y1="${y}" x2="${w}" y2="${y}" stroke="${P.grid}" stroke-width="${y % 200 ? 0.6 : 1.1}"/>`);
    }
  }
  _opts(o = {}) { return Object.assign({ stroke: P.graphite, strokeWidth: 2, roughness: 1.3, bowing: 1.2, seed: this.seed++ }, o); }
  _draw(d, dash) {
    for (const p of this.gen.toPaths(d)) {
      const da = dash && p.stroke !== 'none' ? ` stroke-dasharray="${dash}"` : '';
      this.parts.push(`<path d="${p.d}" stroke="${p.stroke}" stroke-width="${p.strokeWidth}" fill="${p.fill || 'none'}" stroke-linecap="round" stroke-linejoin="round"${da}/>`);
    }
  }
  line(x1, y1, x2, y2, o, dash) { this._draw(this.gen.line(x1, y1, x2, y2, this._opts(o)), dash); }
  rect(x, y, w, h, o, dash) { this._draw(this.gen.rectangle(x, y, w, h, this._opts(o)), dash); }
  ellipse(cx, cy, w, h, o) { this._draw(this.gen.ellipse(cx, cy, w, h, this._opts(o))); }
  circle(cx, cy, d, o) { this._draw(this.gen.circle(cx, cy, d, this._opts(o))); }
  polygon(pts, o) { this._draw(this.gen.polygon(pts, this._opts(o))); }
  hatchRect(x, y, w, h, color, o = {}) {
    this._draw(this.gen.rectangle(x, y, w, h, this._opts(Object.assign({ fill: color, fillStyle: 'hachure', hachureGap: 9, fillWeight: 1, stroke: color }, o))));
  }
  arrow(pts, { color = P.graphite, dashed = false, width = 2.2, both = false } = {}) {
    const o = this._opts({ stroke: color, strokeWidth: width });
    this._draw(this.gen.curve(pts, o), dashed ? '12 9' : null);
    const head = (a, b) => {
      const ang = Math.atan2(b[1] - a[1], b[0] - a[0]);
      for (const s of [-0.45, 0.45]) this.line(b[0], b[1], b[0] - 18 * Math.cos(ang + s), b[1] - 18 * Math.sin(ang + s), { stroke: color, strokeWidth: width, roughness: 0.6 });
    };
    head(pts[pts.length - 2], pts[pts.length - 1]);
    if (both) head(pts[1], pts[0]);
  }
  node(cx, cy, label, { color = P.ink, size = 22, box = false, boxColor = P.graphite, minW = 0, weight = 400 } = {}) {
    const lines = label.toUpperCase().split('\n');
    const lh = size * 1.25;
    const w = Math.max(minW, Math.max(...lines.map((l) => l.length)) * size * 0.62 + 36);
    const h = lines.length * lh + 22;
    if (box) this.rect(cx - w / 2, cy - h / 2, w, h, { stroke: boxColor, strokeWidth: 1.9, roughness: 1.1 });
    lines.forEach((l, i) => this.text(cx, cy - (lines.length - 1) * lh / 2 + i * lh + size * 0.35, l, { size, color, anchor: 'middle', weight }));
    return { w, h };
  }
  note(px, py, tx, ty, label, { color = P.red, size = 19, anchor = 'middle' } = {}) {
    this.line(px, py, tx, ty - 8, { stroke: color, strokeWidth: 1.6, roughness: 0.5 });
    this.parts.push(`<circle cx="${px}" cy="${py}" r="6" fill="${color}"/>`);
    label.split('\n').forEach((l, i) => this.text(tx, ty + 16 + i * size * 1.25, l, { size, color, anchor }));
  }
  text(x, y, s, { size = 20, color = P.ink, weight = 400, anchor = 'start', family = MONO } = {}) {
    const esc = String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;');
    this.parts.push(`<text x="${x}" y="${y}" font-family="${family}" font-size="${size}" font-weight="${weight}" fill="${color}" text-anchor="${anchor}">${esc}</text>`);
  }
  svg(title) {
    return `<svg xmlns="http://www.w3.org/2000/svg" width="${this.w}" height="${this.h}" viewBox="0 0 ${this.w} ${this.h}" role="img"><title>${title}</title>${this.parts.join('\n')}</svg>\n`;
  }
}

module.exports = { Sketch, P, MONO };
