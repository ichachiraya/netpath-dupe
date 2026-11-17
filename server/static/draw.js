/* pathprobe hand-drawn icons.

   Every icon is drawn in code from a few hand-placed points with a small
   seeded wobble (same seed -> same drawing on every reload) and its fill
   printed slightly off the ink line. Icons by name, so any of them can be
   replaced by a traced hand sketch without touching app.js:

     blossom hop: number in the centre = flows through it; petal colour =
             health (pink ok, orange some loss, red heavy loss); faint
             petals = share of probes lost (dashed orange = probably
             ICMP rate limiting)
     flower  decorative flower (logo, loading); one petal per item
     seed    hop that never answered (timeout)
     bloom   destination reached        droop  destination not reached
     pot     probe offline              bud    timeline cell
     can     the probe itself           vine   hand-drawn link (guide)
     link    link between hops          bouquet  folded routers of a wide hop
     lens    a full discovery run (timeline bud, "latest full discovery")
*/
const NS = 'http://www.w3.org/2000/svg';
function el(tag, attrs, parent) {
  const e = document.createElementNS(NS, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  if (parent) parent.appendChild(e);
  return e;
}
function rng(seed) {
  return function () {
    seed |= 0; seed = seed + 0x6D2B79F5 | 0;
    let t = Math.imul(seed ^ seed >>> 15, 1 | seed);
    t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
    return ((t ^ t >>> 14) >>> 0) / 4294967296;
  };
}
function hashStr(s) { let h = 2166136261; for (const c of s) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619); } return h >>> 0; }
const jit = (r, a) => (r() * 2 - 1) * a;
const f = n => n.toFixed(2);
const seg = (p0, p1, p2, p3) =>
  ` C${f(p1[0] + (p2[0] - p0[0]) / 6)} ${f(p1[1] + (p2[1] - p0[1]) / 6)} ${f(p2[0] - (p3[0] - p1[0]) / 6)} ${f(p2[1] - (p3[1] - p1[1]) / 6)} ${f(p2[0])} ${f(p2[1])}`;
function closedPath(p) {
  const n = p.length; let d = `M${f(p[0][0])} ${f(p[0][1])}`;
  for (let i = 0; i < n; i++) d += seg(p[(i - 1 + n) % n], p[i], p[(i + 1) % n], p[(i + 2) % n]);
  return d + 'Z';
}
function openPath(p) {
  const n = p.length; let d = `M${f(p[0][0])} ${f(p[0][1])}`;
  for (let i = 0; i < n - 1; i++) d += seg(p[Math.max(i - 1, 0)], p[i], p[i + 1], p[Math.min(i + 2, n - 1)]);
  return d;
}
function subdiv(pts, closed, k = 3) {
  const out = [], n = pts.length, m = closed ? n : n - 1;
  for (let i = 0; i < m; i++) {
    const a = pts[i], b = pts[(i + 1) % n];
    for (let j = 0; j < k; j++) { const t = j / k; out.push([a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t]); }
  }
  if (!closed) out.push(pts[n - 1]);
  return out;
}
const wob = (pts, r, a) => pts.map(([x, y]) => [x + jit(r, a), y + jit(r, a)]);
const shift = (pts, dx, dy) => pts.map(([x, y]) => [x + dx, y + dy]);
function inked(g, d, fill, line = 'ink') {
  if (fill) el('path', { d, class: fill, transform: 'translate(1.6 1.3)' }, g);
  el('path', { d, class: line }, g);
}
function petalPts(cx, cy, th, r0, len, w, r, a) {
  const pts = [];
  for (let k = 0; k < 10; k++) {
    const t = 2 * Math.PI * k / 10;
    const lx = (w / 2) * Math.sin(t) * (1 - 0.25 * Math.cos(t));
    const ly = r0 + len / 2 - (len / 2) * Math.cos(t);
    pts.push([cx + ly * Math.cos(th) - lx * Math.sin(th) + jit(r, a), cy + ly * Math.sin(th) + lx * Math.cos(th) + jit(r, a)]);
  }
  return pts;
}
function centre(g, x, y, r0, r, s) {
  const c = [];
  for (let k = 0; k < 8; k++) { const t = 2 * Math.PI * k / 8; c.push([x + r0 * Math.cos(t) + jit(r, .5 * s), y + r0 * Math.sin(t) + jit(r, .5 * s)]); }
  inked(g, closedPath(c), 'f-pollen');
  for (let k = 0; k < 3; k++) el('circle', { cx: x + jit(r, r0 * .4), cy: y + jit(r, r0 * .4), r: .75 * s, class: 'dot' }, g);
}
function flower(g, x, y, { n = 4, ok = n, rl = 0, s = 1, seed = 1, rot = 0, fill = 'f-petal', noCentre = false } = {}) {
  const r = rng(seed), r0 = 5.5 * s, len = 14 * s;
  const w = Math.min(10.5 * s, 2 * Math.PI * (r0 + len * .6) / n * .95);
  for (let i = 0; i < n; i++) {
    const th = -Math.PI / 2 + rot + 2 * Math.PI * i / n + jit(r, .06);
    const d = closedPath(petalPts(x, y, th, r0 * .55, len, w, r, .7 * s));
    if (i < ok) inked(g, d, fill);
    else if (i < ok + rl) el('path', { d, class: 'ink-rl' }, g);
    else el('path', { d, class: 'ghost' }, g);
  }
  if (!noCentre) centre(g, x, y, r0, r, s);
}
// Petal colour = health. Healthy (and merely rate-limited) flowers are pink.
const PETAL_FILL = { ok: 'f-petal', rl: 'f-petal', warn: 'f-warn', loss: 'f-loss', off: 'f-off' };
function blossom(g, x, y, { label = '', health = 'ok', answered = 0, sent = 0, rl = false, s = 1, seed: sd = 1, petals = 8 } = {}) {
  const r = rng(sd);
  // Lost probes = that share of the petals drawn faint (dashed orange when
  // it's probably ICMP rate limiting); at least one if anything was lost.
  let lostN = sent ? Math.round(petals * (sent - answered) / sent) : 0;
  if (sent && answered < sent) lostN = Math.min(petals, Math.max(1, lostN));
  for (let i = 0; i < petals; i++) {
    const th = -Math.PI / 2 + Math.PI / petals + 2 * Math.PI * i / petals + jit(r, .05);
    const d = closedPath(petalPts(x, y, th, 6.5 * s, 14 * s, 9 * s, r, .45 * s));
    if (i >= petals - lostN) el('path', { d, class: rl ? 'ink-rl' : 'ghost' }, g);
    else inked(g, d, PETAL_FILL[health] || 'f-petal');
  }
  const R = 12 * s, c = [];
  for (let k = 0; k < 10; k++) { const t = 2 * Math.PI * k / 10; c.push([x + R * Math.cos(t) + jit(r, .3 * s), y + R * Math.sin(t) + jit(r, .3 * s)]); }
  inked(g, closedPath(c), 'f-pollen');
  el('text', { x, y: f(y + 3.6 * s), 'text-anchor': 'middle', class: 'count' + (label.length > 3 ? ' small' : '') }, g).textContent = label;
}
function seed(g, x, y, s = 1, sd = 7, rl = false) {
  const r = rng(sd);
  el('path', { d: closedPath(petalPts(x, y + 8 * s, -Math.PI / 2, 0, 16 * s, 11 * s, r, .5)), class: 'seed-line' + (rl ? ' seed-rl' : '') }, g);
  el('text', { x, y: y + 3.5 * s, 'text-anchor': 'middle', class: 'qmark' }, g).textContent = '?';
}
function bud(g, x, y, state = 'ok', s = 1, sd = 3) {
  const r = rng(sd);
  el('path', { d: openPath(wob([[x, y + 4 * s], [x + .6 * s, y + 9 * s], [x - .4 * s, y + 14 * s]], r, .4)), class: 'ink' }, g);
  for (const side of [-1, 1]) inked(g, closedPath(petalPts(x, y + 5 * s, -Math.PI / 2 + side * 1.05, 0, 5.5 * s, 3.2 * s, r, .3)), 'f-leaf');
  const d = closedPath(petalPts(x, y + 5 * s, -Math.PI / 2, 0, 13 * s, 9 * s, r, .45 * s));
  if (state === 'off') { el('path', { d, class: 'f-off' }, g); el('path', { d, class: 'ink-off' }, g); }
  else inked(g, d, { ok: 'f-ok', warn: 'f-warn', loss: 'f-loss' }[state]);
}
// Magnifying glass: marks a full discovery run.
function lens(g, x, y, s = 1, sd = 61) {
  const r = rng(sd), R = 3.6 * s, c = [];
  for (let k = 0; k < 9; k++) { const t = 2 * Math.PI * k / 9; c.push([x + R * Math.cos(t), y + R * Math.sin(t)]); }
  inked(g, closedPath(wob(c, r, .25 * s)), 'f-water');
  el('path', { d: openPath(wob([[x + R * .72, y + R * .72], [x + R * 1.4, y + R * 1.45], [x + R * 2.1, y + R * 2.15]], r, .2 * s)), class: 'ink lens-handle' }, g);
}
function stemWithLeaves(g, x, y, h, s, r) {
  el('path', { d: openPath(wob([[x, y], [x + 1.5, y + h * .35], [x - 1, y + h * .7], [x + .5, y + h]], r, .6)), class: 'ink' }, g);
  inked(g, closedPath(petalPts(x, y + h * .55, -.5, 0, 13 * s, 6 * s, r, .4)), 'f-leaf');
  inked(g, closedPath(petalPts(x, y + h * .75, Math.PI + .45, 0, 11 * s, 5.5 * s, r, .4)), 'f-leaf');
}
// Destination reached: a big flower on a stem; its centre is a blossom
// (flows that reached it, health, lost probes).
function bloom(g, x, y, s = 1, sd = 11, centreOpts = {}) {
  const r = rng(sd);
  stemWithLeaves(g, x, y + 10 * s, 50 * s, s, r);
  flower(g, x, y, { n: 8, s: 1.75 * s, seed: sd + 1, rot: Math.PI / 8, fill: 'f-petal2', noCentre: true });
  blossom(g, x, y, { s: 1.25 * s, seed: sd + 2, petals: 8, ...centreOpts });
}
function droop(g, x, y, s = 1, sd = 21) {
  const r = rng(sd);
  const hx = x + 26 * s, hy = y + 6 * s;
  el('path', { d: openPath(wob([[x, y + 62 * s], [x - 2 * s, y + 32 * s], [x + 3 * s, y + 4 * s], [x + 16 * s, y - 6 * s], [hx, hy]], r, .6)), class: 'ink' }, g);
  inked(g, closedPath(petalPts(x - 1 * s, y + 40 * s, Math.PI + .5, 0, 12 * s, 5.5 * s, r, .4)), 'f-leaf');
  for (const a of [-.95, -.32, .32, .95]) inked(g, closedPath(petalPts(hx, hy, Math.PI / 2 + a, 3 * s, 15 * s, 8 * s, r, .6)), 'f-faded');
  centre(g, hx, hy, 5 * s, r, s);
  inked(g, closedPath(petalPts(hx + 14 * s, y + 60 * s, -.15, 0, 13 * s, 7 * s, r, .5)), 'f-faded');
  el('path', { d: openPath(wob([[x - 22 * s, y + 63 * s], [x + 50 * s, y + 63 * s]], r, .8)), class: 'ink-thin' }, g);
}
function pot(g, x, y, s = 1, sd = 31) {
  const r = rng(sd);
  inked(g, closedPath(wob(subdiv([[x - 21 * s, y - 4 * s], [x + 21 * s, y - 4 * s], [x + 15 * s, y + 28 * s], [x - 15 * s, y + 28 * s]], true, 3), r, .7)), 'f-pot');
  inked(g, closedPath(wob(subdiv([[x - 26 * s, y - 14 * s], [x + 26 * s, y - 14 * s], [x + 26 * s, y - 4 * s], [x - 26 * s, y - 4 * s]], true, 3), r, .6)), 'f-pot');
  const soil = [];
  for (let k = 0; k < 10; k++) { const t = 2 * Math.PI * k / 10; soil.push([x + 21 * s * Math.cos(t), y - 14 * s + 3 * s * Math.sin(t)]); }
  inked(g, closedPath(wob(soil, r, .5)), 'f-soil');
  el('path', { d: openPath(wob([[x - 6 * s, y - 22 * s], [x - 3 * s, y - 26 * s], [x, y - 22 * s], [x + 3 * s, y - 26 * s], [x + 6 * s, y - 22 * s]], r, .4)), class: 'ink-off' }, g);
}
function can(g, x, y, s = 1, sd = 41) {
  const r = rng(sd);
  const P = pts => shift(pts.map(([a, b]) => [a * s, b * s]), x - 24 * s, y - 20 * s);
  inked(g, closedPath(wob(subdiv(P([[10, 14], [34, 14], [35, 38], [9, 38]]), true, 3), r, .6)), 'f-water');
  el('path', { d: openPath(wob(P([[34, 31], [41, 24], [47, 14]]), r, .5)), class: 'ink' }, g);
  el('path', { d: openPath(wob(P([[35, 35], [42, 28], [49, 18]]), r, .5)), class: 'ink' }, g);
  const rose = [];
  for (let k = 0; k < 8; k++) { const t = 2 * Math.PI * k / 8; rose.push([49 + 3.2 * Math.cos(t), 14 + 5 * Math.sin(t)]); }
  inked(g, closedPath(wob(P(rose), r, .3)), 'f-water');
  el('path', { d: openPath(wob(P([[10, 18], [3, 21], [2, 30], [9, 34]]), r, .5)), class: 'ink' }, g);
  el('path', { d: openPath(wob(P([[14, 14], [17, 6], [28, 6], [31, 14]]), r, .5)), class: 'ink' }, g);
}
function bez(a, c1, c2, b, t) {
  const u = 1 - t;
  return [0, 1].map(i => u * u * u * a[i] + 3 * u * u * t * c1[i] + 3 * u * t * t * c2[i] + t * t * t * b[i]);
}
// share (0-1, transit likelihood) sets the thickness when known; else flows.
function vine(g, a, b, { flows = 1, share = null, cls = 'v-ok', leaf = false, seed: sd = 51 } = {}) {
  const r = rng(sd), mx = (a[0] + b[0]) / 2;
  const c1 = [mx + jit(r, 5), a[1] + jit(r, 2)], c2 = [mx + jit(r, 5), b[1] + jit(r, 2)];
  const d = `M${f(a[0])} ${f(a[1])} C${f(c1[0])} ${f(c1[1])} ${f(c2[0])} ${f(c2[1])} ${f(b[0])} ${f(b[1])}`;
  // Thicker and darker = more flows: thin links fade towards the paper.
  const op = share == null ? 1 : (.3 + .7 * share).toFixed(2);
  el('path', { d, class: `vine ${cls}`, 'stroke-width': share == null ? Math.min(1.5 + flows, 6) : 1.5 + 8.5 * share, opacity: op, transform: 'translate(1.2 1.1)' }, g);
  el('path', { d, class: 'v-ink', opacity: op, 'stroke-dasharray': cls === 'v-off' ? '2 6' : (cls === 'v-rl' ? '7 6' : 'none') }, g);
  if (leaf) {
    const p = bez(a, c1, c2, b, .4), q = bez(a, c1, c2, b, .42);
    const th = Math.atan2(q[1] - p[1], q[0] - p[0]) - 1.1;
    inked(g, closedPath(petalPts(p[0], p[1], th, 0, 9, 4.5, r, .3)), 'f-leaf');
  }
  return d;
}
// A link between two hops, like a metro map: a short flat start, a
// straight diagonal and a flat end, with small rounded corners. Straight
// lines that cross meet at a clear angle, so each is easy to follow.
function metroPath(p0, p1) {
  const f1 = v => v.toFixed(1);
  const dx = p1[0] - p0[0], dy = p1[1] - p0[1];
  if (Math.abs(dy) < 1 || dx <= 0) return `M${f1(p0[0])} ${f1(p0[1])} L${f1(p1[0])} ${f1(p1[1])}`;
  const s = Math.min(22, dx * .18);
  const a = [p0[0] + s, p0[1]], b = [p1[0] - s, p1[1]];
  const len = Math.hypot(b[0] - a[0], b[1] - a[1]), ux = (b[0] - a[0]) / len, uy = (b[1] - a[1]) / len;
  const r = Math.min(10, s * .8, len / 3);
  return `M${f1(p0[0])} ${f1(p0[1])} L${f1(a[0] - r)} ${f1(a[1])} Q${f1(a[0])} ${f1(a[1])} ${f1(a[0] + ux * r)} ${f1(a[1] + uy * r)}`
    + ` L${f1(b[0] - ux * r)} ${f1(b[1] - uy * r)} Q${f1(b[0])} ${f1(b[1])} ${f1(b[0] + r)} ${f1(b[1])} L${f1(p1[0])} ${f1(p1[1])}`;
}
// One stroke per link (health class sets the colour); an ink casing
// under it shows only when the link is highlighted (.link.hl).
function link(g, p0, p1, { cls = 'v-ok', width = 3.5, style, opacity } = {}) {
  const d = metroPath(p0, p1);
  el('path', { d, class: 'casing', 'stroke-width': width + 2.6 }, g);
  const attrs = { d, class: `vine ${cls} body`, 'stroke-width': width };
  if (style) attrs.style = style;
  if (opacity != null) attrs.opacity = opacity;
  el('path', attrs, g);
  return d;
}
// A wide hop's folded routers: three small flowers and a "+N" badge.
function bouquet(g, x, y, { count = 0, health = 'ok', seed: sd = 1 } = {}) {
  for (const [dx, dy, k] of [[-13, -5, 1], [13, -5, 2], [0, 10, 3]]) blossom(g, x + dx, y + dy, { label: '', health, s: .5, seed: sd + k });
  el('circle', { cx: x, cy: y + 1, r: 11, class: 'grp-badge' }, g);
  el('text', { x, y: y + 5, 'text-anchor': 'middle', class: 'count' }, g).textContent = `+${count}`;
}
// A network (ISP) folded into one node: a planter with a few small
// flowers (up to 4, one per router) in the network's worst health.
function bed(g, x, y, { count = 0, health = 'ok', seed: sd = 1 } = {}) {
  const r = rng(sd), w = 76, h = 26, top = y - 2;
  const box = [[x - w / 2, top], [x + w / 2, top], [x + w / 2 - 6, top + h], [x - w / 2 + 6, top + h]];
  const k = Math.min(Math.max(count, 1), 4);
  for (let i = 0; i < k; i++) blossom(g, x - (k - 1) * 8.5 + i * 17, top - 6 + (i % 2) * 3, { label: '', health, s: .45, seed: sd + i });
  inked(g, closedPath(subdiv(wob(box, r, .7), true, 2)), 'f-bed');
  el('path', { d: openPath(wob([[x - w / 2 + 3, top + 6], [x + w / 2 - 3, top + 6]], r, .5)), class: 'ink-thin' }, g);
  el('text', { x, y: top + 20, 'text-anchor': 'middle', class: 'count' }, g).textContent = String(count);
}
function text(g, x, y, str, cls = 'lbl', anchor = 'middle') {
  const t = el('text', { x, y, 'text-anchor': anchor, class: cls }, g);
  t.textContent = str;
  return t;
}
