/* pathprobe UI: reads the read-only API (server/app.py) and draws it
   with the icons from draw.js. No build step, no libraries. */

const RUNS_SHOWN = 24;
const REFRESH_MS = 60000;

const state = {
  targets: [], tk: null,      // tk = "dst:port"
  runs: [], idx: null,        // timeline entries, oldest first
  latestDisc: null,           // timeline entry of the target's newest full discovery run (any source)
  extra: null,                // that entry, added to the timeline because it was opened while older than the runs shown
  want: null,                 // run id to open once the runs are loaded (Targets page link)
  src: null,                  // runs from which source IP: null = the newest run's, 'all', or an IP
  sources: [],                // [{src, runs, last_started_at}] of this target, newest first
  graph: null,                // /graph of the selected run (all flows)
  sel: null,                  // selected node id; its flows are highlighted
  pin: null,                  // { flows, label, step? }: a clicked link or the flow stepper
  expanded: new Set(),        // merged "no reply" seeds shown per flow
  openCols: new Set(),        // TTLs whose grouped routers the viewer opened
  openIsps: new Set(),        // networks (isp@... ids) the viewer opened
  lineMode: 'plain',          // 'plain' or 'traffic' (darkness = share of all flows)
  lineLabels: true,           // "% · +ms" on the lines
  netBoxes: true,             // dashed box + name around an opened network
  drawn: null,                // what renderPath drew, for hover highlighting
};
const $ = id => document.getElementById(id);
const cur = () => state.runs[state.idx];
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const ms = v => v == null ? '–' : v.toFixed(1);
const pctOf = n => n.loss_pct == null ? '–' : `${Math.round(n.loss_pct)}%`;
const ipNum = ip => ip.split('.').reduce((a, b) => a * 256 + +b, 0);
const ipCmp = (a, b) => (a.includes(':') || b.includes(':')) ? a.localeCompare(b) : ipNum(a) - ipNum(b);
const when = iso => new Date(iso);
const hhmm = iso => when(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
const fullTime = iso => when(iso).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
function ago(iso) {
  const m = Math.round((Date.now() - when(iso)) / 60000);
  if (m < 1) return 'just now';
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  return h < 48 ? `${h} h ago` : `${Math.round(h / 24)} days ago`;
}

async function api(path) {
  const res = await fetch(path, { headers: { Accept: 'application/json' } });
  let body = null;
  try { body = await res.json(); } catch (e) { /* not JSON */ }
  if (!res.ok) throw new Error((body && body.detail) || `${res.status} ${res.statusText}`);
  return body;
}

// POST / PATCH / DELETE with a JSON body (the server refuses other
// content types). Errors carry the server's message and form field.
async function apiSend(method, path, body = {}) {
  const res = await fetch(path, {
    method, headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify(body),
  });
  let data = null;
  try { data = await res.json(); } catch (e) { /* not JSON */ }
  if (!res.ok) {
    const d = data && data.detail;
    const err = new Error(d && d.message ? d.message : (typeof d === 'string' ? d : `${res.status} ${res.statusText}`));
    err.field = d && d.field;
    throw err;
  }
  return data;
}
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

const VINE = { ok: 'v-ok', rl: 'v-rl', warn: 'v-warn', loss: 'v-loss', off: 'v-off' };
const BUD = { ok: 'ok', rl: 'warn', warn: 'warn', loss: 'loss', off: 'off' };

/* ---------------- whole-page states ---------------- */
function showState(kind, title, text) {
  const box = $('state-box');
  $('app').hidden = kind !== null;
  if (kind === null) { box.innerHTML = ''; return; }
  box.innerHTML = `<div class="card"><div class="empty${kind === 'error' ? ' error' : ''}"><svg viewBox="0 0 100 70" aria-hidden="true"></svg><h3>${esc(title)}</h3><p>${text}</p></div></div>`;
  const svg = box.querySelector('svg');
  if (kind === 'loading') flower(el('g', { class: 'spin' }, svg), 50, 35, { n: 5, s: 1.4, seed: 99 });
  else pot(svg, 50, 40, 1, 31);
}

/* ---------------- loading ---------------- */
const keyOf = t => `${t.host}:${t.port}`;
function targetLabel(t) {
  const addr = keyOf(t);
  return t.name ? `${t.name} (${addr})` : addr;
}

async function init() {
  flower(el('g', {}, $('logo')), 19, 19, { n: 5, s: .95, seed: 5 });
  loadLinePrefs();
  renderGuide();
  window.addEventListener('hashchange', route);
  $('target').addEventListener('change', () => { state.tk = $('target').value; state.idx = null; state.src = null; state.sources = []; state.extra = null; state.latestDisc = null; renderDelRuns(); loadRuns(); });
  $('src').addEventListener('change', () => {
    const v = $('src').value;
    state.src = state.sources.length && v === state.sources[0].src ? null : v;
    state.idx = null; state.extra = null;
    loadRuns();
  });
  showState('loading', 'Loading runs', 'Fetching targets from the server.');
  try {
    await loadTargets();
  } catch (e) {
    showState('error', "Couldn't load runs", `${esc(e.message)}. Is <code>pathprobe-server</code> still running?`);
    route();
    return;
  }
  route();
  setInterval(refresh, REFRESH_MS);
}

// Is a scheduler saving runs into this database? Nothing saved for
// 2 default intervals (min 10 min) = probably not; then a new target
// will never run, and the page should say so instead of "right away".
function schedulerQuiet() {
  const info = state.targetsInfo;
  if (!info) return null;
  const limit = Math.max(600, 2 * info.default_interval_s) * 1000;
  const last = info.last_run_saved_at ? new Date(info.last_run_saved_at).getTime() : null;
  if (last !== null && Date.now() - last < limit) return null;
  return last === null
    ? 'No probe has saved any run in this database yet.'
    : `No probe has saved a run in this database for ${ago(info.last_run_saved_at).replace(' ago', '')}.`;
}
const QUIET_HELP = 'pathprobe-scheduler doesn\'t seem to be running against this database, so nothing gets probed. Start it (production: <code>sudo systemctl status pathprobe-scheduler</code>) with the same <code>--db</code>.';

// Targets for the Runs dropdown: managed targets that are on, plus any
// target (on, off or unmanaged) that has runs to look at.
async function loadTargets() {
  state.targetsInfo = await api('/v1/targets');
  state.targets = state.targetsInfo.targets.filter(t => t.last_run || (t.managed && t.enabled));
  const sel = $('target');
  sel.innerHTML = '';
  for (const t of state.targets) {
    const o = document.createElement('option');
    o.value = keyOf(t);
    o.textContent = targetLabel(t) + (t.managed && !t.enabled ? ' · off' : '') + (!t.managed ? ' · not in targets' : '');
    sel.appendChild(o);
  }
  if (!state.targets.some(t => keyOf(t) === state.tk)) { state.tk = state.targets.length ? keyOf(state.targets[0]) : null; state.idx = null; }
  sel.value = state.tk || '';
  renderDelRuns();
}

// Runs page: a host that isn't a target any more can have its runs
// deleted here. Targets are deleted (with their runs) on the Targets page.
function renderDelRuns(confirming = false) {
  const box = $('del-runs');
  const t = state.targets.find(x => keyOf(x) === state.tk);
  box.hidden = !(t && !t.managed && state.targetsInfo.editable);
  if (box.hidden) { box.innerHTML = ''; return; }
  if (!confirming) {
    box.innerHTML = '<button type="button" class="linkbtn danger">Delete runs</button>';
    box.querySelector('button').addEventListener('click', () => renderDelRuns(true));
    return;
  }
  box.innerHTML = `<span class="confirm">Delete every run of ${esc(keyOf(t))}? This can't be undone. <button type="button" class="linkbtn danger yes">Delete</button> <button type="button" class="linkbtn no">Keep</button></span>`;
  box.querySelector('.no').addEventListener('click', () => renderDelRuns(false));
  box.querySelector('.yes').addEventListener('click', async e => {
    e.currentTarget.disabled = true;
    try {
      const out = await apiSend('DELETE', `/v1/runs?${targetQuery()}`);
      await loadTargets();
      state.idx = null; state.runs = []; state.extra = null; state.latestDisc = null;
      route();
      $('meta').textContent = `Deleted ${plural(out.deleted_runs, 'run')} of ${keyOf(t)}.`;
      setTimeout(() => { $('meta').textContent = ''; }, 8000);
    } catch (err) {
      box.innerHTML = `<span class="confirm err">Couldn't delete: ${esc(err.message)}</span>`;
    }
  });
}

// Hash routing: #targets shows the Targets page, anything else Runs.
function route() {
  const targets = location.hash === '#targets';
  $('view-runs').hidden = targets;
  $('view-targets').hidden = !targets;
  for (const [id, on] of [['tab-runs', !targets], ['tab-targets', targets]]) {
    if (on) $(id).setAttribute('aria-current', 'page'); else $(id).removeAttribute('aria-current');
  }
  $('target-field').hidden = targets || !state.targets.length;
  if (targets) { TargetsPage.show(); return; }
  if (!state.targets.length) {
    const editable = state.targetsInfo && state.targetsInfo.editable;
    showState('empty', 'Nothing planted yet', editable
      ? 'No targets yet. Add your first one on the <a href="#targets">Targets</a> tab; it runs right away.'
      : 'No targets and no runs yet. Start <code>pathprobe-server --allow-edits</code> to add targets here, or set <code>PATHPROBE_TARGETS</code> for the scheduler.');
    return;
  }
  if (state.idx === null || !state.runs.length) loadRuns();
}

// Open the Runs page on one target (used by the Targets page); runId =
// open that run (its latest full discovery) instead of the newest.
function openRuns(t, runId = null) {
  if (state.tk !== keyOf(t)) { state.src = null; state.sources = []; state.latestDisc = null; }
  state.tk = keyOf(t);
  state.idx = null; state.extra = null; state.want = runId;
  if (location.hash === '#runs') { $('target').value = state.tk; loadRuns(); }
  else location.hash = '#runs';
}

function targetQuery() {
  const [host, port] = [state.tk.slice(0, state.tk.lastIndexOf(':')), state.tk.slice(state.tk.lastIndexOf(':') + 1)];
  return `host=${encodeURIComponent(host)}&port=${port}`;
}

// Source IP filter. A probe moved to another network (LAN -> hotspot)
// has runs from several source IPs, and their paths differ from hop 1,
// so by default only the newest run's source is shown; the page follows
// a new source when one appears. The server compares each run only with
// runs from the same source either way.
function shownSrc() {
  if (state.src === 'all') return null;
  if (state.src) return state.src;
  return state.sources.length > 1 ? state.sources[0].src : null;
}
const srcName = s => (s === '0.0.0.0' ? '0.0.0.0 (no route)' : s);
const srcClass = s => `s${Math.max(0, state.sources.findIndex(x => x.src === s)) % 4}`;

async function fetchRuns() {
  const base = `/v1/runs?${targetQuery()}&limit=${RUNS_SHOWN}`;
  const q = s => (s ? `&src=${encodeURIComponent(s)}` : '');
  const asked = shownSrc();
  let body = await api(base + q(asked));
  state.sources = body.sources || [];
  if (state.src && state.src !== 'all' && !state.sources.some(x => x.src === state.src)) state.src = null;
  if (shownSrc() !== asked) body = await api(base + q(shownSrc()));  // first load, or a new source showed up
  renderSrcSelect();
  state.latestDisc = body.latest_discovery || null;
  return withExtra(body.runs);
}

// The opened discovery run stays on the timeline (marked as not one of
// the last runs) until another target or source is picked.
function withExtra(runs) {
  const x = state.extra;
  if (!x || runs.some(r => r.id === x.id)) return runs;
  return [...runs, { ...x, extra: true }].sort((a, b) => when(a.started_at) - when(b.started_at) || a.id - b.id);
}

// Jump to a run's timeline entry, adding it to the timeline if needed.
async function openEntry(entry) {
  let i = state.runs.findIndex(r => r.id === entry.id);
  if (i < 0) {
    state.extra = entry;
    state.runs = withExtra(state.runs);
    i = state.runs.findIndex(r => r.id === entry.id);
  }
  await selectRun(i);
}

function renderSrcSelect() {
  const list = state.sources;
  $('src-field').hidden = list.length < 2;
  if (list.length < 2) return;
  $('src').innerHTML = list.map((x, i) => `<option value="${esc(x.src)}">${esc(srcName(x.src))} · ${plural(x.runs, 'run')}${i === 0 ? ' · newest' : ''}</option>`).join('')
    + '<option value="all">All sources</option>';
  $('src').value = state.src === 'all' ? 'all' : shownSrc();
}

async function loadRuns() {
  if (!state.tk) return;
  $('target').value = state.tk;
  try {
    state.runs = await fetchRuns();
  } catch (e) {
    showState('error', "Couldn't load runs", `${esc(e.message)}.`);
    return;
  }
  showState(null);
  if (!state.runs.length) {
    const t = state.targets.find(x => keyOf(x) === state.tk);
    showState('empty', 'Nothing planted yet', t && t.managed && t.enabled
      ? (schedulerQuiet()
        ? `${esc(targetLabel(t))} hasn't run yet. ${esc(schedulerQuiet())} ${QUIET_HELP}`
        : `${esc(targetLabel(t))} hasn't run yet. Its first run starts right away (after the run in progress, if there is one); this page checks every few seconds.`)
      : 'No runs for this target.');
    // Waiting for a new target's first run: look again soon, not in a minute.
    if (t && t.managed && t.enabled) {
      const tk = state.tk;
      setTimeout(() => { if (state.tk === tk && !state.runs.length && location.hash !== '#targets') loadTargets().then(loadRuns, () => {}); }, 5000);
    }
    return;
  }
  const want = state.want;
  state.want = null;
  const wanted = want != null && (state.runs.find(r => r.id === want) || (state.latestDisc && state.latestDisc.id === want ? state.latestDisc : null));
  if (wanted) { await openEntry(wanted); return; }
  await selectRun(state.runs.length - 1);
}

// Every minute: pick up new runs. Follow the newest run only if it was
// already selected, so a run you're reading never changes under you.
async function refresh() {
  if (location.hash === '#targets') { TargetsPage.refresh(); return; }
  if (!state.tk) return;
  if (!state.runs.length) { try { await loadTargets(); } catch (e) { return; } loadRuns(); return; }
  const selectedId = cur() && cur().id;
  const wasLatest = state.idx === state.runs.length - 1;
  let runs;
  try { runs = await fetchRuns(); } catch (e) { return; }
  if (!runs.length) return;
  const changed = runs[runs.length - 1].id !== state.runs[state.runs.length - 1].id;
  state.runs = runs;
  if (changed && wasLatest) { await selectRun(runs.length - 1); return; }
  const i = runs.findIndex(r => r.id === selectedId);
  if (i >= 0) state.idx = i;
  else if (changed) { await selectRun(runs.length - 1); return; }
  renderTimeline();
  renderMeta();
}

async function selectRun(i) {
  state.idx = i; state.sel = null; state.pin = null; state.graph = null; state.expanded = new Set(); state.openCols = new Set(); state.openIsps = new Set();
  renderTimeline();
  renderMeta();
  const run = cur();
  if (run.probe_status !== 'local_network_down') {
    try {
      state.graph = await api(`/v1/runs/${run.id}/graph`);
    } catch (e) {
      $('path-body').innerHTML = `<div class="empty error"><h3>Couldn't load this run</h3><p>${esc(e.message)}.</p></div>`;
      return;
    }
    if (state.idx !== i) return; // another run was picked meanwhile
  }
  renderRun(true);
}

// What's highlighted: a pinned set (a clicked link, or the flow stepper),
// else the flows through the selected node; null = nothing (selecting the
// probe itself highlights nothing: every flow starts there).
function focusFlows() {
  if (!state.graph) return null;
  if (state.pin) return state.pin.flows;
  if (!state.sel) return null;
  if (state.sel === '__droop') return new Set(state.graph.sports);
  const n = view().nodes.find(m => m.id === state.sel);
  return n && n.kind !== 'src' ? new Set(n.flows) : null;
}
const totalFlows = () => (state.graph ? state.graph.sports.length : 0);
// "x/y" in a flower centre if it fits, else just x (x/y is in the hover).
const countLabel = (x, y) => (x < 10 && y < 10 ? `${x}/${y}` : String(x));

// Wide hops: a TTL with more than GROUP_OVER routers keeps its GROUP_KEEP
// busiest and folds the rest into "group" nodes (bouquets), one per
// network: routers of different networks are never folded together, a
// network with one router left keeps it as a flower, and routers with no
// known network aren't folded. Without any network data (no ASN file and
// no private addresses) the rest of the TTL is one bouquet, as before.
// Unless the viewer opened that TTL. Links into and out of the folded
// routers merge; their x of y is recounted against the group.
const GROUP_OVER = 6, GROUP_KEEP = 3;
const HEALTH_RANK = { ok: 0, off: 1, rl: 1, warn: 2, loss: 3 };
function fold(G, open = new Set()) {
  const netAware = G.nodes.some(n => n.isp);
  const cols = new Map();
  for (const n of G.nodes) if (n.kind === 'hop') { if (!cols.has(n.ttl)) cols.set(n.ttl, []); cols.get(n.ttl).push(n); }
  const into = new Map(), groups = new Map();
  for (const [ttl, list] of cols) {
    if (list.length <= GROUP_OVER || open.has(ttl)) continue;
    const rest = list.slice().sort((a, b) => b.flows.length - a.flows.length || ipCmp(a.ip, b.ip)).slice(GROUP_KEEP);
    const byNet = new Map();
    for (const n of rest) {
      const k = netAware ? ispKey(n) : '';
      if (k === null) continue;  // unknown network: stays a flower
      if (!byNet.has(k)) byNet.set(k, []);
      byNet.get(k).push(n);
    }
    for (const [k, members] of byNet) {
      if (members.length < 2) continue;
      const g = {
        id: k ? `group@${ttl}@${k}` : `group@${ttl}`, kind: 'group', ttl, ttls: [ttl], ip: null, members, rate_limited: false,
        isp: k ? members[0].isp : null,
        flows: [...new Set(members.flatMap(n => n.flows))],
        health: members.reduce((w, n) => (HEALTH_RANK[n.health] > HEALTH_RANK[w] ? n.health : w), 'ok'),
        sent: members.reduce((a, n) => a + n.sent, 0), received: members.reduce((a, n) => a + n.received, 0),
      };
      members.forEach(n => into.set(n.id, g.id));
      groups.set(g.id, g);
    }
  }
  if (!groups.size) return { graph: G, groups };
  const nodes = G.nodes.filter(n => !into.has(n.id)).concat([...groups.values()]);
  const nb = new Map(nodes.map(n => [n.id, n]));
  const edges = new Map();
  for (const e of G.edges) {
    const a = into.get(e.src) || e.src, b = into.get(e.dst) || e.dst, k = `${a}>${b}`;
    if (a === e.src && b === e.dst) { edges.set(k, e); continue; }
    if (!edges.has(k)) edges.set(k, { src: a, dst: b, flows: [], silent: e.silent, merged: true });
    const m = edges.get(k);
    for (const s of e.flows) if (!m.flows.includes(s)) m.flows.push(s);
  }
  for (const e of edges.values()) {
    if (!e.merged) continue;
    const from = nb.get(e.src);
    e.crossed = e.flows.length;
    e.reached = from.kind === 'src' ? G.share_flows : from.flows.length;
    e.share = G.share_flows && e.reached ? Math.min(1, e.crossed / e.reached) : null;
  }
  return { graph: { ...G, nodes, edges: [...edges.values()] }, groups };
}

// Networks (ISP / ASN, server/asn.py). Routers of one network that are
// linked to each other (consecutive hops) collapse into one "isp" node
// (a flower bed), unless the viewer opened it; then its routers are
// drawn inside a box with the network's name. A silent hop joins a
// network when every router around it is in that network. A network
// with a single router stays a plain flower (its name is in the hover).
const ispKey = n => (n && n.isp ? n.isp.key : null);
function seedIsps(G) {
  const byId = new Map(G.nodes.map(n => [n.id, n]));
  const prev = new Map(), next = new Map();
  for (const e of G.edges) {
    if (!next.has(e.src)) next.set(e.src, []); next.get(e.src).push(e.dst);
    if (!prev.has(e.dst)) prev.set(e.dst, []); prev.get(e.dst).push(e.src);
  }
  const around = (id, adj) => {  // nearest answering nodes, through silent ones
    const out = [], seen = new Set([id]), todo = [...(adj.get(id) || [])];
    while (todo.length) {
      const k = todo.pop();
      if (seen.has(k)) continue;
      seen.add(k);
      const n = byId.get(k);
      if (n && n.kind === 'seed') todo.push(...(adj.get(k) || []));
      else out.push(n);
    }
    return out;
  };
  const out = new Map();
  for (const n of G.nodes) {
    if (n.kind !== 'seed') continue;
    const before = around(n.id, prev), after = around(n.id, next);
    if (!before.length || !after.length) continue;
    const keys = new Set([...before, ...after].map(ispKey));
    if (keys.size === 1 && !keys.has(null)) out.set(n.id, before[0].isp);
  }
  return out;
}
function ispFold(G, open = new Set()) {
  const groups = new Map();
  if (!G.nodes.some(n => n.isp)) return { graph: G, groups };
  const sIsp = seedIsps(G);
  const isp = n => (n.kind === 'hop' ? n.isp : n.kind === 'seed' ? sIsp.get(n.id) || null : null);
  const parent = new Map();
  const find = k => { while (parent.get(k) !== k) { parent.set(k, parent.get(parent.get(k))); k = parent.get(k); } return k; };
  for (const n of G.nodes) if (isp(n)) parent.set(n.id, n.id);
  const byId = new Map(G.nodes.map(n => [n.id, n]));
  for (const e of G.edges) {
    const a = byId.get(e.src), b = byId.get(e.dst);
    if (a && b && parent.has(a.id) && parent.has(b.id) && isp(a).key === isp(b).key) parent.set(find(a.id), find(b.id));
  }
  // ECMP: a network's parallel branches don't link to each other, so
  // parts of one network at overlapping TTLs are merged into one group.
  const ttlsOf = n => (n.ttls && n.ttls.length ? n.ttls : [n.ttl]);
  const parts = new Map();
  for (const id of parent.keys()) { const r = find(id); if (!parts.has(r)) parts.set(r, []); parts.get(r).push(byId.get(id)); }
  const byKey = new Map();
  for (const list of parts.values()) {
    const k = isp(list[0]).key, all = list.flatMap(ttlsOf);
    if (!byKey.has(k)) byKey.set(k, []);
    byKey.get(k).push({ list, lo: Math.min(...all), hi: Math.max(...all) });
  }
  const comps = [];
  for (const ps of byKey.values()) {
    ps.sort((a, b) => a.lo - b.lo);
    let cur = null;
    for (const p of ps) {
      if (cur && p.lo <= cur.hi) { cur.list.push(...p.list); cur.hi = Math.max(cur.hi, p.hi); } else { cur = { ...p, list: [...p.list] }; comps.push(cur); }
    }
  }
  const into = new Map();
  for (const { list } of comps) {
    const hops = list.filter(n => n.kind === 'hop');
    if (hops.length < 2) continue;
    const ttls = [...new Set(list.flatMap(n => n.ttls && n.ttls.length ? n.ttls : [n.ttl]))].sort((a, b) => a - b);
    const info = isp(hops[0]);
    const id = `isp@${info.key}@${ttls[0]}`;
    const hopTtls = hops.map(n => n.ttl), lo = Math.min(...hopTtls), hi = Math.max(...hopTtls);
    const rttAt = t => { const v = hops.filter(n => n.ttl === t && n.rtt_avg_ms != null).map(n => n.rtt_avg_ms); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; };
    const sent = hops.reduce((a, n) => a + n.sent, 0), received = hops.reduce((a, n) => a + n.received, 0);
    const g = {
      id, kind: 'isp', isp: info, ip: null, ttl: ttls[0], ttls, members: list, routers: hops.length,
      ips: new Set(hops.map(n => n.ip)).size, open: open.has(id),
      flows: [...new Set(list.flatMap(n => n.flows))], sent, received,
      loss_pct: sent ? Math.round(1000 * (sent - received) / sent) / 10 : null,
      rate_limited: hops.some(n => n.rate_limited), silent: list.length - hops.length,
      health: hops.reduce((w, n) => (HEALTH_RANK[n.health] > HEALTH_RANK[w] ? n.health : w), 'ok'),
      rtt_in_ms: rttAt(lo), rtt_out_ms: rttAt(hi),
    };
    groups.set(id, g);
    if (!g.open) list.forEach(n => into.set(n.id, id));
  }
  if (!into.size) return { graph: G, groups };
  const nodes = G.nodes.filter(n => !into.has(n.id)).concat([...groups.values()].filter(g => !g.open));
  const nb = new Map(nodes.map(n => [n.id, n]));
  const edges = new Map();
  for (const e of G.edges) {
    const a = into.get(e.src) || e.src, b = into.get(e.dst) || e.dst, k = `${a}>${b}`;
    if (a === b) continue;  // inside one collapsed network
    if (a === e.src && b === e.dst) { edges.set(k, e); continue; }
    if (!edges.has(k)) edges.set(k, { src: a, dst: b, flows: [], silent: false, merged: true });
    const m = edges.get(k);
    m.silent = m.silent || e.silent;
    for (const s of e.flows) if (!m.flows.includes(s)) m.flows.push(s);
  }
  for (const e of edges.values()) {
    if (!e.merged) continue;
    const from = nb.get(e.src);
    e.crossed = e.flows.length;
    e.reached = from.kind === 'src' ? G.share_flows : from.flows.length;
    e.share = G.share_flows && e.reached ? Math.min(1, e.crossed / e.reached) : null;
  }
  return { graph: { ...G, nodes, edges: [...edges.values()] }, groups };
}
const ispName = i => (i ? (i.asn ? `${i.name} · AS${i.asn}` : i.name) : '');
const clip = (s, k) => (s.length > k ? `${s.slice(0, k - 1)}…` : s);
// The networks fold, then wide hops fold inside what's left.
const netGraph = () => ispFold(state.graph, state.openIsps).graph;
function openIsp(id, on) {
  if (id == null) { if (on) ispFold(state.graph).groups.forEach((g, k) => state.openIsps.add(k)); else state.openIsps.clear(); }
  else if (on) state.openIsps.add(id); else state.openIsps.delete(id);
  state.sel = null; state.pin = null;
  redrawPath();
}

// The graph as drawn: networks and wide hops folded (unless opened), and merged
// "no reply" seeds that are expanded replaced by one seed per flow
// (their members), with links touching them split per flow.
function view() {
  if (!state.graph) return null;
  const G = fold(netGraph(), state.openCols).graph;
  if (!state.expanded.size) return G;
  const memberOf = new Map();  // `${seedId}|${sport}` -> member node
  const nodes = [];
  for (const n of G.nodes) {
    if (!(n.kind === 'seed' && n.members && state.expanded.has(n.id))) { nodes.push(n); continue; }
    for (const m of n.members) {
      const node = { id: m.id, kind: 'seed', ip: null, ttl: n.ttl, ttls: n.ttls, flows: m.flows, sent: m.sent,
        received: 0, rate_limited: m.rate_limited, health: m.rate_limited ? 'rl' : 'off', group: n.id };
      nodes.push(node);
      memberOf.set(`${n.id}|${m.flows[0]}`, node);
    }
  }
  const at = (id, s) => (memberOf.get(`${id}|${s}`) || { id }).id;
  const split = new Map();
  const edges = [];
  for (const e of G.edges) {
    if (!state.expanded.has(e.src) && !state.expanded.has(e.dst)) { edges.push(e); continue; }
    for (const s of e.flows) {
      const k = `${at(e.src, s)}>${at(e.dst, s)}`;
      if (!split.has(k)) split.set(k, { src: at(e.src, s), dst: at(e.dst, s), flows: [], silent: true, from: e.src });
      split.get(k).flows.push(s);
    }
  }
  // Split links are measured against the node they came from before
  // expanding (a merged seed of 5 flows: each per-flow link is 1 of 5).
  const byId = new Map(G.nodes.map(n => [n.id, n]));
  for (const e of split.values()) {
    const from = byId.get(e.from);
    e.crossed = e.flows.length;
    e.reached = from ? (from.kind === 'src' ? G.share_flows : from.flows.length) : 0;
    e.share = G.share_flows && e.reached ? e.crossed / e.reached : null;
    edges.push(e);
  }
  return { ...G, nodes, edges };
}
const isMerged = n => n && n.kind === 'seed' && n.members && n.members.length > 1;
function setExpanded(ids, on) {
  for (const id of ids) on ? state.expanded.add(id) : state.expanded.delete(id);
  const sel = state.graph.nodes.find(n => n.id === state.sel) || view().nodes.find(n => n.id === state.sel);
  // A collapsed member's selection moves to its seed, and back.
  if (!on && sel && sel.group && ids.includes(sel.group)) state.sel = sel.group;
  if (on && ids.includes(state.sel)) {
    const g = state.graph.nodes.find(n => n.id === state.sel);
    if (g && g.members) state.sel = g.members[0].id;
  }
  redrawPath();
}
// Open (or fold again) a wide hop's grouped routers.
function openGroup(ttl, on) {
  if (on) state.openCols.add(ttl); else if (ttl == null) state.openCols.clear(); else state.openCols.delete(ttl);
  if (state.sel && state.sel.startsWith('group@')) state.sel = null;
  redrawPath();
}

/* ---------------- rendering ---------------- */
function renderMeta() {
  const run = state.runs[state.runs.length - 1];
  $('meta').textContent = run ? `from ${run.src || 'this probe'} · last run ${ago(run.started_at)} · updates every minute` : '';
}

function renderTimeline() {
  const svg = $('timeline');
  svg.innerHTML = '';
  const list = state.runs, step = Math.min(36, 860 / Math.max(list.length, 1));
  const shown = list.filter(r => !r.extra);
  // "All sources": a small coloured tag under each bud says which source IP it ran from.
  const tagged = state.src === 'all' && state.sources.length > 1;
  list.forEach((run, i) => {
    const x = 26 + i * step;
    const g = el('g', { class: 'budbtn', tabindex: 0, role: 'button', 'aria-label': `Run at ${fullTime(run.started_at)}, ${run.label}`, 'aria-pressed': i === state.idx }, svg);
    el('title', {}, g).textContent = `${fullTime(run.started_at)} · ${run.label}${tagged || run.extra ? ` · from ${srcName(run.src)}` : ''}${run.extra ? ` · not one of the last ${shown.length} runs` : ''}`;
    el('rect', { x: x - step / 2 + 2, y: 2, width: step - 4, height: 40, rx: 6, class: 'ring' }, g);
    if (tagged) el('rect', { x: x - Math.min(7, step / 2 - 4), y: 34, width: Math.min(14, step - 8), height: 4, rx: 2, class: `srctag ${srcClass(run.src)}` }, g);
    bud(g, x, 14, run.status, 1, 300 + (run.id % 997));
    if (run.mode === 'full') lens(g, x + 6, 25, .8, 61 + (run.id % 97));
    // Gap marks: runs between this one and its neighbours aren't shown.
    if (run.extra) for (const dx of [-step / 2, step / 2]) el('line', { x1: x + dx, y1: 4, x2: x + dx, y2: 40, class: 'tl-gap' }, svg);
    if (i === state.idx) el('path', { d: `M${x - 5} 49 L${x} 43 L${x + 5} 49 Z`, class: 'caret' }, svg);
    const open = () => selectRun(i);
    g.addEventListener('click', open);
    g.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); } });
  });
  const marks = [...new Set([0, Math.floor((list.length - 1) / 2), list.length - 1])];
  marks.forEach(i => text(svg, 26 + i * step, 62, hhmm(list[i].started_at), 'lbl'));
  const c = { ok: 0, warn: 0, loss: 0, off: 0 };
  shown.forEach(r => c[r.status]++);
  const from = shownSrc();
  $('tl-head').innerHTML = `<b>Last ${shown.length} runs</b>${from ? ` from <span class="srclegend">${esc(srcName(from))}</span>` : ''} · one bud per run · pick a bud to open that run`
    + (tagged ? `<br><span class="srclegend">${state.sources.map(x => `<i class="srckey ${srcClass(x.src)}"></i>${esc(srcName(x.src))}`).join('')}</span> · each run is compared only with runs from the same source` : '');
  $('tl-count').textContent = `${c.ok} clean · ${c.warn} with warnings · ${c.loss} not reached · ${c.off} probe offline`;
  renderDiscLine();
}

// Under the timeline: the target's newest full discovery, one click away
// however many Quick runs came after it.
function renderDiscLine() {
  const box = $('tl-disc'), d = state.latestDisc;
  box.hidden = !d;
  if (!d) { box.innerHTML = ''; return; }
  const open = cur() && cur().id === d.id;
  const from = state.sources.length > 1 && d.src !== shownSrc() ? ` · from <span class="mono">${esc(srcName(d.src))}</span>` : '';
  box.innerHTML = `<span><b>Latest full discovery</b>: run #${d.id} · ${esc(ago(d.started_at))} · ${esc(d.label)}${from}</span>`
    + (open ? '<span>· showing it</span>' : '<button type="button" class="linkbtn">Open it</button>');
  const svg = el('svg', { viewBox: '0 0 18 18', 'aria-hidden': 'true' });
  lens(svg, 7, 7, 1.15, 61 + (d.id % 97));
  box.prepend(svg);
  const btn = box.querySelector('button');
  if (btn) btn.addEventListener('click', () => openEntry(d));
}

function renderRun(animate) {
  renderSummary();
  renderFlows();
  renderPath(animate);
  renderTable();
  renderDetails();
}

const CHIP = { ok: 'ok', warn: 'warn', loss: 'loss', off: 'off' };
function renderSummary() {
  const run = cur(), facts = [];
  facts.push(`<span title="${esc(fullTime(run.started_at))}"><b>${esc(hhmm(run.started_at))}</b> · ${esc(ago(run.started_at))}</span>`);
  if (run.probe_status === 'local_network_down') {
    facts.push(`<span>local network down: <b>${esc(run.probe_status_reason || 'unknown reason')}</b></span>`);
  } else {
    const mode = { quick: 'Quick', full: 'Full discovery', pinned: 'Pinned ports' }[run.mode] || 'Fixed flows';
    const took = run.duration_s == null ? '' : run.duration_s >= 120 ? ` · took <b>${Math.round(run.duration_s / 60)}</b> min` : ` · took <b>${Math.round(run.duration_s)}</b> s`;
    const d = run.discovery;
    if (d) {
      facts.push(`<span>${mode} · <b>${d.probes_sent}</b> probes · <b>${d.flows_used}</b> flows${took}</span>`);
      facts.push(d.complete ? '<span><b>complete</b>: 95% sure every path was found</span>'
        : `<span title="There may be paths this discovery didn't find."><b>stopped early</b>: ${esc(d.stopped_early.map(r => r.replace(/_/g, ' ')).join(', '))} · there may be more paths</span>`);
      if (d.ports && d.ports.length) facts.push(`<span title="Source ports ${esc(d.ports.join(', '))}">${d.ports.length} ports cover every link</span>`);
    } else {
      facts.push(`<span>${mode} · <b>${run.flows}</b> flows · <b>${run.probes_per_hop ?? '?'}</b> probes per hop${took}</span>`);
    }
    if (run.port_map_stale && run.port_map_stale.length) facts.push(`<span><b>port map out of date</b>: ${run.port_map_stale.length} pinned port(s) took another path · run a full discovery again</span>`);
    if (run.stop_text) {
      const early = run.stop_reason === 'time_budget' || run.stop_reason === 'flow_cap';
      facts.push(`<span title="${esc(early ? 'There may be paths these flows did not find.' : '')}">${early ? '<b>stopped early</b>: ' : 'stopped: '}${esc(run.stop_text)}</span>`);
    }
    if (run.backed_off) facts.push('<span><b>backed off</b>: fewer flows and a longer interval, because the target looked blocked</span>');
    if (run.probe_status === 'possibly_blocked') facts.push(`<span><b>possibly blocked</b> (or the service is down): ${esc(run.probe_status_reason || '')}</span>`);
    const dest = state.graph && state.graph.nodes.find(n => n.kind === 'dest');
    if (run.reached && dest) facts.push(`<span>${esc(run.dest_reply || 'reply')} in <b>${dest.ttl}</b> hops · <b>${ms(dest.rtt_avg_ms)}</b> ms</span>`);
    else facts.push(`<span>no answer from ${esc(run.dst)} up to TTL <b>${state.graph ? state.graph.max_ttl_seen : '?'}</b></span>`);
    if (run.reached && run.flows_reached < run.flows) facts.push(`<span><b>${run.flows - run.flows_reached}</b> of ${run.flows} flows didn't reach it</span>`);
    if (run.prev_dest_ttl != null) facts.push(`<span>path length <b>${run.prev_dest_ttl} → ${run.dest_ttl}</b> hops</span>`);
    if (run.new_hops.length) {
      const list = run.new_hops.map(h => `${h.ip} (TTL ${h.ttl})`).join(', ');
      facts.push(`<span title="${esc(list)}">${run.new_hops.length} router${run.new_hops.length > 1 ? 's' : ''} not seen in the last 12 runs</span>`);
    }
  }
  $('summary').innerHTML = `<h1>Run #${run.id}</h1><span class="chip ${CHIP[run.status]}">${esc(run.label)}</span><div class="facts">${facts.join('')}</div>`;
}

// Above the path: what's highlighted, and how to clear it.
function renderFlows() {
  const box = $('flows');
  box.innerHTML = '';
  if (!state.graph) return;
  const focus = focusFlows();
  if (!focus) {
    box.innerHTML = '<span class="hint-s">Point at a line or a hop to trace its flows; click to keep it</span>';
    return;
  }
  let where;
  if (state.pin) where = state.pin.label;
  else {
    const n = view().nodes.find(m => m.id === state.sel);
    where = state.sel === '__droop' ? 'flows that ended without reaching it'
      : `flows through ${n && n.ip ? n.ip : n && n.kind === 'group' ? `${n.members.length} grouped routers` : n && n.kind === 'isp' ? ispName(n.isp) : `TTL ${n ? n.ttl : '?'}`}`;
  }
  box.innerHTML = `<span class="hint-s">Showing <b>${focus.size} of ${totalFlows()}</b>: ${esc(where)}</span> <button type="button" class="linkbtn" id="show-all">Show all</button>`;
  $('show-all').addEventListener('click', () => { state.pin = null; state.sel = null; redrawPath(); });
}

// Line style and grouping controls, between the path head and the path.
function renderTools() {
  const box = $('path-tools');
  if (!state.graph) { box.innerHTML = ''; return; }
  const merged = state.graph.nodes.filter(isMerged);
  const grouped = fold(netGraph()).groups.size;
  const nets = ispFold(state.graph).groups.size;
  box.innerHTML = `
    <span class="tools-l">Lines</span>
    <span class="seg-s" role="group" aria-label="Line style">
      <button type="button" data-mode="plain" aria-pressed="${state.lineMode === 'plain'}">Plain</button>
      <button type="button" data-mode="traffic" aria-pressed="${state.lineMode === 'traffic'}">Show traffic</button>
    </span>
    <label class="tools-c"><input type="checkbox" id="line-labels" ${state.lineLabels ? 'checked' : ''}> % and latency on lines</label>
    ${merged.length ? `<button type="button" class="linkbtn" data-seeds="1">Expand all no-reply hops</button>${state.expanded.size ? ' <button type="button" class="linkbtn" data-seeds="0">Collapse all</button>' : ''}` : ''}
    ${grouped && state.openCols.size ? '<button type="button" class="linkbtn" id="refold">Fold wide hops again</button>' : ''}
    ${nets ? `<button type="button" class="linkbtn" data-nets="1">Open all networks</button>${state.openIsps.size ? ` <button type="button" class="linkbtn" data-nets="0">Close all networks</button>
      <label class="tools-c" title="Untick to see only the routers and flows of opened networks"><input type="checkbox" id="net-boxes" ${state.netBoxes ? 'checked' : ''}> Network boxes</label>` : ''}` : ''}`;
  box.querySelectorAll('[data-mode]').forEach(b => b.addEventListener('click', () => { state.lineMode = b.dataset.mode; saveLinePrefs(); redrawPath(); }));
  $('line-labels').addEventListener('change', e => { state.lineLabels = e.target.checked; saveLinePrefs(); redrawPath(); });
  box.querySelectorAll('[data-seeds]').forEach(b => b.addEventListener('click', () =>
    setExpanded(b.dataset.seeds === '1' ? merged.map(n => n.id) : [...state.expanded], b.dataset.seeds === '1')));
  if ($('refold')) $('refold').addEventListener('click', () => openGroup(null, false));
  if ($('net-boxes')) $('net-boxes').addEventListener('change', e => { state.netBoxes = e.target.checked; saveLinePrefs(); redrawPath(); });
  box.querySelectorAll('[data-nets]').forEach(b => b.addEventListener('click', () => openIsp(null, b.dataset.nets === '1')));
}
// Line style is a per-viewer preference; works without storage too.
function saveLinePrefs() {
  try { localStorage.setItem('pathprobe-lines', JSON.stringify({ mode: state.lineMode, labels: state.lineLabels, netBoxes: state.netBoxes })); } catch (e) { /* no storage */ }
}
function loadLinePrefs() {
  try {
    const p = JSON.parse(localStorage.getItem('pathprobe-lines') || '{}');
    if (p.mode === 'plain' || p.mode === 'traffic') state.lineMode = p.mode;
    if (typeof p.labels === 'boolean') state.lineLabels = p.labels;
    if (typeof p.netBoxes === 'boolean') state.netBoxes = p.netBoxes;
  } catch (e) { /* no storage */ }
}

// Below the path: step through the flows one by one.
function renderStepper() {
  const box = $('stepper');
  const G = state.graph;
  if (!G || !G.sports.length) { box.innerHTML = ''; return; }
  const i = state.pin && state.pin.step != null ? state.pin.step : -1;
  const s = G.sports[i];
  const route = i < 0 ? '' : G.nodes.filter(n => n.kind !== 'src' && n.flows.includes(s))
    .sort((a, b) => a.ttl - b.ttl).map(n => n.ip || '*').join(' → ');
  box.innerHTML = `<b>Follow a flow</b>
    <button type="button" class="btn-s" id="flow-prev" aria-label="Previous flow">&#9664;</button>
    <span class="mono">${i < 0 ? 'all flows' : `flow ${i + 1} of ${G.sports.length} · port ${s}`}</span>
    <button type="button" class="btn-s" id="flow-next" aria-label="Next flow">&#9654;</button>
    <span class="route mono">${esc(route)}</span>`;
  const go = d => {
    const n = G.sports.length, j = i < 0 ? (d > 0 ? 0 : n - 1) : (i + d + n) % n;
    state.sel = null;
    state.pin = { flows: new Set([G.sports[j]]), label: `flow ${j + 1}, port ${G.sports[j]}`, step: j };
    redrawPath();
  };
  $('flow-prev').addEventListener('click', () => go(-1));
  $('flow-next').addEventListener('click', () => go(1));
}

// Adds a "droop" destination node when the run didn't reach it, linked
// from the last node of every flow.
function withDroop(G, run) {
  const nodes = G.nodes.map(n => ({ ...n })), edges = G.edges.slice();
  if (run.reached) return { nodes, edges };
  const next = new Map();
  for (const e of edges) for (const s of e.flows) next.set(`${e.src}|${s}`, e.dst);
  const droop = { id: '__droop', kind: 'droop', ttl: G.max_ttl_seen + 1, flows: G.sports.slice(), health: 'off' };
  const ends = new Map();
  for (const s of G.sports) {
    let at = 'src', guard = 0;
    while (next.has(`${at}|${s}`) && guard++ < 300) at = next.get(`${at}|${s}`);
    if (!ends.has(at)) ends.set(at, []);
    ends.get(at).push(s);
  }
  const measured = G.share_flows > 0;
  for (const [from, flows] of ends) {
    // Flows that ended at `from` vs flows that reached it: same "x of y" as stored edges.
    const reached = from === 'src' ? G.share_flows : ((G.nodes.find(n => n.id === from) || {}).flows || []).length;
    edges.push({
      src: from, dst: droop.id, flows, crossed: flows.length, reached,
      share: measured && reached ? flows.length / reached : null, silent: from.startsWith('*'),
    });
  }
  nodes.push(droop);
  return { nodes, edges };
}

// A node label on a small white box, so lines pass under it instead of
// through it. Width from the mono font (~0.62 em per character).
function labelText(g, x, y, str, cls) {
  const w = String(str).length * 6.6 + 8;
  el('rect', { x: (x - w / 2).toFixed(1), y: y - 10, width: w.toFixed(1), height: 13.5, rx: 3, class: 'lbl-bg' }, g);
  return text(g, x, y, str, cls);
}

// Layout: a column per TTL (wider when lines carry labels); inside a
// column, rows packed around the middle, each as tall as its node needs:
// routers with few flows and "no reply" seeds take less room.
let COLW = 150;
const X0 = 60, TOP = 50, ROWH = 112, SEEDH = 60, SMALLH = 62, GROUPH = 96, MIN_H = 330;
// A router with 1/8 of the flows or fewer (2 of 16) is drawn small.
const isSmall = n => n.kind === 'hop' && n.flows.length <= Math.max(1, totalFlows() / 8);
const ISPH = 104;
const rowH = n => (n.kind === 'seed' ? SEEDH : n.kind === 'group' ? GROUPH : n.kind === 'isp' ? ISPH : isSmall(n) ? SMALLH : ROWH);
let lastClick = { id: null, t: 0 };

// Columns by TTL; inside a column, nodes ordered by where their
// neighbours sit (a few barycenter sweeps) so links cross less, with a
// grouped "+N routers" node in the middle so its many links stay short.
function layout(G) {
  const cols = new Map();
  for (const n of G.nodes) { if (!cols.has(n.ttl)) cols.set(n.ttl, []); cols.get(n.ttl).push(n); }
  const keys = [...cols.keys()].sort((a, b) => a - b);
  for (const list of cols.values()) list.sort((a, b) => (a.ip ? 0 : 1) - (b.ip ? 0 : 1) || (a.ip && b.ip ? ipCmp(a.ip, b.ip) : a.id.localeCompare(b.id)));
  const colH = list => list.reduce((h, n) => h + rowH(n), 0);
  const H = Math.max(MIN_H, ...[...cols.values()].map(colH));
  const y = new Map();
  for (const list of cols.values()) list.forEach((n, j) => y.set(n.id, (j + .5) / list.length));
  const nbr = new Map();  // id -> [[other id, weight], ...]
  for (const e of G.edges) {
    for (const [a, b] of [[e.src, e.dst], [e.dst, e.src]]) {
      if (!nbr.has(a)) nbr.set(a, []);
      nbr.get(a).push([b, e.flows.length]);
    }
  }
  for (let sweep = 0; sweep < 6; sweep++) {
    for (const k of sweep % 2 ? [...keys].reverse() : keys) {
      const list = cols.get(k);
      const bary = n => {
        const ns = (nbr.get(n.id) || []).filter(([o]) => y.has(o));
        const w = ns.reduce((a, [, c]) => a + c, 0);
        return w ? ns.reduce((a, [o, c]) => a + y.get(o) * c, 0) / w : y.get(n.id);
      };
      const b = new Map(list.map(n => [n.id, bary(n)]));
      list.sort((p, q) => b.get(p.id) - b.get(q.id));
      const gs = list.filter(n => n.kind === 'group');
      if (gs.length) { const rest = list.filter(n => n.kind !== 'group'); const mid = Math.floor(rest.length / 2); list.splice(0, list.length, ...rest.slice(0, mid), ...gs, ...rest.slice(mid)); }
      list.forEach((n, j) => y.set(n.id, (j + .5) / list.length));
    }
  }
  const pos = new Map();
  for (const [ttl, list] of cols) {
    let yy = TOP + (H - colH(list)) / 2;
    for (const n of list) { pos.set(n.id, [X0 + keys.indexOf(ttl) * COLW, yy + rowH(n) / 2]); yy += rowH(n); }
  }
  return { pos, H, cols, keys };
}

// Where each link meets a flower: outgoing links spread down the right
// side in the order of their far ends, incoming ones down the left, so
// lines keep their order through a router instead of meeting in a knot.
function linkPorts(G, pos, width) {
  const out = new Map(), inn = new Map();
  for (const e of G.edges) {
    if (!pos.has(e.src) || !pos.has(e.dst)) continue;
    if (!out.has(e.src)) out.set(e.src, []); out.get(e.src).push(e);
    if (!inn.has(e.dst)) inn.set(e.dst, []); inn.get(e.dst).push(e);
  }
  const byId = new Map(G.nodes.map(n => [n.id, n]));
  const room = id => { const n = byId.get(id); return !n ? 30 : n.kind === 'seed' ? 10 : n.kind === 'isp' ? 26 : isSmall(n) ? 20 : 32; };
  const off = new Map();
  const stack = (list, far, side, r) => {
    list.sort((a, b) => pos.get(a[far])[1] - pos.get(b[far])[1]);
    const gap = 1.5, sum = list.length * width + gap * (list.length - 1), k = Math.min(1, r / Math.max(sum, 1));
    let y = -sum * k / 2;
    for (const e of list) { off.set(`${side}|${e.src}>${e.dst}`, y + width * k / 2); y += (width + gap) * k; }
  };
  for (const [id, list] of out) stack(list, 'dst', 'o', room(id));
  for (const [id, list] of inn) stack(list, 'src', 'i', room(id));
  return off;
}

const LINE_W = 3.5;
// "Show traffic": light green (few of all flows) to dark green (all flows).
const SHADE_LO = [211, 230, 204], SHADE_HI = [44, 99, 36];
const shade = t => `rgb(${SHADE_LO.map((lo, i) => Math.round(lo + (SHADE_HI[i] - lo) * Math.max(0, Math.min(1, t)))).join(',')})`;

// An opened network: a soft box behind its routers with its name; the
// name closes it again.
function drawNetBoxes(svg, G, pos) {
  const layer = el('g', { class: 'net-boxes' }, svg);
  for (const net of ispFold(state.graph, state.openIsps).groups.values()) {
    if (!net.open) continue;
    const ids = new Set(net.members.map(m => m.id));
    const pts = G.nodes.filter(n => pos.has(n.id) && (ids.has(n.id) || ids.has(n.group) || (n.kind === 'group' && n.members.some(m => ids.has(m.id)))))
      .map(n => pos.get(n.id));
    if (!pts.length) continue;
    const x0 = Math.min(...pts.map(p => p[0])) - 56, x1 = Math.max(...pts.map(p => p[0])) + 56;
    const y0 = Math.min(...pts.map(p => p[1])) - 52, y1 = Math.max(...pts.map(p => p[1])) + 60;
    const g = el('g', { class: 'net-box', tabindex: 0, role: 'button', 'aria-label': `${ispName(net.isp)}, opened, press to close` }, layer);
    el('rect', { x: x0, y: y0, width: x1 - x0, height: y1 - y0, rx: 14, class: 'net-area' }, g);
    const t = text(g, x0 + 10, y0 + 14, `${clip(ispName(net.isp), 40)}  ·  close`, 'lbl-net', 'start');
    el('title', {}, t).textContent = `${ispName(net.isp)}: click to fold it into one node again`;
    const close = () => openIsp(net.id, false);
    t.addEventListener('click', close);
    g.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); close(); } });
  }
}

function renderPath(animate) {
  const body = $('path-body'), run = cur();
  body.innerHTML = '';
  $('lower').hidden = !state.graph;
  $('path-legend').hidden = true;
  renderTools();
  renderStepper();
  if (run.probe_status === 'local_network_down') {
    body.innerHTML = `<div class="empty"><svg viewBox="0 0 100 70" aria-hidden="true"></svg><h3>Nothing grew this round</h3><p>The probe's own network was down (${esc(run.probe_status_reason || 'unknown reason')}), so no probes were sent. This says nothing about the path to ${esc(run.dst)}.</p></div>`;
    pot(body.querySelector('svg'), 50, 40, 1, 31);
    return;
  }
  COLW = state.lineLabels ? 200 : 150;
  // Positions come from the folded, collapsed graph, so expanding a seed
  // or opening a wide hop only grows its own column: its members stack
  // down from where it was, and the nodes below it move down.
  const base = withDroop(fold(netGraph()).graph, run);
  const G = withDroop(view(), run);
  const total = totalFlows();
  const byId = new Map(G.nodes.map(n => [n.id, n]));
  const L = layout(base);
  const pos = new Map(L.pos);
  let bottom = TOP + L.H;
  for (const k of L.keys) {
    let shift = 0;
    for (const n of L.cols.get(k)) {
      const [x, y0] = L.pos.get(n.id);
      if (n.kind === 'seed' && n.members && state.expanded.has(n.id)) {
        n.members.forEach((m, i) => pos.set(m.id, [x, y0 + shift + i * SEEDH]));
        shift += (n.members.length - 1) * SEEDH;
      } else if (n.kind === 'group' && state.openCols.has(n.ttl)) {
        let yy = y0 - GROUPH / 2 + shift;
        for (const m of n.members) { pos.set(m.id, [x, yy + rowH(m) / 2]); yy += rowH(m); }
        shift += n.members.reduce((h, m) => h + rowH(m), 0) - GROUPH;
      } else {
        pos.set(n.id, [x, y0 + shift]);
      }
    }
    bottom = Math.max(bottom, TOP + L.H + shift);
  }
  const keys = L.keys, colX = ttl => X0 + keys.indexOf(ttl) * COLW;
  const W = colX(keys[keys.length - 1]) + 90, HH = bottom + 46;
  const wrap = document.createElement('div');
  wrap.className = 'path-scroll';
  body.appendChild(wrap);
  const svg = el('svg', { id: 'path', width: W, height: HH, viewBox: `0 0 ${W} ${HH}`, role: 'img', 'aria-label': `Path from this probe to ${run.dst}` }, wrap);
  svg.classList.add(state.lineMode === 'traffic' ? 'traffic' : 'plain');
  keys.forEach((ttl, i) => {
    const kind = (G.nodes.find(n => n.ttl === ttl) || {}).kind;
    // A collapsed network spans several TTLs: the next column starts after it.
    const upto = kind === 'droop' || i === keys.length - 1 ? ttl : keys[i + 1] - 1;
    text(svg, colX(ttl), 16, ttl === 0 ? 'PROBE' : kind === 'droop' ? 'DESTINATION' : upto > ttl ? `TTL ${ttl}–${upto}` : `TTL ${ttl}`, 'lbl-head');
  });
  if (state.netBoxes) drawNetBoxes(svg, G, pos);

  const drawn = { links: [], labels: [], nodes: [] };
  state.drawn = drawn;
  const ports = linkPorts(G, pos, LINE_W);
  const outX = n => (n.kind === 'src' ? 30 : n.kind === 'seed' ? 9 : n.kind === 'group' ? 26 : n.kind === 'isp' ? 38 : isSmall(n) ? 15 : 22);
  const inX = n => (n.kind === 'seed' ? 9 : n.kind === 'dest' ? 34 : n.kind === 'droop' ? 16 : n.kind === 'group' ? 26 : n.kind === 'isp' ? 38 : isSmall(n) ? 15 : 22);
  const lines = el('g', {}, svg);
  const labelLayer = el('g', { class: 'link-labels' }, svg);
  const toLabel = [];
  for (const e of G.edges) {
    const a = byId.get(e.src), b = byId.get(e.dst);
    if (!a || !b || !pos.has(a.id) || !pos.has(b.id)) continue;
    const pa = pos.get(a.id), pb = pos.get(b.id);
    const p0 = [pa[0] + outX(a), pa[1] + (ports.get(`o|${e.src}>${e.dst}`) || 0)];
    const p1 = [pb[0] - inX(b), pb[1] + (b.kind === 'droop' ? 8 : 0) + (ports.get(`i|${e.src}>${e.dst}`) || 0)];
    const g = el('g', { class: 'link' }, lines);
    if (animate) { g.classList.add('fadein'); g.style.animationDelay = `${a.ttl * 70}ms`; }
    el('title', {}, g).textContent = linkText(run, b, e);
    const cls = VINE[b.health] || 'v-ok';
    const traffic = total ? e.flows.length / total : 0;  // share of ALL flows on this link
    const style = state.lineMode === 'traffic' ? (cls === 'v-ok' ? { style: `stroke:${shade(traffic)}` } : { opacity: (.35 + .65 * traffic).toFixed(2) }) : {};
    const d = link(g, p0, p1, { cls, width: LINE_W, ...style });
    el('path', { d, class: 'hit' }, g);
    const what = `the ${plural(e.flows.length, 'flow')} on this link`;
    g.addEventListener('mouseenter', () => hover(new Set(e.flows)));
    g.addEventListener('mouseleave', () => hover(null));
    g.addEventListener('click', () => {
      state.sel = null;
      state.pin = state.pin && state.pin.label === what && state.pin.key === `${e.src}>${e.dst}` ? null : { flows: new Set(e.flows), label: what, key: `${e.src}>${e.dst}` };
      redrawPath();
    });
    drawn.links.push([g, e]);
    toLabel.push([e, a, b, p0, p1]);
  }
  if (state.lineLabels) drawLinkLabels(labelLayer, toLabel, G, pos, drawn);

  const notes = [];
  if (G.edges.some(e => e.silent)) notes.push('Seeds are hops that didn\'t answer: whether a seed is one router or several is unknown, so the split around it is a best guess.');
  if (!state.graph.share_flows && state.graph.sports.length) {
    notes.push(run.mode === 'full'
      ? 'Full discovery: its flows were chosen to explore paths, not at random, so how traffic splits across links isn\'t measured here (the Quick runs show it).'
      : 'Pinned source ports only: how traffic splits across links isn\'t measured in this run.');
  }
  if (notes.length) body.insertAdjacentHTML('beforeend', `<p class="path-note">${notes.map(esc).join(' ')}</p>`);
  if (state.lineMode === 'traffic') {
    const lg = $('path-legend');
    lg.hidden = false;
    lg.innerHTML = 'Line darkness = share of all flows that used the link: ' + [.1, .3, .5, .75, 1]
      .map(t => `<span class="sw" style="background:${shade(t)}"></span>${Math.round(t * 100)}%`).join(' ');
  }

  for (const n of G.nodes) {
    if (!pos.has(n.id)) continue;
    const [x, y] = pos.get(n.id);
    const g = el('g', { class: 'node', tabindex: 0, role: 'button', 'aria-label': nodeLabel(run, n) }, svg);
    el('title', {}, g).textContent = nodeTitle(run, n, total);
    g.dataset.id = n.id;
    if (state.sel === n.id) g.classList.add('sel');
    const art = el('g', { class: 'art' + (animate ? ' grow' : '') }, g);
    if (animate) art.style.animationDelay = `${n.ttl * 70}ms`;
    const sd = hashStr(n.id);
    const lc = n.health === 'loss' ? 'lbl lbl-loss' : (n.health === 'warn' || n.health === 'rl') ? 'lbl lbl-warn' : 'lbl';
    const lost = (n.sent || 0) - (n.received || 0);
    if (n.kind === 'src') {
      el('circle', { cx: x, cy: y, r: 32, class: 'ring' }, g);
      can(art, x, y, 1, 41);
      labelText(g, x, y + 34, run.src || 'this probe', 'lbl-ip');
    } else if (n.kind === 'hop' && isSmall(n)) {
      el('circle', { cx: x, cy: y, r: 20, class: 'ring' }, g);
      blossom(art, x, y, { label: countLabel(n.flows.length, total), health: n.health, answered: n.received, sent: n.sent, rl: n.rate_limited && lost > 0, s: .72, seed: sd });
      labelText(g, x, y + 26, n.ip, lost ? lc.replace('lbl ', 'lbl-ip ') : 'lbl-ip');
    } else if (n.kind === 'hop') {
      el('circle', { cx: x, cy: y, r: 27, class: 'ring' }, g);
      blossom(art, x, y, { label: countLabel(n.flows.length, total), health: n.health, answered: n.received, sent: n.sent, rl: n.rate_limited && lost > 0, seed: sd });
      labelText(g, x, y + 36, n.ip, 'lbl-ip');
      labelText(g, x, y + 48, `${ms(n.rtt_avg_ms)} ms${lost ? ` · ${pctOf(n)}${n.rate_limited ? ' rl?' : ''}` : ''}`, lc);
    } else if (n.kind === 'group') {
      el('circle', { cx: x, cy: y, r: 30, class: 'ring' }, g);
      bouquet(art, x, y, { count: n.members.length, health: n.health, seed: sd });
      labelText(g, x, y + 34, n.isp ? `${n.members.length} more · ${clip(n.isp.name, 16)}` : `${n.members.length} more routers`, 'lbl-ip');
      labelText(g, x, y + 46, `${plural(n.flows.length, 'flow')} · click to open`, 'lbl');
    } else if (n.kind === 'isp') {
      el('rect', { x: x - 42, y: y - 24, width: 84, height: 46, rx: 10, class: 'ring' }, g);
      bed(art, x, y, { count: n.routers, health: n.health, seed: sd });
      labelText(g, x, y + 36, clip(n.isp.name, 24), 'lbl-ip');
      labelText(g, x, y + 48, `${n.isp.asn ? `AS${n.isp.asn} · ` : ''}${plural(n.ttls.length, 'hop')} · ${plural(n.ips, 'router')}`, 'lbl');
      const lost = n.sent - n.received;
      labelText(g, x, y + 60, `${ms(n.rtt_in_ms)}→${ms(n.rtt_out_ms)} ms${lost ? ` · ${pctOf(n)}${n.rate_limited ? ' rl?' : ''}` : ''}`, lc);
    } else if (n.kind === 'seed') {
      el('circle', { cx: x, cy: y, r: 14, class: 'ring' }, g);
      seed(art, x, y, .85, sd, n.rate_limited);
      const word = n.rate_limited ? 'rl?' : 'no reply';
      labelText(g, x, y + 22, isMerged(n) ? `${word} · ${n.members.length} flows` : word, n.rate_limited ? 'lbl lbl-warn' : 'lbl');
      if (isMerged(n)) {  // collapsed group: a small "+" to show there's more inside
        el('circle', { cx: x + 12, cy: y - 11, r: 6, class: 'plus-bg' }, g);
        el('path', { d: `M${x + 9} ${y - 11}h6M${x + 12} ${y - 14}v6`, class: 'plus' }, g);
      }
    } else if (n.kind === 'dest') {
      el('circle', { cx: x, cy: y + 8, r: 40, class: 'ring' }, g);
      bloom(art, x, y, .9, sd, { label: countLabel(n.flows.length, total), health: n.health, answered: n.received, sent: n.sent, rl: n.rate_limited && lost > 0 });
      labelText(g, x, y + 66, `${run.dst}:${run.port}`, 'lbl-ip');
      labelText(g, x, y + 78, `${run.dest_reply || 'reply'} · ${ms(n.rtt_avg_ms)} ms`, lc);
    } else if (n.kind === 'droop') {
      el('circle', { cx: x, cy: y + 4, r: 38, class: 'ring' }, g);
      droop(art, x - 14, y - 30, .9, sd);
      labelText(g, x, y + 44, run.dst, 'lbl-ip');
      labelText(g, x, y + 56, 'not reached', 'lbl lbl-loss');
    }
    if (n.kind !== 'src') {
      g.addEventListener('mouseenter', () => hover(new Set(n.flows)));
      g.addEventListener('mouseleave', () => hover(null));
    }
    const pick = () => (n.kind === 'group' ? openGroup(n.ttl, true) : n.kind === 'isp' ? openIsp(n.id, true) : select(n.id));
    // Two clicks on the same seed within 400 ms expand / collapse it.
    // Timed by hand: the first click redraws the path, so the browser's
    // own dblclick may never reach the new element.
    g.addEventListener('click', e => {
      const now = Date.now(), twice = lastClick.id === n.id && now - lastClick.t < 400;
      lastClick = { id: n.id, t: twice ? 0 : now };
      if (twice && (isMerged(n) || n.group)) { setExpanded([n.group || n.id], !n.group); return; }
      if (e.detail > 1) return;
      pick();
    });
    g.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } });
    drawn.nodes.push([g, n]);
  }
  applyFocus(focusFlows());
}

// Labels on the lines: the split at the router before the link (as in
// the hover, x of y flows) and the latency the link adds (next hop's RTT
// minus this hop's). Busiest links first; a label that would cover
// another label, a flower or a router's name is left out (the hover
// still has the numbers).
function drawLinkLabels(layer, items, G, pos, drawn) {
  const boxes = [];
  for (const n of G.nodes) {
    if (!pos.has(n.id)) continue;
    const [x, y] = pos.get(n.id);
    const r = n.kind === 'seed' ? 14 : isSmall(n) ? 20 : 28;
    boxes.push([x - r, y - r, x + r, y + r]);
    if (n.kind !== 'seed') boxes.push([x - 58, y + r - 2, x + 58, y + (n.kind === 'dest' ? 82 : isSmall(n) ? 32 : 52)]);
    else boxes.push([x - 45, y + 10, x + 45, y + 26]);
  }
  const taken = r => boxes.some(b => r[0] < b[2] && b[0] < r[2] && r[1] < b[3] && b[1] < r[3]);
  items.sort((p, q) => q[0].flows.length - p[0].flows.length);
  for (const [e, a, b, p0, p1] of items) {
    if (e.silent || b.kind === 'droop') continue;
    const parts = [];
    if (e.share != null) parts.push(`${Math.round(e.share * 100)}%`);
    const ra = a.kind === 'src' ? 0 : a.rtt_avg_ms, rb = b.rtt_avg_ms;
    if (ra != null && rb != null && a.kind !== 'group' && b.kind !== 'group') parts.push(`+${Math.max(0, rb - ra).toFixed(1)} ms`);
    if (!parts.length) continue;
    const str = parts.join(' · '), w = str.length * 5.6 + 6;
    const x = (p0[0] + p1[0]) / 2, y = (p0[1] + p1[1]) / 2;
    const r = [x - w / 2 - 2, y - 8, x + w / 2 + 2, y + 6];
    if (taken(r)) continue;
    boxes.push(r);
    const t = el('g', { class: 'link-label' }, layer);
    el('rect', { x: (x - w / 2).toFixed(1), y: (y - 7).toFixed(1), width: w.toFixed(1), height: 12, rx: 3, class: 'lbl-bg' }, t);
    text(t, x, y + 2.5, str, 'lbl-link');
    drawn.labels.push([t, e]);
  }
}

// Highlight `f` (a Set of flows) on what's drawn, without redrawing:
// their links get an ink outline, everything else fades.
function applyFocus(f) {
  const d = state.drawn;
  if (!d) return;
  for (const [g, e] of d.links) {
    const on = f && e.flows.some(s => f.has(s));
    g.classList.toggle('hl', !!on);
    g.classList.toggle('dim', !!(f && !on));
  }
  for (const [t, e] of d.labels) t.classList.toggle('dim', !!(f && !e.flows.some(s => f.has(s))));
  for (const [g, n] of d.nodes) g.classList.toggle('dim', !!(f && n.kind !== 'src' && !n.flows.some(s => f.has(s))));
}
// Pointing at a line or a hop traces its flows for as long as the
// pointer is there; leaving shows the clicked / selected ones again.
function hover(flows) {
  applyFocus(flows || focusFlows());
}

// Pick a node (again = unpick): highlight its flows, show its numbers.
function select(id) {
  // A table row for an expanded group selects its first member.
  const g = id && state.graph.nodes.find(n => n.id === id);
  if (g && g.members && state.expanded.has(id)) id = g.members[0].id;
  // A router inside a collapsed network: open the network first.
  if (id && !view().nodes.some(n => n.id === id)) {
    for (const net of ispFold(state.graph, state.openIsps).groups.values()) {
      if (!net.open && net.members.some(m => m.id === id || (m.members || []).some(x => x.id === id))) state.openIsps.add(net.id);
    }
  }
  // A router folded into a wide hop's group: open that hop first.
  if (id && !view().nodes.some(n => n.id === id)) {
    for (const grp of fold(netGraph(), state.openCols).groups.values()) {
      if (grp.members.some(m => m.id === id)) state.openCols.add(grp.ttl);
    }
  }
  state.pin = null;
  state.sel = state.sel === id ? null : id;
  redrawPath();
}
function redrawPath() {
  const id = state.sel;
  const wrap = document.querySelector('#path-body .path-scroll');
  const left = wrap ? wrap.scrollLeft : 0;
  renderFlows();
  renderPath(false);
  const again = document.querySelector('#path-body .path-scroll');
  if (again) again.scrollLeft = left;
  // Keep keyboard focus on the node that was picked (the path was redrawn).
  const node = id && document.querySelector(`#path .node[data-id="${CSS.escape(id)}"]`);
  if (node && document.activeElement === document.body) node.focus({ preventScroll: true });
  renderDetails();
  renderTable();
}

// Hover text for a line: it describes the hop the line leads into.
function linkText(run, b, e) {
  let flows = e.share == null
    ? `${e.flows.length} flow${e.flows.length > 1 ? 's' : ''} on this link`
    : `${e.crossed} of ${e.reached} flows took this link (${Math.round(e.share * 100)}%)`;
  if (e.silent) flows += ' · next to a hop that didn\'t answer: the split is a best guess';
  if (b.kind === 'droop') return `${run.dst} not reached · ${flows}`;
  if (b.kind === 'seed') return `No reply at TTL ${b.ttl}${b.rate_limited ? ', probably ICMP rate limiting' : ''} · ${flows}`;
  if (b.kind === 'group') return `${b.members.length} grouped routers${b.isp ? ` of ${ispName(b.isp)}` : ''} · ${flows} · click the bouquet to open`;
  if (b.kind === 'isp') return `into ${ispName(b.isp)} · ${flows} · click the bed to open`;
  const name = b.kind === 'dest' ? `${b.ip} (destination)` : b.ip;
  if (b.health === 'ok') return `${name}: answered all ${b.sent} probes · ${flows}`;
  const got = `${b.received} of ${b.sent} answered`;
  if (b.health === 'rl') return `${name}: ${got}, but later hops are fine, so probably ICMP rate limiting (usually harmless) · ${flows}`;
  return `${name}: ${got} (${pctOf(b)} lost), not explained by rate limiting · ${flows}`;
}

function nodeLabel(run, n) {
  if (n.kind === 'src') return 'This probe';
  if (n.kind === 'group') return `TTL ${n.ttl}, ${n.members.length} grouped routers, ${n.flows.length} flows`;
  if (n.kind === 'isp') return `${ispName(n.isp)}, TTL ${n.ttls[0]} to ${n.ttls[n.ttls.length - 1]}, ${n.ips} routers, ${n.flows.length} flows, press to open`;
  if (n.kind === 'droop') return `${run.dst} not reached`;
  if (n.kind === 'seed') return `TTL ${n.ttl}, no reply`;
  return `TTL ${n.ttl}, ${n.ip}, ${n.received} of ${n.sent} answered`;
}

// Hover text for a node: the numbers the drawing only hints at.
function nodeTitle(run, n, total) {
  const flows = `Flows through it: ${n.flows.length} of ${total}`;
  const pick = 'Click to highlight its flows';
  if (n.kind === 'src') return `This probe (${run.src || ''})\n${total} flows start here`;
  if (n.kind === 'group') return `${n.members.length} routers${n.isp ? ` of ${ispName(n.isp)}` : ''} at TTL ${n.ttl} with few flows each:\n${n.members.map(m => `${m.ip} (${m.flows.length})`).join('\n')}\n${flows}\nClick to show them`;
  if (n.kind === 'isp') {
    const ips = [...new Set(n.members.filter(m => m.ip).map(m => m.ip))];
    return [
      ispName(n.isp),
      `TTL ${n.ttls[0]}–${n.ttls[n.ttls.length - 1]} · ${plural(n.ips, 'router')}${n.silent ? ` · ${n.silent} silent hop${n.silent > 1 ? 's' : ''}` : ''}`,
      `Latency entering → leaving: ${ms(n.rtt_in_ms)} → ${ms(n.rtt_out_ms)} ms`,
      `Loss: ${pctOf(n)} (${n.received} of ${n.sent} answered)${n.rate_limited && n.received < n.sent ? ', probably ICMP rate limiting' : ''}`,
      flows,
      ...ips.slice(0, 8), ips.length > 8 ? `… and ${ips.length - 8} more` : '',
      'Click to open',
    ].filter(Boolean).join('\n');
  }
  if (n.kind === 'droop') return `${run.dst} not reached\n${pick}`;
  if (n.kind === 'seed') {
    const more = isMerged(n) ? `\n${n.members.length} flows had no reply here; double-click or use Expand in Details to show each` : n.group ? '\nDouble-click to collapse' : '';
    return `TTL ${n.ttl}: no reply${n.rate_limited ? ' (probably ICMP rate limiting)' : ''}\n${flows}${more}\n${pick}`;
  }
  const lines = [
    `${n.ip}${n.kind === 'dest' ? ' (destination)' : ''}${n.isp ? ` · ${ispName(n.isp)}` : ''}`,
    `TTL ${n.ttls.join(', ')}${n.also_at && n.also_at.length ? ` (also seen at TTL ${n.also_at.join(', ')} on other flows)` : ''}`,
    `Latency min / avg / max: ${ms(n.rtt_min_ms)} / ${ms(n.rtt_avg_ms)} / ${ms(n.rtt_max_ms)} ms`,
    `Loss: ${pctOf(n)} (${n.received} of ${n.sent} answered)${n.rate_limited && n.received < n.sent ? ', probably ICMP rate limiting' : ''}`,
    flows,
    pick,
  ];
  return lines.join('\n');
}

function renderTable() {
  const run = cur(), tbl = $('hops');
  const G = state.graph;
  if (!G) { tbl.innerHTML = ''; return; }
  const total = G.sports.length, focus = focusFlows();
  const byTTL = new Map();
  for (const n of G.nodes) {
    if (n.kind === 'src') continue;
    if (!byTTL.has(n.ttl)) byTTL.set(n.ttl, []);
    byTTL.get(n.ttl).push(n);
  }
  const rows = [];
  for (const ttl of [...byTTL.keys()].sort((a, b) => a - b)) {
    const list = byTTL.get(ttl);
    const ips = list.filter(n => n.ip).sort((a, b) => ipCmp(a.ip, b.ip));
    const seeds = list.filter(n => !n.ip);
    ips.forEach((n, j) => {
      let note = '';
      if (n.kind === 'dest') note = `destination · ${run.dest_reply || 'reply'}`;
      else if (n.rate_limited) note = 'probably rate limiting';
      if (j === 0 && ips.length > 1) note = [`ECMP ×${ips.length}`, note].filter(Boolean).join(' · ');
      rows.push({ ids: [n.id], flows: n.flows, ttl: j === 0 ? ttl : '', ip: n.ip, net: n.isp ? ispName(n.isp) : '', nflows: `${n.flows.length}/${total}`, answered: `${n.received}/${n.sent}`, min: ms(n.rtt_min_ms), avg: ms(n.rtt_avg_ms), max: ms(n.rtt_max_ms), loss: pctOf(n), note, state: BUD[n.health] });
    });
    if (seeds.length) {
      const rl = seeds.some(s => s.rate_limited);
      const sent = seeds.reduce((a, s) => a + s.sent, 0);
      rows.push({ ids: seeds.map(s => s.id), flows: seeds.flatMap(s => s.flows), ttl: ips.length ? '' : ttl, ip: 'no reply', net: '', nflows: `${seeds.length}/${total}`, answered: `0/${sent}`, min: '–', avg: '–', max: '–', loss: '100%', note: `${seeds.length} flow${seeds.length > 1 ? 's' : ''}${rl ? ' · probably rate limiting' : ''}`, state: rl ? 'warn' : 'off' });
    }
  }
  tbl.innerHTML = `<caption style="caption-side:bottom;text-align:left;padding-top:8px;font-size:.8rem;color:var(--ink-soft)">RTT in ms. Flows = flows through the hop, of all ${total}. All flows combined${focus ? '; rows off the highlighted flows are faded' : ''}.</caption><thead><tr><th></th><th>TTL</th><th>Responder</th><th>Network</th><th class="num">Flows</th><th class="num">Answered</th><th class="num">Min</th><th class="num">Avg</th><th class="num">Max</th><th class="num">Loss</th><th>Note</th></tr></thead><tbody></tbody>`;
  const tb = tbl.querySelector('tbody');
  rows.forEach((r, i) => {
    const tr = document.createElement('tr');
    if (r.ids.includes(state.sel)) tr.className = 'sel';
    else if (focus && !r.flows.some(s => focus.has(s))) tr.className = 'faded';
    tr.innerHTML = `<td></td><td class="num">${r.ttl}</td><td class="mono"></td><td class="net"></td><td class="num">${r.nflows}</td><td class="num">${r.answered}</td><td class="num">${r.min}</td><td class="num">${r.avg}</td><td class="num">${r.max}</td><td class="num">${r.loss}</td><td class="note"></td>`;
    tr.children[2].textContent = r.ip;
    tr.children[3].textContent = r.net;
    tr.children[10].textContent = r.note;
    bud(el('svg', { viewBox: '0 0 16 26', class: 'mini', 'aria-hidden': 'true' }, tr.children[0]), 8, 8, r.state, .8, 500 + i);
    tr.addEventListener('click', () => { if (state.sel !== r.ids[0]) select(r.ids[0]); });
    tb.appendChild(tr);
  });
}

function renderDetails() {
  const run = cur(), box = $('details');
  if (!state.graph) { box.innerHTML = ''; return; }
  const n = state.sel && view().nodes.find(m => m.id === state.sel);
  if (state.sel === '__droop') {
    const last = Math.max(0, ...state.graph.nodes.filter(m => m.ip).map(m => m.ttl));
    box.innerHTML = `<h3>${esc(run.dst)}</h3><div class="sub">destination, not reached</div>
      <p class="say">No flow got a SYN-ACK or RST back. The last hop that answered was at TTL ${last}.</p>`;
    return;
  }
  if (!n) { box.innerHTML = `<p class="hint">Pick a flower in the path or a row in the table to see its numbers.</p>`; return; }
  const flowsTxt = `${n.flows.length} of ${totalFlows()} <span class="sub-inline">(sport ${n.flows.join(', ')})</span>`;
  const lost = n.sent - n.received;
  if (n.kind === 'src') {
    box.innerHTML = `<h3>This probe</h3><div class="sub">${esc(run.src || '')}</div>
      <dl><dt>Sends</dt><dd>${run.discovery ? `${run.discovery.probes_sent} probes, one per flow and TTL` : `${run.flows} flows × ${run.probes_per_hop ?? '?'} probes per hop`}</dd><dt>Mode</dt><dd>${{ quick: 'Quick (adaptive)', full: 'Full discovery (MDA-Lite)', pinned: 'Pinned ports' }[run.mode] || 'Fixed'}${run.stop_text ? `, stopped: ${esc(run.stop_text)}` : ''}</dd></dl>`;
  } else if (n.kind === 'seed') {
    const btn = isMerged(n) ? '<button type="button" class="btn" id="seed-toggle">Expand</button>'
      : n.group ? '<button type="button" class="btn" id="seed-toggle">Collapse</button>' : '';
    const what = isMerged(n) ? `${n.members.length} flows, shown as one seed` : n.group ? 'one flow of an expanded group' : 'one flow';
    box.innerHTML = `<h3>No reply</h3><div class="sub">TTL ${n.ttl} · ${what}</div>
      <dl><dt>Answered</dt><dd>0 of ${n.sent}</dd><dt>Flows</dt><dd>${flowsTxt}</dd></dl>
      <p class="say">${n.rate_limited ? 'Later hops on these flows answered, so this is probably ICMP rate limiting at a router, not a real drop.' : 'Nothing answered at this TTL. If later hops are also silent, the path may be broken here.'}${isMerged(n) ? ' These flows have the same router before and after this hop, so they are drawn as one seed; it may be one router or several.' : ''}</p>${btn}`;
    if (btn) $('seed-toggle').addEventListener('click', () => setExpanded([n.group || n.id], !n.group));
  } else {
    box.innerHTML = `<h3>${esc(n.ip)}</h3><div class="sub">TTL ${n.ttls.join(', ')} · ${n.kind === 'dest' ? `destination · ${esc(run.dest_reply || 'reply')}` : 'router'}${n.isp ? ` · ${esc(ispName(n.isp))}` : ''}</div>
      <dl>
        <dt>Answered</dt><dd>${n.received} of ${n.sent} probes</dd>
        <dt>Loss</dt><dd>${pctOf(n)}</dd>
        <dt>RTT</dt><dd>${ms(n.rtt_min_ms)} / ${ms(n.rtt_avg_ms)} / ${ms(n.rtt_max_ms)} ms</dd>
        <dt></dt><dd style="font-family:var(--f-body);font-size:.8rem;color:var(--ink-soft)">min / avg / max</dd>
        <dt>Flows</dt><dd>${flowsTxt}</dd>
      </dl>
      ${lost && n.rate_limited ? `<p class="say">${lost} lost, but later hops answered, so this is probably ICMP rate limiting, not a real drop.</p>` : ''}
      ${lost && !n.rate_limited ? `<p class="say">${lost} probe${lost > 1 ? 's' : ''} lost here and not explained by rate limiting. Worth watching.</p>` : ''}`;
  }
}

function renderGuide() {
  const sections = [
    ['Nodes', '', [
      [g => can(g, 30, 26, .7, 41), 'Watering can', 'This probe, where every path starts.'],
      [g => blossom(g, 32, 24, { label: '3/4', health: 'ok', answered: 9, sent: 9, s: .95, seed: 71 }), 'Flower', 'A router that answered. The number = flows that went through it, of all flows (3/4); at higher counts just the first number. Hover for latency and loss.'],
      [g => blossom(g, 32, 24, { label: '4/4', health: 'warn', answered: 10, sent: 12, s: .95, seed: 72 }), 'Petal colour', 'Health: pink = answered every probe, orange = some loss, red = lost half or more.'],
      [g => blossom(g, 32, 24, { label: '2/4', health: 'loss', answered: 2, sent: 6, s: .95, seed: 73 }), 'Faint petals', 'The share of probes this router didn\'t answer.'],
      [g => blossom(g, 32, 24, { label: '2/4', health: 'rl', answered: 4, sent: 6, rl: true, s: .95, seed: 74 }), 'Dashed orange petals', 'Lost probes, but later hops answered, so the router is probably rate limiting its ICMP replies. Usually harmless.'],
      [g => blossom(g, 32, 24, { label: '1', health: 'ok', answered: 3, sent: 3, s: .72, seed: 77 }), 'Small flower', 'A router with only a few of the flows (2 of 16 or fewer). Its latency is in the hover.'],
      [g => bouquet(g, 32, 24, { count: 6, seed: 78 }), 'Bouquet', 'A wide hop: its busiest routers are shown and the rest are folded into "+6 more", one bouquet per network (routers of different networks are never folded together). Click it to show them.'],
      [g => seed(g, 32, 22, 1, 74), 'Seed', 'No reply at this TTL. Flows with no reply between the same two routers share one seed (with a small +); select it and press Expand, or double-click, to see each flow.'],
      [g => bloom(g, 32, 15, .45, 75, { label: '4/4' }), 'Big flower', 'The destination answered (SYN-ACK = port open, RST = closed). The number = flows that reached it.'],
      [g => droop(g, 18, 6, .55, 76), 'Drooping flower', 'No flow reached the destination.'],
    ]],
    ['Lines', '(colour describes the hop the line leads into)', [
      [g => link(g, [6, 24], [58, 24], { cls: 'v-ok', style: 'stroke:var(--line-plain)' }), 'Soft green', 'Next hop answered every probe.'],
      [g => link(g, [6, 24], [58, 24], { cls: 'v-rl' }), 'Dashed orange', 'Next hop lost probes, but later hops are fine: probably ICMP rate limiting, not a real problem.'],
      [g => link(g, [6, 24], [58, 24], { cls: 'v-warn' }), 'Solid orange', 'Next hop lost under half its probes, not explained by rate limiting. Worth watching.'],
      [g => link(g, [6, 24], [58, 24], { cls: 'v-loss' }), 'Red', 'Next hop lost half or more of its probes.'],
      [g => link(g, [6, 24], [58, 24], { cls: 'v-off' }), 'Grey dotted', 'Leads to a hop that never answered.'],
      [g => { link(g, [4, 30], [60, 30], { cls: 'v-ok', style: 'stroke:var(--line-plain)' }); el('rect', { x: 2, y: 16, width: 60, height: 12, rx: 3, class: 'lbl-bg' }, g); text(g, 32, 25, '38% · +1.3 ms', 'lbl-link'); }, 'Numbers on a line', '38% of the previous router\'s flows took this link, and it adds 1.3 ms of latency. Hidden where there\'s no room; the hover always has them.'],
      [g => { link(g, [6, 16], [58, 16], { cls: 'v-ok', style: `stroke:${shade(.2)}` }); link(g, [6, 34], [58, 34], { cls: 'v-ok', style: `stroke:${shade(1)}` }); }, 'Show traffic', 'Switch above the path: darker green = more of all flows use the link.'],
      [g => { link(g, [4, 24], [60, 24], { cls: 'v-ok', style: 'stroke:var(--leaf)' }); g.classList.add('link', 'hl'); }, 'Outlined', 'The flows you point at, clicked, or follow with the arrows below the path.'],
    ]],
    ['Timeline buds', '(one per run)', [
      [g => bud(g, 32, 12, 'ok', 1.4, 91), 'Green', 'Destination reached, nothing unusual.'],
      [g => bud(g, 32, 12, 'warn', 1.4, 92), 'Orange', 'Reached, but some flows failed, the hop count changed, or there was unexplained loss.'],
      [g => bud(g, 32, 12, 'loss', 1.4, 93), 'Red', 'Destination not reached by any flow.'],
      [g => bud(g, 32, 12, 'off', 1.4, 94), 'Grey', "Probe offline: its own network was down, nothing was sent. Not a path problem."],
    ]],
  ];
  const body = $('guide-body');
  body.innerHTML = '';
  for (const [title, note, items] of sections) {
    const sec = document.createElement('section');
    sec.innerHTML = `<h3>${esc(title)} <span>${esc(note)}</span></h3><div class="guide-grid"></div>`;
    const grid = sec.querySelector('.guide-grid');
    for (const [draw, name, textStr] of items) {
      const item = document.createElement('div');
      item.className = 'gi';
      const svg = el('svg', { viewBox: '0 0 64 48', 'aria-hidden': 'true' }, item);
      draw(el('g', {}, svg));
      item.insertAdjacentHTML('beforeend', `<div><b>${esc(name)}</b><span>${esc(textStr)}</span></div>`);
      grid.appendChild(item);
    }
    body.appendChild(sec);
  }
  // Remember open/closed per browser; works without storage too.
  const guide = $('guide');
  $('howto').addEventListener('click', e => {
    e.preventDefault();
    guide.open = true;
    guide.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
  });
  try { if (localStorage.getItem('pathprobe-guide') === 'closed') guide.open = false; } catch (e) { /* no storage */ }
  guide.addEventListener('toggle', () => {
    try { localStorage.setItem('pathprobe-guide', guide.open ? 'open' : 'closed'); } catch (e) { /* no storage */ }
  });
}

// init() is called at the end of targets.js, once every script is loaded.
