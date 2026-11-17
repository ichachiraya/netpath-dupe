// Checks app.js ispFold() on a real /graph response (run with node;
// tests/test_ui_js.py runs it when a node binary is around). argv[2] =
// graph JSON file.
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const dir = path.join(__dirname, '..', '..', 'server', 'static');
const ctx = { document: {}, window: {}, console, CSS: { escape: s => s } };
vm.createContext(ctx);
for (const f of ['draw.js', 'app.js']) vm.runInContext(fs.readFileSync(path.join(dir, f), 'utf8'), ctx, { filename: f });
const G = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
ctx.G = G;
const out = vm.runInContext(`(() => {
  const r = ispFold(G);
  const closed = r.graph;
  const opened = ispFold(G, new Set(r.groups.keys())).graph;
  return {
    groups: [...r.groups.values()].map(g => ({ id: g.id, ttls: g.ttls, ips: g.ips, routers: g.routers, silent: g.silent, flows: g.flows.length })),
    nodes: closed.nodes.map(n => n.id),
    edges: closed.edges.map(e => [e.src, e.dst, e.flows.length, e.share]),
    openedNodes: opened.nodes.length, openedEdges: opened.edges.length,
    bouquets: [...fold(G).groups.values()].map(g => ({ id: g.id, ips: g.members.map(m => m.ip).sort() })),
  };
})()`, ctx);
process.stdout.write(JSON.stringify(out));
