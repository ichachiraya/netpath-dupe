# pathprobe server (web UI: cute-netpath)

Built now: the **API and the UI** (`pathprobe-server`), reading a
pathprobe database through `probe.storage`. Read-only unless started
with `--allow-edits`, which lets the Targets tab add/change targets. Still to come (Phase 3):
`POST /v1/traces` ingest from probes, on the same app.

## Run it

```sh
pip install -e ".[server]"        # fastapi + uvicorn; the probe never needs them
pathprobe-server --db sqlite:///data/pathprobe.db
# open http://127.0.0.1:8080
```

- `--db` (or `$PATHPROBE_DB_URL`, like the scheduler) is any URL
  `open_store` accepts. `--host` (default `127.0.0.1`) and `--port`
  (default 8080).
- **Read-only by default.** `--allow-edits` lets the UI add and change
  targets (the only thing it ever writes). It opens the store with `migrate=False` and refuses
  to start if the schema is older than this code (`check_schema`), with
  a message saying how to upgrade. `--migrate` upgrades it first; don't
  point that at a database you don't want changed.
- **No auth.** Keep the default `127.0.0.1`, or a host-only/management
  address, or put it behind something that authenticates. Never
  `--host 0.0.0.0` on a machine with a public interface, least of all
  with `--allow-edits`.
- Production: `deploy/pathprobe-server.service` (user `pathprobe`, no
  capabilities), settings `PATHPROBE_SERVER_*` in the env file.
- The production DB (`/var/lib/pathprobe/pathprobe.db`) is only readable
  by the `pathprobe` user. Look at a copy, e.g.
  `sudo sqlite3 /var/lib/pathprobe/pathprobe.db ".backup $HOME/pp.db"`
  (`.backup` is safe while the scheduler writes; plain `cp` may catch a
  write half-way), `sudo chown $USER ~/pp.db`, then
  `pathprobe-server --db sqlite:///$HOME/pp.db`.
- The page loads its fonts from Google Fonts. Offline it falls back to
  system fonts and still works.

## API (JSON)

| Path | Returns |
|---|---|
| `GET /v1/targets` | the targets table, then hosts that only have runs (`managed: false`), each with `last_run` (status/label/time); plus `editable`, `default_interval_s`, `max_enabled` |
| `POST /v1/targets` | add `{host, port, name, interval_s, enabled, mode, max_flows, flows}` (mode `quick` default or `fixed`; Fixed needs `flows` 1-16, Quick's `max_flows` 4-16 or null); 201 + the target |
| `PATCH /v1/targets/{id}` | change any of those fields (turning off = `{"enabled": false}`) |
| `POST /v1/targets/{id}/discover` | queue a full discovery (202 + the request; the open one if already queued/running) |
| `DELETE /v1/targets/{id}` | delete the target and all its runs; returns `{target, deleted_runs}` |
| `DELETE /v1/runs?host=&port=` | delete the runs of a host that isn't a target (409 if it is); returns `{deleted_runs}` |
| `GET /v1/runs?host=&port=&src=&limit=24` | timeline entries, **oldest first**: run summary + `status` (`ok`/`warn`/`loss`/`off`), `label`, `new_hops`, `dest_ttl`, `flows_reached`. `host` = the target's host as asked; `dst=` (resolved IP) still works; `src=` keeps the runs from one source IP. With `host` and `port` also `sources`: `[{src, runs, last_started_at}]`, newest first, whatever `src` is, and `latest_discovery`: the timeline entry of the newest finished full discovery (any source; found via `discovery_requests.run_id`), or null. `/v1/targets` gives managed targets `latest_discovery_run: {id, started_at}` |
| `GET /v1/runs/{id}` | the run exactly as `ResultStore.get_run()` returns it |
| `GET /v1/runs/{id}/graph?sport=` | the stored merged graph, each node with summed probes, RTT min/avg/max, loss, `rate_limited`, `health`, flows; each edge with transit likelihood `crossed`/`reached`/`share` and `silent`; `share_flows`; `sport` keeps one flow (shares stay whole-run) |
| `/docs` | OpenAPI page |

Writes need `--allow-edits` (else 403) and `Content-Type:
application/json` (else 415). Validation errors are 422 and duplicates
409, both with `{"detail": {"message", "field"}}`; the form shows the
message under that field. Rules: `probe/targets.py`.

Run status (`server/views.py:timeline`), shown as the timeline buds:

- `off`: probe offline (`local_network_down`, nothing sent).
- `loss`: no flow reached the destination.
- `warn`: some flows didn't reach it, the hop count to it changed since
  the previous run, or loss not explained by ICMP rate limiting.
- `ok`: everything else.

`new_hops` (routers not seen in the previous 12 probed runs) is info
only, never a warning. Each run uses fresh random source ports, so with
4 flows over Google's ECMP fabric every run samples different routers:
on the real 2026-10-20/21 data, "any new router" flagged 18 of 19 runs
with a 3-run lookback and still about a third with 12.

Both the hop-count change and `new_hops` compare a run only with earlier
runs **from the same source IP** (`runs.src`). A probe moved to another
network (e.g. LAN -> iPhone hotspot) takes a different path from hop 1,
and that is not a path change. The Runs page shows a **From** dropdown
only when a target has runs from 2+ source IPs. It defaults to the newest
run's source (and follows a new one when it appears). "All sources" puts
a small colour tag per source under each bud.

Full discovery runs get a hand-drawn magnifying glass (`lens`) on their
bud. Quick runs push a discovery off the 24-run timeline within the
hour, so the line under the timeline always names the target's newest
full discovery with an "Open it" link (also on the Targets tab). An
opened discovery older than the runs shown is added to the timeline
between dashed gap marks until another target or source is picked.

Transit likelihood (`views.edge_shares`): per edge, `crossed` = flows
that took it, `reached` = flows that reached its source node, shown as
"x of y flows" on hover, as line thickness (1.5-10 px), and as a
"%" label shown while the mouse is on the line (not on
silent-hop or "not reached" links). Only random-port flows
count (`FlowResult.kind`; old runs have none = random). `silent` edges
touch a hop that didn't answer, which is one node per flow, so their
counts are split. Decisions: `docs/multipath-design.md`.

## Code

- `server/views.py`: pure view models (graph stats, timeline status).
  No FastAPI, DB or Scapy; tested in `tests/test_server.py`.
- `server/app.py`: FastAPI app + `pathprobe-server` CLI. Tests in
  `tests/test_server_api.py` (skipped without the `[server]` extra).
- `server/static/`: the page. `index.html`, `style.css`, `draw.js` (the
  hand-drawn icons, by name, so any can be swapped for a traced sketch),
  `app.js` (fetches the API, draws). No build step, no JS libraries.
  Refreshes every minute; follows the newest run only if you were
  already on it.

## UI style (agreed 2026-11-09)

- Display name: **cute-netpath** (browser title, logo text, OpenAPI
  title). Only the display name: commands, package, services, user and
  paths stay `pathprobe` (user's choice, 2026-11-09).

- Components look roughly like NetPath (left-to-right path view with
  health-coloured links, timeline bar, node details panel), without
  copying its name, logos or icons.
- Style: playful, flowers as the gimmick, deliberately not the generic
  "AI-made" look. No emoji; every icon is a handmade SVG with a
  hand-drawn feel. Light mode first; colours as CSS tokens so dark mode
  can be added later.
- Playfulness rule: playful in the drawings, serious in the numbers.
  Every flower has exact text next to it (IP, RTT, loss), and a plain
  per-hop table is always available. Titles in a grotesque with some
  character (Bricolage Grotesque), body in a plain readable face
  (Atkinson Hyperlegible), hand-lettered font (Shantell Sans) only for
  friendly empty states; every IP and number in a plain mono font;
  plain wording for data/statuses, friendly wording only in
  empty/loading/offline states; motion only when data changes; no
  tilted cards/tape in the real app.
- Hop flowers (phase 2 redesign, docs/multipath-design.md): the centre
  shows the number of flows through the hop ("x/y" when both are under
  10, else x; "x/y" is always in the hover and the Hops table's Flows
  column), petal colour = health (pink fine, orange some loss, red half
  or more lost), faint petals = the share of probes lost (dashed orange
  = probably ICMP rate limiting). Always 8 petals, so the drawing scales
  to any flow or probe count. (First try had a health-coloured centre
  and an answered/lost ring: the user found it ugly, 2026-11-09.)
- Graph layout (since 2026-11-09, `views.run_graph`): one node per
  router per TTL ("ip@ttl"; hover says "also seen at TTL n"), so every
  link goes one column right; the destination is one node ("dest") at
  its last TTL. Silent hops between the same two nodes merge into one
  seed ("*ttl|prev|next", with `members` = the per-flow seeds). The page
  draws a merged seed with a small "+" and "no reply · N flows"; click
  selects it like any hop; Expand / Collapse in Details (or two clicks)
  shows its flows, growing only that column; "Expand all no-reply hops"
  / "Collapse all" above the path. Columns are ordered by where their
  neighbours sit (barycenter sweeps). Line thickness and darkness both
  follow the share: thin links fade towards the paper.
- Clicking a hop highlights the links of the flows through it and dims
  the rest (also fades unrelated table rows); click it again or "Show
  all" to clear. This replaced the per-sport dropdown.
- Readability with many flows (2026-11-10, from the "Readable Paths"
  prototype the user approved): links are one stroke drawn like a metro
  map (flat start, straight diagonal, flat end; `draw.js` `link` /
  `metroPath`), attached along each flower's side in the order of their
  far ends; pointing at a line or hop traces its flows end to end
  (click keeps it; "Follow a flow" arrows below the path step through
  flows one by one). Columns are packed around the middle; routers with
  1/8 of the flows or fewer are drawn small; a hop with more than 6
  routers keeps its 3 busiest and folds the rest into a "+N more
  routers" bouquet (click to open; only that column grows). Lines
  switch: **Plain** (default, every healthy link the same soft green)
  or **Show traffic** (darker green = more of all flows); "% and latency
  on lines" puts "38% · +1.3 ms" on links where it fits (busiest first,
  never over a flower or name). Both choices are remembered per browser.
- Status words where they apply: "possibly blocked" (timeline label and
  summary, with the reason), "stopped early" (Quick hit its time budget
  or flow cap), "backed off".


## Phase 3 plan: ingest

Central collection point for `TraceResult` JSON documents uploaded by
one or more `pathprobe` probes (see `probe/uploader.py`, Phase 4), so
path/ECMP/rate-limit history can be queried across time and across
probe hosts instead of living only in each probe's local store.

- `POST /v1/traces` on this app to ingest a `TraceResult`.
- Storage: `open_store("postgresql://...")`, so the probe-local and
  server-side stores share one schema and one set of Alembic migrations.
- Auth: per-probe API token, sent as a bearer header by
  `probe/uploader.py`.

## Networks (ISP / ASN) in the path view

Built 2026-11-10 (user chose "collapse, click to open").

- `server/asn.py` maps each router IP to its network from an offline
  iptoasn.com file (`ip2asn-v4.tsv.gz`: range, AS number, name). The
  server adds `isp` = `{key, asn, name}` (or null) to every hop and the
  destination in `/graph`, at read time: no schema change, and no hop IP
  is sent to an outside service. Rejected: per-IP Team Cymru / RIPEstat
  queries (network dependency, leaks looked-up IPs, rate limits).
- The file: `--asn-file` / `$PATHPROBE_ASN_FILE`, default
  `/var/lib/pathprobe/ip2asn-v4.tsv.gz`, refreshed weekly by
  `deploy/update-asn.sh` (`pathprobe-asn-update.timer`) and reloaded by
  the server when its mtime changes. Without it, only the special
  groups below are known.
- Special groups (no file needed): `10/8`, `172.16/12`, `192.168/16`,
  link-local, loopback -> "Private network"; `100.64.0.0/10` ->
  "Carrier NAT". "Not routed" ranges / not in the file -> no network.
- Page (`app.js` `ispFold`, before the wide-hop `fold`): routers of one
  network linked to each other, plus parts of that network at
  overlapping TTLs (parallel ECMP branches don't link to each other),
  collapse into one node, drawn as a flower bed with name, AS, hops,
  routers, latency entering -> leaving and loss. A network with one
  router stays a flower. A silent hop joins a network only if every
  router around it is in that network. The destination is never folded.
  Click opens a network (its routers inside a dashed box with the name;
  the name closes it); "Open all / Close all networks" in the tools, and
  a "Network boxes" checkbox (shown while a network is open; per-viewer
  preference in localStorage) that hides the boxes for a clean view of
  the routers and flows.
  Wide-hop bouquets (a TTL with 7+ routers: 3 busiest stay flowers)
  fold the rest **per network** (`group@<ttl>@<key>`): never two
  networks in one bouquet, a network with one leftover router keeps its
  flower, routers with no known network aren't folded. Without any
  network data it's one bouquet per TTL, as before.
  Columns are packed (`TTL 3–7` heads mark folded ranges). The hop
  table has a Network column. `tests/test_ui_js.py` runs `ispFold` in
  Node (skipped without node; `PATHPROBE_NODE`).
- Known limits: border routers often use the neighbour's address space,
  so a hop near a handoff may show in the adjacent network; one company
  with several ASNs shows as several networks (e.g. TCC AS17887 and
  AS45667 on the real path to 8.8.8.8); internet exchange addresses are
  often not routed and show with no network.

## Explicit non-goals for now

- No alerting.
- No multi-tenant auth model beyond per-probe tokens.
