# Multipath discovery: decisions and plan (phase 0, 2026-11-09)

Goal: find the real paths traffic takes to each target, not a fixed
number of flows, and show how traffic splits across links (like
SolarWinds NetPath). Probes stay TCP SYNs to the target's real port;
only the source port differs between flows.

Status (2026-11-17): phases 0-3 built; phase 4 approved 2026-11-09 (the demo of 0-3 on production is still to do); 4a, 4b and 4c built and committed. Since then: readable many-flows path view (e85ec11), optional route failover ens33 -> hotspot and sniffing on the current route's interface (95d8c2a, b6ef6f4), all committed; networks (ASN) in the path view, per-source timeline ("From" filter) and the latest-discovery link / lens bud built but **not committed yet** (tests: 280 passed, 27 skipped: PostgreSQL and Node UI tests need `PATHPROBE_TEST_PG_URL` / node). 4b passed its first real-path test 2026-11-17 (see "First real-path test"). 4c passed from the UI the same day. Still to do: the hotspot test for pinned ports, the demo, 4d, and before/after run comparison. Each later phase
starts only after the user approves it; phase 4 after a demo of
phases 0-3.

Values marked *(proposed)* were chosen in phase 0 and approved with phase 1;
change them here before the phase that builds them.

## Modes (per target)

| Mode | What runs every interval | Default |
|---|---|---|
| **Quick** (adaptive) | 4 random flows, +4 per round while a round finds something new; cap 16 flows and a time budget | yes |
| **Fixed flows** | exactly N random flows (form hint: "4 paths → about 16 flows recommended") | |
| **Full discovery** | MDA-Lite on demand / long schedule, in a separate worker; normal runs then reuse its pinned ports (once pinned ports passed the hotspot test) | |

Why 16 for "4 paths": with 4 equal paths, 4 random flows see all of
them 9% of the time, 8 flows 62%, 16 flows 96%.

## Decisions

### 1. Source ports

- **Quick and Fixed use random ports**, as today: `SportPicker` gives
  every run fresh ports that don't overlap recent runs, and the ISN is
  random per flow. Unchanged design rule (CLAUDE.md).
- **Pinned ports exist only after a full discovery**, and are used by
  normal runs only after they pass the hotspot test below. Until then a
  full discovery's port map is shown, not used.
- Pinned ports keep **the same ISN per port** across runs (stored with
  the port map), so a firewall that remembers a 5-tuple sees a
  retransmit of the same SYN, not a new SYN with a different seq (the
  hotspot bug in CLAUDE.md).
- **Port ranges, all outside the OS ephemeral range** (Linux default
  32768-60999, also on the probe VM) *(proposed)*:

  | Range | Used by |
  |---|---|
  | 10000-19999 | main scheduler, random ports (Quick / Fixed) |
  | 20000-32767 | discovery worker; pinned ports come from here |

  Today `SportPicker` uses 20000-60000, which overlaps the ephemeral
  range; moving it is part of phase 2. Both processes read the kernel's
  `ip_local_port_range` at start and refuse a configured range that
  overlaps it. Pinned ports in use are excluded from the worker's free
  pool.
- **Hotspot test (gate before pinned ports are used):** a target behind
  the iPhone hotspot runs with pinned ports every 5 min for 24 h next
  to a random-port target; pass if its reach rate is the same and no
  "only hop 1 answers" runs appear. Result written into this document.

### 2. Transit likelihood

- Per edge **"x of y flows"**: x = flows that crossed the edge, y =
  flows that reached the edge's source node. That is the split at that
  router, not a share of the whole run. For edges leaving the source,
  y = all counted flows.
- **Only random flows count.** Each flow gets a marker `kind: "random"
  | "pinned"`; flows without it (all runs so far) are random. A run with
  only pinned flows shows no percentages ("pinned ports: shares not
  measured"), because one port per path gives every path the same
  share whatever the real split is.
- Data: `GraphEdge.flows` (the sports per edge) is already stored in
  every run's JSON, so this needs no storage change and works for old
  runs.
- Line thickness follows the percentage; the hover shows "x of y flows
  (z%)".
- **Silent-hop caveat:** a hop that doesn't answer becomes one node
  per flow, so flows through the same silent router look like separate
  1-flow edges. Next to such edges the UI says "silent hop: counts are
  split per flow".
- % of probe flows is not % of real traffic: it shows how the router
  hashes random 5-tuples, which is what real flows are too.

### 3. Run retention *(proposed)*

Measured: a 4-flow run is about 14 KB of `raw_json` (19 real runs). At
50 targets every 5 min that is about 200 MB/day at 4 flows and about
800 MB/day at 16, plus `hops` rows (flows x hops per run). So:

- **Full detail for 7 days** (`PATHPROBE_KEEP_FULL_DAYS=7`).
- **7-90 days: thinned.** Per target keep one run per hour, plus every
  "notable" run: `probe_status != ok` or `reached = false`
  (`PATHPROBE_KEEP_DAYS=90`).
- **Older than 90 days: deleted.** Exception: the full-discovery run a
  target's current port map comes from is never deleted.
- Done by the scheduler (already a writer) once an hour, through a new
  `ResultStore.prune_runs(...)`, in batches of about 500 runs per
  transaction so SQLite isn't locked for long. Pruning is logged with
  counts.
- SQLite doesn't shrink the file; freed pages are reused, so it levels
  off. The UI timeline already copes with gaps.
- Built at the start of phase 2, before flow counts grow.

### 4. Rate limit per destination

- **At most 20 packets/s to one destination IP** *(proposed;
  `PATHPROBE_MAX_PPS_PER_DST`, above 50 needs
  `--i-know-what-im-doing`)*. It counts every packet sent to that IP:
  probes at all TTLs and RSTs. Every mode, both processes.
- 20 pps is what today's `--delay 0.05` gives a single flow, so normal
  runs don't get slower.
- Enforced by a token bucket per destination IP in the sending process.
  Only one process probes a destination at a time: the discovery worker
  records the IP it's probing on its request row, and the scheduler
  skips every target that resolves to that IP until the worker is done
  (this covers hostnames, and two targets on one IP with different
  ports).
- MDA bursts at one router are a separate concern (ICMP rate limits per
  router); MDA-Lite gets its own per-hop pacing in phase 4.

### 5. Probe source IP

- The probe should send from a **dedicated IP**, not a NAT address it
  shares with users or servers. If a target or a provider on the path
  blocks the probe, only the probe is affected.
- Ideally with reverse DNS that names it as a monitoring probe and
  points to a contact, so the operator of a probed network can find out
  what it is.
- Written down for operators in `deploy/README.md` ("Source IP").

### 6. Block detection *(thresholds proposed)*

A run is **"possibly blocked"** when all of these hold:

1. No flow reached the destination (no SYN-ACK, no RST), and
   `probe_status` would otherwise be `ok`.
2. The path still answers up to the destination: some flow got a reply
   at TTL >= (the destination's TTL in recent runs) - 2.
3. The target used to answer: at least 2 of its last 3 runs reached the
   destination.

A target that never answered isn't "blocked", it's unreachable, as
today. The probe can't tell a block from the service being down, so
the label says "possibly blocked (or the service is down)".

**Back-off while possibly blocked:**

- Quick: one round of 2 flows; Fixed: 2 flows.
- Interval doubles after each consecutive blocked run, up to the larger
  of 1 h and the target's own interval.
- The first run that reaches the destination resets both.
- A full discovery that sees it stops with "possibly blocked".
- One log line per change into and out of the state.

Stored as a new run status `possibly_blocked`, so the UI shows it. The
back-off state is in scheduler memory, like due times, and is rebuilt
from the last runs after a restart. Built in phase 2.

## Phased plan

| Phase | Scope | Rough effort | Gate |
|---|---|---|---|
| 0 | This document; `deploy/README.md` source-IP note. | done | |
| 1 | Transit likelihood (decision 2): `kind` marker on flows, "x of y" per edge in `server/views.py`, line thickness, hover, silent-hop note. Today's flowers stay. | **built 2026-11-09** | approved |
| 2 | Retention (3); per-destination rate limit (4); port ranges moved (1); block detection (6); mode per target (migration 0004: Quick default / Fixed / Full discovery); Quick adaptive; form with mode + one-line explanations; busy meter from mode and flow count; **UI redesign** (below). | **built 2026-11-09** | approved |
| 3 | Fixed flows: flows field + hint. Schema already there from phase 2. | **built 2026-11-09** | approved |
| — | **Demo of phases 0-3.** | | demo |
| 4a | Pure MDA-Lite module, tested against a simulated network; stopping points checked in tests (see "MDA notes"). | **built 2026-11-09** | approved |
| 4b | Tracer batch-probing primitive (many (sport, TTL) pairs per batch, matching keyed by sport, resends), tested on real paths. | **built 2026-11-09**; real-path test passed 2026-11-17 (stopped early: meshed, non_uniform) | approved |
| 4c | Discovery worker (own process, port range 20000-32767), request table, "Run full discovery" button (and run once right after a target is created in this mode), caps per hop / per run / time budget, "stopped early" status, saved port map, normal runs reusing pinned ports (after the hotspot test), staleness check → "port map out of date — run full discovery again". | **built 2026-11-09**; real-path test from the UI passed 2026-11-17 (pinned ports off until the hotspot test) | approved |
| 4d | Full-MDA fallback where MDA-Lite's assumptions fail. | 2-3 days | approval |
| later | ASN per hop (IP → ASN, offline file; **built 2026-11-10**, see `server/README.md` "Networks") in graph and hover; before/after comparison of two runs. Use case: verifying BGP changes (local-pref, MED, prepend). | | approval |

### Quick (phase 2) details

- Round 1: 4 random flows. After each round, if it found a new
  **answering** router or a new edge between two answering routers,
  run 4 more. Silent hops never count as new.
- Stops when a round finds nothing new, at the flow cap (default 16,
  per target configurable), at the time budget *(proposed: 60 s for the
  whole run)*, or as soon as a round reaches no destination at all
  (then it's down or blocked, more flows only cost time).
- Run time for comparison: about 3.3 s per flow when the destination
  answers, about 33 s when it doesn't (flows run one after another).
- The tracer doesn't change; the rounds loop goes in `multipath.py`.

### Full discovery at target creation (phase 4c)

Creating a target in Full-discovery mode queues a discovery request
right away. Until it finishes, normal runs use Quick, so the target has
results from the first minutes.

### UI redesign (phase 2)

- **Flowers:** no more petals. A bigger flower center shows the number
  of flows that crossed the hop. If "x/y" doesn't fit at high counts,
  the flower shows x and the hover / Hops table show "x/y".
- **Center colour = health:** latency / loss; likely ICMP rate limiting
  keeps today's orange (dashed) style.
- Optional: a thin ring around the center, split into answered vs lost,
  so it scales to any probe count.
- **Hover:** IP, ASN (once available), latency min/avg/max, loss, flows
  through this hop.
- **Selecting a hop:** keep the dashed ring and highlighted table row;
  also emphasize the edges of the flows through that hop and dim the
  rest. This replaces the long sport dropdown.
- **Status labels** where they apply: "stopped early", "possibly
  blocked", "port map out of date".
- The "How to read the path" guide is updated to match.

## Phase 2 as built: differences and notes

- **Quick runs at least 8 flows** when the destination answers: round 1
  always finds something new (nothing is known yet), so round 2 always
  runs. That is about 27 s per reachable target (was ~10 s with 3
  fixed flows), so one probe fits about 11 targets at a 5 min interval
  (the busy meter shows it). Options if that's too slow: compare round 1
  with the previous run's routers, or a smaller first round.
- The scheduler reserves 16 ports per run (Quick's maximum) from
  10000-19999.
- The form shows all three modes; Fixed flows and Full discovery are
  greyed out ("coming next" / "coming later") and the API refuses them
  until their phase is built.
- Back-off resets after any run that isn't "possibly blocked" (not only
  after one that reaches the destination), so a path that breaks
  further up returns to normal probing.
- Not yet (phase 4c, needs the worker): the scheduler skipping targets
  the discovery worker is probing, and retention keeping port-map runs.
- Also fixed: the page and its scripts are served with `Cache-Control:
  no-cache`, so browsers pick up a new version after an upgrade.
- Hop selection replaced the flow dropdown; `/v1/runs/{id}/graph?sport=`
  still exists in the API.

## MDA notes (for phase 4a)

- Per-hop stopping points, 95% confidence (Augustin et al., IMC 2007,
  Table II): to be 95% sure there's no further next hop after seeing
  n, send k probes: n=1 → 6, 2 → 11, 3 → 16, 4 → 21, 5 → 27, 6 → 33,
  7 → 38, 8 → 44, 9 → 51. Recomputed from the formula: the first six
  match exactly, the rest within 1.
- Whole-trace stopping points (Veitch et al., INFOCOM 2009, Table I),
  5% failure budget for the whole graph: n1 = 9, n2 = 17, n4 = 33, as
  quoted by the MDA-Lite paper.
- **Settled in 4a:** both tables come from one formula, Diamond-Miner's
  `stopping_point`: n_k = ceil(ln(eps / k) / ln((k - 1) / k)), k = next
  hops hypothesised. eps = 0.05 gives 6, 11, 16, 21, 27, 33 (IMC 2007,
  exactly) and Diamond-Miner's own examples (57 for k = 11, 765 for
  k = 101). eps = 1 - 0.95^(1/13) = 0.0039 (95% spread over ~13 routers)
  gives 9, 17, 25, 33, 41, 49 = Veitch's values. `probe/mda.py` uses
  the latter (NODE_EPS); `tests/test_mda.py` pins both. Source:
  https://dioptra-io.github.io/diamond-miner/reference/helpers
- 4a as built (`probe/mda.py`, simulator `probe/mda_sim.py`): hop by
  hop, reusing flows from the previous hop; each router at the previous
  hop gets at least one flow traced on (so joins are seen); the meshing
  test traces phi = 2 flows per router; lost probes are resent twice;
  3 silent hops in a row stop it. Measured on 500 random uniform,
  unmeshed topologies: links missed in 1 run (0.2%), median 109 probes,
  max 304. The simulator needed a real hash (blake2b): with CRC32 two
  routers' choices for one flow were correlated, which hid cross-links.
- MDA-Lite (Vermeulen et al., 2018): about 70% of MDA's probes on
  10,000 Internet paths, nearly the same routers and links found.
  Assumes balancers split evenly and paths don't cross-link; checks
  both. Here, a failed check means "stopped early — there may be more
  paths" until 4d adds the full-MDA fallback.

## 4b as built

- `tracer.probe_batch`: one SYN per (source port, TTL, idx), each port at
  most once per batch (a destination SYN-ACK/RST can only be matched to
  the single pending probe of its port), one sniffer for the batch, wait
  until all answered or `timeout` after the last send, RST after a
  SYN-ACK, every packet through the per-destination rate limiter.
  Matching is the pure `tracer.match_batch` (port, then decoded IP ID;
  late answers to an earlier TTL are ignored).
- `probe/discovery.py` `BatchProber`: MDA-Lite's flow numbers become
  ports in 20000-32767, each with a fixed ISN and base IP ID for the
  whole discovery; a resend of the same (flow, TTL) uses the next probe
  index; RTTs and reply types are kept for the stored result (4c).
- `runner.run_discovery` is the entry point (resolve, route refresh,
  local network check, rate limit), `pathprobe DST --full` prints
  routers per TTL, links, probes, time, "complete" or "stopped early",
  and the source ports that cover every link. Not saved yet (4c).
  "Stopped early" names the TTLs of meshed / non_uniform
  (`mda.early_reasons_text`).

### First real-path test (user, 2026-11-17)

`pathprobe 8.8.8.8 --full` (port 443) from the iPhone hotspot
(src `172.20.10.2`): **passed**. Reached 8.8.8.8 at TTL 12; 637
probes, 180 flows, 48.4 s, at 20 pps (caps 5000 probes / 20 min not
hit). 71 links. Routers per TTL: 1, *, 2, 1, *, 2, 4, 2, 2, 8, 16,
dest (TTL 2 and 5 never answer: carrier routers without ICMP; traced
through). No "only hop 1 answers": a fixed ISN per port passes the
hotspot's NAT. 36 source ports cover every link.

Result "stopped early (meshed, non_uniform)": MDA-Lite's checks failed
somewhere in TTL 7-11; which TTLs wasn't printed then.

Rerun the same day with the TTLs printed: the same routers at every
TTL (new random ports, so the result is repeatable), 72 links, 651
probes, 52.2 s, "stopped early (meshed at TTL 10, 11; non_uniform at
TTL 10, 11)". Both are inside Google (entered at TTL 9:
142.251.204.204 / 74.125.49.70). Carrier and handoff (TTL 1-9) passed
MDA-Lite's checks. Recommendation (awaiting the user's decision): defer
4d; what it would add is extra links inside the destination's network,
not on our side of the handoff.

4c from the UI (user, 2026-11-17, Discover on 8.8.8.8:443, installed
`pathprobe-discovery` service): **passed**. Request 2 queued -> done in
52 s; run 1328, 39 routers, 77 links, 646 probes, "stopped early:
meshed, non_uniform"; same routers per TTL as the CLI runs; Targets
tab shows done + port map time; `/v1/runs` gives it as
`latest_discovery`. Not exercised: the scheduler skipping the IP while
the worker probes it (no 8.8.8.8 run was due in those 52 s), restart
mid-discovery, pinned ports (off until the hotspot test).

## 4c as built

- `discovery_requests` table + `targets.port_map / port_map_run_id /
  port_map_at` (migration 0005). Requests: queued -> running -> done |
  failed; one open request per host:port.
- `pathprobe-discovery` (`probe/discovery_worker.py`,
  `deploy/pathprobe-discovery.service`): claims requests one at a time,
  queues a daily one for every enabled Full-mode target, marks requests
  left "running" by a crashed worker as failed, saves the discovery as
  a run (mode "full", flows of kind "discovery", summary in
  `TraceResult.discovery`) and the covering flows as the target's port
  map (port, ISN, base IP ID, expected path). Caps: 5000 probes, 400 per
  hop, 20 min (flags).
- MDA-Lite fix found while drawing it: after a silent hop, one flow of
  each router before the gap is traced through it to the next hop that
  answers, so the path isn't cut in two.
- Scheduler: skips targets whose host or IP the worker is probing;
  Full-mode targets run Quick between discoveries; with
  `--pinned-ports` / `PATHPROBE_PINNED_PORTS=1` they run their port
  map's flows instead (same port, ISN, base IP ID each run; mode
  "pinned"), and a flow whose path differs from its map is listed in
  `port_map_stale` -> "port map out of date" in the UI. Off by default
  until the hotspot test.
- Retention never deletes a run a port map comes from.
- API: adding a Full-mode target (or switching to it without a map)
  queues a discovery; `POST /v1/targets/{id}/discover` (the "Discover"
  button); `GET /v1/targets` gives each target its latest request and
  port map size.
- UI: Full discovery selectable in the form; Targets rows show
  "Full discovery queued / running / 3 h ago · complete · 4 ports cover
  every path / failed: ...", and "waiting for pathprobe-discovery (is it
  running?)" if a request sits queued over 2 min; Runs show discovery
  runs as "Full discovery · complete / stopped early", probes, flows,
  time and covering ports. Their shares aren't measured (flows chosen
  on purpose); discovery flows' silent hops before the first answer and
  after the last aren't drawn (that's where probing started/stopped).

## Risks

- **ICMP rate limiting** breaks MDA statistics (they assume every
  probe gets an answer): resends, per-router pacing, and
  `likely_rate_limited` feeding "stopped early".
- **Silent routers:** their next hops can't be told apart; reported as
  unknown, not found.
- **Load on the target:** every flow that reaches the destination
  sends a SYN to the real server. The rate limit, the RST after a
  SYN-ACK and the flow cap bound it.
- **Run time:** dead targets with many flows. Quick stops when no
  destination answers; the busy meter estimates from mode and flows.
- **Database growth:** decision 3.
- **Stale port maps:** ECMP hashes change with the probe's IP, router
  reboots or new links. Normal runs compare each pinned port's path
  with the map (phase 4c).
- **Firewalls and pinned ports:** the hotspot test (decision 1).

## Sources

- Augustin, Friedman, Teixeira, "Measuring Load-balanced Paths in the
  Internet", IMC 2007: https://paris-traceroute.net/images/imc2007.pdf
- Veitch, Augustin, Teixeira, Friedman, "Failure Control in Multipath
  Route Tracing", INFOCOM 2009:
  https://paris-traceroute.net/images/infocom2009.pdf
- Vermeulen et al., "Multilevel MDA-Lite Paris Traceroute", IMC 2018:
  https://arxiv.org/abs/1809.10070
