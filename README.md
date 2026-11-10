# pathprobe (cute-netpath)

The web UI is called **cute-netpath**; the tool, its commands
(`pathprobe`, `pathprobe-scheduler`, `pathprobe-server`), package,
services and paths keep the name pathprobe.

Multi-flow TCP SYN traceroute. Sends SYN probes to a destination port
at increasing TTLs, across several flows with different source ports,
and merges the results into one path graph -- so you can see ECMP
branches (different flows taking different routers) instead of just
one flow's serial hop list. Also flags hops whose loss pattern looks
like ICMP rate limiting rather than a real drop (see `probe/stats.py`).

Phase 1: the `pathprobe` CLI. Phase 2 (deployed, one redeploy
pending): result storage (`--db`), `pathprobe-scheduler` and its
systemd service (`deploy/`). UI: `pathprobe-server` shows stored runs
in a browser (read-only; see [server/README.md](server/README.md)).
Phase 3 ingest (`POST /v1/traces`) and `probe/uploader.py` (Phase 4)
are still stubs -- see the docstring/comments in each for what's planned.

## Status

Phase 1 has been run against real networks:

- **macOS, home network -> 1.1.1.1**: ECMP found past the home router.
- **iPhone hotspot / mobile carrier**: only hop 1 answered while the probe ID
  lived in the TCP seq. Fixed by keeping the ISN constant per flow and
  moving the probe ID into the IPv4 ID (commit `211cccf`).
- **Linux, 2026-10-08 -> 8.8.8.8:443** (1 probe/hop, TTL 1-8, runs
  saved under `log/`, which is gitignored): 4-flow and 16-flow runs.
  ECMP shows up at TTL 2 (2 routers), TTL 3 (4), TTL 4 (4) and again
  inside Google at TTL 7-8. The 16-flow graph has 34-35 nodes / 43-45
  edges. Re-running with the same `--sport-base` sent each flow down
  the same path, so the per-flow hashing is stable. TTL 4 times out on
  a few flows, and *which* flows time out changes between runs, so it
  looks like ICMP rate limiting, not a fixed hole. No run got past
  TTL 8 to the destination, so the SYN-ACK/RST path is untested on Linux.

Phase 2 (status as of 2026-11-09; test suite: 109 passed, 14 skipped,
the skips being the PostgreSQL store tests):

- **Storage** (`--db`, SQLite/PostgreSQL via `probe/storage/`): done and
  used in production on SQLite. Not yet tested against a real
  PostgreSQL.
- **Scheduler** (`pathprobe-scheduler`): done. Run by hand on Linux
  2026-10-20/21 (19 runs saved to `data/pathprobe.db`), then as the
  service (below).
- **systemd service** (`deploy/`): installed with `deploy/install.sh`
  on host `probe-netpath` on 2026-10-21 and running there as user
  `pathprobe` with only `CAP_NET_RAW`. It probes 1.1.1.1:443 and
  8.8.8.8:443 every ~5 min into `/var/lib/pathprobe/pathprobe.db`. It
  has come back up by itself after reboots (enabled), with 0 restarts.
  From 2026-10-21 to 2026-11-09 it logged 34 runs: 32 reached the
  destination (9 hops), so the SYN-ACK path now works on Linux too.
- **Probe network outage**: the 2 runs that didn't reach the
  destination (run_id 9-10, 2026-10-21 07:40) happened while the
  host's own network was down. Each one spammed "MAC address ... not
  found" and took ~429 s to time out across all TTLs. That led to
  commit `4390bf7` (`probe_status`, route/ARP pre-check, early stop
  when hops 1-2 don't reply).
- **Deployed version is behind `main`**: `/opt/pathprobe` was installed
  before `4390bf7`, so the running service has no `probe_status` and
  no network pre-check. To redeploy, re-run `sudo deploy/install.sh`
  and `sudo systemctl restart pathprobe-scheduler`. Migration 0002 runs
  automatically. Deploy the follow-up fix too (kernel ARP table check,
  see [Probe status](#probe-status)). Without it, a restart can log a
  false `local network down`.

Next: redeploy and confirm a `local network down` log line by
unplugging the network; run the store tests against PostgreSQL; then
Phase 3 (`server/`, ingest/query API) and Phase 4
(`probe/uploader.py`, HTTPS upload), which are still stubs.

## Install

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt   # scapy, sqlalchemy, alembic + pytest
pip install -e .
```

Requires Python >= 3.10.

## Usage

```sh
sudo .venv/bin/pathprobe <dst> [--port 443] [--flows 3] [--probes-per-hop 3]
                         [--max-ttl 30] [--timeout 1.0] [--delay 0.05]
                         [--sport-base N] [--json] [--db URL]
                         [--i-know-what-im-doing]
```

Examples:

```sh
sudo .venv/bin/pathprobe 1.1.1.1 --port 443
sudo .venv/bin/pathprobe example.com --port 80 --flows 4 --probes-per-hop 5 --json
```

sudo does not see the activated venv, so use the full `.venv/bin/` path.

Or without installing the entry point: `sudo .venv/bin/python -m probe <dst> ...`

### Scheduler

Probe one or more targets on a fixed interval and store every result:

```sh
sudo PATHPROBE_DB_URL=sqlite:///data/pathprobe.db \
    .venv/bin/pathprobe-scheduler --target 1.1.1.1:443 --target example.com:80
```

```
pathprobe-scheduler --target HOST:PORT [HOST:PORT ...] [--target ...]
                    [--interval 300] [--db URL] [--once]
                    [--flows 3] [--probes-per-hop 3] [--max-ttl 30]
                    [--timeout 1.0] [--delay 0.05] [--i-know-what-im-doing]
```

- The DB URL comes from `--db` or, if that's missing, `PATHPROBE_DB_URL`
  (keeps passwords off the command line and out of `ps`). One of the two
  is required. URLs and passwords are never logged.
- Targets are probed one after another, never in parallel. `--interval`
  is measured start-to-start with +-10% random jitter; minimum 60 s
  unless `--i-know-what-im-doing`. If a cycle takes longer than the
  interval, a warning is logged and the next cycle starts at once.
- Every run gets fresh random source ports that don't overlap recent
  runs, so stale firewall state can't interfere.
- A failing target (probe or storage error) is logged and skipped; the
  loop keeps going.
- Logs go to stdout, one line per run:
  `target=1.1.1.1:443 run_id=12 reached=yes hops=7 duration=9.3s`
  (plus ` status=...` when the probe status isn't `ok`). If the probe's
  own network is down the line is instead
  `local network down: no route to 1.1.1.1, skipping 1.1.1.1:443`
  (see [Probe status](#probe-status)).
- SIGINT/SIGTERM stop the current run quickly, close the store, exit 0.
- `--once` runs a single cycle and exits. Same probe defaults, safety
  caps and raw-socket requirement as `pathprobe`. Also `python -m probe.scheduler`.

### Running as a service (Linux)

```sh
sudo deploy/install.sh                       # user, /opt/pathprobe, venv, unit; doesn't start it
sudoedit /etc/pathprobe/pathprobe.env        # targets, interval, probe flags, DB URL
sudo systemctl enable --now pathprobe-scheduler
systemctl status pathprobe-scheduler
journalctl -u pathprobe-scheduler -f
```

The service runs as the unprivileged `pathprobe` user with only
`CAP_NET_RAW`, heavily sandboxed, and stores results in
`/var/lib/pathprobe/pathprobe.db`. Design, upgrade and uninstall:
[`deploy/README.md`](deploy/README.md).

## Web UI

```sh
pip install -e ".[server]"
pathprobe-server --db sqlite:///data/pathprobe.db   # http://127.0.0.1:8080
```

Two tabs. **Targets**: add, edit and turn off targets (with
`--allow-edits`); a new target runs right away, then on its interval, no
restart. **Runs**, one screen per target: a timeline of recent runs (one bud per run:
green ok, orange warning, red not reached, grey probe offline), the
merged path drawn left to right (one flower per router: the number in
its centre = flows through it, petal colour = health, faint petals =
share of probes lost, dashed orange = probably ICMP rate limiting;
seed = no reply; "38% · +1.3 ms" on a line = how traffic splits there and
the latency the link adds; point at a line or hop to trace its flows;
wide hops fold into a "+N routers" bouquet; a Plain / Show traffic
switch), a per-hop table and a details panel. Read-only, no
auth, localhost by default. Details: [server/README.md](server/README.md).

## Saving results

By default nothing is stored. `--db URL` also saves each run:

```sh
sudo .venv/bin/pathprobe 1.1.1.1 --db sqlite:///data/pathprobe.db
```

- Supported URLs: `sqlite:///relative/path.db`, `sqlite:////absolute/path.db`,
  `postgresql://user:pw@host/dbname` (needs a driver, e.g.
  `pip install psycopg2-binary`). Anything else is rejected.
- The schema is created/upgraded automatically (Alembic `upgrade head`)
  when the store is opened. To migrate by hand:
  `PATHPROBE_DB_URL=<url> .venv/bin/alembic upgrade head`.
- Tables: `runs` (one row per run: time in UTC, dst, port, src, flow
  count, probes per hop, max TTL, whether the destination was reached,
  and the full result as JSON in `raw_json`) and `hops` (one row per
  flow per TTL: responder, RTT min/avg/max, loss, rate-limit flag).
  `runs.probe_status` is `ok`, `local_network_down` or
  `no_reply_from_first_hops` (see [Probe status](#probe-status));
  `list_runs()`/`get_run()` return it. Runs saved before it existed
  read as `ok`.
- Under sudo the SQLite file (and `data/`) will be owned by root.
- `data/` and `*.db` are gitignored.

Code uses storage only through `probe.storage.open_store(url)` and the
`ResultStore` interface (`save_result`, `list_runs`, `get_run`, `close`),
so the backend can change (PostgreSQL on a central server, HTTPS
upload) without touching probe code.

## Why sudo (or CAP_NET_RAW)

pathprobe crafts raw TCP SYN packets with custom TTLs and sniffs raw
ICMP/TCP replies with Scapy. That needs raw-socket access: on macOS
via BPF devices (`/dev/bpf*`, i.e. root), on Linux `CAP_NET_RAW`
(root, or a non-root process granted just that capability, as the
systemd service does). Both commands check this up front by opening
and closing a raw `AF_INET` socket (plus an `AF_PACKET` socket on
Linux) rather than checking the uid, and refuse to run without it,
printing the exact `sudo` command to re-run. The sniffer doesn't use
promiscuous mode (replies are addressed to us), so `CAP_NET_ADMIN`
is not needed.

Everything *except* `probe/tracer.py`, `probe/multipath.py`'s network
call, and `probe/__main__.py` is pure Python with no I/O, and the test
suite (`pytest`, no sudo) covers exactly that pure part: packet
encoding/classification, stats aggregation, and multi-flow graph
merging, plus the result store against a temp SQLite file. Set
`PATHPROBE_TEST_PG_URL=postgresql://...` to run the store tests
against PostgreSQL too (use a throwaway database: tests drop the
tables after each run).

## Safety

Default rates are deliberately conservative: `--delay 0.05` keeps at
least 50 ms between every probe send, across TTLs too, and flows run
one after another, so at most ~20 probes/s by default. `--flows` is capped at 16 and `--probes-per-hop` at 10
unless you pass `--i-know-what-im-doing`. This is a diagnostic tool
for paths you're authorized to probe (your own network, a lab, a
service you operate or have permission to test) -- it is not built or
intended for scanning infrastructure you don't control.

## Probe status

Every run records a `probe_status`, so a dashboard can show "probe
offline" separately from a real path outage:

- `ok`: probed normally (the destination may or may not have been
  reached).
- `local_network_down`: before probing, Scapy's routing table is
  re-read (so a cable unplugged/replugged, or a service started before
  the network was up, is noticed). The network counts as down, and
  nothing is sent, only if:
  - there is no route to the target (`no route to 1.1.1.1`),
  - the outgoing interface has no carrier according to
    `/sys/class/net/<if>/carrier` (`no carrier on eth0`), or
  - the kernel's neighbour table (`/proc/net/arp`) has no valid entry
    for the next hop *and* Scapy's own ARP gets no answer in 3 tries of
    2 s (`no ARP reply from next hop 192.168.1.1 on eth0 (3 tries, no
    kernel neighbour entry)`).

  The run is still saved, with no flows/hops and the reason in
  `result.probe_status_reason`. A valid kernel entry (REACHABLE, STALE,
  DELAY, PROBE or static) counts as up and is copied into Scapy's ARP
  cache. Scapy keeps its own cache, which is empty in a newly started
  process, so before this a single unanswered Scapy ARP right after a
  restart flagged a working network as down, and the probes went to
  the broadcast MAC. Scapy's repeated "MAC address to reach
  destination not found" warnings are silenced, including the
  "more MAC address ..." form its rate limiter produces.
- `no_reply_from_first_hops`: within a flow, if TTL 1 and TTL 2 both
  get no reply at all, that flow stops there (flow `status` is
  `no_reply_from_first_hops`) instead of waiting out every TTL. The run
  gets this status when every flow stopped that way. Note: a first-hop
  router that never sends ICMP time-exceeded, and a second hop that
  doesn't either, will trigger this even though the path works.

A DNS failure is still an error (no run saved), as before.

## How probing works

- One **flow** = one constant 5-tuple (src ip, sport, dst ip, dport,
  proto). TTL is stepped 1..`--max-ttl` within that flow, sending
  `--probes-per-hop` SYNs at each TTL.
- Every probe in a flow uses the **same TCP seq** (a random ISN per
  flow), so to the network each probe looks like a retransmit of one
  SYN. Stateful NATs/firewalls (seen behind a mobile hotspot) drop a
  second SYN on the same 5-tuple if its seq changes.
- Each probe's TTL and index-within-hop are encoded into the **IPv4
  Identification** field instead: `ip_id = base_id + ttl * 16 + idx`
  (see the comment in `probe/packets.py` for the full reasoning).
  ICMP errors quote our IP header, so we decode exactly which probe
  a hop is answering. Destination SYN-ACK/RST replies don't echo the
  IP ID; they're matched by `ack == ISN + 1` and attributed to the
  TTL being probed (probing is sequential).
- Replies are classified as: ICMP type 11 (time exceeded) = an
  intermediate hop; a direct SYN-ACK from the destination = reached,
  port open (we send a RST to close it out); a direct RST from the
  destination = reached, port closed; ICMP type 3 = unreachable. The
  flow stops as soon as the destination replies.
- ICMP error replies are matched **only** via their quoted
  IPerror/TCPerror headers (quoted dst/sport/dport/seq must match our
  probe exactly, and the quoted IP ID must decode to a probe we sent)
  -- never via Scapy's automatic answer matching, which
  is too loose to trust under concurrent flows.
- Multiple flows (`--flows`, each with a distinct source port) get
  merged into a `PathGraph`: nodes are responder IPs (or, for a
  timed-out hop, a placeholder scoped to that flow -- we never assume
  two different flows' timeouts are the same router), edges are
  consecutive hops, and each edge records which flows' sports crossed
  it. That's what makes ECMP visible: two flows sharing early/late
  hops but taking different routers in the middle show up as a
  diverge/rejoin in the graph.

## Kernel auto-RST behaviour (read this before you're confused by results)

pathprobe sends raw SYN packets that the local kernel's own TCP stack
doesn't know about (no matching socket). When a SYN-ACK comes back
from the destination, **the kernel itself will typically also send a
RST** for that same connection, because as far as it's concerned an
unsolicited SYN-ACK arrived. This happens independently of the RST
pathprobe sends itself once it classifies the reply. Both racing to
send a RST to the same peer is harmless and expected -- it's simply
why you may see two RSTs on the wire if you tcpdump this.

You do not need to suppress the kernel's RST; pathprobe works correctly
with it. Avoid blanket iptables rules that drop outgoing RSTs: they break
normal TCP on the machine and also drop pathprobe's own RST.

## Lab

`lab/` has a full Cisco IOSv + Linux GNS3/EVE-NG topology
(`linux-probe -> R1 -> {R2, R3} -> R4 -> linux-server`, OSPF ECMP) to
exercise multipath probing and the rate-limit heuristic end to end.
See `lab/README.md`.
Not yet run end to end.

## Known limitations

- VMware NAT networking breaks traceroute, so run from a bridged
  interface or a real host instead.
- Some NATs rewrite or zero the IPv4 ID. Hops behind them can't be
  matched and show up as timeouts.
- No IPv6 support: the probe ID lives in the IPv4 ID field.
