# CLAUDE.md

Notes for working on pathprobe. See README.md for usage.

## Technical design

- A **flow** is one constant 5-tuple (src ip, sport, dst ip, dport, TCP).
  Each flow steps TTL 1..max_ttl, sending a few SYN probes per TTL. Flows
  differ only by source port, to expose ECMP paths.
- **Design rule: probes must look like what a normal TCP stack would send.**
  Within one flow, sport, dport AND seq (the ISN) stay the same for every
  TTL and every probe. The ISN is random per flow. Only the IP TTL and the
  IP ID change between probes.
  - Why: behind an iPhone hotspot / mobile carrier, a stateful NAT/firewall
    remembered the ISN of the first SYN on a 5-tuple and dropped any later
    SYN with a different seq. A SYN with the same seq looks like a normal
    retransmit and passes. When the probe ID was in the seq, only hop 1
    ever answered.
- **The probe ID is in the IPv4 Identification field:**
  `ip_id = base_id + ttl * 16 + idx` (random `base_id` per flow, idx 0-15,
  always fits in 16 bits without wrapping). Helpers: `encode_ip_id` /
  `decode_ip_id` in `probe/packets.py`. `--probes-per-hop` is therefore
  hard-limited to 16.
- **Matching ICMP errors** (time exceeded / unreachable): the quoted dst IP,
  sport and dport must match, the quoted seq must equal the flow's ISN,
  and the quoted IP ID must decode to a valid (ttl, idx).
- **Matching destination replies** (SYN-ACK / RST): they don't echo our IP
  ID, so they're matched by ports and `ack == ISN + 1`, attributed to the
  TTL currently being probed (probing is sequential, one TTL at a time),
  and given the idx of the earliest unanswered probe sent before the reply
  arrived.
- **Local network check / probe status.** `run_once()` first calls
  `tracer.refresh_routes()` (`conf.route.resync()`; Scapy otherwise
  keeps the table it read at import) and `tracer.local_network_error()`.
  That check reports down only for: no route, no carrier
  (`/sys/class/net/<if>/carrier` = 0 or unreadable; a missing file,
  e.g. macOS, counts as unknown, not down), or no valid kernel
  neighbour entry (`/proc/net/arp` flag ATF_COM, i.e. REACHABLE/STALE/
  DELAY/PROBE/permanent) AND `ARP_TRIES`=3 failed Scapy ARPs.
  - Why: Scapy has its own ARP cache (empty in a new process) and
    ignores the kernel's. After a restart, Scapy's 2 s ARP to the
    (Cisco HSRP) gateway went unanswered for ~60 s while ping worked,
    so a single attempt gave a false "down". A kernel entry is copied
    into Scapy's cache (`conf.netcache.arp_cache`, the one
    `getmacbyip` reads), so probes don't go to broadcast either.
  - All lookups are injectable; tests never read the real /proc or
    /sys. If the check fails nothing
  is probed and the TraceResult has `probe_status="local_network_down"`,
  a `probe_status_reason` and no flows; it is still saved, and the
  scheduler logs one line `local network down: <reason>, skipping
  <target>`. `run_flow()` stops a flow after TTL 2 if TTL 1 and 2 got
  zero replies (`FlowResult.status="no_reply_from_first_hops"`; the run
  gets that status if every flow did). Status values are `STATUS_*` in
  `probe/models.py`; `runs.probe_status` (migration 0002, default
  "ok") exposes it in `list_runs`/`get_run`. tracer.py filters Scapy's
  "MAC address to reach destination not found" warning, also in the
  "more MAC address ..." form (Scapy's `ScapyFreqFilter` runs first and
  adds that prefix to the 3rd warning in a burst).
- Each run picks fresh random source ports (unless `--sport-base` is
  given), so firewall state left over from earlier runs can't collide.
- **Design rule: storage only via `ResultStore`.** Code outside
  `probe/storage/` uses `probe.storage.open_store(url)` and the
  `ResultStore` Protocol (`probe/storage/base.py`) and never imports
  `sqlite3`, `sqlalchemy` or `alembic`.
  - Why: storage will move to PostgreSQL on a central server, and the
    probe may upload over HTTPS instead of writing a DB. Backends must
    be swappable without touching probe code.
  - `SQLStore` (`sql.py`) uses SQLAlchemy Core, not the ORM, and only
    portable types / SQL (no SQLite-only SQL). Tables live in
    `schema.py`; any change there needs a new Alembic revision in
    `probe/storage/alembic/versions/` (a test checks they match).
    Migrations live inside the package so they ship with it and
    `open_store` can run `upgrade head` itself.
  - One transaction per `save_result`. Store tests are written against
    the interface and also run on PostgreSQL if `PATHPROBE_TEST_PG_URL`
    is set.
- **One probe path:** `probe/runner.py:run_once()` is the only code that
  turns (target, options) into a TraceResult. Both `pathprobe`
  (`__main__.py`) and `pathprobe-scheduler` (`scheduler.py`) call it, and
  share `add_probe_options` / `apply_safety_caps` / `require_raw_sockets`.
  Don't duplicate probing logic in a new entry point.
- **Scheduler:** targets run sequentially; every run gets a fresh sport
  range that doesn't overlap recent runs (`SportPicker`); one failing
  target never stops the loop; DB URLs/passwords never go in logs
  (`StorageError` messages are redacted for that). `Scheduler` takes the
  runner, clock and wait as arguments so the loop is tested without
  network or real time.
- **Design rule: privileges = CAP_NET_RAW only, never "is root".**
  `require_raw_sockets()` (`runner.py`) opens and closes an
  `AF_INET`/`SOCK_RAW` and (Linux) an `AF_PACKET` socket instead of
  checking `geteuid()`, so root and a non-root process with
  `CAP_NET_RAW` both pass. The sniffer runs with `promisc=False`
  (promisc would need `CAP_NET_ADMIN`). Don't add anything that needs
  more privileges, writable paths outside the DB dir, or IPv6 sockets
  without updating the systemd unit.
  - Why: the production probe is `deploy/pathprobe-scheduler.service`:
    user `pathprobe`, `AmbientCapabilities`/`CapabilityBoundingSet=
    CAP_NET_RAW`, `NoNewPrivileges`, `ProtectSystem=strict` (only
    `/var/lib/pathprobe` writable via `StateDirectory`),
    `RestrictAddressFamilies=AF_INET AF_PACKET AF_UNIX AF_NETLINK`.
  - Settings come from `/etc/pathprobe/pathprobe.env` (640
    root:pathprobe; may hold a DB password). `--target` takes several
    values so the unit can pass `--target $PATHPROBE_TARGETS`.
  - `deploy/install.sh` (sudo, idempotent) creates the user, copies the
    repo to `/opt/pathprobe`, builds its venv, installs unit + env
    (never overwrites an existing env file), daemon-reloads, and does
    not enable/start. It copies the *working tree*, so it warns if
    `git status` isn't clean, and it force-reinstalls pathprobe
    (`--force-reinstall --no-deps`) because pip may skip reinstalling
    a package whose version (0.1.0) didn't change. Status: `systemctl status pathprobe-scheduler`;
    logs: `journalctl -u pathprobe-scheduler` (stdout; the `alembic`
    logger is set to WARNING). Details/uninstall: `deploy/README.md`.
- **UI / server (`server/`)**: `pathprobe-server` (FastAPI, optional
  `[server]` extra) serves a read-only JSON API and the static page in
  `server/static/` (plain HTML/CSS/JS, no build step, no JS libraries).
  It reads only through `open_store(url, migrate=False)` +
  `check_schema()`, and never writes unless `--migrate`. Logic lives in
  `server/views.py` (pure, tested without FastAPI); it must not import
  `probe.multipath` / `probe.tracer` (they pull in Scapy), so
  `views.hop_node_id` copies `multipath._hop_node_id` and a test keeps
  them in sync. Phase 3 ingest goes into this same app.
  - Style rules (user-agreed): flowers carry data (centre number =
    flows through the hop, petal colour = health, faint petals = share
    of probes lost; always 8 petals), all
    icons hand-drawn SVG in `draw.js`, never emoji; playful in drawings,
    serious in numbers (IPs/numbers in mono, plain status wording);
    don't make it look like a generic AI-made page. See
    `server/README.md` "UI style".
  - "Path changed" is NOT "a new router appeared": random sports per
    run make the ECMP sample differ every run. See `server/README.md`.
  - Networks: `server/asn.py` (offline iptoasn file, never per-IP
    online lookups) adds `isp` per node in `/graph`; the page's
    `ispFold` collapses each network into one node (click opens). See
    `server/README.md` "Networks".
  - Timeline comparisons (hop count, `new_hops`) are per source IP
    (`runs.src`): the probe VM can move between networks (LAN `ens33`
    / hotspot `ens38`). UI "From" filter shows only with 2+ sources.
- **Managed targets:** targets live in the `targets` table, edited in
  the UI's Targets tab (`pathprobe-server --allow-edits`). Without
  `--target`, the scheduler is a `ManagedScheduler`: re-reads enabled
  targets before every run, per-target interval, most overdue first,
  still one run at a time; an empty table is seeded once from
  `$PATHPROBE_TARGETS`. Validation is `probe/targets.py`, shared by
  scheduler and server. A target's runs are found by `runs.dst_input`
  (host as asked) + port, not by id. Turn off keeps history; delete
  removes the target and its runs. Design, decisions and what's not
  built (per-probe sources): `docs/targets-design.md`.
- **Multipath discovery:** `docs/multipath-design.md` (decisions and
  phases; each phase needs the user's approval before coding). Built:
  transit likelihood (phase 1); phase 2 = Quick (`multipath.run_quick`,
  default for managed targets, per-target `max_flows`), random ports in
  `runner.SPORT_RANGE` 10000-19999 (outside the ephemeral range; the
  scheduler refuses to start on overlap; 20000-32767 is reserved for the
  phase 4 discovery worker), `tracer.DstRateLimiter` (20 pps per
  destination IP), retention (`ResultStore.prune_runs`, hourly in the
  scheduler), block detection + back-off (`probe/blocking.py`, run
  status `possibly_blocked`). Phase 3 = Fixed flows (`targets.flows`,
  exact count every interval). Full discovery (phase 4) is refused by
  `probe.targets.normalize_mode` until built.
- **Full discovery (phase 4):** `probe/mda.py` (pure MDA-Lite, tested on
  the `probe/mda_sim.py` simulator), `tracer.probe_batch` (many
  (port, TTL) probes per batch, each port once; pure `match_batch`),
  `probe/discovery.py` `BatchProber` (ports 20000-32767, fixed ISN per
  flow), entry point `runner.run_discovery`, CLI `pathprobe DST --full`.
  Worker `pathprobe-discovery` (`probe/discovery_worker.py`, own systemd
  unit, same CAP_NET_RAW-only hardening) runs `discovery_requests` one
  at a time; the scheduler skips the IP it's probing. Pinned ports
  (`--pinned-ports`) stay off until the hotspot test.
- Only `probe/tracer.py` sends/receives packets. `packets.py`, `stats.py`,
  `multipath.build_graph()` and `probe/storage/` are tested without root.
  Never run anything with sudo from an automated session.

## Known limitations

- Some NATs / traffic normalizers rewrite or zero the IP ID. Then the
  quoted ID won't decode and those hops show as timeouts. Fallback idea:
  since probing is sequential, match ICMP replies by timing (TTL being
  probed + send times) instead of IP ID.
- IPv6 has no IP ID field in its base header, so this encoding is
  IPv4-only. IPv6 support would need a different probe ID (e.g. flow
  label, or timing).
