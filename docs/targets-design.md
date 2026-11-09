# Managed targets: design (agreed and built 2026-11-09)

Built on branch `managed-targets`: `probe/targets.py` (validation),
`targets` table + revision 0003, `ResultStore.list_targets / add_target
/ update_target`, `ManagedScheduler` + `seed_targets` in
`probe/scheduler.py`, `POST/PATCH /v1/targets` and the Targets tab in
`server/`, `deploy/pathprobe-server.service`. Not built: per-probe
"sources" (see the end).

Goal: add, change and disable probe targets from the UI, without editing
`/etc/pathprobe/pathprobe.env` as root and restarting the service.

## Decisions

- Targets live in the database and are edited from the UI. The env
  file's `PATHPROBE_TARGETS` only seeds an empty table once.
- A target may be an IP address or a hostname. Hostnames are resolved
  again on every run; each run already stores both (`dst_input` = what
  was asked, `dst` = the IP it resolved to), so a CDN moving between IPs
  shows up in the UI.
- Interval per target, optional: empty = the probe's default (300 s),
  minimum 60 s.

## Numbers this is sized on

From the production service logs (`probe-netpath`, 2026-11):

- A reachable target: about 10 s per run (3 flows, 3 probes/hop, 9 hops).
- A dead target: up to 3 flows x 30 TTLs x ~1.15 s, about 100 s, unless
  `run_flow` stops early because TTL 1 and 2 got no reply.
- So a 300 s budget fits about 25 healthy targets, or only 2-3 dead ones.

## Storage (`probe/storage/`)

New table `targets`, Alembic revision 0003:

| column | type | notes |
|---|---|---|
| `id` | integer pk | |
| `host` | string | IP or hostname, as typed |
| `port` | integer | 1-65535, default 443 |
| `name` | string, null | label shown in the UI |
| `enabled` | bool | off = not probed, history kept (see "Deleting" below) |
| `interval_s` | integer, null | null = probe default; >= 60 |
| `probe` | string, null | Phase 3: which probe runs it; null = all |
| `created_at`, `updated_at` | timestamp | |

Unique on (`host`, `port`, `probe`). New `ResultStore` methods (both
backends, interface tests as usual): `list_targets(enabled_only=...)`,
`add_target(...)`, `update_target(id, ...)`.

Validation (one function, used by both the API and the scheduler's
seeding): port range; interval >= 60; refuse `0.0.0.0`, loopback,
multicast, broadcast, link-local; hostname syntax check (resolution
happens at run time, a name that doesn't resolve is a failed run, not a
rejected target). At most 50 enabled targets per probe.

## Scheduler (`probe/scheduler.py`)

- Before each run: reload enabled targets from the store (cheap: one
  small query). A target added in the UI runs right away (within 5 s,
  or right after the run in progress), then every interval.
- Each target has its own next-due time = last start + its interval
  +-10% jitter. Never-run targets go first. The loop runs the most
  overdue target, then sleeps until the next one is due (wakes at least
  every 5 s to pick up changes).
- Still exactly one run at a time. Required: destination replies are
  matched to "the TTL currently being probed", and `SportPicker` keeps
  recent 5-tuples apart.
- Overload: if a target starts more than one interval late, log once
  per 10 min `schedule overloaded: N targets late by ~X min`. Nothing is
  skipped silently; the UI shows "last run X min ago" per target.
- Empty table + `PATHPROBE_TARGETS` set: seed it, log what was added.
  `--target` on the command line keeps today's fixed-list behaviour
  (useful for tests and one-off runs) and doesn't touch the table.
- Due times are kept in memory; after a restart every target is due.

## Server / UI (`server/`)

- `GET /v1/targets` returns the table (plus last run id/time/status)
  instead of distinct (dst, port) from runs. Runs of targets that were
  removed stay reachable.
- `POST /v1/targets`, `PATCH /v1/targets/{id}`: add, edit,
  enable/disable. Errors are 422 with a message the form shows as-is.
- Writes are off unless `pathprobe-server --allow-edits` (no login yet;
  only on the host-only network). Real auth comes with Phase 3.
- UI: a Targets panel (name, host:port, interval, on/off, last run with
  its bud, edit/disable) and an "Add target" form. The top target
  dropdown lists the table; a new target shows "Nothing planted yet"
  until its first run.

## Deployment

The scheduler (user `pathprobe`) and the server both write
`/var/lib/pathprobe/pathprobe.db`. Run the server as `pathprobe` too, in
its own systemd unit (`deploy/pathprobe-server.service`, same hardening;
it needs no capabilities at all) bound to the host-only address. SQLite
with a busy timeout is fine for one writer of results and rare target
edits.

## Differences from the plan above

- Targets have no `probe` column yet. Choosing sources (which probes
  run a target, NetPath-style, several per target) was discussed but not
  decided; it needs a target-to-probe table, added when a second probe
  exists.
- A never-run target is due from when the scheduler first loads it, not
  "now" on every pass: otherwise, under overload, it always lost to
  overdue targets and never ran (caught by a test).
- Writes must be `application/json` (else 415), so another web page
  can't make a visitor's browser change targets (no login, no CORS).
- A run that fails before probing (hostname doesn't resolve) still
  isn't saved; the UI only shows the last saved run.

## Deleting (added 2026-11-09)

- **Turn off** keeps the target and its runs. **Delete** (Targets page)
  removes the target and every run of its host + port: `DELETE
  /v1/targets/{id}`, after an in-place "Delete / Keep" confirmation.
- A host that has runs but isn't a target (any more) can have its runs
  deleted from the Targets page or next to the Runs page's target
  dropdown: `DELETE /v1/runs?host=&port=` (409 if it is a target).
- Both need `--allow-edits` and a JSON content type, like other writes.
- If a target is deleted while its run is in progress, the scheduler
  doesn't save that run (`ManagedScheduler.still_wanted`), so it doesn't
  come back as a leftover host.

## Phase 3

The table moves to PostgreSQL on the central server with the rest.
Probes fetch `GET /v1/probes/{probe}/targets` instead of reading a local
DB; the `probe` column decides which probe runs which target.
