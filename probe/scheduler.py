"""pathprobe-scheduler: probe targets on an interval and store every
result through a ResultStore.

Two modes:
- Managed (default): targets come from the store's targets table,
  edited from the UI (docs/targets-design.md). Re-read before every
  run; each target has its own interval and the most overdue one runs
  next. An empty table is seeded once from $PATHPROBE_TARGETS.
- Fixed (--target given): the given list, every target once per cycle.

Targets are probed one after another, never in parallel. The interval
is measured start-to-start with +-10% jitter; a cycle that overruns it
is followed immediately by the next. A failing target (probe or
storage error) is logged and skipped, never fatal. SIGINT/SIGTERM stop
the current run quickly, close the store and exit 0.

The Scheduler class takes the runner, clock and wait function as
arguments, so the loop is unit tested without network or real time.
Like the CLI, the real thing needs raw sockets (root or CAP_NET_RAW).
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import json
import logging
import os
import random
import signal
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, Deque, Dict, List, Mapping, Optional, Tuple

from probe import blocking, tracer
from probe.models import STATUS_LOCAL_NETWORK_DOWN, STATUS_OK, STATUS_POSSIBLY_BLOCKED, TraceResult
from probe.runner import (
    MAX_SAFE_FLOWS,
    MAX_SAFE_PPS,
    MAX_SAFE_PROBES_PER_HOP,
    SPORT_RANGE,
    ProbeOptions,
    add_probe_options,
    apply_safety_caps,
    require_raw_sockets,
    run_once,
    sport_range_conflict,
)
from probe.storage import DuplicateTargetError, ResultStore, StorageError, open_store
from probe.targets import MAX_ENABLED_TARGETS, TargetError, normalize_host, normalize_port

log = logging.getLogger("pathprobe.scheduler")

DEFAULT_INTERVAL = 300.0
MIN_SAFE_INTERVAL = 60.0
JITTER = 0.10  # +-10% of the interval
DB_URL_ENV = "PATHPROBE_DB_URL"
TARGETS_ENV = "PATHPROBE_TARGETS"
# Managed mode: how often the target table is re-read while idle (a new
# target starts within this, or right after the run in progress), and
# how often an "overloaded" warning may repeat.
RELOAD_EVERY = 5.0
OVERLOAD_LOG_EVERY = 600.0
# Run retention (docs/multipath-design.md, decision 3).
KEEP_FULL_DAYS_ENV = "PATHPROBE_KEEP_FULL_DAYS"
KEEP_DAYS_ENV = "PATHPROBE_KEEP_DAYS"
MAX_PPS_ENV = "PATHPROBE_MAX_PPS_PER_DST"
PINNED_ENV = "PATHPROBE_PINNED_PORTS"
DEFAULT_KEEP_FULL_DAYS = 7
DEFAULT_KEEP_DAYS = 90
PRUNE_EVERY = 3600.0


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    # Managed mode only: seconds between runs, None = scheduler default.
    interval_s: Optional[int] = None
    # Managed mode only: "quick" etc. (probe.targets.MODES) and Quick's
    # flow cap (None = default). None mode = the scheduler's --flows.
    mode: Optional[str] = None
    max_flows: Optional[int] = None
    # Fixed mode's exact number of flows.
    flows: Optional[int] = None
    # Full mode: the port map from its last discovery, as JSON text
    # (a string keeps Target hashable).
    port_map: Optional[str] = None
    # Set per run: the target looked blocked, run it with fewer flows.
    backed_off: bool = False

    def __str__(self) -> str:
        return f"{self.host}:{self.port}"


def parse_target(value: str) -> Target:
    host, sep, port = value.rpartition(":")
    if not sep or not host:
        raise argparse.ArgumentTypeError(f"expected HOST:PORT, got {value!r}")
    try:
        port_num = int(port)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid port in {value!r}") from None
    if not 1 <= port_num <= 65535:
        raise argparse.ArgumentTypeError(f"port out of range in {value!r}")
    return Target(host, port_num)


class SportPicker:
    """Random sport bases whose port ranges never overlap any of the
    last `history` runs, so no run reuses a recent run's 5-tuples (a
    stateful firewall may still hold state for them)."""

    def __init__(self, rng: Optional[random.Random] = None, history: int = 256) -> None:
        self.rng = rng or random.Random()
        self.recent: Deque[range] = deque(maxlen=history)

    def next(self, flows: int) -> int:
        lo, hi = SPORT_RANGE[0], max(SPORT_RANGE[0], SPORT_RANGE[1] - flows + 1)
        for _ in range(1000):
            base = self.rng.randint(lo, hi)
            ports = range(base, base + flows)
            if not any(ports.start < r.stop and r.start < ports.stop for r in self.recent):
                break
        self.recent.append(ports)
        return base


# runner(target, sport_base) -> TraceResult. The runner turns the
# target's mode / backed_off into probe options (see options_for).
Runner = Callable[[Target, int], TraceResult]


def options_for(base: ProbeOptions, target: Target, pinned_ok: bool = False) -> ProbeOptions:
    """Probe options for one run of target. Full-mode targets run Quick
    between discoveries, or their port map's pinned ports once pinned
    ports are switched on (after the hotspot test, docs/multipath-design.md)."""
    opts = base
    if target.mode == "full" and pinned_ok and target.port_map and not target.backed_off:
        pm = json.loads(target.port_map)
        if pm:
            return dataclasses.replace(base, adaptive=False, flows=len(pm), pinned=tuple(
                (e["sport"], e["isn"], e["base_id"], tuple(e["path"])) for e in pm))
    if target.mode in ("quick", "full"):
        opts = ProbeOptions.quick(base, target.max_flows)
    elif target.mode == "fixed" and target.flows:
        opts = dataclasses.replace(base, adaptive=False, flows=target.flows)
    if target.backed_off:
        n = blocking.BACKOFF_FLOWS
        opts = dataclasses.replace(opts, flows=n, max_flows=n)
    return opts


@dataclass(frozen=True)
class Retention:
    """Keep every run for keep_full_days, then thin to one run per hour
    per target (plus notable runs) until keep_days, then delete.
    keep_days = 0 keeps everything."""
    keep_full_days: int = DEFAULT_KEEP_FULL_DAYS
    keep_days: int = DEFAULT_KEEP_DAYS


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


class Scheduler:
    def __init__(
        self,
        targets: List[Target],
        runner: Runner,
        store: ResultStore,
        interval: float,
        flows: int,
        clock: Callable[[], float] = time.monotonic,
        wait: Optional[Callable[[float], bool]] = None,
        rng: Optional[random.Random] = None,
        retention: Optional[Retention] = None,
        utcnow: Callable[[], datetime.datetime] = _utcnow,
    ) -> None:
        self.targets = targets
        self.retention = retention
        self.utcnow = utcnow
        self.last_prune: Optional[float] = None
        self.thinned_once = False
        self.runner = runner
        self.store = store
        self.interval = interval
        self.flows = flows
        self.clock = clock
        self.rng = rng or random.Random()
        self.sports = SportPicker(self.rng)
        self.stop_event = threading.Event()
        # wait(seconds) sleeps up to `seconds`, returning True if stopped.
        self.wait = wait or self.stop_event.wait
        self.cycles = 0

    def stop(self) -> None:
        self.stop_event.set()

    def next_period(self) -> float:
        return self.interval * self.rng.uniform(1 - JITTER, 1 + JITTER)

    def maybe_prune(self) -> None:
        """Apply retention at start and then every PRUNE_EVERY seconds."""
        r = self.retention
        if r is None or r.keep_days <= 0:
            return
        now = self.clock()
        if self.last_prune is not None and now - self.last_prune < PRUNE_EVERY:
            return
        self.last_prune = now
        utc = self.utcnow()
        thin_before = utc - datetime.timedelta(days=r.keep_full_days)
        # After one full pass only the newest slice of the window needs
        # thinning; 2 days of overlap cover downtime and clock changes.
        thin_from = thin_before - datetime.timedelta(days=2) if self.thinned_once else None
        try:
            out = self.store.prune_runs(thin_before, utc - datetime.timedelta(days=r.keep_days), thin_from=thin_from)
        except StorageError as exc:
            log.error("retention: %s", exc)
            return
        self.thinned_once = True
        if out["deleted"] or out["thinned"]:
            log.info("retention: deleted %d run(s) older than %d days, thinned %d older than %d days",
                     out["deleted"], r.keep_days, out["thinned"], r.keep_full_days)

    def ports_for(self, target: Target) -> int:
        """Source ports to reserve for one run (Quick may use up to 16)."""
        return max(self.flows, MAX_SAFE_FLOWS) if target.mode else self.flows

    def review(self, target: Target, result: TraceResult) -> None:
        """Look at a result before it's saved (managed mode marks blocks)."""

    def run(self, once: bool = False) -> None:
        while not self.stop_event.is_set():
            cycle_start = self.clock()
            self.maybe_prune()
            self.run_cycle()
            self.cycles += 1
            if once or self.stop_event.is_set():
                return
            period = self.next_period()
            elapsed = self.clock() - cycle_start
            if elapsed >= period:
                log.warning(
                    "cycle took %.1fs, longer than the %.1fs interval; starting next cycle now", elapsed, period
                )
                continue
            if self.wait(period - elapsed):
                return

    def run_cycle(self) -> None:
        for target in self.targets:
            if self.stop_event.is_set():
                return
            self.run_target(target)

    def still_wanted(self, target: Target) -> bool:
        """Save this target's result? Fixed targets: always."""
        return True

    def run_target(self, target: Target) -> None:
        start = self.clock()
        try:
            result = self.runner(target, self.sports.next(self.ports_for(target)))
            if not self.still_wanted(target):
                log.info("target=%s was deleted during its run; result not saved", target)
                return
            self.review(target, result)
            if result.probe_status == STATUS_LOCAL_NETWORK_DOWN:
                # Saved anyway, so the gap shows up as "probe offline".
                log.warning("local network down: %s, skipping %s", result.probe_status_reason, target)
            run_id = self.store.save_result(result)
        except KeyboardInterrupt:
            # tracer raises this once tracer.STOP is set (by our signal
            # handler); anything else is a real Ctrl+C, so let it through.
            if self.stop_event.is_set():
                log.info("target=%s interrupted by shutdown", target)
                return
            raise
        except StorageError as exc:
            log.error("target=%s storage error: %s", target, exc)
            return
        except Exception as exc:
            log.error("target=%s run failed: %s: %s", target, type(exc).__name__, exc)
            return
        if result.probe_status == STATUS_LOCAL_NETWORK_DOWN:
            return
        hops = max((len(f.hops) for f in result.flows), default=0)
        reached = any(f.reached_destination for f in result.flows)
        log.info(
            "target=%s run_id=%s reached=%s hops=%d flows=%d duration=%.1fs%s%s%s",
            target,
            run_id,
            "yes" if reached else "no",
            hops,
            len(result.flows),
            self.clock() - start,
            f" stop={result.stop_reason}" if result.stop_reason else "",
            " backed_off" if result.backed_off else "",
            "" if result.probe_status == STATUS_OK else f" status={result.probe_status}",
        )


class ManagedScheduler(Scheduler):
    """Targets from store.list_targets(enabled_only=True), re-read before
    every run and every RELOAD_EVERY seconds while idle. A target that
    never ran (just added, or its address edited) runs first, at once;
    after that it is due `interval` (+-jitter) after its last start, and
    the most overdue runs next. Still one run at a time (see CLAUDE.md),
    so "at once" means right after the run in progress.
    self.cycles counts runs."""

    def __init__(self, runner: Runner, store: ResultStore, interval: float, flows: int,
                 clock: Callable[[], float] = time.monotonic,
                 wait: Optional[Callable[[float], bool]] = None,
                 rng: Optional[random.Random] = None,
                 retention: Optional[Retention] = None,
                 utcnow: Callable[[], datetime.datetime] = _utcnow) -> None:
        super().__init__([], runner, store, interval, flows, clock=clock, wait=wait, rng=rng,
                         retention=retention, utcnow=utcnow)
        # (host, port) -> consecutive "possibly blocked" runs (back-off).
        # Read from the store the first time a target is loaded.
        self.blocked: Dict[Tuple[str, int], int] = {}
        # (host, port) -> (last start, jitter factor for its next run)
        self.last: Dict[Tuple[str, int], Tuple[float, float]] = {}
        # (host, port) -> when it was first loaded: a target that never
        # ran is due from then, so under load it queues fairly instead
        # of always looking "due now" (and losing to overdue ones).
        self.first_seen: Dict[Tuple[str, int], float] = {}
        self.last_overload_log: Optional[float] = None
        self.loaded_keys: Optional[set] = None

    def load_targets(self) -> List[Target]:
        rows = self.store.list_targets(enabled_only=True)
        if len(rows) > MAX_ENABLED_TARGETS:
            log.warning("%d targets enabled, running only the first %d", len(rows), MAX_ENABLED_TARGETS)
            rows = rows[:MAX_ENABLED_TARGETS]
        targets = [Target(r["host"], r["port"], r["interval_s"], r.get("mode") or "quick", r.get("max_flows"),
                          r.get("flows"), json.dumps(r["port_map"]) if r.get("port_map") else None)
                   for r in rows]
        keys = {(t.host, t.port) for t in targets}
        if keys != self.loaded_keys:
            log.info("targets: %d enabled%s", len(targets), f" ({', '.join(str(t) for t in targets)})" if targets else
                     ", nothing to probe until one is added")
            self.loaded_keys = keys
        now = self.clock()
        for key in keys:
            self.first_seen.setdefault(key, now)
            if key not in self.blocked:
                self.blocked[key] = self._streak_from_store(*key)
        for table in (self.last, self.first_seen, self.blocked):
            for key in list(table):
                if key not in keys:  # removed or disabled: forget it
                    del table[key]
        return targets

    def still_wanted(self, target: Target) -> bool:
        # Deleted in the UI while it was running: saving now would bring
        # its runs back as a leftover "not in targets" entry. Turned off
        # mid-run is fine to save. If the table can't be read, save.
        try:
            rows = self.store.list_targets()
        except StorageError:
            return True
        return any(r["host"] == target.host and r["port"] == target.port for r in rows)

    def busy_hosts(self) -> set:
        """Hosts and IPs the discovery worker is probing right now: left
        alone, so one destination never gets packets from both processes."""
        try:
            running = [r for r in self.store.list_discovery_requests(active_only=True) if r["status"] == "running"]
        except (StorageError, AttributeError):
            return set()
        return {r["host"] for r in running} | {r["dst_ip"] for r in running if r.get("dst_ip")}

    def interval_of(self, target: Target) -> float:
        """Seconds between runs, doubled per blocked run (back-off)."""
        base = float(target.interval_s or self.interval)
        return blocking.backoff_interval(base, self.blocked.get((target.host, target.port), 0))

    def _streak_from_store(self, host: str, port: int) -> int:
        try:
            return blocking.blocked_streak(self.store.list_runs(dst_input=host, port=port, limit=10))
        except StorageError:
            return 0

    def review(self, target: Target, result: TraceResult) -> None:
        """Mark a run "possibly blocked" and track the back-off streak."""
        key = (target.host, target.port)
        result.backed_off = target.backed_off
        if result.probe_status == STATUS_LOCAL_NETWORK_DOWN:
            return  # says nothing about the target
        reason = None
        try:
            summaries = self.store.list_runs(dst_input=target.host, port=target.port, limit=20)
            last = next((s for s in summaries if s.get("reached")), None)
            last_result = self.store.get_run(last["id"])["result"] if last else None
            reason = blocking.possibly_blocked(result.to_dict(), summaries, last_result)
        except (StorageError, KeyError) as exc:
            log.warning("target=%s block check skipped: %s", target, exc)
        before = self.blocked.get(key, 0)
        if reason:
            result.probe_status, result.probe_status_reason = STATUS_POSSIBLY_BLOCKED, reason
            self.blocked[key] = before + 1
            if before == 0:
                log.warning("target=%s possibly blocked: %s; backing off (%d flows, longer interval)",
                            target, reason, blocking.BACKOFF_FLOWS)
        else:
            self.blocked[key] = 0
            if before:
                log.info("target=%s no longer looks blocked, back to normal", target)

    def due_at(self, target: Target, now: float) -> float:
        key = (target.host, target.port)
        last = self.last.get(key)
        if last is None:
            return self.first_seen.get(key, now)
        start, jitter = last
        return start + self.interval_of(target) * jitter

    def run(self, once: bool = False) -> None:
        done_once = set()
        while not self.stop_event.is_set():
            self.maybe_prune()
            try:
                targets = self.load_targets()
            except StorageError as exc:
                log.error("cannot read targets: %s", exc)
                if once or self.wait(RELOAD_EVERY):
                    return
                continue
            busy = self.busy_hosts()
            if busy:
                targets = [t for t in targets if t.host not in busy]
            now = self.clock()
            if once:
                targets = [t for t in targets if (t.host, t.port) not in done_once]
                if not targets:
                    return
            elif not targets:
                if self.wait(RELOAD_EVERY):
                    return
                continue
            # Never-run targets first (False < True), then most overdue.
            target = min(targets, key=lambda t: ((t.host, t.port) in self.last, self.due_at(t, now)))
            due = self.due_at(target, now)
            if due > now and not once:
                if self.wait(min(due - now, RELOAD_EVERY)):
                    return
                continue
            self._check_overload(targets, now)
            start = self.clock()
            if self.blocked.get((target.host, target.port)):
                target = dataclasses.replace(target, backed_off=True)
            self.run_target(target)
            self.last[(target.host, target.port)] = (start, self.rng.uniform(1 - JITTER, 1 + JITTER))
            done_once.add((target.host, target.port))
            self.cycles += 1

    def _check_overload(self, targets: List[Target], now: float) -> None:
        late = [now - self.due_at(t, now) for t in targets if now - self.due_at(t, now) > self.interval_of(t)]
        if not late:
            return
        if self.last_overload_log is not None and now - self.last_overload_log < OVERLOAD_LOG_EVERY:
            return
        self.last_overload_log = now
        log.warning(
            "schedule overloaded: %d target(s) late by up to %.0f min; turn off unreachable targets or "
            "give some a longer interval", len(late), max(late) / 60,
        )


def seed_targets(store: ResultStore, value: Optional[str]) -> int:
    """If the targets table is empty, add the HOST:PORT words of value
    ($PATHPROBE_TARGETS). Invalid words are logged and skipped. Returns
    how many were added."""
    if not value or store.list_targets():
        return 0
    added = 0
    for word in value.split():
        try:
            target = parse_target(word)
            store.add_target(normalize_host(target.host), normalize_port(target.port))
            added += 1
        except (argparse.ArgumentTypeError, TargetError) as exc:
            log.warning("%s: skipping %r: %s", TARGETS_ENV, word, exc)
        except DuplicateTargetError:
            pass
    if added:
        log.info("seeded %d target(s) from %s; manage them in the UI from now on", added, TARGETS_ENV)
    return added


def parse_args(argv=None, environ: Mapping[str, str] = os.environ) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="pathprobe-scheduler",
        description="Run pathprobe against targets on a fixed interval and store every result.",
    )
    p.add_argument(
        "--target",
        type=parse_target,
        action="extend",
        nargs="+",
        default=None,
        metavar="HOST:PORT",
        help="Probe exactly these targets, each once per cycle, ignoring the targets table "
        f"(takes several, repeatable). Without it, targets come from the database and an empty "
        f"table is seeded from ${TARGETS_ENV}",
    )
    p.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_INTERVAL,
        help=f"Seconds between runs of a target (targets table: the default for targets without their own), "
        f"+-{JITTER * 100:.0f}%% jitter (default: {DEFAULT_INTERVAL:.0f}, minimum {MIN_SAFE_INTERVAL:.0f})",
    )
    add_probe_options(p)
    p.add_argument(
        "--db",
        metavar="URL",
        default=None,
        help=f"Database URL to store results in (default: ${DB_URL_ENV}, which keeps passwords off the command line)",
    )
    p.add_argument("--once", action="store_true", help="Run every target once, then exit")
    p.add_argument("--pinned-ports", action="store_true",
                   default=environ.get(PINNED_ENV, "").lower() in ("1", "yes", "true", "on"),
                   help=f"Full-mode targets: normal runs reuse their discovery's port map (default: ${PINNED_ENV}; "
                        "only after the hotspot test, docs/multipath-design.md)")
    p.add_argument("--keep-full-days", type=int, default=None,
                   help=f"Keep every run this many days (default: ${KEEP_FULL_DAYS_ENV} or {DEFAULT_KEEP_FULL_DAYS})")
    p.add_argument("--keep-days", type=int, default=None,
                   help=f"After that keep one run per hour per target (plus failed runs) until this age, then "
                        f"delete; 0 keeps everything (default: ${KEEP_DAYS_ENV} or {DEFAULT_KEEP_DAYS})")
    p.add_argument(
        "--i-know-what-im-doing",
        action="store_true",
        help=f"Allow --interval below {MIN_SAFE_INTERVAL:.0f}, --flows above {MAX_SAFE_FLOWS}, "
        f"--probes-per-hop above {MAX_SAFE_PROBES_PER_HOP} or --max-pps above {MAX_SAFE_PPS:.0f}",
    )
    if environ.get(MAX_PPS_ENV):
        try:
            p.set_defaults(max_pps=float(environ[MAX_PPS_ENV]))
        except ValueError:
            p.error(f"${MAX_PPS_ENV} must be a number")
    args = p.parse_args(argv)
    for name, env, default in (("keep_full_days", KEEP_FULL_DAYS_ENV, DEFAULT_KEEP_FULL_DAYS),
                               ("keep_days", KEEP_DAYS_ENV, DEFAULT_KEEP_DAYS)):
        if getattr(args, name) is None:
            try:
                setattr(args, name, int(environ.get(env) or default))
            except ValueError:
                p.error(f"${env} must be a whole number of days")
        if getattr(args, name) < 0:
            p.error(f"--{name.replace('_', '-')} can't be negative")
    if args.keep_days and args.keep_days < args.keep_full_days:
        p.error("--keep-days must be at least --keep-full-days (or 0 to keep everything)")
    if args.interval <= 0:
        p.error("--interval must be positive")
    if args.interval < MIN_SAFE_INTERVAL and not args.i_know_what_im_doing:
        p.error(f"--interval below {MIN_SAFE_INTERVAL:.0f}s needs --i-know-what-im-doing")
    return args


def resolve_db_url(args: argparse.Namespace, environ: Mapping[str, str] = os.environ) -> Optional[str]:
    return args.db or environ.get(DB_URL_ENV) or None


def _setup_logging() -> None:
    logging.basicConfig(
        stream=sys.stdout,
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    # Alembic logs every migration step at INFO on each startup.
    logging.getLogger("alembic").setLevel(logging.WARNING)


def main(argv=None, environ: Mapping[str, str] = os.environ) -> None:
    args = parse_args(argv, environ)
    apply_safety_caps(args)
    db_url = resolve_db_url(args, environ)
    if not db_url:
        print(f"error: no database: pass --db URL or set {DB_URL_ENV}", file=sys.stderr)
        sys.exit(1)
    require_raw_sockets("pathprobe-scheduler")
    _setup_logging()
    conflict = sport_range_conflict()
    if conflict:
        log.error("%s. Move the OS range (sysctl net.ipv4.ip_local_port_range) above %d.", conflict, SPORT_RANGE[1])
        sys.exit(1)

    try:
        store = open_store(db_url)
    except StorageError as exc:
        # StorageError messages never contain the URL or password.
        log.error("%s", exc)
        sys.exit(1)

    options = ProbeOptions.from_args(args)

    def runner(target: Target, sport_base: int) -> TraceResult:
        return run_once(target.host, target.port, options_for(options, target, args.pinned_ports), sport_base=sport_base)

    retention = Retention(args.keep_full_days, args.keep_days)

    if args.target:
        scheduler: Scheduler = Scheduler(
            targets=args.target, runner=runner, store=store, interval=args.interval, flows=options.flows,
            retention=retention,
        )
    else:
        try:
            seed_targets(store, environ.get(TARGETS_ENV))
        except StorageError as exc:
            log.error("cannot seed targets: %s", exc)
        scheduler = ManagedScheduler(runner=runner, store=store, interval=args.interval, flows=options.flows,
                                     retention=retention)

    def _on_signal(signum, frame) -> None:
        log.info("received %s, shutting down", signal.Signals(signum).name)
        scheduler.stop()
        # Makes the tracer abort the current run at its next check.
        tracer.STOP.set()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    if args.target:
        log.info("starting: %d fixed target(s), interval %.0fs%s",
                 len(args.target), args.interval, ", one cycle" if args.once else "")
    else:
        log.info("starting: targets from the database (Quick discovery), default interval %.0fs%s",
                 args.interval, ", each once" if args.once else "")
    log.info("limits: %.0f packets/s per destination; keep runs %s", options.max_pps,
             "forever" if not retention.keep_days else
             f"{retention.keep_full_days} days in full, hourly until {retention.keep_days} days")
    try:
        scheduler.run(once=args.once)
    finally:
        store.close()
    if args.target:
        log.info("stopped after %d cycle(s)", scheduler.cycles)
    else:
        log.info("stopped after %d run(s)", scheduler.cycles)


if __name__ == "__main__":
    main()
