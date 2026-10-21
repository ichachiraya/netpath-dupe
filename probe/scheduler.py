"""pathprobe-scheduler: probe targets on a fixed interval and store
every result through a ResultStore.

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
import logging
import os
import random
import signal
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, Deque, List, Mapping, Optional

from probe import tracer
from probe.models import STATUS_LOCAL_NETWORK_DOWN, STATUS_OK, TraceResult
from probe.runner import (
    MAX_SAFE_FLOWS,
    MAX_SAFE_PROBES_PER_HOP,
    SPORT_BASE_MAX,
    SPORT_BASE_MIN,
    ProbeOptions,
    add_probe_options,
    apply_safety_caps,
    require_raw_sockets,
    run_once,
)
from probe.storage import ResultStore, StorageError, open_store

log = logging.getLogger("pathprobe.scheduler")

DEFAULT_INTERVAL = 300.0
MIN_SAFE_INTERVAL = 60.0
JITTER = 0.10  # +-10% of the interval
DB_URL_ENV = "PATHPROBE_DB_URL"


@dataclass(frozen=True)
class Target:
    host: str
    port: int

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
        for _ in range(1000):
            base = self.rng.randint(SPORT_BASE_MIN, SPORT_BASE_MAX)
            ports = range(base, base + flows)
            if not any(ports.start < r.stop and r.start < ports.stop for r in self.recent):
                break
        self.recent.append(ports)
        return base


# runner(target, sport_base) -> TraceResult
Runner = Callable[[Target, int], TraceResult]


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
    ) -> None:
        self.targets = targets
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

    def run(self, once: bool = False) -> None:
        while not self.stop_event.is_set():
            cycle_start = self.clock()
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

    def run_target(self, target: Target) -> None:
        start = self.clock()
        try:
            result = self.runner(target, self.sports.next(self.flows))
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
            "target=%s run_id=%s reached=%s hops=%d duration=%.1fs%s",
            target,
            run_id,
            "yes" if reached else "no",
            hops,
            self.clock() - start,
            "" if result.probe_status == STATUS_OK else f" status={result.probe_status}",
        )


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="pathprobe-scheduler",
        description="Run pathprobe against targets on a fixed interval and store every result.",
    )
    p.add_argument(
        "--target",
        type=parse_target,
        action="extend",
        nargs="+",
        required=True,
        metavar="HOST:PORT",
        help="Target(s) to probe; takes several and is repeatable",
    )
    p.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_INTERVAL,
        help=f"Seconds between cycle starts, +-{JITTER * 100:.0f}%% jitter (default: {DEFAULT_INTERVAL:.0f}, minimum {MIN_SAFE_INTERVAL:.0f})",
    )
    add_probe_options(p)
    p.add_argument(
        "--db",
        metavar="URL",
        default=None,
        help=f"Database URL to store results in (default: ${DB_URL_ENV}, which keeps passwords off the command line)",
    )
    p.add_argument("--once", action="store_true", help="Run one cycle over all targets, then exit")
    p.add_argument(
        "--i-know-what-im-doing",
        action="store_true",
        help=f"Allow --interval below {MIN_SAFE_INTERVAL:.0f}, --flows above {MAX_SAFE_FLOWS} "
        f"or --probes-per-hop above {MAX_SAFE_PROBES_PER_HOP}",
    )
    args = p.parse_args(argv)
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


def main(argv=None) -> None:
    args = parse_args(argv)
    apply_safety_caps(args)
    db_url = resolve_db_url(args)
    if not db_url:
        print(f"error: no database: pass --db URL or set {DB_URL_ENV}", file=sys.stderr)
        sys.exit(1)
    require_raw_sockets("pathprobe-scheduler")
    _setup_logging()

    try:
        store = open_store(db_url)
    except StorageError as exc:
        # StorageError messages never contain the URL or password.
        log.error("%s", exc)
        sys.exit(1)

    options = ProbeOptions.from_args(args)
    scheduler = Scheduler(
        targets=args.target,
        runner=lambda target, sport_base: run_once(target.host, target.port, options, sport_base=sport_base),
        store=store,
        interval=args.interval,
        flows=options.flows,
    )

    def _on_signal(signum, frame) -> None:
        log.info("received %s, shutting down", signal.Signals(signum).name)
        scheduler.stop()
        # Makes the tracer abort the current run at its next check.
        tracer.STOP.set()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    log.info(
        "starting: %d target(s), interval %.0fs%s",
        len(args.target),
        args.interval,
        ", one cycle" if args.once else "",
    )
    try:
        scheduler.run(once=args.once)
    finally:
        store.close()
    log.info("stopped after %d cycle(s)", scheduler.cycles)


if __name__ == "__main__":
    main()
