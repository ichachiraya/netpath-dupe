"""pathprobe-discovery: runs full discoveries (MDA-Lite) in its own
process, next to pathprobe-scheduler (docs/multipath-design.md, 4c).

- Takes requests from the store's discovery_requests table: "Run full
  discovery" in the UI, a target added in Full discovery mode, and the
  daily schedule this worker adds for every enabled Full-mode target.
- One discovery at a time. While it runs, the request carries the IP
  being probed and the scheduler leaves targets on that IP alone, so
  the per-destination packet limit holds across both processes.
- Probes from source ports 20000-32767 (the scheduler uses 10000-19999).
- Saves each discovery as a run (mode "full") and the ports covering
  every link as the target's port map.

Like the scheduler, the loop takes the runner, clock and wait function
as arguments, so it's tested without network or real time.
"""

from __future__ import annotations

import argparse
import datetime
import logging
import os
import signal
import sys
import threading
import time
from typing import Callable, Mapping, Optional

from probe import tracer
from probe.discovery import port_map, to_trace_result
from probe.runner import (
    MAX_SAFE_PPS, DiscoveryOptions, ProbeError, require_raw_sockets, run_discovery,
)
from probe.storage import ResultStore, StorageError, open_store
from probe.targets import MODE_FULL

log = logging.getLogger("pathprobe.discovery")

DB_URL_ENV = "PATHPROBE_DB_URL"
MAX_PPS_ENV = "PATHPROBE_MAX_PPS_PER_DST"
POLL_EVERY = 5.0          # seconds between looks at the request queue
SCHEDULE_EVERY = 60.0     # seconds between checks of the daily schedule
DEFAULT_EVERY_S = 86400   # Full-mode targets are re-discovered daily

# runner(host, port, options, on_start) -> (dst_ip, src_ip, DiscoveryResult, BatchProber)
Runner = Callable


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _parse(ts: Optional[str]) -> Optional[datetime.datetime]:
    return datetime.datetime.fromisoformat(ts) if ts else None


class DiscoveryWorker:
    def __init__(
        self,
        store: ResultStore,
        runner: Runner,
        options: DiscoveryOptions,
        every_s: float = DEFAULT_EVERY_S,
        clock: Callable[[], float] = time.monotonic,
        wait: Optional[Callable[[float], bool]] = None,
        utcnow: Callable[[], datetime.datetime] = _utcnow,
    ) -> None:
        self.store, self.runner, self.options, self.every_s = store, runner, options, every_s
        self.clock, self.utcnow = clock, utcnow
        self.stop_event = threading.Event()
        self.wait = wait or self.stop_event.wait
        self.last_schedule: Optional[float] = None
        self.done = 0

    def stop(self) -> None:
        self.stop_event.set()

    def recover(self) -> None:
        """Requests left "running" by a worker that died can't finish."""
        for r in self.store.list_discovery_requests(active_only=True, limit=1000):
            if r["status"] == "running":
                self.store.update_discovery_request(r["id"], status="failed", message="the discovery worker restarted")
                log.warning("request %s for %s:%s was left running; marked failed", r["id"], r["host"], r["port"])

    def schedule(self) -> int:
        """Queue a discovery for every enabled Full-mode target whose last
        request is older than every_s (or that never had one)."""
        now, queued = self.utcnow(), 0
        for t in self.store.list_targets(enabled_only=True):
            if t.get("mode") != MODE_FULL:
                continue
            last = self.store.list_discovery_requests(host=t["host"], port=t["port"], limit=1)
            if last and (last[0]["status"] in ("queued", "running")
                         or (now - _parse(last[0]["requested_at"])).total_seconds() < self.every_s):
                continue
            self.store.add_discovery_request(t["host"], t["port"], target_id=t["id"])
            queued += 1
            log.info("queued the daily full discovery of %s:%s", t["host"], t["port"])
        return queued

    def run_one(self) -> bool:
        """Run the oldest queued request, if any. True if one ran."""
        req = self.store.claim_discovery_request()
        if req is None:
            return False
        host, port = req["host"], req["port"]
        log.info("full discovery of %s:%s started (request %s)", host, port, req["id"])
        started = self.utcnow()

        def on_start(dst_ip: str) -> None:
            self.store.update_discovery_request(req["id"], dst_ip=dst_ip)

        try:
            dst_ip, src_ip, res, prober = self.runner(host, port, self.options, on_start)
        except KeyboardInterrupt:
            if self.stop_event.is_set():
                self.store.update_discovery_request(req["id"], status="failed", message="stopped by shutdown")
                return True
            raise
        except ProbeError as exc:
            self.store.update_discovery_request(req["id"], status="failed", message=str(exc))
            log.warning("full discovery of %s:%s failed: %s", host, port, exc)
            return True
        except Exception as exc:  # never let one discovery stop the worker
            self.store.update_discovery_request(req["id"], status="failed", message=f"{type(exc).__name__}: {exc}")
            log.error("full discovery of %s:%s failed: %s: %s", host, port, type(exc).__name__, exc)
            return True

        result = to_trace_result(host, dst_ip, src_ip, port, res, prober, self.options.max_ttl, started)
        run_id = self.store.save_result(result)
        target = next((t for t in self.store.list_targets() if t["host"] == host and t["port"] == port), None)
        if target is not None:
            self.store.set_port_map(target["id"], port_map(res, prober), run_id)
        how = "complete" if res.complete else f"stopped early: {', '.join(res.stopped_early)}"
        self.store.update_discovery_request(req["id"], status="done", run_id=run_id, message=how)
        self.done += 1
        log.info("full discovery of %s:%s done: run_id=%s %d routers %d links %d probes %.0fs, %s",
                 host, port, run_id, sum(len(v) for v in res.vertices.values()), len(res.edges),
                 res.probes_sent, res.duration_s, how)
        return True

    def run(self, once: bool = False) -> None:
        try:
            self.recover()
        except StorageError as exc:
            log.error("cannot read requests: %s", exc)
        while not self.stop_event.is_set():
            now = self.clock()
            try:
                if self.last_schedule is None or now - self.last_schedule >= SCHEDULE_EVERY:
                    self.last_schedule = now
                    self.schedule()
                ran = self.run_one()
            except StorageError as exc:
                log.error("storage error: %s", exc)
                ran = False
            if once and not ran:
                return
            if not ran and self.wait(POLL_EVERY):
                return


def _runner(host, port, options, on_start):
    return run_discovery(host, port, options, on_start=on_start)


def parse_args(argv=None, environ: Mapping[str, str] = os.environ) -> argparse.Namespace:
    d = DiscoveryOptions()
    p = argparse.ArgumentParser(prog="pathprobe-discovery",
                                description="Run full discoveries (MDA-Lite) requested in the UI or due daily.")
    p.add_argument("--db", metavar="URL", default=None, help=f"Database URL (default: ${DB_URL_ENV})")
    p.add_argument("--every", type=float, default=DEFAULT_EVERY_S,
                   help=f"Seconds between scheduled discoveries of a Full-mode target (default: {DEFAULT_EVERY_S})")
    p.add_argument("--max-probes", type=int, default=d.max_probes, help=f"Probes per discovery (default: {d.max_probes})")
    p.add_argument("--max-probes-per-hop", type=int, default=d.max_probes_per_hop,
                   help=f"Probes per hop (default: {d.max_probes_per_hop})")
    p.add_argument("--budget", type=float, default=d.budget_s, help=f"Seconds per discovery (default: {d.budget_s:.0f})")
    p.add_argument("--max-ttl", type=int, default=d.max_ttl, help=f"Maximum TTL (default: {d.max_ttl})")
    p.add_argument("--timeout", type=float, default=d.timeout, help=f"Seconds to wait for replies (default: {d.timeout})")
    p.add_argument("--delay", type=float, default=d.delay, help=f"Seconds between sends (default: {d.delay})")
    p.add_argument("--max-pps", type=float, default=float(environ.get(MAX_PPS_ENV) or d.max_pps),
                   help=f"Packets/s to one destination IP (default: ${MAX_PPS_ENV} or {d.max_pps:.0f}, max {MAX_SAFE_PPS:.0f})")
    p.add_argument("--once", action="store_true", help="Run what's queued, then exit")
    args = p.parse_args(argv)
    if not 0 < args.max_pps <= MAX_SAFE_PPS:
        p.error(f"--max-pps must be between 0 and {MAX_SAFE_PPS:.0f}")
    if args.every < 3600:
        p.error("--every must be at least 3600 seconds")
    return args


def main(argv=None, environ: Mapping[str, str] = os.environ) -> None:
    args = parse_args(argv, environ)
    url = args.db or environ.get(DB_URL_ENV)
    if not url:
        print(f"error: no database: pass --db URL or set {DB_URL_ENV}", file=sys.stderr)
        sys.exit(1)
    require_raw_sockets("pathprobe-discovery")
    logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("alembic").setLevel(logging.WARNING)
    try:
        store = open_store(url)
    except StorageError as exc:
        log.error("%s", exc)
        sys.exit(1)
    options = DiscoveryOptions(max_ttl=args.max_ttl, timeout=args.timeout, delay=args.delay, max_pps=args.max_pps,
                               max_probes=args.max_probes, max_probes_per_hop=args.max_probes_per_hop,
                               budget_s=args.budget)
    worker = DiscoveryWorker(store, _runner, options, every_s=args.every)

    def _on_signal(signum, frame) -> None:
        log.info("received %s, shutting down", signal.Signals(signum).name)
        worker.stop()
        tracer.STOP.set()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)
    log.info("starting: up to %d probes / %.0f min per discovery, %.0f packets/s per destination, "
             "Full-mode targets every %.0f h", options.max_probes, options.budget_s / 60, options.max_pps,
             args.every / 3600)
    try:
        worker.run(once=args.once)
    finally:
        store.close()
    log.info("stopped after %d discovery(ies)", worker.done)


if __name__ == "__main__":
    main()
