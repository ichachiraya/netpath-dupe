"""One probe run, shared by the pathprobe CLI and the scheduler.

run_once() is the single place that turns (target, options) into a
TraceResult, so the CLI and the scheduler can't drift apart. It touches
the network (via multipath.run_multipath) and needs root; the option
and safety-cap helpers here do not.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import random
import socket
import sys
import time
from dataclasses import dataclass
from typing import Optional, Tuple

from probe import tracer
from probe.models import (
    STATUS_LOCAL_NETWORK_DOWN,
    STATUS_NO_REPLY_FROM_FIRST_HOPS,
    STATUS_OK,
    PathGraph,
    TraceResult,
)
from probe.multipath import run_multipath, run_quick
from probe.packets import MAX_PROBE_IDX

# Rate-safety caps (see README "safety" section). --i-know-what-im-doing
# bypasses them for people who understand the blast radius of a wider scan.
MAX_SAFE_FLOWS = 16
MAX_SAFE_PROBES_PER_HOP = 10
# Packets per second to one destination IP (tracer.DstRateLimiter).
DEFAULT_MAX_PPS = tracer.DEFAULT_MAX_PPS
MAX_SAFE_PPS = 50.0

# Random source ports (Quick and Fixed, the CLI and the scheduler) come
# from this range, outside the OS ephemeral range (Linux default
# 32768-60999) so they can't collide with the probe host's own
# connections. 20000-32767 is kept for the full-discovery worker
# (docs/multipath-design.md, decision 1). A run uses base..base+flows-1.
SPORT_RANGE = (10000, 19999)
SPORT_BASE_MIN = SPORT_RANGE[0]
SPORT_BASE_MAX = SPORT_RANGE[1] - MAX_SAFE_FLOWS + 1
EPHEMERAL_RANGE_PATH = "/proc/sys/net/ipv4/ip_local_port_range"


class ProbeError(Exception):
    """A run could not start (unresolvable host, no route)."""


@dataclass
class ProbeOptions:
    # Fixed: exactly this many flows. Quick (adaptive=True): the first
    # round's size; then `step` more per round while new routers or
    # links show up, up to max_flows, within budget_s (multipath.run_quick).
    flows: int = 3
    probes_per_hop: int = 3
    max_ttl: int = 30
    timeout: float = 1.0
    delay: float = 0.05
    adaptive: bool = False
    step: int = 4
    max_flows: int = 16
    budget_s: float = 60.0
    max_pps: float = DEFAULT_MAX_PPS
    # Pinned ports from a full discovery's port map: tuple of
    # (sport, isn, base_id, expected path as a tuple of IPs or None).
    # When set, exactly these flows run (no adaptive, no random ports).
    pinned: Optional[tuple] = None

    @property
    def ports_needed(self) -> int:
        """Source ports one run may use (sport_base .. +n-1)."""
        return max(self.flows, self.max_flows) if self.adaptive else self.flows

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> "ProbeOptions":
        return cls(
            flows=args.flows,
            probes_per_hop=args.probes_per_hop,
            max_ttl=args.max_ttl,
            timeout=args.timeout,
            delay=args.delay,
            max_pps=args.max_pps,
        )

    @classmethod
    def quick(cls, base: "ProbeOptions", max_flows: Optional[int] = None) -> "ProbeOptions":
        """Quick (adaptive) options on top of base's probe settings."""
        from probe.targets import DEFAULT_MAX_FLOWS, QUICK_BUDGET_S, QUICK_FIRST, QUICK_STEP

        cap = max_flows or DEFAULT_MAX_FLOWS
        return dataclasses.replace(base, adaptive=True, flows=min(QUICK_FIRST, cap), step=QUICK_STEP,
                                   max_flows=cap, budget_s=QUICK_BUDGET_S)


def add_probe_options(p: argparse.ArgumentParser) -> None:
    """Add the probe-tuning flags shared by every pathprobe command."""
    d = ProbeOptions()
    p.add_argument("--flows", type=int, default=d.flows, help=f"Number of parallel flows / sports to probe (default: {d.flows})")
    p.add_argument("--probes-per-hop", type=int, default=d.probes_per_hop, help=f"Probes sent per TTL per flow (default: {d.probes_per_hop})")
    p.add_argument("--max-ttl", type=int, default=d.max_ttl, help=f"Maximum TTL to probe (default: {d.max_ttl})")
    p.add_argument("--timeout", type=float, default=d.timeout, help=f"Seconds to wait for replies per hop (default: {d.timeout})")
    p.add_argument("--delay", type=float, default=d.delay, help=f"Minimum seconds between probe sends, across TTLs too (default: {d.delay})")
    p.add_argument("--max-pps", type=float, default=d.max_pps,
                   help=f"At most this many packets per second to one destination IP, all flows and runs "
                        f"together (default: {d.max_pps:.0f}, above {MAX_SAFE_PPS:.0f} needs --i-know-what-im-doing)")


def apply_safety_caps(args: argparse.Namespace) -> None:
    # Hard limit, not a safety cap: the probe index is packed into 4 bits
    # of the IP ID (see packets.encode_ip_id), so no override can lift it.
    if args.probes_per_hop > MAX_PROBE_IDX + 1:
        print(f"error: --probes-per-hop cannot exceed {MAX_PROBE_IDX + 1}", file=sys.stderr)
        sys.exit(1)
    if args.max_pps <= 0:
        print("error: --max-pps must be positive", file=sys.stderr)
        sys.exit(1)
    if args.i_know_what_im_doing:
        return
    if args.max_pps > MAX_SAFE_PPS:
        print(f"warning: --max-pps {args.max_pps:g} capped to {MAX_SAFE_PPS:g} (use --i-know-what-im-doing to override)",
              file=sys.stderr)
        args.max_pps = MAX_SAFE_PPS
    if args.flows > MAX_SAFE_FLOWS:
        print(
            f"warning: --flows {args.flows} capped to {MAX_SAFE_FLOWS} (use --i-know-what-im-doing to override)",
            file=sys.stderr,
        )
        args.flows = MAX_SAFE_FLOWS
    if args.probes_per_hop > MAX_SAFE_PROBES_PER_HOP:
        print(
            f"warning: --probes-per-hop {args.probes_per_hop} capped to {MAX_SAFE_PROBES_PER_HOP} "
            "(use --i-know-what-im-doing to override)",
            file=sys.stderr,
        )
        args.probes_per_hop = MAX_SAFE_PROBES_PER_HOP


# Linux ETH_P_ALL: what Scapy's L2 sniffing socket binds to.
_ETH_P_ALL = 0x0003


def _open_close(*socket_args) -> None:
    s = socket.socket(*socket_args)
    s.close()


def raw_socket_error() -> Optional[str]:
    """Try to open the raw sockets Scapy needs and close them again.

    Returns None if they open, else a description of the first one that
    failed. Checking the capability itself (not the uid) lets a non-root
    process with CAP_NET_RAW (e.g. the systemd service) through, while
    root still passes. AF_PACKET is Linux-only; elsewhere (macOS, BPF)
    only the AF_INET raw socket is checked.
    """
    checks = [("AF_INET/SOCK_RAW", (socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP))]
    if hasattr(socket, "AF_PACKET"):
        checks.append(("AF_PACKET/SOCK_RAW", (socket.AF_PACKET, socket.SOCK_RAW, socket.htons(_ETH_P_ALL))))
    for name, socket_args in checks:
        try:
            _open_close(*socket_args)
        except OSError as exc:
            return f"cannot open an {name} socket: {exc.strerror or exc}"
    return None


def require_raw_sockets(prog: str = "pathprobe") -> None:
    error = raw_socket_error()
    if error is None:
        return
    print(
        f"{prog} needs raw-socket privileges to craft and sniff packets ({error}).\n"
        "Re-run with sudo, e.g.:\n"
        f"  sudo {prog} {' '.join(sys.argv[1:])}\n"
        "or grant CAP_NET_RAW (the pathprobe-scheduler systemd unit does this).",
        file=sys.stderr,
    )
    sys.exit(1)


def random_sport_base(rng: Optional[random.Random] = None, ports: int = MAX_SAFE_FLOWS) -> int:
    """A base so that base..base+ports-1 stays inside SPORT_RANGE."""
    return (rng or random).randint(SPORT_RANGE[0], max(SPORT_RANGE[0], SPORT_RANGE[1] - ports + 1))


def ephemeral_range(path: str = EPHEMERAL_RANGE_PATH) -> Optional[Tuple[int, int]]:
    """The OS's ephemeral port range, or None if unknown (not Linux)."""
    try:
        with open(path) as f:
            lo, hi = (int(x) for x in f.read().split()[:2])
        return lo, hi
    except (OSError, ValueError):
        return None


def sport_range_conflict(path: str = EPHEMERAL_RANGE_PATH) -> Optional[str]:
    """A message if SPORT_RANGE overlaps the OS ephemeral range, else None."""
    eph = ephemeral_range(path)
    if eph is None or eph[1] < SPORT_RANGE[0] or SPORT_RANGE[1] < eph[0]:
        return None
    return (f"probe source ports {SPORT_RANGE[0]}-{SPORT_RANGE[1]} overlap the OS ephemeral range "
            f"{eph[0]}-{eph[1]} ({path}); probes could collide with this host's own connections")


def _local_src_ip(dst_ip: str, dport: int) -> str:
    """Figure out which local IP the OS would use to reach dst_ip, without
    actually sending anything (UDP connect() just does route lookup)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((dst_ip, dport))
        return s.getsockname()[0]
    finally:
        s.close()


def run_once(dst: str, port: int, options: ProbeOptions, sport_base: Optional[int] = None) -> TraceResult:
    """Resolve dst, trace it with options and return the TraceResult.

    Scapy's routing table is refreshed first, and if the local network
    can't reach dst (no route, next-hop MAC unresolved) nothing is
    probed: the result has probe_status STATUS_LOCAL_NETWORK_DOWN, the
    reason in probe_status_reason, and no flows.

    sport_base=None picks a fresh random one. Raises ProbeError if dst
    doesn't resolve, KeyboardInterrupt if tracer.STOP is set mid-run.
    """
    try:
        dst_ip = socket.gethostbyname(dst)
    except socket.gaierror as exc:
        raise ProbeError(f"could not resolve {dst!r}: {exc}") from exc

    tracer.refresh_routes()
    down_reason = tracer.local_network_error(dst_ip)
    if down_reason is not None:
        try:
            src_ip = _local_src_ip(dst_ip, port)
        except OSError:
            src_ip = "0.0.0.0"
        return _result(dst, dst_ip, src_ip, port, options, [], PathGraph(),
                       STATUS_LOCAL_NETWORK_DOWN, down_reason)

    try:
        src_ip = _local_src_ip(dst_ip, port)
    except OSError as exc:
        raise ProbeError(f"no route to {dst_ip}: {exc}") from exc
    if sport_base is None:
        sport_base = random_sport_base(ports=options.ports_needed)

    tracer.LIMITER.set_rate(options.max_pps)
    started = time.monotonic()
    stop_reason = None
    stale: list = []
    if options.pinned:
        flows, graph, stale = run_pinned(dst_ip, port, options)
    elif options.adaptive:
        flows, graph, stop_reason = run_quick(
            dst_ip=dst_ip,
            dport=port,
            probes_per_hop=options.probes_per_hop,
            max_ttl=options.max_ttl,
            timeout=options.timeout,
            delay=options.delay,
            sport_base=sport_base,
            first=options.flows,
            step=options.step,
            max_flows=options.max_flows,
            budget_s=options.budget_s,
        )
    else:
        flows, graph = run_multipath(
            dst_ip=dst_ip,
            dport=port,
            flows=options.flows,
            probes_per_hop=options.probes_per_hop,
            max_ttl=options.max_ttl,
            timeout=options.timeout,
            delay=options.delay,
            sport_base=sport_base,
        )
    status, reason = STATUS_OK, None
    if flows and all(f.status == STATUS_NO_REPLY_FROM_FIRST_HOPS for f in flows):
        status, reason = STATUS_NO_REPLY_FROM_FIRST_HOPS, "no reply at TTL 1 or 2 on any flow"
    result = _result(dst, dst_ip, src_ip, port, options, flows, graph, status, reason)
    result.stop_reason = stop_reason
    result.duration_s = round(time.monotonic() - started, 2)
    result.port_map_stale = stale
    return result


def path_changed(expected, hops) -> bool:
    """A pinned flow no longer takes its mapped path: some TTL where both
    the map and this run got an answer shows a different router, or the
    destination answered at a different TTL. Silent hops on either side
    don't count (they say nothing about the path)."""
    got = {h.ttl: h.responder_ip for h in hops if h.responder_ip}
    want = {t + 1: ip for t, ip in enumerate(expected) if ip}
    if any(ip != want[t] for t, ip in got.items() if t in want):
        return True
    dst = expected[-1] if expected else None
    want_dest = max((t for t, ip in want.items() if ip == dst), default=None) if dst else None
    got_dest = min((t for t, ip in got.items() if ip == dst), default=None) if dst else None
    return want_dest is not None and got_dest is not None and want_dest != got_dest


def run_pinned(dst_ip: str, port: int, options: ProbeOptions, trace_flow=None):
    """One flow per pinned port, each with the port's own ISN and base IP
    ID. Returns (flows, graph, stale sports)."""
    import time as _time

    from probe.models import FLOW_KIND_PINNED
    from probe.multipath import build_graph
    from probe.tracer import run_flow

    trace_flow = trace_flow or run_flow
    flows, stale = [], []
    for i, (sport, isn, base_id, expected) in enumerate(options.pinned):
        if i:
            _time.sleep(options.delay)
        flow = trace_flow(dst_ip=dst_ip, dport=port, sport=sport, max_ttl=options.max_ttl,
                          probes_per_hop=options.probes_per_hop, timeout=options.timeout, delay=options.delay,
                          isn=isn, base_id=base_id)
        flow.kind = FLOW_KIND_PINNED
        flows.append(flow)
        if path_changed(list(expected), flow.hops):
            stale.append(sport)
    return flows, build_graph(flows), stale


@dataclass
class DiscoveryOptions:
    """Caps for a full discovery (docs/multipath-design.md, phase 4)."""
    max_ttl: int = 30
    timeout: float = 1.0
    delay: float = 0.05
    max_pps: float = DEFAULT_MAX_PPS
    max_probes: int = 5000
    max_probes_per_hop: int = 400
    budget_s: float = 1200.0


def run_discovery(dst: str, port: int, options: DiscoveryOptions, sport_start: Optional[int] = None,
                  on_start=None):
    """Full discovery (MDA-Lite) of dst:port on the real network.

    Returns (dst_ip, src_ip, DiscoveryResult, BatchProber), or raises
    ProbeError if dst doesn't resolve or the local network can't reach
    it (nothing is probed then). Needs raw sockets, like run_once; this
    and run_once are the only code that probes (CLAUDE.md "one probe
    path": discovery has its own result type, so its own entry point).
    """
    from probe.discovery import BatchProber
    from probe.mda import mda_lite

    try:
        dst_ip = socket.gethostbyname(dst)
    except socket.gaierror as exc:
        raise ProbeError(f"could not resolve {dst!r}: {exc}") from exc
    tracer.refresh_routes()
    down = tracer.local_network_error(dst_ip)
    if down is not None:
        raise ProbeError(f"local network down: {down}")
    try:
        src_ip = _local_src_ip(dst_ip, port)
    except OSError as exc:
        raise ProbeError(f"no route to {dst_ip}: {exc}") from exc
    if on_start is not None:
        on_start(dst_ip)  # e.g. tell the scheduler which IP is busy
    tracer.LIMITER.set_rate(options.max_pps)
    prober = BatchProber(dst_ip, port, timeout=options.timeout, delay=options.delay, sport_start=sport_start)
    result = mda_lite(prober, dst_ip, max_ttl=options.max_ttl, max_probes=options.max_probes,
                      max_probes_per_hop=options.max_probes_per_hop, budget_s=options.budget_s)
    return dst_ip, src_ip, result, prober


def _result(dst, dst_ip, src_ip, port, options, flows, graph, status, reason) -> TraceResult:
    return TraceResult(
        mode="pinned" if options.pinned else "quick" if options.adaptive else "fixed",
        timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        src=src_ip,
        dst=dst_ip,
        dst_input=dst,
        port=port,
        flows=flows,
        graph=graph,
        probes_per_hop=options.probes_per_hop,
        max_ttl=options.max_ttl,
        probe_status=status,
        probe_status_reason=reason,
    )
