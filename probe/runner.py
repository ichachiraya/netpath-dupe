"""One probe run, shared by the pathprobe CLI and the scheduler.

run_once() is the single place that turns (target, options) into a
TraceResult, so the CLI and the scheduler can't drift apart. It touches
the network (via multipath.run_multipath) and needs root; the option
and safety-cap helpers here do not.
"""

from __future__ import annotations

import argparse
import datetime
import random
import socket
import sys
from dataclasses import dataclass
from typing import Optional

from probe import tracer
from probe.models import (
    STATUS_LOCAL_NETWORK_DOWN,
    STATUS_NO_REPLY_FROM_FIRST_HOPS,
    STATUS_OK,
    PathGraph,
    TraceResult,
)
from probe.multipath import run_multipath
from probe.packets import MAX_PROBE_IDX

# Rate-safety caps (see README "safety" section). --i-know-what-im-doing
# bypasses them for people who understand the blast radius of a wider scan.
MAX_SAFE_FLOWS = 16
MAX_SAFE_PROBES_PER_HOP = 10

# Random source port bases are drawn from this range.
SPORT_BASE_MIN = 20000
SPORT_BASE_MAX = 60000


class ProbeError(Exception):
    """A run could not start (unresolvable host, no route)."""


@dataclass
class ProbeOptions:
    flows: int = 3
    probes_per_hop: int = 3
    max_ttl: int = 30
    timeout: float = 1.0
    delay: float = 0.05

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> "ProbeOptions":
        return cls(
            flows=args.flows,
            probes_per_hop=args.probes_per_hop,
            max_ttl=args.max_ttl,
            timeout=args.timeout,
            delay=args.delay,
        )


def add_probe_options(p: argparse.ArgumentParser) -> None:
    """Add the probe-tuning flags shared by every pathprobe command."""
    d = ProbeOptions()
    p.add_argument("--flows", type=int, default=d.flows, help=f"Number of parallel flows / sports to probe (default: {d.flows})")
    p.add_argument("--probes-per-hop", type=int, default=d.probes_per_hop, help=f"Probes sent per TTL per flow (default: {d.probes_per_hop})")
    p.add_argument("--max-ttl", type=int, default=d.max_ttl, help=f"Maximum TTL to probe (default: {d.max_ttl})")
    p.add_argument("--timeout", type=float, default=d.timeout, help=f"Seconds to wait for replies per hop (default: {d.timeout})")
    p.add_argument("--delay", type=float, default=d.delay, help=f"Minimum seconds between probe sends, across TTLs too (default: {d.delay})")


def apply_safety_caps(args: argparse.Namespace) -> None:
    # Hard limit, not a safety cap: the probe index is packed into 4 bits
    # of the IP ID (see packets.encode_ip_id), so no override can lift it.
    if args.probes_per_hop > MAX_PROBE_IDX + 1:
        print(f"error: --probes-per-hop cannot exceed {MAX_PROBE_IDX + 1}", file=sys.stderr)
        sys.exit(1)
    if args.i_know_what_im_doing:
        return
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


def random_sport_base(rng: Optional[random.Random] = None) -> int:
    return (rng or random).randint(SPORT_BASE_MIN, SPORT_BASE_MAX)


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
        sport_base = random_sport_base()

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
    return _result(dst, dst_ip, src_ip, port, options, flows, graph, status, reason)


def _result(dst, dst_ip, src_ip, port, options, flows, graph, status, reason) -> TraceResult:
    return TraceResult(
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
