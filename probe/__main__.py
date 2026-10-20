"""pathprobe CLI.

Sends real packets, so this needs raw-socket privileges: run it with
sudo (see README.md). Only this module and tracer.py/multipath.py
(the network-touching path) require that -- everything else can be
imported and unit tested unprivileged.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import random
import signal
import socket
import sys

from probe import tracer
from probe.models import TraceResult
from probe.multipath import run_multipath
from probe.packets import MAX_PROBE_IDX
from probe.storage import StorageError, open_store

# Rate-safety caps (see README "safety" section). --i-know-what-im-doing
# bypasses them for people who understand the blast radius of a wider scan.
MAX_SAFE_FLOWS = 16
MAX_SAFE_PROBES_PER_HOP = 10


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="pathprobe",
        description="Multi-flow TCP SYN traceroute that maps ECMP paths and flags likely ICMP rate limiting.",
    )
    p.add_argument("dst", help="Destination hostname or IP")
    p.add_argument("--port", type=int, default=443, help="Destination TCP port (default: 443)")
    p.add_argument("--flows", type=int, default=3, help="Number of parallel flows / sports to probe (default: 3)")
    p.add_argument("--probes-per-hop", type=int, default=3, help="Probes sent per TTL per flow (default: 3)")
    p.add_argument("--max-ttl", type=int, default=30, help="Maximum TTL to probe (default: 30)")
    p.add_argument("--timeout", type=float, default=1.0, help="Seconds to wait for replies per hop (default: 1.0)")
    p.add_argument("--delay", type=float, default=0.05, help="Minimum seconds between probe sends, across TTLs too (default: 0.05)")
    p.add_argument("--json", action="store_true", help="Print machine-readable JSON instead of a text summary")
    p.add_argument(
        "--db",
        metavar="URL",
        default=None,
        help="Also save the result to this database, e.g. sqlite:///data/pathprobe.db (default: don't store)",
    )
    p.add_argument(
        "--sport-base",
        type=int,
        default=None,
        help="First source port to use; flow N uses sport_base+N (default: random ephemeral port)",
    )
    p.add_argument(
        "--i-know-what-im-doing",
        action="store_true",
        help=f"Allow --flows above {MAX_SAFE_FLOWS} or --probes-per-hop above {MAX_SAFE_PROBES_PER_HOP}",
    )
    return p.parse_args(argv)


def _apply_safety_caps(args: argparse.Namespace) -> None:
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


def _local_src_ip(dst_ip: str, dport: int) -> str:
    """Figure out which local IP the OS would use to reach dst_ip, without
    actually sending anything (UDP connect() just does route lookup)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((dst_ip, dport))
        return s.getsockname()[0]
    finally:
        s.close()


def _require_root() -> None:
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print(
            "pathprobe needs raw-socket privileges to craft and sniff packets.\n"
            "Re-run with sudo, e.g.:\n"
            f"  sudo pathprobe {' '.join(sys.argv[1:])}",
            file=sys.stderr,
        )
        sys.exit(1)


def _on_sigint(signum, frame) -> None:
    # Scapy's send() swallows KeyboardInterrupt, so also set a flag the
    # tracer checks after every send (see tracer.STOP).
    tracer.STOP.set()
    raise KeyboardInterrupt


def _print_text(result: TraceResult) -> None:
    print(f"pathprobe -> {result.dst_input} ({result.dst}) port {result.port}  [{len(result.flows)} flow(s)]")
    for flow in result.flows:
        status = f"reached ({flow.dest_reply_type})" if flow.reached_destination else "did not reach destination"
        print(f"\nflow sport={flow.sport} dport={flow.dport}  {status}")
        for hop in flow.hops:
            ip = hop.responder_ip or "*"
            rtt = f"{hop.rtt_avg_ms:.1f}ms" if hop.rtt_avg_ms is not None else "-"
            flag = "  [likely rate-limited, not real loss]" if hop.likely_rate_limited else ""
            print(f"  {hop.ttl:>2}  {ip:<16}  rtt={rtt:<9}  loss={hop.loss_pct:>5.1f}%{flag}")
    print(f"\ngraph: {len(result.graph.nodes)} nodes, {len(result.graph.edges)} edges")


def main(argv=None) -> None:
    args = parse_args(argv)
    _apply_safety_caps(args)
    _require_root()

    # Open (and migrate) the store before probing, so a bad --db URL
    # fails fast instead of after a full trace.
    store = None
    if args.db:
        try:
            store = open_store(args.db)
        except StorageError as exc:
            print(f"error: {exc}", file=sys.stderr)
            sys.exit(1)

    try:
        dst_ip = socket.gethostbyname(args.dst)
    except socket.gaierror as exc:
        print(f"error: could not resolve {args.dst!r}: {exc}", file=sys.stderr)
        sys.exit(1)

    src_ip = _local_src_ip(dst_ip, args.port)
    sport_base = args.sport_base if args.sport_base is not None else random.randint(20000, 60000)

    signal.signal(signal.SIGINT, _on_sigint)
    try:
        flows, graph = run_multipath(
            dst_ip=dst_ip,
            dport=args.port,
            flows=args.flows,
            probes_per_hop=args.probes_per_hop,
            max_ttl=args.max_ttl,
            timeout=args.timeout,
            delay=args.delay,
            sport_base=sport_base,
        )
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)

    result = TraceResult(
        timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        src=src_ip,
        dst=dst_ip,
        dst_input=args.dst,
        port=args.port,
        flows=flows,
        graph=graph,
        probes_per_hop=args.probes_per_hop,
        max_ttl=args.max_ttl,
    )

    if args.json:
        print(result.to_json())
    else:
        _print_text(result)

    if store is not None:
        try:
            run_id = store.save_result(result)
        except StorageError as exc:
            print(f"error: {exc}", file=sys.stderr)
            sys.exit(1)
        finally:
            store.close()
        print(f"saved as run {run_id}", file=sys.stderr)


if __name__ == "__main__":
    main()
