"""pathprobe CLI.

Sends real packets, so this needs raw-socket privileges: run it with
sudo (see README.md). Only this module, runner.py and
tracer.py/multipath.py (the network-touching path) require that -- everything else can be
imported and unit tested unprivileged.
"""

from __future__ import annotations

import argparse
import signal
import sys

from probe import tracer
from probe.models import STATUS_LOCAL_NETWORK_DOWN, STATUS_OK, TraceResult
from probe.runner import (
    MAX_SAFE_FLOWS,
    MAX_SAFE_PROBES_PER_HOP,
    ProbeError,
    ProbeOptions,
    add_probe_options,
    apply_safety_caps,
    require_raw_sockets,
    run_once,
    sport_range_conflict,
)
from probe.storage import StorageError, open_store


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="pathprobe",
        description="Multi-flow TCP SYN traceroute that maps ECMP paths and flags likely ICMP rate limiting.",
    )
    p.add_argument("dst", help="Destination hostname or IP")
    p.add_argument("--port", type=int, default=443, help="Destination TCP port (default: 443)")
    add_probe_options(p)
    p.add_argument("--quick", action="store_true",
                   help="Quick (adaptive) discovery: 4 flows, 4 more per round while new routers or links "
                        "show up, up to --max-flows, within 60 s (ignores --flows)")
    p.add_argument("--full", action="store_true",
                   help="Full discovery (MDA-Lite): hop by hop until it's 95%% sure every path is found; "
                        "can take minutes; prints routers per TTL and links (not saved)")
    p.add_argument("--max-flows", type=int, default=None,
                   help=f"Flow cap for --quick (default: 16, at most {MAX_SAFE_FLOWS})")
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
        help="First source port to use; flow N uses sport_base+N (default: random, 10000-19999)",
    )
    p.add_argument(
        "--i-know-what-im-doing",
        action="store_true",
        help=f"Allow --flows above {MAX_SAFE_FLOWS} or --probes-per-hop above {MAX_SAFE_PROBES_PER_HOP}",
    )
    return p.parse_args(argv)


def _on_sigint(signum, frame) -> None:
    # Scapy's send() swallows KeyboardInterrupt, so also set a flag the
    # tracer checks after every send (see tracer.STOP).
    tracer.STOP.set()
    raise KeyboardInterrupt


def _print_text(result: TraceResult) -> None:
    print(f"pathprobe -> {result.dst_input} ({result.dst}) port {result.port}  [{len(result.flows)} flow(s)]")
    if result.probe_status != STATUS_OK:
        print(f"probe status: {result.probe_status} ({result.probe_status_reason})")
    for flow in result.flows:
        status = f"reached ({flow.dest_reply_type})" if flow.reached_destination else "did not reach destination"
        if flow.status != STATUS_OK:
            status += f", stopped early: {flow.status}"
        print(f"\nflow sport={flow.sport} dport={flow.dport}  {status}")
        for hop in flow.hops:
            ip = hop.responder_ip or "*"
            rtt = f"{hop.rtt_avg_ms:.1f}ms" if hop.rtt_avg_ms is not None else "-"
            flag = "  [likely rate-limited, not real loss]" if hop.likely_rate_limited else ""
            print(f"  {hop.ttl:>2}  {ip:<16}  rtt={rtt:<9}  loss={hop.loss_pct:>5.1f}%{flag}")
    print(f"\ngraph: {len(result.graph.nodes)} nodes, {len(result.graph.edges)} edges")
    if result.stop_reason:
        print(f"quick: {len(result.flows)} flows, stopped: {result.stop_reason.replace('_', ' ')}")
    if result.duration_s is not None:
        print(f"took {result.duration_s:.1f} s")


def _full_discovery(args) -> None:
    from probe.mda import covering_flows, early_reasons_text
    from probe.runner import DiscoveryOptions, run_discovery

    opts = DiscoveryOptions(max_ttl=args.max_ttl, timeout=args.timeout, delay=args.delay, max_pps=args.max_pps)
    signal.signal(signal.SIGINT, _on_sigint)
    print(f"full discovery -> {args.dst} port {args.port} (up to {opts.max_probes} probes, "
          f"{opts.budget_s / 60:.0f} min, {opts.max_pps:g} packets/s)", file=sys.stderr)
    try:
        dst_ip, src_ip, res, prober = run_discovery(args.dst, args.port, opts)
    except ProbeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)
    print(f"pathprobe --full -> {args.dst} ({dst_ip}) port {args.port}, from {src_ip}")
    for ttl in sorted(res.vertices):
        ips = sorted(res.vertices[ttl]) or ["* (no reply)"]
        print(f"  {ttl:>2}  {len(res.vertices[ttl])} router(s): {', '.join(ips)}")
    print(f"\n{len(res.edges)} links, {res.probes_sent} probes, {res.flows_used} flows, {res.duration_s:.1f} s")
    print("reached the destination" + (f" at TTL {res.dest_ttl}" if res.dest_ttl else "") if res.reached
          else "did not reach the destination")
    if res.stopped_early:
        print(f"stopped early ({early_reasons_text(res)}): there may be more paths")
    else:
        print("complete: 95% sure every path was found")
    ports = sorted(prober.flow(f).sport for f in covering_flows(res))
    print(f"source ports covering every link: {', '.join(map(str, ports))}")


def main(argv=None) -> None:
    args = parse_args(argv)
    apply_safety_caps(args)
    require_raw_sockets()

    # Open (and migrate) the store before probing, so a bad --db URL
    # fails fast instead of after a full trace.
    store = None
    if args.db:
        try:
            store = open_store(args.db)
        except StorageError as exc:
            print(f"error: {exc}", file=sys.stderr)
            sys.exit(1)

    if args.full:
        _full_discovery(args)
        return
    options = ProbeOptions.from_args(args)
    if args.quick:
        if args.max_flows is not None and not 1 <= args.max_flows <= MAX_SAFE_FLOWS:
            print(f"error: --max-flows must be 1-{MAX_SAFE_FLOWS}", file=sys.stderr)
            sys.exit(1)
        options = ProbeOptions.quick(options, args.max_flows)
    conflict = sport_range_conflict()
    if conflict and args.sport_base is None:
        print(f"warning: {conflict}", file=sys.stderr)

    signal.signal(signal.SIGINT, _on_sigint)
    try:
        result = run_once(args.dst, args.port, options, sport_base=args.sport_base)
    except ProbeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        sys.exit(130)
    if result.probe_status == STATUS_LOCAL_NETWORK_DOWN:
        print(f"local network down: {result.probe_status_reason}, skipping {args.dst}", file=sys.stderr)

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
