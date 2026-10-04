"""Run one traceroute flow (one constant 5-tuple, TTL 1..max_ttl).

This is the only module in pathprobe that touches the network. It
sends crafted packets and sniffs replies with Scapy, then hands raw
captures off to the pure functions in packets.py and stats.py to
decide what they mean. Keeping I/O isolated here is what lets
packets.py/stats.py/multipath.py be unit tested without root.

Needs raw-socket privileges (run under sudo) on both macOS (BPF) and
Linux.
"""

from __future__ import annotations

import random
import time
from typing import List

from scapy.sendrecv import AsyncSniffer, send

from probe.models import FlowResult, HopStats, ProbeReply
from probe.packets import build_probe, build_rst, classify_reply, new_base_ip_id, new_isn
from probe.stats import build_hop_stats, flag_rate_limited_hops

# Reply types that mean "this probe reached the destination host itself".
DEST_REPLY_TYPES = ("dest_synack", "dest_rst")


def _probe_one_ttl(
    dst_ip: str,
    dport: int,
    sport: int,
    isn: int,
    base_id: int,
    ttl: int,
    probes_per_hop: int,
    timeout: float,
    delay: float,
) -> List[ProbeReply]:
    """Send probes_per_hop SYN probes at a fixed TTL and collect replies.

    One AsyncSniffer runs for the whole batch (covering all probes at
    this TTL plus the final timeout window) instead of one sniffer per
    probe -- cheaper, and it naturally captures ICMP/TCP replies that
    arrive slightly out of order.
    """
    # Only capture ICMP (from any hop) or TCP from the destination
    # itself, to keep the capture buffer small and relevant.
    bpf_filter = f"icmp or (tcp and host {dst_ip})"
    sniffer = AsyncSniffer(filter=bpf_filter, store=True)
    sniffer.start()
    time.sleep(0.05)  # give the sniffer a moment to actually attach

    sent_times = {}
    for idx in range(probes_per_hop):
        pkt = build_probe(dst_ip, dport, sport, ttl, idx, isn, base_id)
        sent_times[idx] = time.time()
        send(pkt, verbose=False)
        if idx < probes_per_hop - 1:
            time.sleep(delay)

    time.sleep(timeout)
    sniffer.stop()
    captured = sniffer.results or []

    replies_by_idx = {}
    for pkt in captured:
        classified = classify_reply(pkt, dst_ip, sport, dport, isn, base_id, ttl)
        if classified is None:
            continue
        if classified.idx is None:
            # Destination reply: every probe has the same seq and the
            # reply doesn't echo our IP ID, so pin it to the earliest
            # still-unanswered probe that was sent before it arrived.
            classified.idx = next(
                (i for i in sorted(sent_times) if i not in replies_by_idx and sent_times[i] <= float(pkt.time)),
                None,
            )
            if classified.idx is None:
                continue
        if classified.ttl != ttl or classified.idx not in sent_times:
            continue
        if classified.idx in replies_by_idx:
            continue  # keep the first (fastest) reply for this idx
        classified.rtt_ms = (float(pkt.time) - sent_times[classified.idx]) * 1000.0
        replies_by_idx[classified.idx] = classified

    replies = []
    for idx in range(probes_per_hop):
        if idx in replies_by_idx:
            replies.append(replies_by_idx[idx])
        else:
            replies.append(ProbeReply(ttl=ttl, idx=idx, reply_type="timeout"))
    return replies


def run_flow(
    dst_ip: str,
    dport: int,
    sport: int,
    max_ttl: int,
    probes_per_hop: int,
    timeout: float,
    delay: float,
    rng: random.Random = None,
) -> FlowResult:
    """Trace one flow: constant (sport, dport, dst_ip), TTL 1..max_ttl.

    Stops as soon as the destination replies (SYN-ACK or RST). If a
    SYN-ACK comes back we send a RST to close the half-open probe
    cleanly instead of leaving it for the kernel to clean up (see
    README for the kernel's own auto-RST behaviour).
    """
    rng = rng or random.Random()
    # One ISN for the whole flow, so every probe looks like a retransmit
    # of the same SYN to stateful firewalls (see packets.py).
    isn = new_isn(rng)
    base_id = new_base_ip_id(rng)

    hops: List[HopStats] = []
    reached = False
    dest_reply_type = None

    for ttl in range(1, max_ttl + 1):
        replies = _probe_one_ttl(dst_ip, dport, sport, isn, base_id, ttl, probes_per_hop, timeout, delay)
        hop = build_hop_stats(ttl, replies, probes_per_hop)
        hops.append(hop)

        dest_reply = next((r for r in replies if r.reply_type in DEST_REPLY_TYPES), None)
        if dest_reply is not None:
            reached = True
            dest_reply_type = dest_reply.reply_type
            if dest_reply_type == "dest_synack":
                # The destination's SYN-ACK acked isn + 1, so that
                # value is what it now expects as our next seq -- use
                # it as the RST's seq so the reset lands in-window.
                rst = build_rst(dst_ip, dport, sport, seq=(isn + 1) & 0xFFFFFFFF, ack=0)
                send(rst, verbose=False)
            break

    flow = FlowResult(
        sport=sport,
        dport=dport,
        dst_ip=dst_ip,
        isn=isn,
        base_ip_id=base_id,
        hops=hops,
        reached_destination=reached,
        dest_reply_type=dest_reply_type,
    )
    flag_rate_limited_hops(flow.hops, flow.reached_destination)
    return flow
