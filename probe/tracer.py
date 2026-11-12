"""Run one traceroute flow (one constant 5-tuple, TTL 1..max_ttl).

This is the only module in pathprobe that touches the network. It
sends crafted packets and sniffs replies with Scapy, then hands raw
captures off to the pure functions in packets.py and stats.py to
decide what they mean. Keeping I/O isolated here is what lets
packets.py/stats.py/multipath.py be unit tested without root.

Needs raw-socket privileges on both macOS (BPF, run under sudo) and
Linux (root or CAP_NET_RAW).
"""

from __future__ import annotations

import logging
import random
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from scapy.config import conf
from scapy.layers.l2 import getmacbyip
from scapy.layers.inet import ICMP, TCP, TCPerror
from scapy.sendrecv import AsyncSniffer, send

from probe.models import STATUS_NO_REPLY_FROM_FIRST_HOPS, STATUS_OK, FlowResult, HopStats, ProbeReply
from probe.packets import build_probe, build_rst, classify_reply, new_base_ip_id, new_isn
from probe.stats import build_hop_stats, flag_rate_limited_hops

# Reply types that mean "this probe reached the destination host itself".
DEST_REPLY_TYPES = ("dest_synack", "dest_rst")

# How often to re-check captured replies while waiting out a TTL.
POLL_INTERVAL = 0.015

# Set by the CLI's SIGINT handler. Scapy's send() catches and swallows
# KeyboardInterrupt, so a Ctrl+C that lands mid-send would be lost; we
# re-check this flag after every send and while waiting for replies.
STOP = threading.Event()


_NO_MAC_WARNING = "MAC address to reach destination not found"


class _DropNoMacWarning(logging.Filter):
    """Drops Scapy's "MAC address to reach destination not found"
    warning, which it repeats for every probe while the local network
    is down. local_network_error() reports that case once instead.

    Scapy's own rate limiter (ScapyFreqFilter, added to the same logger
    before ours, so it runs first) rewrites the last warning of a burst
    to "more MAC address ...", so both forms are matched.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        msg = str(record.msg)
        if msg.startswith("more "):
            msg = msg[len("more "):]
        return not msg.startswith(_NO_MAC_WARNING)


logging.getLogger("scapy.runtime").addFilter(_DropNoMacWarning())

# Scapy ARP attempts (2 s timeout each) before the next hop counts as
# unreachable, when the kernel's neighbour table has no valid entry.
ARP_TRIES = 3

# /proc/net/arp flag ATF_COM: the kernel sets it exactly for NUD_VALID
# states (REACHABLE, STALE, DELAY, PROBE, and PERMANENT/NOARP entries),
# and not for INCOMPLETE/FAILED.
_ATF_COM = 0x2


def route_iface(dst_ip: str) -> Optional[str]:
    """The interface the route to dst_ip uses right now (None if unknown).

    The sniffer must listen there: without an iface, Scapy sniffs
    conf.iface, which it picks once at import from the default route.
    After a failover (e.g. route-failover moving the default from ens33
    to a hotspot on ens38) probes went out on the new interface while
    replies were awaited on the old one, so every hop looked silent.
    """
    try:
        iface = conf.route.route(dst_ip)[0]
    except Exception:
        return None
    return iface or None


def refresh_routes() -> None:
    """Re-read the OS routing table into Scapy.

    Scapy reads it once at import, so a long-running process (the
    scheduler, or one started before the network was up) would
    otherwise keep using a stale table after the link changes.
    """
    conf.route.resync()


def kernel_neighbor_mac(ip: str, iface: str, path: str = "/proc/net/arp") -> Optional[str]:
    """The MAC the kernel's neighbour table has for ip on iface, if the
    entry is valid (REACHABLE/STALE/DELAY/PROBE/permanent), else None.

    None too when the table can't be read (e.g. macOS: no /proc).
    """
    try:
        with open(path) as f:
            lines = f.read().splitlines()[1:]  # skip the header
    except OSError:
        return None
    for line in lines:
        fields = line.split()
        if len(fields) < 6 or fields[0] != ip or fields[5] != iface:
            continue
        try:
            flags = int(fields[2], 16)
        except ValueError:
            continue
        mac = fields[3].lower()
        if flags & _ATF_COM and mac != "00:00:00:00:00:00":
            return mac
    return None


def iface_has_carrier(iface: str, sys_class_net: str = "/sys/class/net") -> Optional[bool]:
    """True/False from /sys/class/net/<iface>/carrier, None if unknown
    (no such file, e.g. macOS). Reading it fails with EINVAL while the
    interface is administratively down, which also means no carrier.
    """
    path = f"{sys_class_net}/{iface}/carrier"
    try:
        with open(path) as f:
            return f.read().strip() == "1"
    except FileNotFoundError:
        return None
    except OSError:
        return False


def _seed_scapy_arp_cache(ip: str, mac: str) -> None:
    # The same cache getmacbyip() reads (scapy.layers.l2._arp_cache).
    conf.netcache.arp_cache[ip] = mac


def local_network_error(
    dst_ip: str,
    route: Optional[Callable] = None,
    resolve_mac: Optional[Callable[[str], Optional[str]]] = None,
    kernel_mac: Optional[Callable[[str, str], Optional[str]]] = None,
    carrier: Optional[Callable[[str], Optional[bool]]] = None,
    seed_mac: Optional[Callable[[str, str], None]] = None,
    arp_tries: int = ARP_TRIES,
) -> Optional[str]:
    """Check the probe's own network can reach dst_ip's next hop.

    Returns None if the network looks usable, else a short reason. It
    counts as down only if there is no route, the outgoing interface
    has no carrier, or the kernel's neighbour table has no valid entry
    for the next hop AND Scapy's own ARP fails arp_tries times.

    The kernel table is checked first: Scapy keeps its own ARP cache,
    which starts empty in a new process, and a single unanswered 2 s
    Scapy ARP right after a restart used to mark a working network as
    down. A valid kernel entry is copied into Scapy's cache, so the
    probes go to the gateway's MAC instead of broadcast.

    All lookups default to the real ones and are injectable for tests.
    """
    route = route or conf.route.route
    resolve_mac = resolve_mac or getmacbyip
    kernel_mac = kernel_mac or kernel_neighbor_mac
    carrier = carrier or iface_has_carrier
    seed_mac = seed_mac or _seed_scapy_arp_cache
    try:
        iface, src, gw = route(dst_ip, verbose=0)
    except OSError as exc:
        return f"route lookup for {dst_ip} failed: {exc}"
    # Scapy's "no route" answer is (loopback, "0.0.0.0", "0.0.0.0").
    if src == "0.0.0.0":
        return f"no route to {dst_ip}"
    if carrier(iface) is False:
        return f"no carrier on {iface}"
    next_hop = dst_ip if gw == "0.0.0.0" else gw
    mac = kernel_mac(next_hop, iface)
    if mac is not None:
        seed_mac(next_hop, mac)
        return None
    # getmacbyip follows the route itself, so it ARPs for next_hop.
    for _ in range(arp_tries):
        if resolve_mac(dst_ip) is not None:
            return None
        _raise_if_stopped()
    return f"no ARP reply from next hop {next_hop} on {iface} ({arp_tries} tries, no kernel neighbour entry)"


def _raise_if_stopped() -> None:
    if STOP.is_set():
        raise KeyboardInterrupt


def _wait_until(
    done: Callable[[], bool],
    timeout: float,
    poll_interval: float = POLL_INTERVAL,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> bool:
    """Poll done() until it returns True or `timeout` seconds pass.

    Returns True if done() became true, False on timeout. clock/sleep
    are injectable so this is testable without real waiting.
    """
    deadline = clock() + timeout
    while True:
        if done():
            return True
        remaining = deadline - clock()
        if remaining <= 0:
            return False
        sleep(min(poll_interval, remaining))


class _SendPacer:
    """Keeps at least `delay` seconds between consecutive probe sends.

    One pacer lives for a whole flow, so the spacing also holds across
    TTLs (e.g. with --probes-per-hop 1). clock/sleep are injectable for
    tests.
    """

    def __init__(
        self,
        delay: float,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.delay = delay
        self._clock = clock
        self._sleep = sleep
        self._last_send = None

    def wait(self) -> None:
        """Sleep until `delay` has passed since the previous send, then
        record now as the time of this send."""
        if self._last_send is not None:
            remaining = self._last_send + self.delay - self._clock()
            if remaining > 0:
                self._sleep(remaining)
        self._last_send = self._clock()


class DstRateLimiter:
    """At most max_pps packets per second to one destination IP, counting
    everything this process sends there: probes at every TTL and RSTs
    (docs/multipath-design.md, decision 4). Works across flows and runs,
    on top of each flow's own _SendPacer. clock/sleep are injectable."""

    def __init__(
        self,
        max_pps: float,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.set_rate(max_pps)
        self._clock = clock
        self._sleep = sleep
        self._next: Dict[str, float] = {}

    def set_rate(self, max_pps: float) -> None:
        if max_pps <= 0:
            raise ValueError("max_pps must be positive")
        self.max_pps = max_pps
        self._gap = 1.0 / max_pps

    def wait(self, dst_ip: str) -> None:
        """Sleep until one more packet to dst_ip fits, then count it."""
        now = self._clock()
        at = self._next.get(dst_ip, now)
        if at > now:
            self._sleep(at - now)
            now = at
        self._next[dst_ip] = now + self._gap
        if len(self._next) > 1024:  # forget destinations not probed lately
            self._next = {ip: t for ip, t in self._next.items() if t > now}


# Default per-destination limit for this process; runner.run_once sets
# it from ProbeOptions.max_pps.
DEFAULT_MAX_PPS = 20.0
LIMITER = DstRateLimiter(DEFAULT_MAX_PPS)


def _match_replies(captured, dst_ip, dport, sport, isn, base_id, ttl, sent_times) -> Dict[int, ProbeReply]:
    """Match captured packets to the probes sent at this TTL.

    Returns {idx: ProbeReply} with at most one (the first) reply per
    probe. Pure: works on any list of packets, captured or built.
    """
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
    return replies_by_idx


def _probe_one_ttl(
    dst_ip: str,
    dport: int,
    sport: int,
    isn: int,
    base_id: int,
    ttl: int,
    probes_per_hop: int,
    timeout: float,
    pacer: _SendPacer,
    limiter: Optional[DstRateLimiter] = None,
) -> List[ProbeReply]:
    """Send probes_per_hop SYN probes at a fixed TTL and collect replies.

    One AsyncSniffer runs for the whole batch (covering all probes at
    this TTL plus the wait for replies) instead of one sniffer per
    probe -- cheaper, and it naturally captures ICMP/TCP replies that
    arrive slightly out of order. After the last send we wait until
    every probe has a matched reply or `timeout` passes, whichever
    comes first.
    """
    # Only capture ICMP (from any hop) or TCP from the destination
    # itself, to keep the capture buffer small and relevant.
    bpf_filter = f"icmp or (tcp and host {dst_ip})"
    # Collect packets ourselves via prn: sniffer.results is only filled
    # in after stop(), and we need to look at replies while waiting.
    # promisc=False: replies are addressed to us, and promiscuous mode
    # would need CAP_NET_ADMIN on top of CAP_NET_RAW.
    captured = []
    sniffer = AsyncSniffer(filter=bpf_filter, store=False, prn=captured.append, promisc=False,
                           iface=route_iface(dst_ip))
    sniffer.start()
    sent_times = {}
    try:
        time.sleep(0.05)  # give the sniffer a moment to actually attach

        for idx in range(probes_per_hop):
            pkt = build_probe(dst_ip, dport, sport, ttl, idx, isn, base_id)
            pacer.wait()
            (limiter or LIMITER).wait(dst_ip)
            sent_times[idx] = time.time()
            send(pkt, verbose=False)
            _raise_if_stopped()

        def all_answered() -> bool:
            _raise_if_stopped()
            matched = _match_replies(list(captured), dst_ip, dport, sport, isn, base_id, ttl, sent_times)
            return len(matched) == probes_per_hop

        _wait_until(all_answered, timeout)
    finally:
        if sniffer.running:
            sniffer.stop()

    replies_by_idx = _match_replies(captured, dst_ip, dport, sport, isn, base_id, ttl, sent_times)

    replies = []
    for idx in range(probes_per_hop):
        if idx in replies_by_idx:
            replies.append(replies_by_idx[idx])
        else:
            replies.append(ProbeReply(ttl=ttl, idx=idx, reply_type="timeout"))
    return replies


# --- Batch probing (full discovery, docs/multipath-design.md phase 4b) ------
#
# MDA-Lite probes many (flow, TTL) pairs at once, one probe each, instead
# of one flow through every TTL. Each flow is still one constant 5-tuple
# with a fixed ISN and base IP ID (same design rule as run_flow); the
# caller keeps those per flow for the whole discovery. A batch holds each
# source port at most once, because a destination SYN-ACK / RST doesn't
# carry our IP ID and can only be matched to "the" pending probe of its
# port. Replies are matched by port, then by the decoded IP ID.


@dataclass(frozen=True)
class BatchFlow:
    sport: int
    isn: int
    base_id: int


def _reply_sport(pkt, dport: int) -> Optional[int]:
    """Our source port a captured packet refers to, if any."""
    if TCP in pkt and ICMP not in pkt:
        return int(pkt[TCP].dport) if int(pkt[TCP].sport) == dport else None
    if TCPerror in pkt:
        return int(pkt[TCPerror].sport)
    return None


def match_batch(
    captured, dst_ip: str, dport: int, flows: Dict[int, BatchFlow],
    pending: Dict[int, Tuple[int, int, float]],
) -> Dict[int, ProbeReply]:
    """Match captured packets to a batch. pending: sport -> (ttl, idx,
    send time). Returns sport -> the first matching ProbeReply (with
    rtt_ms). Pure: works on built packets in tests."""
    out: Dict[int, ProbeReply] = {}
    for pkt in captured:
        sport = _reply_sport(pkt, dport)
        if sport is None or sport not in pending or sport in out or sport not in flows:
            continue
        ttl, idx, sent = pending[sport]
        flow = flows[sport]
        reply = classify_reply(pkt, dst_ip, sport, dport, flow.isn, flow.base_id, ttl)
        if reply is None:
            continue
        if reply.idx is None:  # destination reply: the one probe of this port
            reply.idx = idx
        elif reply.ttl != ttl:
            continue  # a late answer to an earlier TTL of this flow
        reply.rtt_ms = (float(pkt.time) - sent) * 1000.0
        out[sport] = reply
    return out


def probe_batch(
    dst_ip: str,
    dport: int,
    flows: Dict[int, BatchFlow],
    pairs: List[Tuple[int, int, int]],
    timeout: float,
    delay: float,
    limiter: Optional[DstRateLimiter] = None,
) -> Dict[Tuple[int, int], ProbeReply]:
    """Send one SYN per (sport, ttl, idx) in pairs and collect replies.
    Every sport at most once per call. Returns (sport, ttl) -> ProbeReply
    for the probes that got one; missing = no reply within `timeout`
    after the last send. SYN-ACKs are answered with a RST, as in
    run_flow."""
    sports = [p[0] for p in pairs]
    if len(set(sports)) != len(sports):
        raise ValueError("probe_batch: each source port at most once per batch")
    bpf_filter = f"icmp or (tcp and host {dst_ip})"
    captured: list = []
    sniffer = AsyncSniffer(filter=bpf_filter, store=False, prn=captured.append, promisc=False,
                           iface=route_iface(dst_ip))
    sniffer.start()
    pending: Dict[int, Tuple[int, int, float]] = {}
    pacer = _SendPacer(delay)
    try:
        time.sleep(0.05)  # give the sniffer a moment to attach
        for sport, ttl, idx in pairs:
            flow = flows[sport]
            pkt = build_probe(dst_ip, dport, sport, ttl, idx, flow.isn, flow.base_id)
            pacer.wait()
            (limiter or LIMITER).wait(dst_ip)
            pending[sport] = (ttl, idx, time.time())
            send(pkt, verbose=False)
            _raise_if_stopped()

        def all_answered() -> bool:
            _raise_if_stopped()
            return len(match_batch(list(captured), dst_ip, dport, flows, pending)) == len(pending)

        _wait_until(all_answered, timeout)
    finally:
        if sniffer.running:
            sniffer.stop()
    matched = match_batch(captured, dst_ip, dport, flows, pending)
    for sport, reply in matched.items():
        if reply.reply_type == "dest_synack":
            flow = flows[sport]
            (limiter or LIMITER).wait(dst_ip)
            send(build_rst(dst_ip, dport, sport, seq=(flow.isn + 1) & 0xFFFFFFFF, ack=0), verbose=False)
    return {(sport, pending[sport][0]): reply for sport, reply in matched.items()}


def run_flow(
    dst_ip: str,
    dport: int,
    sport: int,
    max_ttl: int,
    probes_per_hop: int,
    timeout: float,
    delay: float,
    rng: random.Random = None,
    limiter: Optional[DstRateLimiter] = None,
    isn: Optional[int] = None,
    base_id: Optional[int] = None,
) -> FlowResult:
    """Trace one flow: constant (sport, dport, dst_ip), TTL 1..max_ttl.

    Stops as soon as the destination replies (SYN-ACK or RST), or after
    TTL 2 if neither TTL 1 nor TTL 2 got a single reply (status
    STATUS_NO_REPLY_FROM_FIRST_HOPS): then the problem is right next to
    us and waiting out every remaining TTL tells us nothing. If a
    SYN-ACK comes back we send a RST to close the half-open probe
    cleanly instead of leaving it for the kernel to clean up (see
    README for the kernel's own auto-RST behaviour).
    """
    rng = rng or random.Random()
    # One ISN for the whole flow, so every probe looks like a retransmit
    # of the same SYN to stateful firewalls (see packets.py). A pinned
    # port passes its own, the same on every run.
    isn = new_isn(rng) if isn is None else isn
    base_id = new_base_ip_id(rng) if base_id is None else base_id
    pacer = _SendPacer(delay)

    hops: List[HopStats] = []
    reached = False
    dest_reply_type = None
    status = STATUS_OK

    for ttl in range(1, max_ttl + 1):
        replies = _probe_one_ttl(dst_ip, dport, sport, isn, base_id, ttl, probes_per_hop, timeout, pacer, limiter)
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
                (limiter or LIMITER).wait(dst_ip)
                send(rst, verbose=False)
                _raise_if_stopped()
            break
        if ttl == 2 and all(h.probes_received == 0 for h in hops):
            status = STATUS_NO_REPLY_FROM_FIRST_HOPS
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
        status=status,
    )
    flag_rate_limited_hops(flow.hops, flow.reached_destination)
    return flow
