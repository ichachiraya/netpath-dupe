"""Pure statistics: per-hop RTT/loss aggregation and the rate-limit heuristic.

No I/O, no Scapy. Takes the raw ProbeReply list tracer.py collected for
one TTL and turns it into a HopStats; takes a whole flow's HopStats
list and flags likely-rate-limited hops.
"""

from __future__ import annotations

from typing import List, Optional

from probe.models import HopStats, ProbeReply


def rtt_stats(rtts_ms: List[float]) -> tuple:
    """Return (min, avg, max) of a list of RTTs, or (None, None, None)
    if the list is empty (every probe at this hop timed out)."""
    if not rtts_ms:
        return (None, None, None)
    return (min(rtts_ms), sum(rtts_ms) / len(rtts_ms), max(rtts_ms))


def loss_pct(sent: int, received: int) -> float:
    """Percentage of probes at a hop that got no reply at all."""
    if sent == 0:
        return 0.0
    return round(100.0 * (sent - received) / sent, 1)


def build_hop_stats(ttl: int, replies: List[ProbeReply], probes_sent: int) -> HopStats:
    """Turn one TTL's raw ProbeReply list (including timeouts) into a HopStats."""
    answered = [r for r in replies if r.reply_type != "timeout"]
    rtts = [r.rtt_ms for r in answered if r.rtt_ms is not None]
    responders = []
    for r in answered:
        if r.responder_ip and r.responder_ip not in responders:
            responders.append(r.responder_ip)
    rtt_min, rtt_avg, rtt_max = rtt_stats(rtts)
    return HopStats(
        ttl=ttl,
        probes_sent=probes_sent,
        probes_received=len(answered),
        responder_ip=responders[0] if responders else None,
        distinct_responders=responders,
        rtt_min_ms=rtt_min,
        rtt_avg_ms=rtt_avg,
        rtt_max_ms=rtt_max,
        loss_pct=loss_pct(probes_sent, len(answered)),
    )


def flag_rate_limited_hops(hops: List[HopStats], reached_destination: bool) -> None:
    """Mark hops whose loss looks like ICMP-generation rate limiting
    rather than real packet loss.

    The signature we look for: a hop has *partial* loss (some probes
    answered, some didn't -- 0% and 100% are not this pattern), and a
    later hop in the same flow shows lower loss than this one. If the
    router were actually dropping our probe packets, later hops
    would see the same or worse loss (or the flow would die there).
    Seeing the loss "heal" downstream instead means this router simply
    deprioritizes *generating* ICMP time-exceeded replies under load,
    while still forwarding the actual packets fine -- classic
    ICMP rate limiting, not a lossy or filtering link.

    A flow that reaches the destination is required too: it confirms
    the packets that this hop supposedly "lost" did, in fact, get
    through to the end of the path.

    Mutates `hops` in place (sets .likely_rate_limited).
    """
    if not reached_destination:
        return
    for i, hop in enumerate(hops):
        if hop.loss_pct <= 0.0 or hop.loss_pct >= 100.0:
            continue
        later_hops = hops[i + 1 :]
        if any(h.loss_pct < hop.loss_pct for h in later_hops):
            hop.likely_rate_limited = True
