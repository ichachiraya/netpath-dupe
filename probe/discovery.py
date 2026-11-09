"""Full discovery on the real network: the Prober that MDA-Lite
(probe/mda.py) calls, on top of tracer.probe_batch (phase 4b).

MDA-Lite numbers flows 0, 1, 2, ...; here each becomes a source port in
DISCOVERY_SPORT_RANGE (the discovery worker's range, outside the main
scheduler's 10000-19999 and the OS ephemeral range), with its own fixed
ISN and base IP ID for the whole discovery (CLAUDE.md design rule: a
flow looks like one TCP stack's SYN and its retransmits).
"""

from __future__ import annotations

import datetime
import random
from collections import defaultdict
from typing import Callable, Dict, List, Optional, Tuple

from probe import tracer
from probe.mda import DiscoveryResult, covering_flows
from probe.models import FLOW_KIND_DISCOVERY, FlowResult, HopStats, TraceResult
from probe.multipath import build_graph
from probe.packets import MAX_PROBE_IDX, new_base_ip_id, new_isn

DISCOVERY_SPORT_RANGE = (20000, 32767)


class BatchProber:
    """mda.Prober over tracer.probe_batch. `probe` is injectable for tests."""

    def __init__(
        self,
        dst_ip: str,
        dport: int,
        timeout: float = 1.0,
        delay: float = 0.05,
        rng: Optional[random.Random] = None,
        sport_start: Optional[int] = None,
        probe: Callable[..., Dict] = None,
    ) -> None:
        self.dst_ip, self.dport, self.timeout, self.delay = dst_ip, dport, timeout, delay
        self.rng = rng or random.Random()
        lo, hi = DISCOVERY_SPORT_RANGE
        self.start = sport_start if sport_start is not None else self.rng.randint(lo, hi)
        self.probe = probe or tracer.probe_batch
        self.flows: Dict[int, tracer.BatchFlow] = {}
        self.attempts: Dict[Tuple[int, int], int] = defaultdict(int)
        # (flow, ttl) -> RTT in ms of the reply, for the stored result.
        self.rtts: Dict[Tuple[int, int], float] = {}
        # (flow, ttl) -> reply type ("hop", "dest_synack", ...).
        self.types: Dict[Tuple[int, int], str] = {}

    def sport_of(self, flow: int) -> int:
        lo, hi = DISCOVERY_SPORT_RANGE
        return lo + (self.start - lo + flow) % (hi - lo + 1)

    def flow(self, flow: int) -> tracer.BatchFlow:
        if flow not in self.flows:
            self.flows[flow] = tracer.BatchFlow(self.sport_of(flow), new_isn(self.rng), new_base_ip_id(self.rng))
        return self.flows[flow]

    def __call__(self, batch: List[Tuple[int, int]]) -> Dict[Tuple[int, int], Optional[str]]:
        out: Dict[Tuple[int, int], Optional[str]] = {}
        remaining = list(dict.fromkeys(batch))
        while remaining:
            # Each source port at most once per probe_batch call.
            now, later, used = [], [], set()
            for f, t in remaining:
                (later if f in used else now).append((f, t))
                used.add(f)
            pairs = []
            for f, t in now:
                idx = self.attempts[(f, t)] % (MAX_PROBE_IDX + 1)  # a resend is a new probe
                self.attempts[(f, t)] += 1
                pairs.append((self.flow(f).sport, t, idx))
            by_sport = {self.flow(f).sport: f for f, _t in now}
            got = self.probe(self.dst_ip, self.dport, {self.flow(f).sport: self.flow(f) for f, _t in now},
                             pairs, self.timeout, self.delay)
            for (sport, t), reply in got.items():
                f = by_sport[sport]
                out[(f, t)] = reply.responder_ip
                if reply.rtt_ms is not None:
                    self.rtts[(f, t)] = reply.rtt_ms
                self.types[(f, t)] = reply.reply_type
            for p in now:
                out.setdefault(p, None)
            remaining = later
        return out


def to_trace_result(dst: str, dst_ip: str, src_ip: str, port: int, res: DiscoveryResult,
                    prober: BatchProber, max_ttl: int, started: datetime.datetime) -> TraceResult:
    """A discovery as a stored run (mode "full"): one flow per probed
    port with its probed TTLs (kind "discovery", so it never counts for
    transit likelihood), plus the summary in TraceResult.discovery."""
    flows = []
    for f in sorted({f for (f, _t) in res.replies}):
        bf = prober.flow(f)
        hops = []
        for t in sorted(t for (g, t) in res.replies if g == f):
            ip = res.replies[(f, t)]
            sent = max(1, prober.attempts.get((f, t), 1))
            rtt = prober.rtts.get((f, t))
            hops.append(HopStats(ttl=t, probes_sent=sent, probes_received=1 if ip else 0, responder_ip=ip,
                                 distinct_responders=[ip] if ip else [], rtt_min_ms=rtt, rtt_avg_ms=rtt,
                                 rtt_max_ms=rtt, loss_pct=round(100.0 * (sent - (1 if ip else 0)) / sent, 1)))
        last = hops[-1] if hops else None
        reached = bool(last and last.responder_ip == dst_ip)
        flows.append(FlowResult(
            sport=bf.sport, dport=port, dst_ip=dst_ip, isn=bf.isn, base_ip_id=bf.base_id, hops=hops,
            reached_destination=reached, kind=FLOW_KIND_DISCOVERY,
            dest_reply_type=prober.types.get((f, last.ttl)) if reached else None,
        ))
    return TraceResult(
        timestamp=started.isoformat(), src=src_ip, dst=dst_ip, dst_input=dst, port=port, flows=flows,
        graph=build_graph(flows), probes_per_hop=None, max_ttl=max_ttl, mode="full",
        stop_reason="complete" if res.complete else "stopped_early", duration_s=res.duration_s,
        discovery={
            "complete": res.complete, "stopped_early": list(res.stopped_early),
            "flagged_ttls": dict(res.flagged_ttls), "probes_sent": res.probes_sent,
            "flows_used": res.flows_used, "ports": sorted(prober.flow(f).sport for f in covering_flows(res)),
        },
    )


def port_map(res: DiscoveryResult, prober: BatchProber):
    """The covering flows as a port map: what pinned normal runs reuse
    (same port, ISN and base IP ID) and the path each should take."""
    return [{"sport": prober.flow(f).sport, "isn": prober.flow(f).isn, "base_id": prober.flow(f).base_id,
             "path": res.flow_path(f)} for f in covering_flows(res)]
