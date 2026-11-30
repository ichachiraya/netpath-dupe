"""Full discovery: MDA-Lite (docs/multipath-design.md, phase 4a).

Finds, hop by hop, every next hop of every router with a stated
confidence, instead of a fixed or adaptive number of flows. Pure: all
probing goes through a `Prober` (a function that probes a batch of
(flow, ttl) pairs), so the algorithm is tested against a simulated
network (probe/mda_sim.py) without root. Phase 4b gives it a real
prober; phase 4c runs it in its own worker.

Background (sources in docs/multipath-design.md):

- Stopping points: to be 1 - eps sure that a router has no k-th next hop
  after seeing k - 1 of them, it needs n_k probes in total, with
  n_k = ceil(ln(eps / k) / ln((k - 1) / k)) (Diamond-Miner's
  `stopping_point`). eps = 0.05 gives the per-hop 95% table of Augustin
  et al., IMC 2007 (6, 11, 16, 21, 27, ...). Spreading 5% over a whole
  path of ~13 routers, eps = 1 - 0.95^(1/13) = 0.0039, gives the
  Veitch et al. (INFOCOM 2009) values MDA-Lite uses (9, 17, 25, 33, ...).
  NODE_EPS is the latter.
- MDA-Lite (Vermeulen et al., IMC 2018): probe hop by hop with new
  flow IDs, assuming load balancers split evenly ("uniform") and paths
  don't cross-link between two hops ("unmeshed"); check both
  assumptions and switch to the full MDA where they fail. Full MDA is
  phase 4d; until then a failed check marks the result "stopped early:
  there may be more paths" and probing continues hop by hop.

A flow is an abstract integer here (0, 1, 2, ...); the caller maps it to
a source port. Flows are reused across hops, so each flow traced at two
consecutive TTLs reveals one link.
"""

from __future__ import annotations

import math
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

# A batch of (flow, ttl) -> responder IP, or None for no reply. The
# destination answers with its own IP at its TTL and at every larger TTL.
Prober = Callable[[List[Tuple[int, int]]], Dict[Tuple[int, int], Optional[str]]]

GLOBAL_CONFIDENCE = 0.95
NODE_BUDGET = 13
NODE_EPS = 1 - GLOBAL_CONFIDENCE ** (1 / NODE_BUDGET)  # ~0.0039
# Meshing test: flows traced per router at a hop (MDA-Lite's phi).
PHI = 2
# Lost probes are sent again (MDA retransmits non-responses).
RETRIES = 2
# Stop after this many hops in a row where nothing answered.
GAP_LIMIT = 3

# Why a discovery stopped early (DiscoveryResult.stopped_early). Any of
# these means "there may be more paths than were found".
EARLY_PROBE_CAP = "probe_cap"          # max_probes for the whole run used up
EARLY_HOP_CAP = "hop_cap"              # max_probes_per_hop used up at some hop
EARLY_TIME_BUDGET = "time_budget"      # budget_s used up
EARLY_MESHED = "meshed"                # paths cross-link between two hops
EARLY_NON_UNIFORM = "non_uniform"      # a balancer doesn't split evenly
EARLY_SILENT = "silent_hops"           # GAP_LIMIT silent hops in a row
EARLY_MAX_TTL = "max_ttl"              # reached max_ttl before the destination


def stopping_point(k: int, eps: float = NODE_EPS) -> int:
    """Probes needed in total so that, if a router had k next hops, the
    chance of having seen only k - 1 of them is below eps. k >= 1;
    n_1 = 0 (nothing to rule out before the first probe)."""
    if k < 1 or not 0 < eps < 1:
        raise ValueError("need k >= 1 and 0 < eps < 1")
    if k == 1:
        return 0
    return math.ceil(math.log(eps / k) / math.log((k - 1) / k))


def probes_needed(seen: int, eps: float = NODE_EPS) -> int:
    """Probes needed at a hop where `seen` distinct routers answered so
    far: enough to rule out one more."""
    return stopping_point(max(seen, 1) + 1, eps)


@dataclass
class DiscoveryResult:
    dst_ip: str
    # (flow, ttl) -> responder IP or None, for every probe that got a
    # final answer (after retries).
    replies: Dict[Tuple[int, int], Optional[str]] = field(default_factory=dict)
    # TTL -> responder IPs seen at that TTL.
    vertices: Dict[int, Set[str]] = field(default_factory=dict)
    # (ttl, from_ip, to_ip): from_ip answered at ttl, to_ip at ttl + 1, on one flow.
    edges: Set[Tuple[int, str, str]] = field(default_factory=set)
    reached: bool = False
    dest_ttl: Optional[int] = None
    probes_sent: int = 0
    flows_used: int = 0
    duration_s: float = 0.0
    # EARLY_* reasons, in the order they happened; empty = complete.
    stopped_early: List[str] = field(default_factory=list)
    # TTLs where the meshed / non-uniform checks failed.
    flagged_ttls: Dict[str, List[int]] = field(default_factory=dict)

    @property
    def complete(self) -> bool:
        return not self.stopped_early

    def flow_path(self, flow: int) -> List[Optional[str]]:
        """The responders one flow got, TTL 1 up to the last it was probed at."""
        ttls = [t for (f, t) in self.replies if f == flow]
        return [self.replies.get((flow, t)) for t in range(1, max(ttls) + 1)] if ttls else []


class _Budget:
    def __init__(self, max_probes: int, budget_s: float, clock: Callable[[], float]):
        self.max_probes, self.budget_s, self.clock = max_probes, budget_s, clock
        self.start = clock()

    def time_left(self) -> bool:
        return self.clock() - self.start < self.budget_s


def mda_lite(
    prober: Prober,
    dst_ip: str,
    max_ttl: int = 30,
    eps: float = NODE_EPS,
    max_probes: int = 5000,
    max_probes_per_hop: int = 400,
    budget_s: float = 1200.0,
    phi: int = PHI,
    retries: int = RETRIES,
    clock: Callable[[], float] = time.monotonic,
) -> DiscoveryResult:
    """Discover the paths to dst_ip with MDA-Lite. Never raises for a
    network that misbehaves; caps and failed checks end up in
    result.stopped_early."""
    res = DiscoveryResult(dst_ip=dst_ip)
    budget = _Budget(max_probes, budget_s, clock)
    next_flow = [0]
    early: List[str] = []

    def note(reason: str, ttl: Optional[int] = None) -> None:
        if reason not in early:
            early.append(reason)
        if ttl is not None:
            res.flagged_ttls.setdefault(reason, [])
            if ttl not in res.flagged_ttls[reason]:
                res.flagged_ttls[reason].append(ttl)

    def new_flows(n: int) -> List[int]:
        out = list(range(next_flow[0], next_flow[0] + n))
        next_flow[0] += n
        return out

    def send(pairs: Iterable[Tuple[int, int]]) -> bool:
        """Probe the pairs not probed yet (resending lost ones up to
        `retries` times). False once a run-wide cap or the time budget
        stops discovery."""
        todo = [p for p in dict.fromkeys(pairs) if p not in res.replies]
        for attempt in range(retries + 1):
            if not todo:
                return True
            if not budget.time_left():
                note(EARLY_TIME_BUDGET)
                return False
            room = budget.max_probes - res.probes_sent
            if room <= 0:
                note(EARLY_PROBE_CAP)
                return False
            batch = todo[:room]
            got = prober(batch)
            res.probes_sent += len(batch)
            lost = []
            for p in batch:
                ip = got.get(p)
                if ip is None and attempt < retries:
                    lost.append(p)
                else:
                    res.replies[p] = ip
            todo = lost + todo[room:]
        return True

    def at(ttl: int) -> Dict[int, Optional[str]]:
        return {f: ip for (f, t), ip in res.replies.items() if t == ttl}

    silent_run = 0
    ttl = 0
    for ttl in range(1, max_ttl + 1):
        # 1. Routers at this TTL: probe until the stopping rule says one
        #    more router would have shown up by now. Reuse flows already
        #    traced at ttl - 1 first, so their link is known for free.
        hop_sent = 0
        prev_flows = [f for f, ip in at(ttl - 1).items() if ip is not None and ip != dst_ip] if ttl > 1 else []
        while True:
            replies = at(ttl)
            seen = {ip for ip in replies.values() if ip is not None}
            answered = sum(1 for ip in replies.values() if ip is not None)
            need = probes_needed(len(seen), eps)
            if answered >= need:
                break
            if hop_sent >= max_probes_per_hop:
                note(EARLY_HOP_CAP, ttl)
                break
            want = min(need - answered, max_probes_per_hop - hop_sent)
            reuse = [f for f in prev_flows if (f, ttl) not in res.replies][:want]
            flows = reuse + new_flows(want - len(reuse))
            before = res.probes_sent
            if not send((f, ttl) for f in flows):
                break
            hop_sent += res.probes_sent - before
            if all(at(ttl).get(f) is None for f in flows) and not seen:
                # Nothing answers at this TTL: the stopping rule can't be
                # met; probe it like a silent hop and move on.
                break
        if early and early[-1] in (EARLY_PROBE_CAP, EARLY_TIME_BUDGET):
            break

        # 1b. Every router at the last hop that answered gets at least one
        #     of its flows traced on to this TTL, so a hop where paths join
        #     (fan-in) shows each router's link, and a silent hop in
        #     between is crossed by real flows instead of leaving the
        #     path cut in two.
        anchor = max((t for t in range(1, ttl) if res.vertices.get(t, set()) - {dst_ip}), default=None)
        if anchor is not None:
            have = {res.replies.get((f, anchor)) for (f, t) in res.replies if t == ttl}
            onward = []
            for u in res.vertices[anchor] - {dst_ip} - have:
                f = next((f for f, ip in at(anchor).items() if ip == u), None)
                if f is not None:
                    onward += [(f, t) for t in range(anchor + 1, ttl + 1)]
            if not send(onward):
                break

        replies = at(ttl)
        seen = {ip for ip in replies.values() if ip is not None}
        res.vertices[ttl] = seen

        # 2. Links from ttl - 1: trace the new flows one hop back too.
        if ttl > 1:
            back = [f for f in replies if (f, ttl - 1) not in res.replies]
            if not send((f, ttl - 1) for f in back):
                _collect_edges(res, ttl, dst_ip)
                break
            _collect_edges(res, ttl, dst_ip)
            # 3. MDA-Lite's checks where both hops have 2+ routers.
            prev_seen = res.vertices.get(ttl - 1, set()) - {dst_ip}
            if len(prev_seen) >= 2 and len(seen - {dst_ip}) >= 1 and len(seen) >= 2:
                if not _meshing_test(res, ttl, prev_seen, phi, send, new_flows, dst_ip):
                    break
                _collect_edges(res, ttl, dst_ip)
                if _meshed(res, ttl):
                    note(EARLY_MESHED, ttl)
                if _non_uniform(res, ttl):
                    note(EARLY_NON_UNIFORM, ttl)

        # 4. Done when every answer at this TTL is the destination.
        if seen and seen <= {dst_ip}:
            res.reached, res.dest_ttl = True, ttl
            break
        if dst_ip in seen and res.dest_ttl is None:
            res.dest_ttl = ttl
        silent_run = silent_run + 1 if not seen else 0
        if silent_run >= GAP_LIMIT:
            note(EARLY_SILENT)
            break
    else:
        note(EARLY_MAX_TTL)

    res.reached = res.reached or res.dest_ttl is not None
    res.flows_used = next_flow[0]
    res.duration_s = round(clock() - budget.start, 3)
    res.stopped_early = early
    return res


def _collect_edges(res: DiscoveryResult, ttl: int, dst_ip: str) -> None:
    for (f, t), ip in list(res.replies.items()):
        if t != ttl or ip is None:
            continue
        prev = res.replies.get((f, ttl - 1))
        if prev is not None and prev != dst_ip:
            res.edges.add((ttl - 1, prev, ip))


def _meshing_test(res, ttl, prev_seen, phi, send, new_flows, dst_ip) -> bool:
    """Make sure each router at ttl - 1 has at least phi flows traced on
    to ttl, finding flows that reach it with new probes at ttl - 1 (a
    bounded search). Returns False if a cap stopped discovery."""
    tries = 0
    while True:
        through = defaultdict(list)
        for (f, t), ip in res.replies.items():
            if t == ttl - 1 and ip in prev_seen:
                through[ip].append(f)
        short = [u for u in prev_seen if len(through[u]) < phi]
        # Trace the known flows of every router on to ttl.
        if not send((f, ttl) for u in prev_seen for f in through[u][:phi]):
            return False
        if not short or tries >= 4:
            return True
        # Find more flows through the routers that have too few: random
        # new flows reach a router with probability ~1/|prev_seen|.
        n = min(phi * len(prev_seen) * 2, 64)
        if not send((f, ttl - 1) for f in new_flows(n)):
            return False
        tries += 1


def _degrees(res: DiscoveryResult, ttl: int):
    out_deg, in_deg = defaultdict(set), defaultdict(set)
    for t, a, b in res.edges:
        if t == ttl - 1:
            out_deg[a].add(b)
            in_deg[b].add(a)
    return out_deg, in_deg


def _meshed(res: DiscoveryResult, ttl: int) -> bool:
    """Links between ttl - 1 and ttl cross: some router fans out to 2+
    next hops while some next hop is also reached from 2+ routers."""
    out_deg, in_deg = _degrees(res, ttl)
    return any(len(v) >= 2 for v in out_deg.values()) and any(len(v) >= 2 for v in in_deg.values())


def _non_uniform(res: DiscoveryResult, ttl: int) -> bool:
    """Width asymmetry: routers at the same hop have different numbers of
    next hops (or of previous hops), so a balancer can't be splitting
    evenly over the whole hop."""
    out_deg, in_deg = _degrees(res, ttl)
    outs = {len(v) for v in out_deg.values()}
    ins = {len(v) for v in in_deg.values()}
    return len(outs) > 1 or len(ins) > 1


def early_reasons_text(res: DiscoveryResult) -> str:
    """The stopped-early reasons, each with the TTLs it was seen at when
    known: "meshed at TTL 10, 11; non_uniform at TTL 11; probe_cap"."""
    parts = []
    for reason in res.stopped_early:
        ttls = sorted(res.flagged_ttls.get(reason, []))
        parts.append(f"{reason} at TTL {', '.join(map(str, ttls))}" if ttls else reason)
    return "; ".join(parts)


def covering_flows(res: DiscoveryResult) -> List[int]:
    """A small set of flows that together cross every discovered link
    (greedy set cover). Phase 4c pins these source ports, so normal
    runs cover every discovered path cheaply."""
    by_flow: Dict[int, Set[Tuple[int, str, str]]] = defaultdict(set)
    for f in {f for (f, _t) in res.replies}:
        path = res.flow_path(f)
        for i in range(1, len(path)):
            a, b = path[i - 1], path[i]
            if a is not None and b is not None and a != res.dst_ip and (i, a, b) in res.edges:
                by_flow[f].add((i, a, b))
    left = set(res.edges)
    chosen: List[int] = []
    while left:
        best = max(by_flow, key=lambda f: (len(by_flow[f] & left), -f), default=None)
        if best is None or not by_flow[best] & left:
            break
        chosen.append(best)
        left -= by_flow[best]
    return chosen
