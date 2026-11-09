"""Run several flows with different source ports and merge them into a
single PathGraph.

run_multipath() is the only function here that touches the network
(via tracer.run_flow); build_graph() is pure merge logic that only
looks at FlowResult objects, so it's fully unit-testable with fake
flows (see tests/test_multipath.py).
"""

from __future__ import annotations

import random
import time
from typing import Callable, List, Optional, Set, Tuple

from probe.models import FlowResult, GraphEdge, GraphNode, PathGraph
from probe.tracer import run_flow

SOURCE_NODE_ID = "src"

# Why a Quick run stopped adding flows (TraceResult.stop_reason).
STOP_NOTHING_NEW = "nothing_new"            # a round found no new router or link
STOP_FLOW_CAP = "flow_cap"                  # max_flows reached
STOP_TIME_BUDGET = "time_budget"            # budget_s used up
STOP_DEST_SILENT = "destination_not_answering"  # no flow of the last round reached it


def run_multipath(
    dst_ip: str,
    dport: int,
    flows: int,
    probes_per_hop: int,
    max_ttl: int,
    timeout: float,
    delay: float,
    sport_base: int,
) -> Tuple[List[FlowResult], PathGraph]:
    """Trace `flows` separate flows (sport_base, sport_base+1, ...) and
    merge the results into one PathGraph."""
    rng = random.Random()
    results: List[FlowResult] = []
    for i in range(flows):
        sport = sport_base + i
        flow = run_flow(
            dst_ip=dst_ip,
            dport=dport,
            sport=sport,
            max_ttl=max_ttl,
            probes_per_hop=probes_per_hop,
            timeout=timeout,
            delay=delay,
            rng=rng,
        )
        results.append(flow)
        if i < flows - 1:
            time.sleep(delay)  # be polite to the path between flows too
    graph = build_graph(results)
    return results, graph


def answering_keys(flow: FlowResult) -> Set[tuple]:
    """What a flow shows about the path, for Quick's "anything new?":
    every router that answered, and every link between two consecutive
    hops that both answered (the probe itself counts as answering).
    Silent hops count for nothing: they are one node per flow, so they
    would look new every time."""
    keys: Set[tuple] = set()
    prev: Optional[str] = SOURCE_NODE_ID
    for hop in flow.hops:
        ip = hop.responder_ip
        if ip:
            keys.add(("node", ip))
            if prev is not None:
                keys.add(("edge", prev, ip))
        prev = ip
    return keys


def run_quick(
    dst_ip: str,
    dport: int,
    probes_per_hop: int,
    max_ttl: int,
    timeout: float,
    delay: float,
    sport_base: int,
    first: int = 4,
    step: int = 4,
    max_flows: int = 16,
    budget_s: float = 60.0,
    trace_flow: Callable[..., FlowResult] = run_flow,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> Tuple[List[FlowResult], PathGraph, str]:
    """Quick (adaptive) discovery, docs/multipath-design.md: trace `first`
    flows, then `step` more per round while the last round found a new
    answering router or link. Stops at max_flows, when budget_s is used
    up (checked before every flow, the first always runs), or when no
    flow of a round reached the destination (it's down or blocked: more
    flows only cost time). Flows use sport_base, sport_base+1, ...;
    reserve max_flows ports. Returns (flows, graph, stop_reason)."""
    rng = random.Random()
    start = clock()
    results: List[FlowResult] = []
    known: Set[tuple] = set()
    size = first
    while True:
        found_new = reached = False
        for _ in range(size):
            if len(results) >= max_flows:
                break
            if results and clock() - start >= budget_s:
                return results, build_graph(results), STOP_TIME_BUDGET
            if results:
                sleep(delay)  # be polite to the path between flows too
            flow = trace_flow(
                dst_ip=dst_ip, dport=dport, sport=sport_base + len(results), max_ttl=max_ttl,
                probes_per_hop=probes_per_hop, timeout=timeout, delay=delay, rng=rng,
            )
            results.append(flow)
            keys = answering_keys(flow)
            if keys - known:
                found_new = True
                known |= keys
            reached = reached or flow.reached_destination
        if not reached:
            reason = STOP_DEST_SILENT
        elif len(results) >= max_flows:
            reason = STOP_FLOW_CAP
        elif not found_new:
            reason = STOP_NOTHING_NEW
        else:
            size = step
            continue
        return results, build_graph(results), reason


def _hop_node_id(hop, sport: int) -> str:
    """Node id for one hop within one flow.

    A responder IP is a stable node id shared across flows (that's how
    ECMP branches that later rejoin get merged into one node). A
    timed-out hop has no identity we can trust to be the same router
    across flows, so it gets a placeholder scoped to (ttl, flow) --
    merging two different unknown routers into one node would be a
    lie, not a simplification.
    """
    if hop.responder_ip:
        return hop.responder_ip
    return f"*ttl{hop.ttl}f{sport}"


def build_graph(flows: List[FlowResult]) -> PathGraph:
    """Merge FlowResults into one PathGraph.

    Nodes: the shared source, every distinct responder IP, and one
    placeholder per unresolved (timed-out) hop per flow.
    Edges: consecutive hops within a flow, tagged with which flow
    (identified by sport) traversed them. The same edge crossed by
    multiple flows collects all of their sports in one GraphEdge.
    """
    nodes: dict = {SOURCE_NODE_ID: GraphNode(id=SOURCE_NODE_ID, ip=None, is_source=True)}
    edges: dict = {}

    for flow in flows:
        prev_id = SOURCE_NODE_ID
        for i, hop in enumerate(flow.hops):
            node_id = _hop_node_id(hop, flow.sport)
            is_last_hop = i == len(flow.hops) - 1
            is_dest = is_last_hop and flow.reached_destination and hop.responder_ip == flow.dst_ip

            if node_id not in nodes:
                nodes[node_id] = GraphNode(id=node_id, ip=hop.responder_ip, is_destination=is_dest)
            elif is_dest:
                nodes[node_id].is_destination = True

            edge_key = (prev_id, node_id)
            if edge_key not in edges:
                edges[edge_key] = GraphEdge(src=prev_id, dst=node_id, flows=[])
            if flow.sport not in edges[edge_key].flows:
                edges[edge_key].flows.append(flow.sport)

            prev_id = node_id

    return PathGraph(nodes=list(nodes.values()), edges=list(edges.values()))
