"""Tests for probe/multipath.py's build_graph() merge logic.

Uses hand-built FlowResult/HopStats objects -- no tracing, no network,
no root required.
"""

from probe.models import FlowResult, HopStats
from probe.multipath import SOURCE_NODE_ID, build_graph

DST_IP = "192.168.20.10"


def _flow(sport, hop_ips, reached=True):
    """Build a fake FlowResult from a list of responder IPs (None = timeout)."""
    hops = [
        HopStats(ttl=i + 1, probes_sent=3, probes_received=3 if ip else 0, responder_ip=ip)
        for i, ip in enumerate(hop_ips)
    ]
    return FlowResult(
        sport=sport,
        dport=443,
        dst_ip=DST_IP,
        isn=0,
        base_ip_id=0,
        hops=hops,
        reached_destination=reached,
        dest_reply_type="dest_synack" if reached else None,
    )


def _node(graph, node_id):
    return next(n for n in graph.nodes if n.id == node_id)


def _edge(graph, src, dst):
    return next((e for e in graph.edges if e.src == src and e.dst == dst), None)


def test_build_graph_ecmp_diverge_and_rejoin():
    # Two flows sharing hop1, diverging at hop2 (ECMP), rejoining at
    # hop3, both reaching the same destination.
    flow_a = _flow(40001, ["10.0.0.1", "10.0.1.1", "10.0.2.1", DST_IP])
    flow_b = _flow(40002, ["10.0.0.1", "10.0.1.2", "10.0.2.1", DST_IP])

    graph = build_graph([flow_a, flow_b])
    node_ids = {n.id for n in graph.nodes}

    assert SOURCE_NODE_ID in node_ids
    assert "10.0.0.1" in node_ids
    assert "10.0.1.1" in node_ids
    assert "10.0.1.2" in node_ids
    assert "10.0.2.1" in node_ids
    assert DST_IP in node_ids
    # shared hop1 + both diverging branches + shared hop3 + shared dest + src = 6
    assert len(node_ids) == 6

    assert _node(graph, DST_IP).is_destination is True
    assert _node(graph, "10.0.1.1").is_destination is False

    shared_in = _edge(graph, SOURCE_NODE_ID, "10.0.0.1")
    assert sorted(shared_in.flows) == [40001, 40002]

    branch_a = _edge(graph, "10.0.0.1", "10.0.1.1")
    assert branch_a.flows == [40001]
    branch_b = _edge(graph, "10.0.0.1", "10.0.1.2")
    assert branch_b.flows == [40002]

    rejoin_a = _edge(graph, "10.0.1.1", "10.0.2.1")
    rejoin_b = _edge(graph, "10.0.1.2", "10.0.2.1")
    assert rejoin_a.flows == [40001]
    assert rejoin_b.flows == [40002]

    shared_out = _edge(graph, "10.0.2.1", DST_IP)
    assert sorted(shared_out.flows) == [40001, 40002]


def test_build_graph_unknown_hops_stay_per_flow():
    # Both flows time out at ttl=2 -- these are NOT assumed to be the
    # same router, so they must produce two distinct placeholder nodes.
    flow_a = _flow(40001, ["10.0.0.1", None, DST_IP])
    flow_b = _flow(40002, ["10.0.0.1", None, DST_IP])

    graph = build_graph([flow_a, flow_b])
    node_ids = {n.id for n in graph.nodes}

    unknowns = [n for n in node_ids if n.startswith("*")]
    assert len(unknowns) == 2
    assert f"*ttl2f{40001}" in node_ids
    assert f"*ttl2f{40002}" in node_ids


def test_build_graph_single_flow_linear():
    flow = _flow(50000, ["10.0.0.1", "10.0.0.2", DST_IP])
    graph = build_graph([flow])
    assert len(graph.nodes) == 4  # src + 2 hops + dest
    assert len(graph.edges) == 3
    assert _node(graph, DST_IP).is_destination is True


def test_build_graph_empty_flow_list():
    graph = build_graph([])
    assert [n.id for n in graph.nodes] == [SOURCE_NODE_ID]
    assert graph.edges == []


# --- Quick (adaptive) discovery: fake flows, fake clock ---------------------

from probe.multipath import (  # noqa: E402
    STOP_DEST_SILENT, STOP_FLOW_CAP, STOP_NOTHING_NEW, STOP_TIME_BUDGET, answering_keys, run_quick,
)


def test_answering_keys_skip_silent_hops():
    keys = answering_keys(_flow(1, ["10.0.0.1", None, "10.0.0.3", DST_IP]))
    assert keys == {
        ("node", "10.0.0.1"), ("edge", SOURCE_NODE_ID, "10.0.0.1"),
        ("node", "10.0.0.3"), ("node", DST_IP), ("edge", "10.0.0.3", DST_IP),
    }


class _Net:
    """Fake trace_flow: flow n (0-based) follows paths[n % len(paths)];
    every flow takes `seconds` of fake time."""

    def __init__(self, paths, seconds=3.0, reached=True):
        self.paths, self.seconds, self.reached = paths, seconds, reached
        self.now = 0.0
        self.sports = []

    def trace(self, dst_ip, dport, sport, **kw):
        self.sports.append(sport)
        self.now += self.seconds
        path = self.paths[(sport - 1000) % len(self.paths)]
        return _flow(sport, path, reached=self.reached)

    def quick(self, **kw):
        args = dict(dst_ip=DST_IP, dport=443, probes_per_hop=3, max_ttl=30, timeout=1.0, delay=0.0,
                    sport_base=1000, trace_flow=self.trace, clock=lambda: self.now, sleep=lambda s: None)
        args.update(kw)
        return run_quick(**args)


def test_quick_stops_when_a_round_finds_nothing_new():
    net = _Net([["10.0.0.1", "10.0.1.1", DST_IP], ["10.0.0.1", "10.0.1.2", DST_IP]])
    flows, graph, reason = net.quick()
    assert reason == STOP_NOTHING_NEW
    assert net.sports == list(range(1000, 1008))  # round 1 (all new) + round 2 (nothing new)
    assert len(flows) == 8 and _edge(graph, "10.0.0.1", "10.0.1.2") is not None


def test_quick_keeps_adding_rounds_while_paths_appear_up_to_the_cap():
    paths = [["10.0.0.1", f"10.0.1.{i}", DST_IP] for i in range(20)]  # every flow is new
    flows, _, reason = _Net(paths, seconds=1.0).quick(max_flows=12)
    assert (len(flows), reason) == (12, STOP_FLOW_CAP)


def test_quick_new_path_in_round_two_earns_round_three():
    # Flow k takes path k % 9: rounds 1-2 are all new, round 3 (paths
    # 8,0,1,2) still finds path 8, round 4 (paths 3-6) finds nothing.
    paths = [["10.0.0.1", f"10.0.1.{i}", DST_IP] for i in range(9)]
    flows, _, reason = _Net(paths, seconds=1.0).quick(max_flows=20)
    assert (len(flows), reason) == (16, STOP_NOTHING_NEW)


def test_quick_stops_on_its_time_budget_but_always_runs_one_flow():
    net = _Net([["10.0.0.1", f"10.0.1.{i}", DST_IP] for i in range(20)], seconds=25.0)
    flows, _, reason = net.quick(budget_s=60.0)
    assert (len(flows), reason) == (3, STOP_TIME_BUDGET)  # 0, 25, 50 s started; 75 s is over
    flows, _, reason = _Net([["10.0.0.1"]], seconds=500.0).quick(budget_s=60.0)
    assert len(flows) == 1


def test_quick_stops_after_a_round_that_reached_nothing():
    net = _Net([["10.0.0.1", "10.0.1.1", None]], seconds=1.0, reached=False)
    flows, _, reason = net.quick()
    assert (len(flows), reason) == (4, STOP_DEST_SILENT)


def test_quick_backoff_shape_two_flows():
    net = _Net([["10.0.0.1", DST_IP]], seconds=1.0)
    flows, _, reason = net.quick(first=2, max_flows=2)
    assert (len(flows), reason) == (2, STOP_FLOW_CAP)
