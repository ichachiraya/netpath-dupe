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
