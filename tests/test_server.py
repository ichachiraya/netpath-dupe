"""Tests for server/views.py (pure view models; no FastAPI needed).

Runs on a temp SQLite store, no network, no root. API tests are in
test_server_api.py.
"""

import datetime

import pytest

from probe.models import (
    STATUS_LOCAL_NETWORK_DOWN, FlowResult, HopStats, PathGraph, TraceResult,
)
from probe.multipath import _hop_node_id, build_graph
from probe.storage import open_store
from server import views

DST = "192.0.2.10"
T0 = datetime.datetime(2026, 11, 9, 10, 0, tzinfo=datetime.timezone.utc)


def hop(ttl, ip, sent=3, recv=3, rtt=1.0, rl=False):
    return HopStats(
        ttl=ttl, probes_sent=sent, probes_received=recv, responder_ip=ip,
        distinct_responders=[ip] if ip else [],
        rtt_min_ms=rtt - .2 if recv else None, rtt_avg_ms=rtt if recv else None, rtt_max_ms=rtt + .2 if recv else None,
        loss_pct=round(100 * (sent - recv) / sent, 1), likely_rate_limited=rl,
    )


def flow(sport, hops, reached=True):
    return FlowResult(sport=sport, dport=443, dst_ip=DST, isn=1, base_ip_id=100, hops=hops,
                      reached_destination=reached, dest_reply_type="dest_synack" if reached else None)


def result(minutes=0, flows=None, status="ok", reason=None, dst=DST, port=443, src="198.51.100.7"):
    flows = flows if flows is not None else default_flows()
    return TraceResult(
        timestamp=(T0 + datetime.timedelta(minutes=minutes)).isoformat(), src=src,
        dst=dst, dst_input=dst, port=port, flows=flows, graph=build_graph(flows) if flows else PathGraph(),
        probes_per_hop=3, max_ttl=30, probe_status=status, probe_status_reason=reason,
    )


def default_flows(mid_b="10.0.2.2"):
    # Two flows, ECMP at TTL 2, rejoin at the destination. Flow b loses
    # one probe at TTL 2, flagged as rate limiting.
    return [
        flow(40000, [hop(1, "10.0.0.1", rtt=.5), hop(2, "10.0.2.1", rtt=3), hop(3, DST, rtt=9)]),
        flow(40001, [hop(1, "10.0.0.1", rtt=.7), hop(2, mid_b, recv=2, rtt=4, rl=True), hop(3, DST, rtt=10)]),
    ]


def as_run(store, res):
    return store.get_run(store.save_result(res))


@pytest.fixture
def store(tmp_path):
    s = open_store(f"sqlite:///{tmp_path / 'ui.db'}")
    yield s
    s.close()


def test_node_ids_match_build_graph():
    h1, h2 = hop(4, "10.9.9.9"), hop(5, None, recv=0)
    assert views.hop_node_id(h1.__dict__, 40000) == _hop_node_id(h1, 40000)
    assert views.hop_node_id(h2.__dict__, 40000) == _hop_node_id(h2, 40000)


A, B1, B2 = "10.0.0.1@1", "10.0.2.1@2", "10.0.2.2@2"  # node ids: router@TTL


def test_run_graph_merges_stats_per_node(store):
    g = views.run_graph(as_run(store, result()))
    nodes = {n["id"]: n for n in g["nodes"]}
    assert g["sports"] == [40000, 40001]
    assert g["max_ttl_seen"] == 3
    assert nodes["src"]["kind"] == "src"
    gw = nodes[A]
    assert (gw["kind"], gw["ip"], gw["ttl"], gw["sent"], gw["received"], gw["health"]) == ("hop", "10.0.0.1", 1, 6, 6, "ok")
    assert gw["rtt_min_ms"] == pytest.approx(.3) and gw["rtt_max_ms"] == pytest.approx(.9)
    assert gw["rtt_avg_ms"] == pytest.approx(.6)
    assert sorted(gw["flows"]) == [40000, 40001] and gw["also_at"] == []
    b = nodes[B2]
    assert (b["received"], b["rate_limited"], b["health"], b["loss_pct"]) == (2, True, "rl", 33.3)
    dest = nodes["dest"]
    assert dest["kind"] == "dest" and dest["ip"] == DST and dest["sent"] == 6
    assert g["run"]["dest_reply"] == "SYN-ACK"
    assert {(e["src"], e["dst"]) for e in g["edges"]} == {
        ("src", A), (A, B1), (A, B2), (B1, "dest"), (B2, "dest"),
    }


def test_run_graph_one_flow(store):
    run = as_run(store, result())
    g = views.run_graph(run, sport=40000)
    ids = {n["id"] for n in g["nodes"]}
    assert ids == {"src", A, B1, "dest"}
    assert all(e["flows"] == [40000] for e in g["edges"])
    gw = next(n for n in g["nodes"] if n["id"] == A)
    assert gw["flows"] == [40000]
    with pytest.raises(KeyError):
        views.run_graph(run, sport=1)


def test_same_router_at_two_ttls_is_two_nodes_and_dest_is_rightmost(store):
    # Flow b takes one hop more: 10.0.5.5 is hop 2 on flow a, hop 3 on b.
    flows = [
        flow(40000, [hop(1, "10.0.0.1"), hop(2, "10.0.5.5"), hop(3, DST)]),
        flow(40001, [hop(1, "10.0.0.1"), hop(2, "10.0.4.4"), hop(3, "10.0.5.5"), hop(4, DST)]),
    ]
    nodes = {n["id"]: n for n in views.run_graph(as_run(store, result(flows=flows)))["nodes"]}
    assert nodes["10.0.5.5@2"]["also_at"] == [3] and nodes["10.0.5.5@3"]["also_at"] == [2]
    assert nodes["dest"]["ttl"] == 4 and nodes["dest"]["ttls"] == [3, 4]


def edge_map(g):
    return {(e["src"], e["dst"]): e for e in g["edges"]}


def test_edge_share_is_split_at_the_source_node(store):
    # 4 flows: 3 via 10.0.2.1, 1 via 10.0.2.2, all through 10.0.0.1.
    flows = [flow(40000 + i, [hop(1, "10.0.0.1"), hop(2, "10.0.2.1"), hop(3, DST)]) for i in range(3)]
    flows.append(flow(40003, [hop(1, "10.0.0.1"), hop(2, "10.0.2.2"), hop(3, DST)]))
    g = views.run_graph(as_run(store, result(flows=flows)))
    e = edge_map(g)
    assert g["share_flows"] == 4
    assert (e[("src", A)]["crossed"], e[("src", A)]["reached"], e[("src", A)]["share"]) == (4, 4, 1.0)
    a, b = e[(A, B1)], e[(A, B2)]
    assert (a["crossed"], a["reached"], a["share"]) == (3, 4, 0.75)
    assert (b["crossed"], b["reached"], b["share"]) == (1, 4, 0.25)
    # Denominator is the flows that reached the edge's source, not the run.
    c = e[(B2, "dest")]
    assert (c["crossed"], c["reached"], c["share"]) == (1, 1, 1.0)
    assert not any(x["silent"] for x in g["edges"])


def test_edge_share_ignores_the_flow_filter(store):
    run = as_run(store, result())
    e = edge_map(views.run_graph(run, sport=40000))
    assert list(e) == [("src", A), (A, B1), (B1, "dest")]
    assert (e[(A, B1)]["crossed"], e[(A, B1)]["reached"]) == (1, 2)


def test_edge_share_counts_random_flows_only(store):
    flows = default_flows()
    flows[1].kind = "pinned"
    e = edge_map(g := views.run_graph(as_run(store, result(flows=flows))))
    assert g["share_flows"] == 1
    assert (e[(A, B1)]["crossed"], e[(A, B1)]["reached"]) == (1, 1)
    # The pinned flow's own edge is drawn, but no random flow took it.
    assert e[(A, "10.0.2.2@2")]["share"] == 0.0
    for f in flows:
        f.kind = "pinned"
    g = views.run_graph(as_run(store, result(flows=flows)))
    assert g["share_flows"] == 0
    assert all(x["share"] is None for x in g["edges"])


def test_edge_share_old_runs_without_kind_count_as_random(store):
    run = as_run(store, result())
    for f in run["result"]["flows"]:
        f.pop("kind", None)
    assert views.run_graph(run)["share_flows"] == 2


def test_silent_hops_between_the_same_routers_merge_into_one_seed(store):
    flows = [flow(40000 + i, [hop(1, "10.0.0.1"), hop(2, None, recv=0), hop(3, DST)]) for i in range(7)]
    flows.append(flow(40007, [hop(1, "10.0.0.1"), hop(2, None, recv=0), hop(3, "10.0.3.3"), hop(4, DST)]))
    g = views.run_graph(as_run(store, result(flows=flows)))
    seeds = [n for n in g["nodes"] if n["kind"] == "seed"]
    assert len(seeds) == 2  # 7 flows -> dest merge; the 8th goes elsewhere next
    big = next(n for n in seeds if len(n["flows"]) == 7)
    assert big["id"] == f"*2|{A}|dest" and len(big["members"]) == 7
    assert big["members"][0] == {"id": "*ttl2f40000", "flows": [40000], "sent": 3, "rate_limited": False}
    e = edge_map(g)
    into, out = e[(A, big["id"])], e[(big["id"], "dest")]
    assert into["silent"] and (into["crossed"], into["reached"]) == (7, 8)
    assert out["silent"] and (out["crossed"], out["reached"], out["share"]) == (7, 7, 1.0)
    assert not e[("src", A)]["silent"]


def test_timeout_is_a_seed_and_real_loss_is_loss(store):
    flows = [flow(40000, [hop(1, "10.0.0.1"), hop(2, None, recv=0), hop(3, "10.0.3.1", recv=1)], reached=False)]
    g = views.run_graph(as_run(store, result(flows=flows)))
    nodes = {n["id"]: n for n in g["nodes"]}
    seed = nodes[f"*2|{A}|10.0.3.1@3"]
    assert (seed["kind"], seed["health"], seed["ttl"]) == ("seed", "off", 2)
    assert nodes["10.0.3.1@3"]["health"] == "loss"


def test_timeline_statuses(store):
    longer = [flow(40000, [hop(1, "10.0.0.1"), hop(2, "10.0.2.1"), hop(3, "10.0.3.1"), hop(4, DST)])]
    half = [
        flow(40000, [hop(1, "10.0.0.1"), hop(2, "10.0.2.1"), hop(3, DST)]),
        flow(40001, [hop(1, "10.0.0.1"), hop(2, None, recv=0), hop(3, None, recv=0)], reached=False),
    ]
    runs = [
        as_run(store, result(0)),
        as_run(store, result(5, status=STATUS_LOCAL_NETWORK_DOWN, flows=[], reason="no carrier on eth0")),
        as_run(store, result(10)),
        as_run(store, result(15, flows=default_flows(mid_b="10.0.2.9"))),   # new router: info only
        as_run(store, result(20, flows=[flow(40000, [hop(1, "10.0.0.1"), hop(2, None, recv=0)], reached=False)])),
        as_run(store, result(25, flows=[flow(40000, [hop(1, "10.0.0.1"), hop(2, "10.0.2.1", recv=2), hop(3, DST)])])),
        as_run(store, result(30, flows=longer)),
        as_run(store, result(35, flows=half)),
    ]
    tl = views.timeline(reversed(runs))  # order of input doesn't matter
    assert [e["id"] for e in tl] == [r["id"] for r in runs]
    assert [e["status"] for e in tl] == ["ok", "off", "ok", "ok", "loss", "warn", "warn", "warn"]
    assert tl[1]["label"] == "Probe offline" and tl[1]["probe_status_reason"] == "no carrier on eth0"
    assert tl[0]["new_hops"] == []  # nothing to compare with
    assert tl[3]["new_hops"] == [{"ttl": 2, "ip": "10.0.2.9"}] and tl[3]["label"] == "Reached"
    assert tl[4]["label"] == "Not reached"
    assert tl[5]["label"] == "Reached · some loss"
    assert tl[6]["label"] == "Reached · path length changed"
    assert (tl[6]["prev_dest_ttl"], tl[6]["dest_ttl"]) == (3, 4)
    assert tl[7]["label"] == "Reached by 1 of 2 flows" and tl[7]["flows_reached"] == 1


def test_path_change_looks_back_several_runs(store):
    # A router missing from one run (all its probes rate limited) and
    # back in the next is not a path change.
    a = as_run(store, result(0))
    b = as_run(store, result(5, flows=[
        flow(40000, [hop(1, "10.0.0.1"), hop(2, "10.0.2.1"), hop(3, DST)]),
        flow(40001, [hop(1, "10.0.0.1"), hop(2, None, recv=0, rl=True), hop(3, DST)]),
    ]))
    c = as_run(store, result(10))
    assert [e["new_hops"] for e in views.timeline([a, b, c])] == [[], [], []]


def test_targets_lists_table_then_hosts_with_only_runs():
    rows = [{"id": 1, "host": "8.8.8.8", "port": 443, "name": "Google", "enabled": True, "interval_s": None}]
    s = [
        {"id": 3, "dst": "8.8.8.8", "port": 443, "dst_input": "8.8.8.8", "started_at": "2026-11-09T10:10:00+00:00"},
        {"id": 2, "dst": "1.1.1.1", "port": 443, "dst_input": "1.1.1.1", "started_at": "2026-11-09T10:05:00+00:00"},
        {"id": 1, "dst": "93.184.215.14", "port": 443, "dst_input": "example.com", "started_at": "2026-11-09T10:00:00+00:00"},
    ]
    t = views.targets(rows, s)
    assert [(x["host"], x["managed"]) for x in t] == [("8.8.8.8", True), ("1.1.1.1", False), ("example.com", False)]


HOTSPOT = "172.20.10.2"


def test_timeline_compares_runs_only_with_the_same_source(store):
    # LAN, then the probe moves to a hotspot (longer path, other routers),
    # then back to the LAN. Neither switch is a path change or new hops.
    mobile = [flow(40000, [hop(1, "172.20.10.1"), hop(2, "10.64.0.1"), hop(3, "10.64.1.1"), hop(4, DST)])]
    runs = [
        as_run(store, result(0)),
        as_run(store, result(5, flows=mobile, src=HOTSPOT)),
        as_run(store, result(10, flows=mobile, src=HOTSPOT)),
        as_run(store, result(15)),
        as_run(store, result(20, flows=[flow(40000, [hop(1, "172.20.10.1"), hop(2, "10.64.0.1"), hop(3, DST)])],
                          src=HOTSPOT)),
    ]
    tl = views.timeline(runs)
    assert [e["status"] for e in tl] == ["ok", "ok", "ok", "ok", "warn"]
    assert [e["new_hops"] for e in tl[:4]] == [[], [], [], []]
    # A real change within the hotspot's own runs is still caught.
    assert tl[4]["label"] == "Reached · path length changed" and tl[4]["prev_dest_ttl"] == 4
    assert [e["src"] for e in tl] == ["198.51.100.7", HOTSPOT, HOTSPOT, "198.51.100.7", HOTSPOT]
