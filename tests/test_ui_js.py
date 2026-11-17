"""Runs the page's network folding (server/static/app.js ispFold) in
Node on a graph built by views.run_graph. Skipped without node (set
PATHPROBE_NODE to a node binary if it's not on PATH)."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from server import views
from tests.test_server import DST, as_run, flow, hop, result, store  # noqa: F401

NODE = os.environ.get("PATHPROBE_NODE") or shutil.which("node")
SCRIPT = Path(__file__).parent / "js" / "isp_fold.test.js"

NETS = {
    "10.0.0.1": {"key": "private", "asn": None, "name": "Private network"},
    "203.0.113.1": {"key": "AS64500", "asn": 64500, "name": "Transit A"},
    "203.0.113.2": {"key": "AS64500", "asn": 64500, "name": "Transit A"},
    "203.0.113.3": {"key": "AS64500", "asn": 64500, "name": "Transit A"},
    "198.51.100.9": {"key": "AS64501", "asn": 64501, "name": "Lonely"},
    "192.0.2.1": {"key": "AS64502", "asn": 64502, "name": "Edge"},
    "192.0.2.2": {"key": "AS64502", "asn": 64502, "name": "Edge"},
    DST: {"key": "AS64502", "asn": 64502, "name": "Edge"},
}


@pytest.mark.skipif(not NODE, reason="no node binary")
def test_isp_fold_collapses_consecutive_hops_of_one_network(store, tmp_path):
    # TTL 1 private; 2-4 Transit A with a silent hop at 3 on one flow
    # (Transit A on both sides: joins it); 5 a one-router network
    # (stays a flower); 6-7 Edge; then the destination (also Edge,
    # never folded).
    a = flow(40000, [hop(1, "10.0.0.1"), hop(2, "203.0.113.1"), hop(3, "203.0.113.2"), hop(4, "203.0.113.3"),
                     hop(5, "198.51.100.9"), hop(6, "192.0.2.1"), hop(7, "192.0.2.2"), hop(8, DST)])
    b = flow(40001, [hop(1, "10.0.0.1"), hop(2, "203.0.113.1"), hop(3, None, recv=0), hop(4, "203.0.113.3"),
                     hop(5, "198.51.100.9"), hop(6, "192.0.2.1"), hop(7, "192.0.2.2"), hop(8, DST)])
    run = as_run(store, result(flows=[a, b]))
    g = views.run_graph(run, isp=NETS.get)
    f = tmp_path / "g.json"
    f.write_text(json.dumps(g))
    out = json.loads(subprocess.run([NODE, str(SCRIPT), str(f)], check=True, capture_output=True, text=True).stdout)

    groups = {x["id"]: x for x in out["groups"]}
    # Private has one router (TTL 1): not folded. Lonely likewise.
    assert set(groups) == {"isp@AS64500@2", "isp@AS64502@6"}
    t = groups["isp@AS64500@2"]
    assert t["ttls"] == [2, 3, 4] and t["ips"] == 3 and t["silent"] == 1 and t["flows"] == 2
    assert groups["isp@AS64502@6"]["ttls"] == [6, 7]
    assert sorted(out["nodes"]) == sorted(["src", "10.0.0.1@1", "isp@AS64500@2", "198.51.100.9@5",
                                           "isp@AS64502@6", "dest"])
    edges = {(s, d): (n, share) for s, d, n, share in out["edges"]}
    assert edges[("10.0.0.1@1", "isp@AS64500@2")] == (2, 1)
    assert edges[("isp@AS64500@2", "198.51.100.9@5")] == (2, 1)
    assert edges[("isp@AS64502@6", "dest")] == (2, 1)
    assert len(out["edges"]) == 5
    # Opened: the graph as it came, untouched.
    assert out["openedNodes"] == len(g["nodes"]) and out["openedEdges"] == len(g["edges"])


@pytest.mark.skipif(not NODE, reason="no node binary")
def test_silent_hop_between_two_networks_stays_outside(store, tmp_path):
    a = flow(40000, [hop(1, "203.0.113.1"), hop(2, "203.0.113.2"), hop(3, None, recv=0),
                     hop(4, "192.0.2.1"), hop(5, "192.0.2.2"), hop(6, DST)])
    g = views.run_graph(as_run(store, result(flows=[a])), isp=NETS.get)
    f = tmp_path / "g.json"
    f.write_text(json.dumps(g))
    out = json.loads(subprocess.run([NODE, str(SCRIPT), str(f)], check=True, capture_output=True, text=True).stdout)
    assert [x["silent"] for x in out["groups"]] == [0, 0]
    assert any(n.startswith("*3|") for n in out["nodes"])


@pytest.mark.skipif(not NODE, reason="no node binary")
def test_parallel_ecmp_branches_of_one_network_are_one_group(store, tmp_path):
    # Seen on real data: one network with two ECMP branches that never
    # link to each other (different routers at TTL 2 and 3 per flow).
    nets = {**NETS, "203.0.113.4": NETS["203.0.113.1"]}
    a = flow(40000, [hop(1, "10.0.0.1"), hop(2, "203.0.113.1"), hop(3, "203.0.113.2"), hop(4, DST)])
    b = flow(40001, [hop(1, "10.0.0.1"), hop(2, "203.0.113.3"), hop(3, "203.0.113.4"), hop(4, DST)])
    g = views.run_graph(as_run(store, result(flows=[a, b])), isp=nets.get)
    f = tmp_path / "g.json"
    f.write_text(json.dumps(g))
    out = json.loads(subprocess.run([NODE, str(SCRIPT), str(f)], check=True, capture_output=True, text=True).stdout)
    assert [(x["id"], x["ips"], x["flows"]) for x in out["groups"]] == [("isp@AS64500@2", 4, 2)]
    assert sorted(out["nodes"]) == sorted(["src", "10.0.0.1@1", "isp@AS64500@2", "dest"])


def _run_js(tmp_path, g):
    f = tmp_path / "g.json"
    f.write_text(json.dumps(g))
    return json.loads(subprocess.run([NODE, str(SCRIPT), str(f)], check=True, capture_output=True, text=True).stdout)


@pytest.mark.skipif(not NODE, reason="no node binary")
def test_wide_hop_bouquets_never_mix_networks(store, tmp_path):
    # TTL 2 has 10 routers: 3 busy ones (2 flows each) stay flowers; the
    # 7 quiet ones are 3 of net A, 2 of net B, 1 of net C (alone: stays a
    # flower) and 1 with no known network (never folded).
    nets = {"10.0.0.1": NETS["10.0.0.1"]}
    quiet = {"203.0.113.11": "A", "203.0.113.12": "A", "203.0.113.13": "A",
             "198.51.100.21": "B", "198.51.100.22": "B", "192.0.2.31": "C", "192.0.2.99": None}
    for ip, k in quiet.items():
        if k:
            nets[ip] = {"key": f"AS6450{'ABC'.index(k)}", "asn": 64500 + "ABC".index(k), "name": f"Net {k}"}
    busy = ["203.0.113.1", "203.0.113.2", "203.0.113.3"]
    flows, s = [], 40000
    for ip in busy:
        for _ in range(2):
            flows.append(flow(s, [hop(1, "10.0.0.1"), hop(2, ip), hop(3, DST)]))
            s += 1
    for ip in quiet:
        flows.append(flow(s, [hop(1, "10.0.0.1"), hop(2, ip), hop(3, DST)]))
        s += 1
    out = _run_js(tmp_path, views.run_graph(as_run(store, result(flows=flows)), isp=nets.get))
    assert {b["id"]: b["ips"] for b in out["bouquets"]} == {
        "group@2@AS64500": ["203.0.113.11", "203.0.113.12", "203.0.113.13"],
        "group@2@AS64501": ["198.51.100.21", "198.51.100.22"],
    }
    # No network data at all: the old single bouquet of every quiet router.
    out = _run_js(tmp_path, views.run_graph(as_run(store, result(5, flows=flows))))
    assert [(b["id"], len(b["ips"])) for b in out["bouquets"]] == [("group@2", 7)]
