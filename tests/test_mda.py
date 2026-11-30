"""Tests for probe/mda.py (MDA-Lite) against probe/mda_sim.py. No root."""

import pytest

from probe import mda
from probe.mda_sim import SimNetwork

D = "8.8.8.8"


def found_ok(res, net):
    """Every router that answers, and every link between two answering
    routers, was discovered."""
    want_v = {t: {ip for ip in v if ip not in net.silent} for t, v in net.true_vertices().items()}
    for t, v in want_v.items():
        if t in res.vertices or v:
            assert v <= res.vertices.get(t, set()) | ({D} if D in v else set()), (t, v, res.vertices.get(t))
    want_e = {e for e in net.true_edges() if e[1] not in net.silent and e[2] not in net.silent}
    assert want_e <= res.edges, want_e - res.edges


# --- stopping points: checked against both papers ---------------------------

def test_stopping_points_per_hop_95_percent_augustin_imc2007():
    # Table II of Augustin et al. (IMC 2007) for n = 2..7 next hops; the
    # same formula as Diamond-Miner's stopping_point (also its examples).
    assert [mda.stopping_point(k, 0.05) for k in range(2, 8)] == [6, 11, 16, 21, 27, 33]
    assert mda.stopping_point(11, 0.05) == 57 and mda.stopping_point(101, 0.05) == 765
    assert mda.stopping_point(1, 0.05) == 0


def test_stopping_points_whole_path_veitch_infocom2009():
    # n1, n2, n4 = 9, 17, 33 as quoted by the MDA-Lite paper from
    # Veitch et al. Table I; 95% over ~13 routers.
    assert mda.NODE_EPS == pytest.approx(0.00394, abs=1e-5)
    assert [mda.probes_needed(k) for k in (1, 2, 3, 4)] == [9, 17, 25, 33]
    with pytest.raises(ValueError):
        mda.stopping_point(0)


# --- discovery on simulated networks ----------------------------------------

def chain(*hops):
    links = {"src": [hops[0]]}
    for a, b in zip(hops, hops[1:]):
        links[a] = [b]
    links[hops[-1]] = [D]
    return links


def test_single_path_is_complete_and_cheap():
    net = SimNetwork(chain("10.0.0.1", "10.0.0.2", "10.0.0.3"), D)
    res = mda.mda_lite(net, D)
    assert res.complete and res.reached and res.dest_ttl == 4
    assert res.vertices == {1: {"10.0.0.1"}, 2: {"10.0.0.2"}, 3: {"10.0.0.3"}, 4: {D}}
    assert (1, "10.0.0.1", "10.0.0.2") in res.edges
    assert res.probes_sent <= 4 * 9 + 9  # ~n1 per hop (flows are reused)


def diamond(width, seed=0):
    links = {"src": ["10.0.0.1"], "10.0.0.1": [f"10.1.0.{i}" for i in range(width)]}
    for i in range(width):
        links[f"10.1.0.{i}"] = ["10.2.0.1"]
    links["10.2.0.1"] = [D]
    return SimNetwork(links, D, seed=seed)


@pytest.mark.parametrize("width", [2, 4, 8])
def test_diamond_finds_every_branch(width):
    for seed in range(40):
        net = diamond(width, seed)
        res = mda.mda_lite(net, D)
        assert res.complete, res.stopped_early
        assert res.vertices[2] == {f"10.1.0.{i}" for i in range(width)}, (seed, res.vertices[2])
        found_ok(res, net)


def google_like(seed=0, loss=0.0, silent=()):
    """Two diamonds in a row, like the real 8.8.8.8 path (fan-out then fan-in)."""
    links = {
        "src": ["203.159.103.130"],
        "203.159.103.130": ["203.159.120.45", "203.159.120.37"],
        "203.159.120.45": ["203.159.119.209", "203.159.119.217"],
        "203.159.120.37": ["203.159.119.205", "203.159.119.213"],
        "203.159.119.209": ["203.159.68.148"], "203.159.119.217": ["203.159.68.148"],
        "203.159.119.205": ["203.159.68.148"], "203.159.119.213": ["203.159.68.148"],
        "203.159.68.148": ["142.250.47.56"],
        "142.250.47.56": ["142.251.51.29", "142.250.60.139", "142.251.54.17", "142.251.229.57"],
        "142.251.51.29": [D], "142.250.60.139": [D], "142.251.54.17": [D], "142.251.229.57": [D],
    }
    return SimNetwork(links, D, seed=seed, loss=loss, silent=silent)


def test_google_like_two_diamonds_complete():
    for seed in range(30):
        net = google_like(seed)
        res = mda.mda_lite(net, D)
        assert res.complete, (seed, res.stopped_early)
        found_ok(res, net)
    assert res.probes_sent < 600


def test_lost_replies_are_resent():
    for seed in range(20):
        net = google_like(seed, loss=0.2)
        res = mda.mda_lite(net, D)
        found_ok(res, net)


def test_silent_router_doesnt_stop_discovery():
    net = google_like(1, silent={"203.159.68.148"})
    res = mda.mda_lite(net, D)
    assert res.reached and res.vertices[4] == set()
    found_ok(res, net)


def test_three_silent_hops_stop_early():
    net = SimNetwork(chain("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"), D,
                     silent={"10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", D})
    res = mda.mda_lite(net, D)
    assert mda.EARLY_SILENT in res.stopped_early and not res.reached


def test_meshed_hops_are_flagged():
    # Two routers at TTL 2 each fan out to the same two routers at TTL 3.
    links = {"src": ["10.0.0.1"], "10.0.0.1": ["10.1.0.1", "10.1.0.2"],
             "10.1.0.1": ["10.2.0.1", "10.2.0.2"], "10.1.0.2": ["10.2.0.1", "10.2.0.2"],
             "10.2.0.1": [D], "10.2.0.2": [D]}
    flagged = sum(mda.EARLY_MESHED in mda.mda_lite(SimNetwork(links, D, seed=s), D).stopped_early for s in range(20))
    assert flagged >= 18


def test_uneven_widths_are_flagged_non_uniform():
    # One TTL-2 router has 1 next hop, the other has 3.
    links = {"src": ["10.0.0.1"], "10.0.0.1": ["10.1.0.1", "10.1.0.2"],
             "10.1.0.1": ["10.2.0.1"], "10.1.0.2": ["10.2.0.2", "10.2.0.3", "10.2.0.4"],
             "10.2.0.1": [D], "10.2.0.2": [D], "10.2.0.3": [D], "10.2.0.4": [D]}
    res = mda.mda_lite(SimNetwork(links, D, seed=3), D)
    assert mda.EARLY_NON_UNIFORM in res.stopped_early
    assert not res.complete


def test_caps_stop_early():
    res = mda.mda_lite(google_like(), D, max_probes=40)
    assert res.stopped_early == [mda.EARLY_PROBE_CAP] and res.probes_sent == 40
    res = mda.mda_lite(google_like(), D, max_probes_per_hop=5)
    assert mda.EARLY_HOP_CAP in res.stopped_early
    t = [0.0]

    def prober(batch, net=google_like()):
        t[0] += 1.0  # each batch takes a fake second
        return net(batch)

    res = mda.mda_lite(prober, D, budget_s=5.0, clock=lambda: t[0])
    assert mda.EARLY_TIME_BUDGET in res.stopped_early


def test_max_ttl_before_destination():
    res = mda.mda_lite(SimNetwork(chain("10.0.0.1", "10.0.0.2", "10.0.0.3"), D), D, max_ttl=2)
    assert res.stopped_early == [mda.EARLY_MAX_TTL] and not res.reached


def test_covering_flows_cross_every_link():
    net = google_like(5)
    res = mda.mda_lite(net, D)
    flows = mda.covering_flows(res)
    covered = set()
    for f in flows:
        p = net.path(f)
        covered |= {(i + 1, p[i], p[i + 1]) for i in range(len(p) - 1)}
    assert {e for e in res.edges} <= covered
    # Two diamonds of width 4: 4 flows are the minimum, greedy stays close.
    assert 4 <= len(flows) <= 6


def test_confidence_over_many_random_topologies():
    """Uniform, unmeshed chains of diamonds (widths 1-6): the 95%
    whole-path target means almost every run finds every link."""
    import random

    misses = 0
    for s in range(200):
        r = random.Random(s)
        links, prev = {}, ["src"]
        for stage in range(r.randint(1, 3)):
            head = f"10.{stage}.0.1"
            for p in prev:
                links[p] = [head]
            prev = [f"10.{stage}.1.{i}" for i in range(r.choice([1, 2, 3, 4, 6]))]
            links[head] = prev
        for p in prev:
            links[p] = [D]
        net = SimNetwork(links, D, seed=s)
        res = mda.mda_lite(net, D)
        assert res.complete
        misses += not net.true_edges() <= res.edges
    assert misses <= 4  # <= 2%; measured 1 in 500


def test_a_silent_hop_is_crossed_so_the_path_stays_connected():
    net = google_like(4, silent={"203.159.68.148"})  # all of TTL 4 is silent
    res = mda.mda_lite(net, D)
    assert res.complete and res.vertices[4] == set()
    for u in res.vertices[3]:
        assert any(res.replies.get((f, 3)) == u and (f, 4) in res.replies and res.replies.get((f, 5))
                   for (f, t) in res.replies if t == 3), u


def test_early_reasons_text_names_the_ttls():
    res = mda.DiscoveryResult(dst_ip=D)
    assert mda.early_reasons_text(res) == ""
    res.stopped_early = [mda.EARLY_MESHED, mda.EARLY_NON_UNIFORM, mda.EARLY_PROBE_CAP]
    res.flagged_ttls = {mda.EARLY_MESHED: [11, 10], mda.EARLY_NON_UNIFORM: [11]}
    assert mda.early_reasons_text(res) == "meshed at TTL 10, 11; non_uniform at TTL 11; probe_cap"
