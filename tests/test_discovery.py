"""Tests for probe/discovery.py: the real-network Prober, with a fake
probe_batch backed by the simulator. No root."""

import random

from probe import mda
from probe.discovery import DISCOVERY_SPORT_RANGE, BatchProber
from probe.mda_sim import SimNetwork
from probe.models import ProbeReply
from tests.test_mda import D, google_like


def sim_probe_batch(net, calls):
    """A probe_batch that answers from a SimNetwork (sport -> flow)."""
    def probe(dst_ip, dport, flows, pairs, timeout, delay):
        sports = [p[0] for p in pairs]
        assert len(set(sports)) == len(sports)  # each port once per batch
        calls.append(pairs)
        out = {}
        for sport, ttl, idx in pairs:
            ip = net.reply(sport, ttl)
            if ip is not None:
                kind = "dest_synack" if ip == D else "hop"
                out[(sport, ttl)] = ProbeReply(ttl=ttl, idx=idx, reply_type=kind, responder_ip=ip, rtt_ms=1.5)
        return out
    return probe


def test_ports_stay_in_the_worker_range_and_flows_keep_their_isn():
    p = BatchProber(D, 443, rng=random.Random(1), sport_start=32760, probe=lambda *a: {})
    ports = [p.sport_of(f) for f in range(20)]
    assert ports[:8] == list(range(32760, 32768)) and ports[8] == 20000  # wraps inside the range
    assert all(DISCOVERY_SPORT_RANGE[0] <= x <= DISCOVERY_SPORT_RANGE[1] for x in ports)
    assert p.flow(3) is p.flow(3)  # same ISN / base IP ID every time


def test_batches_split_repeated_flows_and_resends_get_a_new_index():
    calls = []
    net = google_like(2)
    p = BatchProber(D, 443, rng=random.Random(1), sport_start=20000, probe=sim_probe_batch(net, calls))
    out = p([(0, 1), (0, 2), (1, 1)])
    assert len(calls) == 2 and set(out) == {(0, 1), (0, 2), (1, 1)}
    p([(0, 1)])
    assert calls[-1] == [(20000, 1, 1)]  # second probe of (flow 0, TTL 1): idx 1


def test_full_discovery_through_the_real_adapter():
    calls = []
    net = google_like(7)
    # The simulator hashes whatever number it's given, so source ports work as flow IDs.
    p = BatchProber(D, 443, rng=random.Random(1), probe=sim_probe_batch(net, calls))
    res = mda.mda_lite(p, D)
    assert res.complete and res.reached
    want = {e for e in net.true_edges()}
    assert want <= res.edges
    assert p.rtts and all(v == 1.5 for v in p.rtts.values())


def test_run_discovery_refuses_when_the_local_network_is_down(monkeypatch):
    import pytest
    from probe import runner

    monkeypatch.setattr(runner.socket, "gethostbyname", lambda h: D)
    monkeypatch.setattr(runner.tracer, "refresh_routes", lambda: None)
    monkeypatch.setattr(runner.tracer, "local_network_error", lambda ip: "no carrier on eth0")
    with pytest.raises(runner.ProbeError, match="no carrier"):
        runner.run_discovery("dns.google", 443, runner.DiscoveryOptions())
