"""Tests for probe/stats.py -- pure aggregation and the rate-limit heuristic."""

from probe.models import HopStats, ProbeReply
from probe.stats import build_hop_stats, flag_rate_limited_hops, loss_pct, rtt_stats


def test_rtt_stats_empty():
    assert rtt_stats([]) == (None, None, None)


def test_rtt_stats_basic():
    assert rtt_stats([10.0, 20.0, 30.0]) == (10.0, 20.0, 30.0)


def test_loss_pct():
    assert loss_pct(3, 3) == 0.0
    assert loss_pct(3, 0) == 100.0
    assert loss_pct(4, 2) == 50.0
    assert loss_pct(0, 0) == 0.0


def test_build_hop_stats_mixed_replies():
    replies = [
        ProbeReply(ttl=5, idx=0, reply_type="hop", responder_ip="10.0.0.1", rtt_ms=10.0),
        ProbeReply(ttl=5, idx=1, reply_type="timeout"),
        ProbeReply(ttl=5, idx=2, reply_type="hop", responder_ip="10.0.0.1", rtt_ms=12.0),
    ]
    hop = build_hop_stats(5, replies, probes_sent=3)
    assert hop.ttl == 5
    assert hop.probes_sent == 3
    assert hop.probes_received == 2
    assert hop.responder_ip == "10.0.0.1"
    assert hop.distinct_responders == ["10.0.0.1"]
    assert hop.rtt_min_ms == 10.0
    assert hop.rtt_max_ms == 12.0
    assert round(hop.loss_pct, 1) == round(100.0 / 3, 1)


def test_build_hop_stats_all_timeout():
    replies = [ProbeReply(ttl=9, idx=i, reply_type="timeout") for i in range(3)]
    hop = build_hop_stats(9, replies, probes_sent=3)
    assert hop.probes_received == 0
    assert hop.loss_pct == 100.0
    assert hop.responder_ip is None
    assert hop.rtt_avg_ms is None


def _hop(ttl, sent, received):
    return HopStats(ttl=ttl, probes_sent=sent, probes_received=received, loss_pct=loss_pct(sent, received))


def test_flag_rate_limited_hops_flags_isolated_partial_loss():
    # hop2 has partial loss but hop3/hop4(dest) recover -- classic
    # ICMP-generation rate limiting, not a real drop.
    hops = [
        _hop(1, 3, 3),  # 0% loss
        _hop(2, 3, 1),  # 66.7% loss (partial)
        _hop(3, 3, 3),  # 0% loss -- recovered downstream
        _hop(4, 3, 3),  # destination, 0% loss
    ]
    flag_rate_limited_hops(hops, reached_destination=True)
    assert hops[0].likely_rate_limited is False
    assert hops[1].likely_rate_limited is True
    assert hops[2].likely_rate_limited is False
    assert hops[3].likely_rate_limited is False


def test_flag_rate_limited_hops_does_not_flag_when_destination_unreached():
    hops = [
        _hop(1, 3, 3),
        _hop(2, 3, 1),
        _hop(3, 3, 0),  # dead end
    ]
    flag_rate_limited_hops(hops, reached_destination=False)
    assert all(not h.likely_rate_limited for h in hops)


def test_flag_rate_limited_hops_does_not_flag_when_loss_persists():
    # Loss at hop2 never improves downstream -- looks like a real drop,
    # not isolated ICMP-generation throttling.
    hops = [
        _hop(1, 3, 3),
        _hop(2, 3, 1),
        _hop(3, 3, 1),
        _hop(4, 3, 1),
    ]
    flag_rate_limited_hops(hops, reached_destination=True)
    assert all(not h.likely_rate_limited for h in hops)


def test_flag_rate_limited_hops_ignores_total_loss():
    # 100% loss at a hop isn't "partial" -- treated as a silent/opaque
    # hop, not flagged as a rate-limit signature.
    hops = [
        _hop(1, 3, 3),
        _hop(2, 3, 0),
        _hop(3, 3, 3),
    ]
    flag_rate_limited_hops(hops, reached_destination=True)
    assert all(not h.likely_rate_limited for h in hops)
