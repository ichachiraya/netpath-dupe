"""Tests for the pure helpers in probe/tracer.py.

_wait_until, _SendPacer and _match_replies take plain callables /
in-memory Scapy packets; local_network_error and run_flow are tested
with fake route/ARP/probe functions. No sockets, no sniffing, no root
required.
"""

import logging
import random

import pytest
from scapy.layers.inet import ICMP, IP, TCP, IPerror, TCPerror

from probe import tracer
from probe.models import STATUS_NO_REPLY_FROM_FIRST_HOPS, STATUS_OK, ProbeReply
from probe.packets import encode_ip_id, new_base_ip_id, new_isn
from probe.tracer import _match_replies, _raise_if_stopped, _wait_until

DST_IP = "93.184.216.34"
SPORT = 44123
DPORT = 443


class FakeClock:
    """Stand-in for time.monotonic/time.sleep: sleep() just advances now."""

    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def clock(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


def _flow_ids(seed=1):
    rng = random.Random(seed)
    return new_isn(rng), new_base_ip_id(rng)


def _hop_reply(hop_ip, base_id, ttl, idx, isn, t):
    pkt = (
        IP(src=hop_ip, dst="10.0.0.99")
        / ICMP(type=11, code=0)
        / IPerror(src="10.0.0.99", dst=DST_IP, id=encode_ip_id(base_id, ttl, idx))
        / TCPerror(sport=SPORT, dport=DPORT, seq=isn)
    )
    pkt.time = t
    return pkt


def _dest_synack(isn, t):
    pkt = IP(src=DST_IP, dst="10.0.0.99") / TCP(sport=DPORT, dport=SPORT, flags="SA", ack=(isn + 1) & 0xFFFFFFFF)
    pkt.time = t
    return pkt


def test_wait_until_returns_immediately_when_already_done():
    fc = FakeClock()
    assert _wait_until(lambda: True, timeout=1.0, clock=fc.clock, sleep=fc.sleep) is True
    assert fc.sleeps == []


def test_wait_until_stops_as_soon_as_done():
    fc = FakeClock()
    calls = []

    def done():
        calls.append(fc.now)
        return len(calls) >= 3

    assert _wait_until(done, timeout=1.0, poll_interval=0.01, clock=fc.clock, sleep=fc.sleep) is True
    assert len(calls) == 3
    assert fc.now == pytest.approx(0.02)  # two polls, nowhere near the 1 s timeout


def test_wait_until_gives_up_at_timeout():
    fc = FakeClock()
    assert _wait_until(lambda: False, timeout=0.1, poll_interval=0.015, clock=fc.clock, sleep=fc.sleep) is False
    assert fc.now == pytest.approx(0.1)  # last sleep is trimmed to the deadline
    assert max(fc.sleeps) <= 0.015


def test_match_replies_all_answered():
    isn, base_id = _flow_ids()
    sent_times = {0: 100.0, 1: 100.2, 2: 100.4}
    captured = [_hop_reply("10.0.0.1", base_id, 3, idx, isn, sent_times[idx] + 0.01) for idx in range(3)]
    matched = _match_replies(captured, DST_IP, DPORT, SPORT, isn, base_id, 3, sent_times)
    assert sorted(matched) == [0, 1, 2]
    assert matched[1].rtt_ms == pytest.approx(10.0)


def test_match_replies_partial_and_ignores_other_ttl():
    isn, base_id = _flow_ids()
    sent_times = {0: 100.0, 1: 100.2, 2: 100.4}
    captured = [
        _hop_reply("10.0.0.1", base_id, 3, 0, isn, 100.01),
        _hop_reply("10.0.0.9", base_id, 2, 1, isn, 100.21),  # late reply from the previous TTL
    ]
    matched = _match_replies(captured, DST_IP, DPORT, SPORT, isn, base_id, 3, sent_times)
    assert sorted(matched) == [0]


def test_match_replies_dest_reply_pinned_to_earliest_unanswered():
    isn, base_id = _flow_ids()
    sent_times = {0: 100.0, 1: 100.2}
    captured = [_dest_synack(isn, 100.05), _dest_synack(isn, 100.25)]
    matched = _match_replies(captured, DST_IP, DPORT, SPORT, isn, base_id, 5, sent_times)
    assert sorted(matched) == [0, 1]
    assert all(r.reply_type == "dest_synack" for r in matched.values())


def test_raise_if_stopped():
    tracer.STOP.clear()
    _raise_if_stopped()  # no-op while not stopped
    tracer.STOP.set()
    try:
        with pytest.raises(KeyboardInterrupt):
            _raise_if_stopped()
    finally:
        tracer.STOP.clear()


def test_send_pacer_first_send_does_not_wait():
    fc = FakeClock()
    pacer = tracer._SendPacer(0.05, clock=fc.clock, sleep=fc.sleep)
    pacer.wait()
    assert fc.sleeps == []


def test_send_pacer_spaces_back_to_back_sends():
    fc = FakeClock()
    pacer = tracer._SendPacer(0.05, clock=fc.clock, sleep=fc.sleep)
    send_times = []
    for _ in range(3):
        pacer.wait()
        send_times.append(fc.now)
    assert send_times == pytest.approx([0.0, 0.05, 0.10])


def test_send_pacer_counts_time_already_spent_waiting():
    # e.g. the previous TTL's reply wait already took longer than delay
    fc = FakeClock()
    pacer = tracer._SendPacer(0.05, clock=fc.clock, sleep=fc.sleep)
    pacer.wait()
    fc.now += 0.03
    pacer.wait()
    assert fc.sleeps == [pytest.approx(0.02)]
    fc.now += 0.2
    pacer.wait()
    assert len(fc.sleeps) == 1  # no extra sleep once delay has passed


# --- local network check, route refresh, Scapy warning filter ---------------


def _route(iface="eth0", src="192.168.1.10", gw="192.168.1.1"):
    def route(dst, verbose=0):
        return iface, src, gw

    return route


def test_local_network_ok_when_route_and_mac_resolve():
    asked = []
    mac = lambda ip: asked.append(ip) or "aa:bb:cc:dd:ee:ff"
    assert tracer.local_network_error(DST_IP, route=_route(), resolve_mac=mac) is None
    assert asked == [DST_IP]  # getmacbyip follows the route to the gateway itself


def test_local_network_down_without_route():
    def must_not_arp(ip):
        raise AssertionError("ARP without a route")

    reason = tracer.local_network_error(
        DST_IP, route=_route(iface="lo", src="0.0.0.0", gw="0.0.0.0"), resolve_mac=must_not_arp
    )
    assert reason == f"no route to {DST_IP}"


def test_local_network_down_when_gateway_mac_does_not_resolve():
    reason = tracer.local_network_error(DST_IP, route=_route(), resolve_mac=lambda ip: None)
    assert reason == "no ARP reply from next hop 192.168.1.1 on eth0"


def test_local_network_down_on_link_target_names_target_as_next_hop():
    reason = tracer.local_network_error("192.168.1.20", route=_route(gw="0.0.0.0"), resolve_mac=lambda ip: None)
    assert reason == "no ARP reply from next hop 192.168.1.20 on eth0"


def test_local_network_down_when_route_lookup_fails():
    def route(dst, verbose=0):
        raise OSError("netlink gone")

    assert "route lookup" in tracer.local_network_error(DST_IP, route=route, resolve_mac=lambda ip: "x")


def test_refresh_routes_resyncs_scapy_table(monkeypatch):
    calls = []
    monkeypatch.setattr(tracer.conf.route, "resync", lambda: calls.append(1))
    tracer.refresh_routes()
    assert calls == [1]


def test_scapy_no_mac_warning_is_silenced_but_others_are_not(caplog):
    from scapy.error import warning

    with caplog.at_level(logging.WARNING, logger="scapy.runtime"):
        warning("MAC address to reach destination not found. Using broadcast.")
        warning("some other scapy warning %d", 1)
    assert "MAC address" not in caplog.text
    assert "some other scapy warning 1" in caplog.text


# --- run_flow early stop (fake _probe_one_ttl, nothing sent) ----------------


def _fake_probing(monkeypatch, answering_ttls, probes_per_hop=3):
    """Make every TTL in answering_ttls answer all probes from a router
    and every other TTL time out; returns the list of TTLs probed."""
    probed = []

    def fake_probe_one_ttl(dst_ip, dport, sport, isn, base_id, ttl, n, timeout, pacer):
        probed.append(ttl)
        if ttl in answering_ttls:
            return [ProbeReply(ttl=ttl, idx=i, reply_type="hop", responder_ip=f"10.0.0.{ttl}", rtt_ms=1.0)
                    for i in range(n)]
        return [ProbeReply(ttl=ttl, idx=i, reply_type="timeout") for i in range(n)]

    monkeypatch.setattr(tracer, "_probe_one_ttl", fake_probe_one_ttl)
    monkeypatch.setattr(tracer, "send", lambda *a, **k: pytest.fail("nothing should be sent"))
    return probed


def _flow(max_ttl=10):
    return tracer.run_flow(DST_IP, DPORT, SPORT, max_ttl=max_ttl, probes_per_hop=3, timeout=1.0, delay=0.0,
                           rng=random.Random(1))


def test_run_flow_stops_after_ttl2_when_first_two_hops_are_silent(monkeypatch):
    probed = _fake_probing(monkeypatch, answering_ttls=set())
    flow = _flow()
    assert probed == [1, 2]
    assert flow.status == STATUS_NO_REPLY_FROM_FIRST_HOPS
    assert [h.ttl for h in flow.hops] == [1, 2]
    assert not flow.reached_destination


@pytest.mark.parametrize("answering", [{1}, {2}])
def test_run_flow_keeps_going_if_ttl1_or_ttl2_answered(monkeypatch, answering):
    probed = _fake_probing(monkeypatch, answering_ttls=answering)
    flow = _flow(max_ttl=5)
    assert probed == [1, 2, 3, 4, 5]
    assert flow.status == STATUS_OK


def test_run_flow_silent_hops_after_ttl2_do_not_stop_it(monkeypatch):
    probed = _fake_probing(monkeypatch, answering_ttls={1, 2})
    flow = _flow(max_ttl=6)
    assert probed == [1, 2, 3, 4, 5, 6]
    assert flow.status == STATUS_OK


def test_run_flow_max_ttl_1_silent_is_plain_timeout(monkeypatch):
    probed = _fake_probing(monkeypatch, answering_ttls=set())
    flow = _flow(max_ttl=1)
    assert probed == [1]
    assert flow.status == STATUS_OK
