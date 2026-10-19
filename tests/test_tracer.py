"""Tests for the pure helpers in probe/tracer.py.

Only _wait_until, _SendPacer and _match_replies are tested here: they
take plain callables / in-memory Scapy packets, so no sockets, no sniffing, no
root required.
"""

import random

import pytest
from scapy.layers.inet import ICMP, IP, TCP, IPerror, TCPerror

from probe import tracer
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
