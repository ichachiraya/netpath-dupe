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


GW_MAC = "00:00:0c:9f:f0:01"


class _Arp:
    """Fake Scapy getmacbyip: answers from the given list in order
    (None = no reply), and records every call."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, ip):
        self.calls.append(ip)
        return self.answers.pop(0) if self.answers else None


def _must_not(what):
    def fail(*args):
        raise AssertionError(f"{what} should not be called")

    return fail


def _check(dst=DST_IP, route=None, resolve_mac=None, kernel_mac=None, carrier=None, seeded=None):
    """local_network_error with every lookup faked. Defaults: route via
    192.168.1.1 on eth0, carrier up, empty kernel table, Scapy ARP never
    answers. seeded collects (ip, mac) copied into Scapy's cache."""
    seeded = seeded if seeded is not None else []
    return tracer.local_network_error(
        dst,
        route=route or _route(),
        resolve_mac=resolve_mac or _Arp(),
        kernel_mac=kernel_mac or (lambda ip, iface: None),
        carrier=carrier or (lambda iface: True),
        seed_mac=lambda ip, mac: seeded.append((ip, mac)),
    )


def test_local_network_down_without_route():
    reason = _check(
        route=_route(iface="lo", src="0.0.0.0", gw="0.0.0.0"),
        resolve_mac=_must_not("ARP"),
        kernel_mac=_must_not("kernel table"),
        carrier=_must_not("carrier"),
    )
    assert reason == f"no route to {DST_IP}"


def test_local_network_down_when_route_lookup_fails():
    def route(dst, verbose=0):
        raise OSError("netlink gone")

    assert "route lookup" in _check(route=route)


def test_local_network_down_without_carrier_even_if_kernel_has_mac():
    # A cached kernel entry survives unplugging; carrier is checked first.
    reason = _check(
        carrier=lambda iface: False,
        kernel_mac=lambda ip, iface: GW_MAC,
        resolve_mac=_must_not("ARP"),
    )
    assert reason == "no carrier on eth0"


def test_carrier_unknown_does_not_count_as_down():
    # e.g. macOS, no /sys/class/net
    assert _check(carrier=lambda iface: None, resolve_mac=_Arp(GW_MAC)) is None


def test_kernel_neighbour_entry_means_up_and_seeds_scapy_without_arp():
    asked, seeded = [], []

    def kernel(ip, iface):
        asked.append((ip, iface))
        return GW_MAC

    assert _check(kernel_mac=kernel, resolve_mac=_must_not("ARP"), seeded=seeded) is None
    assert asked == [("192.168.1.1", "eth0")]  # the gateway, not the target
    assert seeded == [("192.168.1.1", GW_MAC)]


def test_on_link_target_looks_up_target_itself_in_kernel_table():
    seeded = []
    assert _check("192.168.1.20", route=_route(gw="0.0.0.0"),
                  kernel_mac=lambda ip, iface: "aa:bb:cc:00:00:20", seeded=seeded) is None
    assert seeded == [("192.168.1.20", "aa:bb:cc:00:00:20")]


def test_no_kernel_entry_scapy_arp_first_try_ok():
    arp = _Arp(GW_MAC)
    assert _check(resolve_mac=arp) is None
    assert arp.calls == [DST_IP]  # getmacbyip follows the route to the gateway itself


def test_no_kernel_entry_scapy_arp_ok_on_third_try():
    # The restart case: Scapy's first ARPs go unanswered, then one works.
    arp = _Arp(None, None, GW_MAC)
    assert _check(resolve_mac=arp) is None
    assert len(arp.calls) == 3


def test_down_only_after_three_failed_arps_and_no_kernel_entry():
    arp = _Arp()
    reason = _check(resolve_mac=arp)
    assert len(arp.calls) == tracer.ARP_TRIES == 3
    assert reason == "no ARP reply from next hop 192.168.1.1 on eth0 (3 tries, no kernel neighbour entry)"


def test_down_on_link_target_names_target_as_next_hop():
    reason = _check("192.168.1.20", route=_route(gw="0.0.0.0"))
    assert reason.startswith("no ARP reply from next hop 192.168.1.20 on eth0")


def test_arp_retries_stop_on_stop_flag():
    def arp(ip):
        tracer.STOP.set()
        return None

    try:
        with pytest.raises(KeyboardInterrupt):
            _check(resolve_mac=arp)
    finally:
        tracer.STOP.clear()


# kernel_neighbor_mac reads /proc/net/arp; the Flags column is 0x2
# (ATF_COM) for REACHABLE/STALE/DELAY/PROBE, 0x6 for permanent, 0x0 for
# INCOMPLETE/FAILED.
PROC_NET_ARP = """\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         00:00:0C:9F:F0:01     *        eth0
192.168.1.2      0x1         0x0         00:00:00:00:00:00     *        eth0
192.168.1.3      0x1         0x0         aa:bb:cc:dd:ee:03     *        eth0
192.168.1.4      0x1         0x6         aa:bb:cc:dd:ee:04     *        eth0
10.0.0.1         0x1         0x2         aa:bb:cc:dd:ee:05     *        eth1
"""


@pytest.fixture
def proc_arp(tmp_path):
    p = tmp_path / "arp"
    p.write_text(PROC_NET_ARP)
    return str(p)


@pytest.mark.parametrize("ip,iface,expected", [
    ("192.168.1.1", "eth0", "00:00:0c:9f:f0:01"),  # valid, MAC normalised to lower case
    ("192.168.1.2", "eth0", None),                 # incomplete
    ("192.168.1.3", "eth0", None),                 # failed (stale MAC, flag cleared)
    ("192.168.1.4", "eth0", "aa:bb:cc:dd:ee:04"),  # permanent
    ("10.0.0.1", "eth0", None),                    # entry is on another interface
    ("192.168.1.99", "eth0", None),                # no entry
])
def test_kernel_neighbor_mac(proc_arp, ip, iface, expected):
    assert tracer.kernel_neighbor_mac(ip, iface, path=proc_arp) == expected


def test_kernel_neighbor_mac_without_proc(tmp_path):
    assert tracer.kernel_neighbor_mac("192.168.1.1", "eth0", path=str(tmp_path / "missing")) is None


@pytest.mark.parametrize("content,expected", [("1\n", True), ("0\n", False)])
def test_iface_has_carrier(tmp_path, content, expected):
    (tmp_path / "eth0").mkdir()
    (tmp_path / "eth0" / "carrier").write_text(content)
    assert tracer.iface_has_carrier("eth0", sys_class_net=str(tmp_path)) is expected


def test_iface_carrier_unknown_without_sysfs(tmp_path):
    assert tracer.iface_has_carrier("eth0", sys_class_net=str(tmp_path)) is None


def test_iface_carrier_read_error_means_no_carrier(monkeypatch):
    # The kernel answers EINVAL while the interface is admin down.
    def fake_open(path, *a, **k):
        raise OSError(22, "Invalid argument")

    monkeypatch.setattr("builtins.open", fake_open)
    assert tracer.iface_has_carrier("eth0") is False


def test_seed_goes_into_the_cache_getmacbyip_reads():
    from scapy.layers import l2

    tracer._seed_scapy_arp_cache("192.0.2.77", "aa:bb:cc:dd:ee:77")
    try:
        assert l2._arp_cache.get("192.0.2.77") == "aa:bb:cc:dd:ee:77"
    finally:
        del l2._arp_cache["192.0.2.77"]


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


def test_scapy_more_mac_warning_is_silenced_too(caplog):
    # Scapy's rate limiter turns the 3rd identical warning within its
    # threshold into "more MAC address ..."; that form must be dropped.
    from scapy.error import warning

    with caplog.at_level(logging.WARNING, logger="scapy.runtime"):
        for _ in range(3):
            warning("MAC address to reach destination not found. Using broadcast.")
    assert "MAC address" not in caplog.text


@pytest.mark.parametrize("msg,kept", [
    ("MAC address to reach destination not found. Using broadcast.", False),
    ("more MAC address to reach destination not found. Using broadcast.", False),
    ("more some other warning", True),
    ("Found MAC address to reach destination not found", True),
])
def test_no_mac_filter_matches_both_forms(msg, kept):
    record = logging.LogRecord("scapy.runtime", logging.WARNING, __file__, 1, msg, None, None)
    assert tracer._DropNoMacWarning().filter(record) is kept


# --- run_flow early stop (fake _probe_one_ttl, nothing sent) ----------------


def _fake_probing(monkeypatch, answering_ttls, probes_per_hop=3):
    """Make every TTL in answering_ttls answer all probes from a router
    and every other TTL time out; returns the list of TTLs probed."""
    probed = []

    def fake_probe_one_ttl(dst_ip, dport, sport, isn, base_id, ttl, n, timeout, pacer, limiter=None):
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


def test_dst_rate_limiter_spaces_packets_per_destination():
    fc = FakeClock()
    lim = tracer.DstRateLimiter(20.0, clock=fc.clock, sleep=fc.sleep)
    for _ in range(3):
        lim.wait("192.0.2.1")
    assert fc.now == pytest.approx(0.10)  # 20 pps = one per 50 ms
    lim.wait("192.0.2.2")  # another destination has its own budget
    assert fc.now == pytest.approx(0.10)
    fc.now += 1.0
    lim.wait("192.0.2.1")  # idle long enough: no wait
    assert fc.now == pytest.approx(1.10)
    lim.set_rate(5.0)
    lim.wait("192.0.2.1")
    assert fc.now == pytest.approx(1.15)  # the gap set before set_rate still applies once
    lim.wait("192.0.2.1")
    assert fc.now == pytest.approx(1.35)
    with pytest.raises(ValueError):
        lim.set_rate(0)


# --- batch probing (full discovery) ------------------------------------------

def _hop_reply_for(sport, hop_ip, base_id, ttl, idx, isn, t):
    pkt = (IP(src=hop_ip, dst="10.0.0.99") / ICMP(type=11, code=0)
           / IPerror(src="10.0.0.99", dst=DST_IP, id=encode_ip_id(base_id, ttl, idx))
           / TCPerror(sport=sport, dport=DPORT, seq=isn))
    pkt.time = t
    return pkt


def test_match_batch_matches_by_port_then_ip_id():
    rng = random.Random(5)
    flows = {sp: tracer.BatchFlow(sp, new_isn(rng), new_base_ip_id(rng)) for sp in (20001, 20002, 20003)}
    pending = {20001: (3, 0, 100.0), 20002: (3, 0, 100.1), 20003: (5, 1, 100.2)}
    f1, f2, f3 = flows[20001], flows[20002], flows[20003]
    synack = IP(src=DST_IP, dst="10.0.0.99") / TCP(sport=DPORT, dport=20003, flags="SA", ack=(f3.isn + 1) & 0xFFFFFFFF)
    synack.time = 100.25
    captured = [
        _hop_reply_for(20001, "10.0.3.1", f1.base_id, 3, 0, f1.isn, 100.01),
        _hop_reply_for(20002, "10.0.2.9", f2.base_id, 2, 0, f2.isn, 100.11),   # late, earlier TTL: ignored
        _hop_reply_for(20002, "10.0.3.2", f2.base_id, 3, 0, f2.isn + 1, 100.12),  # wrong ISN: ignored
        synack,
        _hop_reply_for(20009, "10.0.3.3", f1.base_id, 3, 0, f1.isn, 100.13),   # not ours
    ]
    got = tracer.match_batch(captured, DST_IP, DPORT, flows, pending)
    assert sorted(got) == [20001, 20003]
    assert got[20001].responder_ip == "10.0.3.1" and got[20001].rtt_ms == pytest.approx(10.0)
    assert got[20003].reply_type == "dest_synack" and (got[20003].ttl, got[20003].idx) == (5, 1)


def test_probe_batch_refuses_a_port_twice():
    with pytest.raises(ValueError):
        tracer.probe_batch(DST_IP, DPORT, {}, [(20001, 3, 0), (20001, 4, 0)], 1.0, 0.0)


def test_sniffer_listens_on_the_interface_of_the_current_route(monkeypatch):
    class Route:
        def __init__(self, iface):
            self.iface = iface

        def route(self, dst):
            return (self.iface, "172.20.10.2", "172.20.10.1")

    monkeypatch.setattr(tracer.conf, "route", Route("ens38"))
    assert tracer.route_iface("8.8.8.8") == "ens38"
    monkeypatch.setattr(tracer.conf, "route", Route(""))
    assert tracer.route_iface("8.8.8.8") is None

    class Broken:
        def route(self, dst):
            raise OSError("no route")

    monkeypatch.setattr(tracer.conf, "route", Broken())
    assert tracer.route_iface("8.8.8.8") is None
