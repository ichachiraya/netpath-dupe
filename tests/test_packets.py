"""Tests for probe/packets.py.

Everything here builds Scapy packet *objects* in memory -- no sockets,
no sniffing, no root required.
"""

import random

from scapy.layers.inet import ICMP, IP, TCP, IPerror, TCPerror

from probe.packets import (
    IP_ID_OFFSET_MAX,
    build_probe,
    build_rst,
    classify_reply,
    decode_ip_id,
    encode_ip_id,
    new_base_ip_id,
    new_isn,
    quote_matches,
)

DST_IP = "93.184.216.34"
SPORT = 44123
DPORT = 443


def _flow_ids(seed):
    rng = random.Random(seed)
    return new_isn(rng), new_base_ip_id(rng)


def _icmp_reply(icmp_type, icmp_code, hop_ip, quoted_id, quoted_seq, sport=SPORT):
    return (
        IP(src=hop_ip, dst="10.0.0.99")
        / ICMP(type=icmp_type, code=icmp_code)
        / IPerror(src="10.0.0.99", dst=DST_IP, id=quoted_id)
        / TCPerror(sport=sport, dport=DPORT, seq=quoted_seq)
    )


def test_encode_decode_ip_id_round_trip():
    for seed in range(20):
        base = new_base_ip_id(random.Random(seed))
        for ttl in (0, 1, 5, 30, 255):
            for idx in (0, 1, 9, 15):
                ip_id = encode_ip_id(base, ttl, idx)
                assert 0 <= ip_id <= 0xFFFF
                assert decode_ip_id(base, ip_id) == (ttl, idx)


def test_new_base_ip_id_leaves_room_for_offsets():
    for seed in range(200):
        assert 0 <= new_base_ip_id(random.Random(seed)) <= 0xFFFF - IP_ID_OFFSET_MAX


def test_decode_ip_id_rejects_outside_window():
    base = 1000
    assert decode_ip_id(base, base - 1) is None
    assert decode_ip_id(base, base + IP_ID_OFFSET_MAX + 1) is None


def test_encode_ip_id_rejects_out_of_range():
    for base, ttl, idx in ((0, 256, 0), (0, 0, 16), (0, -1, 0), (0xFFFF, 1, 0)):
        try:
            encode_ip_id(base, ttl, idx)
            assert False, f"expected ValueError for {(base, ttl, idx)}"
        except ValueError:
            pass


def test_build_probe_shape():
    isn, base_id = _flow_ids(2)
    pkt = build_probe(DST_IP, DPORT, SPORT, ttl=5, idx=2, isn=isn, base_id=base_id)
    assert pkt[IP].dst == DST_IP
    assert pkt[IP].ttl == 5
    assert pkt[IP].id == encode_ip_id(base_id, 5, 2)
    assert pkt[TCP].sport == SPORT
    assert pkt[TCP].dport == DPORT
    assert pkt[TCP].flags == "S"
    assert pkt[TCP].seq == isn


def test_probes_in_one_flow_differ_only_in_ip_id_and_ttl():
    """Regression: a stateful NAT/firewall drops a 2nd SYN on the same
    5-tuple if its seq differs from the first. Every probe in a flow
    must look like a retransmit of the same SYN -- only IP ID and TTL
    may change."""
    isn, base_id = _flow_ids(10)
    probes = [
        build_probe(DST_IP, DPORT, SPORT, ttl=ttl, idx=idx, isn=isn, base_id=base_id)
        for ttl in range(1, 31)
        for idx in range(3)
    ]
    # Compare fully built bytes so no field slips through unnoticed.
    ref = IP(bytes(probes[0]))
    ip_ids = set()
    for pkt in probes:
        built = IP(bytes(pkt))
        ip_ids.add(built.id)
        for field in ("version", "ihl", "tos", "flags", "frag", "proto", "src", "dst", "options"):
            assert getattr(built, field) == getattr(ref, field), field
        tcp, ref_tcp = built[TCP], ref[TCP]
        for field in ("sport", "dport", "seq", "ack", "dataofs", "flags", "window", "chksum", "urgptr", "options"):
            assert getattr(tcp, field) == getattr(ref_tcp, field), field
    assert len(ip_ids) == len(probes)  # every probe has a unique IP ID


def test_classify_reply_dest_synack():
    isn, base_id = _flow_ids(3)
    reply = IP(src=DST_IP, dst="10.0.0.5") / TCP(sport=DPORT, dport=SPORT, flags="SA", seq=999, ack=isn + 1)
    result = classify_reply(reply, DST_IP, SPORT, DPORT, isn, base_id, current_ttl=7)
    assert result is not None
    assert result.reply_type == "dest_synack"
    assert result.ttl == 7
    assert result.idx is None  # tracer.py assigns it from send timing
    assert result.responder_ip == DST_IP


def test_classify_reply_dest_rst():
    isn, base_id = _flow_ids(4)
    reply = IP(src=DST_IP, dst="10.0.0.5") / TCP(sport=DPORT, dport=SPORT, flags="RA", seq=0, ack=isn + 1)
    result = classify_reply(reply, DST_IP, SPORT, DPORT, isn, base_id, current_ttl=3)
    assert result is not None
    assert result.reply_type == "dest_rst"
    assert result.ttl == 3
    assert result.idx is None


def test_classify_reply_dest_wrong_ack_ignored():
    isn, base_id = _flow_ids(4)
    reply = IP(src=DST_IP, dst="10.0.0.5") / TCP(sport=DPORT, dport=SPORT, flags="SA", ack=isn + 2)
    assert classify_reply(reply, DST_IP, SPORT, DPORT, isn, base_id, current_ttl=3) is None


def test_classify_reply_ignores_wrong_source():
    isn, base_id = _flow_ids(5)
    reply = IP(src="8.8.8.8", dst="10.0.0.5") / TCP(sport=DPORT, dport=SPORT, flags="SA", ack=isn + 1)
    assert classify_reply(reply, DST_IP, SPORT, DPORT, isn, base_id, current_ttl=1) is None


def test_classify_reply_icmp_time_exceeded_hop():
    isn, base_id = _flow_ids(6)
    ttl, idx = 4, 2
    hop_ip = "10.0.0.1"
    reply = _icmp_reply(11, 0, hop_ip, encode_ip_id(base_id, ttl, idx), isn)
    result = classify_reply(reply, DST_IP, SPORT, DPORT, isn, base_id, current_ttl=ttl)
    assert result is not None
    assert result.reply_type == "hop"
    assert result.ttl == ttl
    assert result.idx == idx
    assert result.responder_ip == hop_ip
    assert result.icmp_type == 11


def test_classify_reply_icmp_unreachable():
    isn, base_id = _flow_ids(7)
    reply = _icmp_reply(3, 3, "10.0.0.2", encode_ip_id(base_id, 6, 0), isn)
    result = classify_reply(reply, DST_IP, SPORT, DPORT, isn, base_id, current_ttl=6)
    assert result is not None
    assert result.reply_type == "unreachable"
    assert result.icmp_code == 3


def test_classify_reply_icmp_quote_mismatch_ignored():
    """A quoted header for a *different* flow must not match ours --
    this is the "do not trust Scapy's loose matching" requirement."""
    isn, base_id = _flow_ids(8)
    reply = _icmp_reply(11, 0, "10.0.0.1", encode_ip_id(base_id, 2, 0), isn, sport=SPORT + 1)
    assert classify_reply(reply, DST_IP, SPORT, DPORT, isn, base_id, current_ttl=2) is None


def test_classify_reply_icmp_wrong_quoted_seq_ignored():
    isn, base_id = _flow_ids(8)
    reply = _icmp_reply(11, 0, "10.0.0.1", encode_ip_id(base_id, 2, 0), (isn + 1) & 0xFFFFFFFF)
    assert classify_reply(reply, DST_IP, SPORT, DPORT, isn, base_id, current_ttl=2) is None


def test_classify_reply_icmp_undecodable_ip_id_ignored():
    """Right 5-tuple and seq, but the quoted IP ID is outside this
    flow's window -- not one of our probes."""
    isn, base_id = 12345, 1000
    for bad_id in (base_id - 1, base_id + IP_ID_OFFSET_MAX + 1):
        reply = _icmp_reply(11, 0, "10.0.0.1", bad_id, isn)
        assert classify_reply(reply, DST_IP, SPORT, DPORT, isn, base_id, current_ttl=2) is None


def test_classify_reply_icmp_without_quoted_headers_ignored():
    reply = IP(src="10.0.0.1", dst="10.0.0.99") / ICMP(type=11, code=0)
    isn, base_id = _flow_ids(9)
    assert classify_reply(reply, DST_IP, SPORT, DPORT, isn, base_id, current_ttl=1) is None


def test_quote_matches():
    quoted_ip = IPerror(src="10.0.0.99", dst=DST_IP)
    quoted_tcp = TCPerror(sport=SPORT, dport=DPORT, seq=1)
    assert quote_matches(quoted_ip, quoted_tcp, DST_IP, SPORT, DPORT) is True
    assert quote_matches(quoted_ip, quoted_tcp, "1.2.3.4", SPORT, DPORT) is False


def test_build_rst_shape():
    pkt = build_rst(DST_IP, DPORT, SPORT, seq=12345, ack=0)
    assert pkt[IP].dst == DST_IP
    assert pkt[TCP].flags == "R"
    assert pkt[TCP].seq == 12345
