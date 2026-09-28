"""Tests for probe/packets.py.

Everything here builds Scapy packet *objects* in memory -- no sockets,
no sniffing, no root required.
"""

import random

from scapy.layers.inet import ICMP, IP, TCP, IPerror, TCPerror

from probe.packets import (
    build_probe,
    build_rst,
    classify_reply,
    decode_seq,
    encode_seq,
    new_base_seq,
    quote_matches,
)

DST_IP = "93.184.216.34"
SPORT = 44123
DPORT = 443


def test_encode_decode_seq_round_trip():
    base = new_base_seq(random.Random(1))
    for ttl in (1, 5, 30, 255):
        for idx in (0, 1, 9, 255):
            seq = encode_seq(base, ttl, idx)
            assert decode_seq(base, seq) == (ttl, idx)


def test_decode_seq_rejects_unrelated_seq():
    base = new_base_seq(random.Random(1))
    # Miles outside the low-16-bit window we carved out for this base.
    assert decode_seq(base, (base + 0x123456) & 0xFFFFFFFF) is None


def test_encode_seq_rejects_out_of_range():
    base = 0
    try:
        encode_seq(base, 256, 0)
        assert False, "expected ValueError"
    except ValueError:
        pass
    try:
        encode_seq(base, 0, 256)
        assert False, "expected ValueError"
    except ValueError:
        pass


def test_build_probe_shape():
    base = new_base_seq(random.Random(2))
    pkt = build_probe(DST_IP, DPORT, SPORT, ttl=5, idx=2, base_seq=base)
    assert pkt[IP].dst == DST_IP
    assert pkt[IP].ttl == 5
    assert pkt[TCP].sport == SPORT
    assert pkt[TCP].dport == DPORT
    assert pkt[TCP].flags == "S"
    assert pkt[TCP].seq == encode_seq(base, 5, 2)


def test_classify_reply_dest_synack():
    base = new_base_seq(random.Random(3))
    ttl, idx = 7, 1
    our_seq = encode_seq(base, ttl, idx)
    reply = IP(src=DST_IP, dst="10.0.0.5") / TCP(
        sport=DPORT, dport=SPORT, flags="SA", seq=999, ack=our_seq + 1
    )
    result = classify_reply(reply, DST_IP, SPORT, DPORT, base)
    assert result is not None
    assert result.reply_type == "dest_synack"
    assert result.ttl == ttl
    assert result.idx == idx
    assert result.responder_ip == DST_IP


def test_classify_reply_dest_rst():
    base = new_base_seq(random.Random(4))
    ttl, idx = 3, 0
    our_seq = encode_seq(base, ttl, idx)
    reply = IP(src=DST_IP, dst="10.0.0.5") / TCP(sport=DPORT, dport=SPORT, flags="RA", seq=1, ack=our_seq + 1)
    result = classify_reply(reply, DST_IP, SPORT, DPORT, base)
    assert result is not None
    assert result.reply_type == "dest_rst"
    assert result.ttl == ttl
    assert result.idx == idx


def test_classify_reply_ignores_wrong_source():
    base = new_base_seq(random.Random(5))
    our_seq = encode_seq(base, 1, 0)
    reply = IP(src="8.8.8.8", dst="10.0.0.5") / TCP(sport=DPORT, dport=SPORT, flags="SA", ack=our_seq + 1)
    assert classify_reply(reply, DST_IP, SPORT, DPORT, base) is None


def test_classify_reply_icmp_time_exceeded_hop():
    base = new_base_seq(random.Random(6))
    ttl, idx = 4, 2
    our_seq = encode_seq(base, ttl, idx)
    hop_ip = "10.0.0.1"
    reply = (
        IP(src=hop_ip, dst="10.0.0.99")
        / ICMP(type=11, code=0)
        / IPerror(src="10.0.0.99", dst=DST_IP)
        / TCPerror(sport=SPORT, dport=DPORT, seq=our_seq)
    )
    result = classify_reply(reply, DST_IP, SPORT, DPORT, base)
    assert result is not None
    assert result.reply_type == "hop"
    assert result.ttl == ttl
    assert result.idx == idx
    assert result.responder_ip == hop_ip
    assert result.icmp_type == 11


def test_classify_reply_icmp_unreachable():
    base = new_base_seq(random.Random(7))
    ttl, idx = 6, 0
    our_seq = encode_seq(base, ttl, idx)
    hop_ip = "10.0.0.2"
    reply = (
        IP(src=hop_ip, dst="10.0.0.99")
        / ICMP(type=3, code=3)
        / IPerror(src="10.0.0.99", dst=DST_IP)
        / TCPerror(sport=SPORT, dport=DPORT, seq=our_seq)
    )
    result = classify_reply(reply, DST_IP, SPORT, DPORT, base)
    assert result is not None
    assert result.reply_type == "unreachable"
    assert result.icmp_code == 3


def test_classify_reply_icmp_quote_mismatch_ignored():
    """A quoted header for a *different* flow must not match ours --
    this is the "do not trust Scapy's loose matching" requirement."""
    base = new_base_seq(random.Random(8))
    our_seq = encode_seq(base, 2, 0)
    reply = (
        IP(src="10.0.0.1", dst="10.0.0.99")
        / ICMP(type=11, code=0)
        / IPerror(src="10.0.0.99", dst=DST_IP)
        / TCPerror(sport=SPORT + 1, dport=DPORT, seq=our_seq)  # wrong sport
    )
    assert classify_reply(reply, DST_IP, SPORT, DPORT, base) is None


def test_classify_reply_icmp_without_quoted_headers_ignored():
    reply = IP(src="10.0.0.1", dst="10.0.0.99") / ICMP(type=11, code=0)
    base = new_base_seq(random.Random(9))
    assert classify_reply(reply, DST_IP, SPORT, DPORT, base) is None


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
