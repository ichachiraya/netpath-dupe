"""Pure packet logic: build probes, decode replies, classify them.

Nothing in this module sends or receives a packet. Building a Scapy
packet object and parsing one that was captured elsewhere does not
need raw-socket privileges, which is what makes this module fully
unit-testable without sudo (see tests/test_packets.py).

All network I/O (send/sniff) lives in tracer.py.
"""

from __future__ import annotations

from typing import Optional

from scapy.layers.inet import ICMP, IP, TCP, IPerror, TCPerror

from probe.models import ProbeReply

# Sequence-number encoding
# ------------------------
# Every probe in a flow shares the same 5-tuple, so the only way to
# tell which TTL and which probe-index a reply belongs to is to stash
# that information in a field that comes back to us. TCP replies echo
# our seq via their ack (ack = seq + 1), and ICMP errors quote our
# original TCP header verbatim (including seq) -- so seq is the field
# we encode into.
#
# base_seq is a random 32-bit value with its low 16 bits cleared, so
# there is room to add ttl*256 + idx without touching the random high
# bits (which just make our probes look like a normal random ISN and
# avoid collisions between separate flows / separate runs):
#
#   seq = base_seq + (ttl << 8) + idx
#
# ttl fits in 8 bits (0-255) and idx fits in 8 bits (0-255), so
# ttl*256 + idx never exceeds 0xFFFF and never carries into base_seq's
# high bits. Decoding reverses this and rejects anything that does not
# fit the expected low-16-bit range, which is what stops us treating
# an unrelated stray packet as one of our own replies.
SEQ_LOW_BITS_MASK = 0xFFFF


def new_base_seq(rng) -> int:
    """Pick a random base seq for a flow, high bits only (low 16 zeroed).

    `rng` is anything with a .getrandbits(n) method (e.g. random.Random)
    so tests can pass a seeded instance for deterministic output.
    """
    return rng.getrandbits(32) & ~SEQ_LOW_BITS_MASK & 0xFFFFFFFF


def encode_seq(base_seq: int, ttl: int, idx: int) -> int:
    """Combine base_seq with a (ttl, idx) pair into one 32-bit seq."""
    if not (0 <= ttl <= 255):
        raise ValueError(f"ttl out of range: {ttl}")
    if not (0 <= idx <= 255):
        raise ValueError(f"idx out of range: {idx}")
    return (base_seq + (ttl << 8) + idx) & 0xFFFFFFFF


def decode_seq(base_seq: int, seq: int) -> Optional[tuple]:
    """Reverse encode_seq(). Returns (ttl, idx), or None if `seq` does
    not fall in the low-16-bit window we carved out for this base_seq
    (i.e. it isn't one of ours)."""
    diff = (seq - base_seq) & 0xFFFFFFFF
    if diff > SEQ_LOW_BITS_MASK:
        return None
    return (diff >> 8, diff & 0xFF)


def build_probe(dst_ip: str, dport: int, sport: int, ttl: int, idx: int, base_seq: int):
    """Build a single TCP SYN probe packet (not sent)."""
    seq = encode_seq(base_seq, ttl, idx)
    return IP(dst=dst_ip, ttl=ttl) / TCP(sport=sport, dport=dport, flags="S", seq=seq)


def build_rst(dst_ip: str, dport: int, sport: int, seq: int, ack: int):
    """Build a RST to close out a flow after we see a SYN-ACK from the
    destination. Not sent here -- tracer.py sends it."""
    return IP(dst=dst_ip) / TCP(sport=sport, dport=dport, flags="R", seq=seq, ack=ack)


def quote_matches(quoted_ip, quoted_tcp, expected_dst_ip: str, expected_sport: int, expected_dport: int) -> bool:
    """Check that a quoted IP/TCP header (from an ICMP error's IPerror/
    TCPerror layers) actually belongs to our probe's 5-tuple.

    We deliberately check dst/sport/dport by hand instead of trusting
    Scapy's built-in answers()/hashret() matching, which is loose
    enough to mismatch under concurrent flows or retransmitted probes.
    """
    return (
        quoted_ip is not None
        and quoted_tcp is not None
        and quoted_ip.dst == expected_dst_ip
        and quoted_tcp.sport == expected_sport
        and quoted_tcp.dport == expected_dport
    )


def classify_reply(pkt, dst_ip: str, sport: int, dport: int, base_seq: int) -> Optional[ProbeReply]:
    """Classify one captured packet as a reply to one of our probes.

    Returns None if the packet is not a reply to this flow at all
    (wrong host, wrong ports, or a seq that doesn't decode into our
    ttl/idx window). rtt_ms is left unset -- the caller (tracer.py)
    knows the send timestamp and fills it in.
    """
    if IP not in pkt:
        return None

    ip = pkt[IP]

    # Case 1: a direct TCP reply from the destination itself (SYN-ACK
    # for an open port, or RST for a closed one). No ICMP involved.
    if TCP in pkt and ICMP not in pkt:
        tcp = pkt[TCP]
        if ip.src != dst_ip or tcp.sport != dport or tcp.dport != sport:
            return None
        # The destination's ack reflects our seq + 1 (standard TCP
        # handshake behaviour), so that's what we decode.
        decoded = decode_seq(base_seq, (tcp.ack - 1) & 0xFFFFFFFF)
        if decoded is None:
            return None
        ttl, idx = decoded
        flags = str(tcp.flags)
        if "S" in flags and "A" in flags:
            reply_type = "dest_synack"
        elif "R" in flags:
            reply_type = "dest_rst"
        else:
            return None
        return ProbeReply(ttl=ttl, idx=idx, reply_type=reply_type, responder_ip=ip.src)

    # Case 2: an ICMP error from some hop along the path, quoting our
    # original packet back at us.
    if ICMP in pkt:
        icmp = pkt[ICMP]
        if icmp.type not in (11, 3):  # 11 = time exceeded, 3 = unreachable
            return None
        if IPerror not in pkt or TCPerror not in pkt:
            # Not enough of the original packet was quoted to match
            # safely -- skip rather than guess.
            return None
        quoted_ip = pkt[IPerror]
        quoted_tcp = pkt[TCPerror]
        if not quote_matches(quoted_ip, quoted_tcp, dst_ip, sport, dport):
            return None
        decoded = decode_seq(base_seq, quoted_tcp.seq)
        if decoded is None:
            return None
        ttl, idx = decoded
        reply_type = "hop" if icmp.type == 11 else "unreachable"
        return ProbeReply(
            ttl=ttl,
            idx=idx,
            reply_type=reply_type,
            responder_ip=ip.src,
            icmp_type=int(icmp.type),
            icmp_code=int(icmp.code),
        )

    return None
