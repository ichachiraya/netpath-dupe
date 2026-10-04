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

# Why the probe ID lives in the IP ID field (not in TCP seq)
# -----------------------------------------------------------
# Every probe in a flow shares the same 5-tuple, so we have to stash
# "which TTL, which probe" in some field that comes back to us.
#
# We used to put it in the TCP seq number. That broke behind a mobile
# carrier / iPhone hotspot: a stateful NAT/firewall on the path
# remembers the ISN of the first SYN it sees for a 5-tuple and drops
# any later SYN on that 5-tuple with a *different* seq. A SYN with the
# *same* seq looks like a normal SYN retransmit and is let through.
# So only hop 1 (before the firewall) ever answered.
#
# Design rule: probes must look like what a normal TCP stack sends.
# Within one flow, sport, dport and seq (the ISN) never change -- every
# probe looks like a retransmit of the same SYN. Only the IP TTL and
# the IP ID change, and real stacks change IP ID on every packet too.
#
# Routers' ICMP errors quote our original IP header (including its ID)
# and at least 8 bytes of TCP header (ports + seq), so we can read the
# probe ID back from the quoted IPerror.id:
#
#   ip_id = base_id + ttl * 16 + idx
#
# ttl is 0-255 and idx is 0-15, so ttl*16 + idx is at most 0xFFF.
# base_id is random per flow but capped so base_id + 0xFFF still fits
# in 16 bits (no wrap-around). Decoding rejects anything outside that
# window, which stops a stray packet being mistaken for one of ours.
#
# The destination's own SYN-ACK / RST does NOT echo our IP ID, so those
# are matched by ports plus ack == ISN + 1 instead, and pinned to the
# TTL currently being probed (we probe one TTL at a time).
IP_ID_OFFSET_MAX = 0xFFF
MAX_PROBE_IDX = 15


def new_isn(rng) -> int:
    """Pick a random 32-bit ISN for a flow. Every probe in the flow uses it.

    `rng` is anything with a .getrandbits(n) method (e.g. random.Random)
    so tests can pass a seeded instance for deterministic output.
    """
    return rng.getrandbits(32)


def new_base_ip_id(rng) -> int:
    """Pick a random base IP ID for a flow, low enough that
    base + IP_ID_OFFSET_MAX still fits in 16 bits."""
    return rng.randint(0, 0xFFFF - IP_ID_OFFSET_MAX)


def encode_ip_id(base_id: int, ttl: int, idx: int) -> int:
    """Combine base_id with a (ttl, idx) pair into one 16-bit IP ID."""
    if not (0 <= base_id <= 0xFFFF - IP_ID_OFFSET_MAX):
        raise ValueError(f"base_id out of range: {base_id}")
    if not (0 <= ttl <= 255):
        raise ValueError(f"ttl out of range: {ttl}")
    if not (0 <= idx <= MAX_PROBE_IDX):
        raise ValueError(f"idx out of range: {idx}")
    return base_id + ttl * 16 + idx


def decode_ip_id(base_id: int, ip_id: int) -> Optional[tuple]:
    """Reverse encode_ip_id(). Returns (ttl, idx), or None if `ip_id`
    does not fall in this flow's window (i.e. it isn't one of ours)."""
    diff = ip_id - base_id
    if not (0 <= diff <= IP_ID_OFFSET_MAX):
        return None
    return (diff >> 4, diff & 0xF)


def build_probe(dst_ip: str, dport: int, sport: int, ttl: int, idx: int, isn: int, base_id: int):
    """Build a single TCP SYN probe packet (not sent).

    seq is always the flow's ISN; only TTL and IP ID vary per probe.
    """
    ip_id = encode_ip_id(base_id, ttl, idx)
    return IP(dst=dst_ip, ttl=ttl, id=ip_id) / TCP(sport=sport, dport=dport, flags="S", seq=isn)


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


def classify_reply(
    pkt, dst_ip: str, sport: int, dport: int, isn: int, base_id: int, current_ttl: int
) -> Optional[ProbeReply]:
    """Classify one captured packet as a reply to one of our probes.

    Returns None if the packet is not a reply to this flow at all
    (wrong host, wrong ports, wrong ISN, or an IP ID that doesn't
    decode into our ttl/idx window). rtt_ms is left unset -- the caller
    (tracer.py) knows the send timestamp and fills it in.

    For a destination reply (SYN-ACK / RST) we cannot tell which probe
    it answers, because every probe has the same seq and the reply
    does not carry our IP ID. It gets ttl=current_ttl and idx=None;
    tracer.py assigns the idx from send timing.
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
        # Both a SYN-ACK and a RST answering a SYN ack our ISN + 1.
        if tcp.ack != (isn + 1) & 0xFFFFFFFF:
            return None
        flags = str(tcp.flags)
        if "S" in flags and "A" in flags:
            reply_type = "dest_synack"
        elif "R" in flags:
            reply_type = "dest_rst"
        else:
            return None
        return ProbeReply(ttl=current_ttl, idx=None, reply_type=reply_type, responder_ip=ip.src)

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
        if quoted_tcp.seq != isn:
            return None
        decoded = decode_ip_id(base_id, quoted_ip.id)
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
