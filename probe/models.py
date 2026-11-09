"""Data model for pathprobe results.

Everything here is a plain dataclass. No network I/O and no Scapy
imports happen in this module, so the whole result tree can be built
and serialized in unit tests without root privileges.
"""

from __future__ import annotations

import dataclasses
import json
from dataclasses import dataclass, field
from typing import List, Optional

# TraceResult.probe_status / FlowResult.status values.
STATUS_OK = "ok"
# The probe's own network was unusable (no route to the target, or the
# next hop's MAC didn't resolve), so nothing was sent: "probe offline",
# not a path outage.
STATUS_LOCAL_NETWORK_DOWN = "local_network_down"
# TTL 1 and TTL 2 both got no reply at all, so the flow was stopped
# early. On a run: every flow ended this way.
STATUS_NO_REPLY_FROM_FIRST_HOPS = "no_reply_from_first_hops"
# Set by the scheduler (probe/blocking.py): the destination used to
# answer, the routers right before it still do, but no flow reached it
# this time. Blocked, or the service is down; the probe can't tell.
STATUS_POSSIBLY_BLOCKED = "possibly_blocked"

# FlowResult.kind: how the flow's source port was chosen. Only random
# flows are a fair sample of how routers split traffic, so only they
# count for transit likelihood (docs/multipath-design.md). Pinned ports
# come from a full discovery (not built yet). Results saved before this
# field existed are all random.
FLOW_KIND_RANDOM = "random"
FLOW_KIND_PINNED = "pinned"
# A flow of a full discovery: its port was chosen to explore paths.
FLOW_KIND_DISCOVERY = "discovery"


@dataclass
class ProbeReply:
    """One probe's outcome: either a matched reply or a timeout.

    ttl/idx identify which probe this is (see packets.encode_ip_id).
    reply_type is one of: "hop", "unreachable", "dest_synack",
    "dest_rst", "timeout".
    """

    ttl: int
    # None only briefly, for a destination reply fresh out of
    # packets.classify_reply(); tracer.py fills it in from send timing.
    idx: Optional[int]
    reply_type: str
    responder_ip: Optional[str] = None
    rtt_ms: Optional[float] = None
    icmp_type: Optional[int] = None
    icmp_code: Optional[int] = None


@dataclass
class HopStats:
    """Aggregated stats for all probes sent at a single TTL, in one flow."""

    ttl: int
    probes_sent: int
    probes_received: int
    responder_ip: Optional[str] = None
    # Every distinct IP seen replying at this TTL. Usually one, but
    # per-packet load balancing (rare) can show more than one.
    distinct_responders: List[str] = field(default_factory=list)
    rtt_min_ms: Optional[float] = None
    rtt_avg_ms: Optional[float] = None
    rtt_max_ms: Optional[float] = None
    loss_pct: float = 0.0
    # Set by stats.flag_rate_limited_hops(): partial loss here that
    # does not propagate to later hops usually means the router is
    # rate-limiting its own ICMP generation, not dropping traffic.
    likely_rate_limited: bool = False


@dataclass
class FlowResult:
    """The result of tracing one flow (one constant 5-tuple)."""

    sport: int
    dport: int
    dst_ip: str
    # Constant TCP seq used by every probe in this flow (see packets.py).
    isn: int
    # Per-flow base for the IP ID probe encoding (see packets.encode_ip_id).
    base_ip_id: int
    hops: List[HopStats] = field(default_factory=list)
    reached_destination: bool = False
    # "dest_synack" (open port) or "dest_rst" (closed port), else None.
    dest_reply_type: Optional[str] = None
    # STATUS_OK, or STATUS_NO_REPLY_FROM_FIRST_HOPS if stopped early.
    status: str = STATUS_OK
    # FLOW_KIND_RANDOM or FLOW_KIND_PINNED.
    kind: str = FLOW_KIND_RANDOM


@dataclass
class GraphNode:
    """A node in the merged path graph: a responder IP, or an unknown hop."""

    id: str
    ip: Optional[str]
    is_source: bool = False
    is_destination: bool = False


@dataclass
class GraphEdge:
    """A directed edge between two consecutive hops, tagged with the
    sports of every flow observed to traverse it."""

    src: str
    dst: str
    flows: List[int] = field(default_factory=list)


@dataclass
class PathGraph:
    """Merged view of all flows: nodes are responder IPs (or per-flow
    "unknown hop" placeholders), edges record which flows used them."""

    nodes: List[GraphNode] = field(default_factory=list)
    edges: List[GraphEdge] = field(default_factory=list)


@dataclass
class TraceResult:
    """Top-level result of a full pathprobe run."""

    timestamp: str
    src: str
    dst: str
    dst_input: str
    port: int
    flows: List[FlowResult]
    graph: PathGraph
    # Run parameters, recorded so stored runs can be compared. None for
    # results built without them (e.g. in tests).
    probes_per_hop: Optional[int] = None
    max_ttl: Optional[int] = None
    # One of the STATUS_* values above; probe_status_reason says why
    # when it isn't STATUS_OK.
    probe_status: str = STATUS_OK
    probe_status_reason: Optional[str] = None
    # "quick" (adaptive) or "fixed" (a set number of flows); None for
    # results from before modes existed (they are fixed).
    mode: Optional[str] = None
    # Quick only: why it stopped adding flows (multipath.STOP_*).
    stop_reason: Optional[str] = None
    # Wall time of the run in seconds (the UI's busy estimate uses it).
    duration_s: Optional[float] = None
    # True if the scheduler ran it with fewer flows because the target
    # looked blocked (docs/multipath-design.md, decision 6).
    backed_off: bool = False
    # Full discovery only (mode "full"): {"complete", "stopped_early",
    # "flagged_ttls", "probes_sent", "flows_used", "ports"} where ports =
    # the source ports covering every discovered link.
    discovery: Optional[dict] = None
    # Normal runs on pinned ports only: flows whose path no longer
    # matches the port map ("port map out of date").
    port_map_stale: List[int] = field(default_factory=list)

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)
