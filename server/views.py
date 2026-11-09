"""View models for the UI/API: turn stored runs into what the page draws.

Pure functions over the dicts ResultStore.get_run() returns. No FastAPI,
no database, no Scapy, so all of it is unit-testable on plain dicts.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

# probe.multipath.SOURCE_NODE_ID. Not imported: probe.multipath imports
# the tracer and therefore Scapy, which the server doesn't need.
SOURCE_NODE_ID = "src"

STATUS_LOCAL_NETWORK_DOWN = "local_network_down"
STATUS_NO_REPLY_FROM_FIRST_HOPS = "no_reply_from_first_hops"
STATUS_POSSIBLY_BLOCKED = "possibly_blocked"

# Why a Quick run stopped adding flows (probe.multipath.STOP_*), in words.
STOP_TEXT = {
    "nothing_new": "a round found nothing new",
    "flow_cap": "reached its flow cap",
    "time_budget": "used up its time budget",
    "destination_not_answering": "the destination didn't answer",
}

DEST_REPLY = {"dest_synack": "SYN-ACK", "dest_rst": "RST"}

# new_hops: (ttl, ip) pairs none of the previous LOOKBACK probed runs
# saw. Shown as info only, never as a warning: each run uses fresh
# random source ports, so with a few flows over a wide ECMP fabric
# (Google has 4+ routers at some TTLs) every run samples different
# routers. On real data even a 12-run lookback flagged a third of runs.
# "Path changed" (a warning) is a change in hop count to the destination.
LOOKBACK = 12

# FlowResult.kind values (probe.models.FLOW_KIND_*). Flows saved before
# the field existed have none and are random.
FLOW_KIND_RANDOM = "random"

# Node / run health values used by the page.
OK, RATE_LIMITED, WARN, LOSS, OFF = "ok", "rl", "warn", "loss", "off"


def hop_node_id(hop: Dict[str, Any], sport: int) -> str:
    """Same rule as probe.multipath._hop_node_id (tests check they match):
    a responder IP is shared across flows, a timeout is per (ttl, flow)."""
    if hop.get("responder_ip"):
        return hop["responder_ip"]
    return f"*ttl{hop['ttl']}f{sport}"


def dest_reply(result: Dict[str, Any]) -> Optional[str]:
    for flow in result.get("flows", []):
        if flow.get("reached_destination") and flow.get("dest_reply_type") in DEST_REPLY:
            return DEST_REPLY[flow["dest_reply_type"]]
    return None


def node_health(node: Dict[str, Any]) -> str:
    if node["kind"] == "src":
        return OK
    if node["sent"] == 0:
        return OFF
    if node["kind"] == "seed":
        return RATE_LIMITED if node["rate_limited"] else OFF
    lost = node["sent"] - node["received"]
    if lost == 0:
        return OK
    if node["rate_limited"]:
        return RATE_LIMITED
    return LOSS if lost / node["sent"] >= 0.5 else WARN


def run_meta(run: Dict[str, Any]) -> Dict[str, Any]:
    """The summary fields plus what only lives in the raw result."""
    result = run.get("result") or {}
    return {
        "id": run["id"],
        "started_at": run["started_at"],
        "dst": run["dst"],
        "dst_input": run.get("dst_input"),
        "port": run["port"],
        "src": run.get("src"),
        "flows": run.get("flows"),
        "probes_per_hop": run.get("probes_per_hop"),
        "max_ttl": run.get("max_ttl"),
        "reached": run["reached"],
        "probe_status": run.get("probe_status") or "ok",
        "probe_status_reason": result.get("probe_status_reason"),
        "dest_reply": dest_reply(result),
        # "quick" / "fixed"; None (old runs) = fixed.
        "mode": result.get("mode"),
        "stop_reason": result.get("stop_reason"),
        "stop_text": STOP_TEXT.get(result.get("stop_reason") or ""),
        "duration_s": result.get("duration_s"),
        "backed_off": bool(result.get("backed_off")),
    }


def _is_placeholder(node_id: str) -> bool:
    return node_id.startswith("*")


def edge_shares(result: Dict[str, Any]) -> Tuple[Dict[Tuple[str, str], Tuple[int, int]], int]:
    """Transit likelihood per edge: {(src, dst): (crossed, reached)} and
    the number of flows counted.

    crossed = flows that took the edge, reached = flows that reached the
    edge's source node, so crossed/reached is the split at that router
    (docs/multipath-design.md, decision 2). Only random flows count:
    pinned ports give every path one flow whatever the real split is.
    Always over the whole run, also when the page shows one flow.
    """
    flows = [f for f in result.get("flows", []) if f.get("kind", FLOW_KIND_RANDOM) == FLOW_KIND_RANDOM]
    counted = {f["sport"] for f in flows}
    at_node: Dict[str, Set[int]] = {SOURCE_NODE_ID: set(counted)}
    for f in flows:
        for hop in f.get("hops", []):
            at_node.setdefault(hop_node_id(hop, f["sport"]), set()).add(f["sport"])
    shares = {}
    for e in (result.get("graph") or {}).get("edges", []):
        crossed = len(set(e.get("flows", [])) & counted)
        shares[(e["src"], e["dst"])] = (crossed, len(at_node.get(e["src"], set())))
    return shares, len(counted)


def run_graph(run: Dict[str, Any], sport: Optional[int] = None) -> Dict[str, Any]:
    """The merged path graph of one run, each node with its stats.

    Nodes and edges come from the graph stored with the run (built by
    probe.multipath.build_graph). With sport, only that flow's edges and
    nodes are kept. Raises KeyError if sport isn't a flow of this run.
    """
    result = run.get("result") or {}
    flows = result.get("flows", [])
    if sport is not None:
        flows = [f for f in flows if f["sport"] == sport]
        if not flows:
            raise KeyError(sport)
    sports = {f["sport"] for f in flows}

    graph = result.get("graph") or {"nodes": [], "edges": []}
    shares, counted = edge_shares(result)
    edges = []
    for e in graph.get("edges", []):
        crossed, reached = shares.get((e["src"], e["dst"]), (0, 0))
        edges.append({
            "src": e["src"], "dst": e["dst"], "flows": [s for s in e.get("flows", []) if s in sports],
            # "x of y flows"; share is None when no random flow reached e.src.
            "crossed": crossed, "reached": reached,
            "share": round(crossed / reached, 4) if reached else None,
            # A silent hop is one node per flow, so its counts are split.
            "silent": _is_placeholder(e["src"]) or _is_placeholder(e["dst"]),
        })
    edges = [e for e in edges if e["flows"]]
    used = {SOURCE_NODE_ID} | {e["src"] for e in edges} | {e["dst"] for e in edges}

    nodes: Dict[str, Dict[str, Any]] = {}
    for n in graph.get("nodes", []):
        if n["id"] not in used:
            continue
        kind = "src" if n.get("is_source") else "dest" if n.get("is_destination") else "hop" if n.get("ip") else "seed"
        nodes[n["id"]] = {
            "id": n["id"], "kind": kind, "ip": n.get("ip"), "ttl": 0 if kind == "src" else None, "ttls": [],
            "sent": 0, "received": 0, "rtt_min_ms": None, "rtt_avg_ms": None, "rtt_max_ms": None,
            "rate_limited": False, "flows": [],
        }
    nodes.setdefault(SOURCE_NODE_ID, {
        "id": SOURCE_NODE_ID, "kind": "src", "ip": None, "ttl": 0, "ttls": [], "sent": 0, "received": 0,
        "rtt_min_ms": None, "rtt_avg_ms": None, "rtt_max_ms": None, "rate_limited": False, "flows": [],
    })

    rtt_sum: Dict[str, float] = {}
    for flow in flows:
        nodes[SOURCE_NODE_ID]["flows"].append(flow["sport"])
        for hop in flow.get("hops", []):
            node = nodes.get(hop_node_id(hop, flow["sport"]))
            if node is None:  # graph and hops disagree; skip rather than invent a node
                continue
            if hop["ttl"] not in node["ttls"]:
                node["ttls"].append(hop["ttl"])
            if flow["sport"] not in node["flows"]:
                node["flows"].append(flow["sport"])
            node["sent"] += hop.get("probes_sent", 0)
            got = hop.get("probes_received", 0)
            node["received"] += got
            if hop.get("likely_rate_limited") and got < hop.get("probes_sent", 0):
                node["rate_limited"] = True
            if got and hop.get("rtt_avg_ms") is not None:
                rtt_sum[node["id"]] = rtt_sum.get(node["id"], 0.0) + hop["rtt_avg_ms"] * got
                lo, hi = hop.get("rtt_min_ms"), hop.get("rtt_max_ms")
                if lo is not None:
                    node["rtt_min_ms"] = lo if node["rtt_min_ms"] is None else min(node["rtt_min_ms"], lo)
                if hi is not None:
                    node["rtt_max_ms"] = hi if node["rtt_max_ms"] is None else max(node["rtt_max_ms"], hi)

    max_ttl_seen = 0
    for node in nodes.values():
        if node["ttls"]:
            node["ttls"].sort()
            node["ttl"] = node["ttls"][0]
            max_ttl_seen = max(max_ttl_seen, node["ttls"][-1])
        if node["id"] in rtt_sum and node["received"]:
            node["rtt_avg_ms"] = rtt_sum[node["id"]] / node["received"]
        node["loss_pct"] = round(100.0 * (node["sent"] - node["received"]) / node["sent"], 1) if node["sent"] else None
        node["health"] = node_health(node)

    return {
        "run": run_meta(run),
        "sports": sorted(f["sport"] for f in flows),
        # Flows that count for transit likelihood (random ports). 0 with
        # flows present means pinned ports only: shares not measured.
        "share_flows": counted,
        "max_ttl_seen": max_ttl_seen,
        "nodes": list(nodes.values()),
        "edges": edges,
    }


def _ip_keys(run: Dict[str, Any]) -> Set[Tuple[int, str]]:
    keys = set()
    for flow in (run.get("result") or {}).get("flows", []):
        for hop in flow.get("hops", []):
            if hop.get("responder_ip"):
                keys.add((hop["ttl"], hop["responder_ip"]))
    return keys


def _has_real_loss(run: Dict[str, Any]) -> bool:
    return any(n["health"] in (WARN, LOSS) for n in run_graph(run)["nodes"])


def _dest_ttl(run: Dict[str, Any]) -> Optional[int]:
    """Fewest hops any flow needed to reach the destination."""
    ttls = [f["hops"][-1]["ttl"] for f in (run.get("result") or {}).get("flows", [])
            if f.get("reached_destination") and f.get("hops")]
    return min(ttls) if ttls else None


def timeline(runs: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One timeline entry per run, oldest first, each with a status the
    page shows as a bud:

      off   probe offline (its own network was down; nothing sent)
      loss  no flow reached the destination (label says if it looks
            blocked: probe_status possibly_blocked)
      warn  some flows didn't reach it, the hop count to it changed
            since the previous run, or loss not explained by ICMP rate
            limiting
      ok    everything else

    `runs` are full get_run() dicts in any order. Pass some older runs
    than you will show, so the oldest shown ones have history to be
    compared with.
    """
    ordered = sorted(runs, key=lambda r: (r["started_at"], r["id"]))
    out: List[Dict[str, Any]] = []
    history: List[Set[Tuple[int, str]]] = []  # ip keys of previous probed runs
    prev_dest_ttl: Optional[int] = None
    for run in ordered:
        entry = run_meta(run)
        entry["new_hops"] = []
        entry["dest_ttl"] = None
        entry["prev_dest_ttl"] = None
        entry["flows_reached"] = 0
        if entry["probe_status"] == STATUS_LOCAL_NETWORK_DOWN:
            entry["status"], entry["label"] = OFF, "Probe offline"
            out.append(entry)
            continue
        flows = (run.get("result") or {}).get("flows", [])
        keys = _ip_keys(run)
        seen = set().union(*history[-LOOKBACK:]) if history else set()
        if seen:
            entry["new_hops"] = [{"ttl": t, "ip": ip} for t, ip in sorted(keys - seen)]
        history.append(keys)
        entry["flows_reached"] = sum(1 for f in flows if f.get("reached_destination"))
        entry["dest_ttl"] = _dest_ttl(run)
        if not entry["reached"]:
            entry["status"] = LOSS
            entry["label"] = {
                STATUS_NO_REPLY_FROM_FIRST_HOPS: "No reply from first hops",
                STATUS_POSSIBLY_BLOCKED: "Possibly blocked",
            }.get(entry["probe_status"], "Not reached")
        elif entry["flows_reached"] < len(flows):
            entry["status"] = WARN
            entry["label"] = f"Reached by {entry['flows_reached']} of {len(flows)} flows"
        elif prev_dest_ttl is not None and entry["dest_ttl"] != prev_dest_ttl:
            entry["status"], entry["label"] = WARN, "Reached · path length changed"
            entry["prev_dest_ttl"] = prev_dest_ttl
        elif _has_real_loss(run):
            entry["status"], entry["label"] = WARN, "Reached · some loss"
        else:
            entry["status"], entry["label"] = OK, "Reached"
        if entry["dest_ttl"] is not None:
            prev_dest_ttl = entry["dest_ttl"]
        out.append(entry)
    return out


def targets(rows: Iterable[Dict[str, Any]], summaries: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The target list the page shows: every row of the targets table
    (managed), then every (host, port) that has runs but no row
    (unmanaged: e.g. CLI runs, or runs of a target whose address was
    edited), so old runs stay reachable. A target's runs are the runs
    whose dst_input (host as asked) and port match."""
    out: List[Dict[str, Any]] = []
    seen = set()
    for r in rows:
        seen.add((r["host"], r["port"]))
        out.append({**r, "managed": True})
    extra: Dict[Tuple[str, int], Dict[str, Any]] = {}
    for s in summaries:
        key = (s.get("dst_input") or s["dst"], s["port"])
        if key not in seen and key not in extra:
            extra[key] = {
                "id": None, "host": key[0], "port": key[1], "name": None, "enabled": False,
                "interval_s": None, "managed": False,
            }
    out.extend(sorted(extra.values(), key=lambda t: (t["host"], t["port"])))
    return out
