"""View models for the UI/API: turn stored runs into what the page draws.

Pure functions over the dicts ResultStore.get_run() returns. No FastAPI,
no database, no Scapy, so all of it is unit-testable on plain dicts.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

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
        # Full discovery: complete / stopped_early / probes / ports.
        "discovery": result.get("discovery"),
        "port_map_stale": result.get("port_map_stale") or [],
    }


def _is_placeholder(node_id: str) -> bool:
    return node_id.startswith("*")


def _empty_node(node_id: str, kind: str, ip: Optional[str]) -> Dict[str, Any]:
    return {
        "id": node_id, "kind": kind, "ip": ip, "ttl": 0 if kind == "src" else None, "ttls": [],
        "sent": 0, "received": 0, "rtt_min_ms": None, "rtt_avg_ms": None, "rtt_max_ms": None,
        "rate_limited": False, "flows": [],
    }


def _add_hop(node: Dict[str, Any], hop: Dict[str, Any], sport: int, rtt_sum: Dict[str, float]) -> None:
    if hop["ttl"] not in node["ttls"]:
        node["ttls"].append(hop["ttl"])
    if sport not in node["flows"]:
        node["flows"].append(sport)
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


def _flow_keys(flow: Dict[str, Any]) -> List[Tuple[str, Optional[str], Dict[str, Any]]]:
    """(node id, member id, hop) per hop of one flow, for the drawn graph:

    - a router that answered: "ip@ttl", one node per TTL it answered at
      (the same router can be hop 7 on one flow and hop 8 on another;
      one node per TTL keeps every link going one column to the right);
    - the destination: "dest", a single node;
    - a silent hop: one merged node per (TTL, previous node, next
      answering node), "*ttl|prev|next", so 7 flows through one silent
      router are one seed, not 7. Its member id "*ttl{ttl}f{sport}" is
      the per-flow seed the page shows when the seed is expanded.
    """
    hops = flow.get("hops", [])
    # A full discovery flow can start mid-path; silent hops before its
    # first answer say nothing (no link into them), so leave them out.
    while hops and hops[0]["ttl"] != 1 and not hops[0].get("responder_ip"):
        hops = hops[1:]
    # Likewise where a discovery flow's probing stopped at a silent hop:
    # that's where the algorithm stopped asking, not where the path ends.
    if flow.get("kind") == "discovery":
        while hops and not hops[-1].get("responder_ip"):
            hops = hops[:-1]
    last = len(hops) - 1
    base: List[Optional[str]] = []
    for i, hop in enumerate(hops):
        ip = hop.get("responder_ip")
        if ip and i == last and flow.get("reached_destination") and ip == flow.get("dst_ip"):
            base.append("dest")
        elif ip:
            base.append(f"{ip}@{hop['ttl']}")
        else:
            base.append(None)
    nxt: List[str] = [""] * len(hops)
    upcoming = "end"
    for i in range(last, -1, -1):
        nxt[i] = upcoming
        if base[i] is not None:
            upcoming = base[i]
    out = []
    prev = SOURCE_NODE_ID
    last_ttl = 0
    for i, hop in enumerate(hops):
        if hop["ttl"] != last_ttl + 1:
            prev = "?"  # a full discovery flow can start mid-path: no link into it
        if base[i] is not None:
            key, member = base[i], None
        else:
            key, member = f"*{hop['ttl']}|{prev}|{nxt[i]}", f"*ttl{hop['ttl']}f{flow['sport']}"
        out.append((key, member, hop, prev))
        prev, last_ttl = key, hop["ttl"]
    return out


def run_graph(run: Dict[str, Any], sport: Optional[int] = None,
              isp: Optional[Callable[[str], Optional[Dict[str, Any]]]] = None) -> Dict[str, Any]:
    """The path graph of one run, laid out per TTL, each node with stats.

    Built from the run's flows (see _flow_keys for node ids). Each edge
    carries the flows that took it and its transit likelihood: crossed =
    flows that took it, reached = flows that reached its source node, so
    crossed/reached is the split at that router (docs/multipath-design.md,
    decision 2), counting random-port flows only and always over the
    whole run. With sport, only that flow's edges and nodes are kept.
    Raises KeyError if sport isn't a flow of this run.

    isp(ip) (server/asn.py) names the network each router and the
    destination belong to: node "isp" = {"key", "asn", "name"} or None.
    The page collapses consecutive hops of one network into one node.
    """
    result = run.get("result") or {}
    all_flows = result.get("flows", [])
    if sport is not None and not any(f["sport"] == sport for f in all_flows):
        raise KeyError(sport)
    counted = {f["sport"] for f in all_flows if f.get("kind", FLOW_KIND_RANDOM) == FLOW_KIND_RANDOM}

    nodes: Dict[str, Dict[str, Any]] = {SOURCE_NODE_ID: _empty_node(SOURCE_NODE_ID, "src", None)}
    edges: Dict[Tuple[str, str], List[int]] = {}
    rtt_sum: Dict[str, float] = {}
    ip_ttls: Dict[str, Set[int]] = {}
    for flow in all_flows:
        s = flow["sport"]
        keys = _flow_keys(flow)
        if keys and keys[0][3] == SOURCE_NODE_ID:
            nodes[SOURCE_NODE_ID]["flows"].append(s)
        for key, member, hop, prev in keys:
            if key not in nodes:
                ip = hop.get("responder_ip")
                kind = "dest" if key == "dest" else "seed" if member else "hop"
                nodes[key] = _empty_node(key, kind, ip)
                if member:
                    nodes[key]["members"] = []
            node = nodes[key]
            _add_hop(node, hop, s, rtt_sum)
            if member:
                node["members"].append({"id": member, "flows": [s], "sent": hop.get("probes_sent", 0),
                                        "rate_limited": bool(hop.get("likely_rate_limited"))})
            if hop.get("responder_ip") and key != "dest":
                ip_ttls.setdefault(hop["responder_ip"], set()).add(hop["ttl"])
            if prev != "?":
                edges.setdefault((prev, key), [])
                if s not in edges[(prev, key)]:
                    edges[(prev, key)].append(s)

    at_node = {k: set(n["flows"]) & counted for k, n in nodes.items()}
    keep = None if sport is None else {sport}
    out_edges = []
    for (a, b), flows in edges.items():
        shown = flows if keep is None else [f for f in flows if f in keep]
        if not shown:
            continue
        crossed, reached = len(set(flows) & counted), len(at_node.get(a, set()))
        out_edges.append({
            "src": a, "dst": b, "flows": shown, "crossed": crossed, "reached": reached,
            "share": round(crossed / reached, 4) if reached else None,
            # Touches a silent hop: whether it's one router or several
            # silent ones is unknown, so the split there is a guess.
            "silent": _is_placeholder(a) or _is_placeholder(b),
        })
    used = {SOURCE_NODE_ID} | {e["src"] for e in out_edges} | {e["dst"] for e in out_edges}

    max_ttl_seen = 0
    out_nodes = []
    for node in nodes.values():
        if node["id"] not in used:
            continue
        if keep is not None and node["kind"] != "src":
            node = {**node, "flows": [f for f in node["flows"] if f in keep]}
            if "members" in node:
                node["members"] = [m for m in node["members"] if m["flows"][0] in keep]
        if node["ttls"]:
            node["ttls"].sort()
            # The destination sits right of everything: its last TTL.
            node["ttl"] = node["ttls"][-1] if node["kind"] == "dest" else node["ttls"][0]
            max_ttl_seen = max(max_ttl_seen, node["ttls"][-1])
        if node["id"] in rtt_sum and node["received"]:
            node["rtt_avg_ms"] = rtt_sum[node["id"]] / node["received"]
        node["loss_pct"] = round(100.0 * (node["sent"] - node["received"]) / node["sent"], 1) if node["sent"] else None
        node["health"] = node_health(node)
        if node["kind"] == "hop":
            node["also_at"] = sorted(ip_ttls.get(node["ip"], set()) - set(node["ttls"]))
        if node["kind"] in ("hop", "dest"):
            node = {**node, "isp": isp(node["ip"]) if isp and node["ip"] else None}
        out_nodes.append(node)

    return {
        "run": run_meta(run),
        "sports": sorted(f["sport"] for f in all_flows if keep is None or f["sport"] in keep),
        # Flows that count for transit likelihood (random ports). 0 with
        # flows present means pinned ports only: shares not measured.
        "share_flows": len(counted),
        "max_ttl_seen": max_ttl_seen,
        "nodes": out_nodes,
        "edges": out_edges,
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

    A run is only compared with earlier runs from the same source IP:
    a probe moved to another network (LAN -> hotspot) takes a different
    path from its first hop on, which is not a path change.
    """
    ordered = sorted(runs, key=lambda r: (r["started_at"], r["id"]))
    out: List[Dict[str, Any]] = []
    # Per source IP: ip keys of previous probed runs, last hop count.
    histories: Dict[Optional[str], List[Set[Tuple[int, str]]]] = {}
    prev_dest_ttls: Dict[Optional[str], int] = {}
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
        history = histories.setdefault(entry["src"], [])
        prev_dest_ttl = prev_dest_ttls.get(entry["src"])
        seen = set().union(*history[-LOOKBACK:]) if history else set()
        if seen:
            entry["new_hops"] = [{"ttl": t, "ip": ip} for t, ip in sorted(keys - seen)]
        history.append(keys)
        entry["flows_reached"] = sum(1 for f in flows if f.get("reached_destination"))
        entry["dest_ttl"] = _dest_ttl(run)
        if entry["mode"] == "full" and entry["reached"]:
            # Most discovery flows stop short of the destination on
            # purpose, so "reached by x of y flows" doesn't apply.
            complete = (entry.get("discovery") or {}).get("complete")
            entry["status"] = OK if complete else WARN
            entry["label"] = "Full discovery · complete" if complete else "Full discovery · stopped early"
        elif not entry["reached"]:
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
        if entry["port_map_stale"] and entry["status"] == OK:
            # Pinned ports no longer take their mapped paths.
            entry["status"], entry["label"] = WARN, "Reached · port map out of date"
        if entry["dest_ttl"] is not None:
            prev_dest_ttls[entry["src"]] = entry["dest_ttl"]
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
