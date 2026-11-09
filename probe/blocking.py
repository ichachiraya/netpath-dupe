"""Block detection (docs/multipath-design.md, decision 6).

A run is "possibly blocked" when the destination used to answer, the
routers right before it still answer, but no flow reached it this time.
The probe can't tell a block from the service being down, so the UI
says both. Pure functions over result dicts (TraceResult.to_dict() /
ResultStore.get_run()["result"]) and run summaries; no network, no DB.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from probe.models import STATUS_LOCAL_NETWORK_DOWN, STATUS_OK, STATUS_POSSIBLY_BLOCKED

# Condition 3: at least USED_TO_ANSWER of the last HISTORY runs (not
# counting runs already marked blocked, or probe-offline runs) reached it.
HISTORY = 3
USED_TO_ANSWER = 2
# Condition 2: some flow got a reply at TTL >= (destination's TTL) - NEAR.
NEAR = 2
# Back-off: the interval doubles per consecutive blocked run, up to
# max(MAX_BACKOFF_S, the target's own interval); runs use BACKOFF_FLOWS.
MAX_BACKOFF_S = 3600.0
BACKOFF_FLOWS = 2


def history(summaries: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The runs that count as "how it used to be": newest first, without
    blocked or probe-offline runs, at most HISTORY of them."""
    out = []
    for s in summaries:
        if s.get("probe_status") in (STATUS_POSSIBLY_BLOCKED, STATUS_LOCAL_NETWORK_DOWN):
            continue
        out.append(s)
        if len(out) == HISTORY:
            break
    return out


def used_to_answer(summaries: Iterable[Dict[str, Any]]) -> bool:
    return sum(1 for s in history(summaries) if s.get("reached")) >= USED_TO_ANSWER


def dest_ttl(result: Dict[str, Any]) -> Optional[int]:
    """The TTL at which the destination answered (lowest over flows)."""
    ttls = [f["hops"][-1]["ttl"] for f in result.get("flows", []) if f.get("reached_destination") and f.get("hops")]
    return min(ttls) if ttls else None


def deepest_answer(result: Dict[str, Any]) -> Optional[int]:
    """The highest TTL at which any router answered."""
    ttls = [h["ttl"] for f in result.get("flows", []) for h in f.get("hops", []) if h.get("responder_ip")]
    return max(ttls) if ttls else None


def possibly_blocked(
    result: Dict[str, Any], summaries: List[Dict[str, Any]], last_reached: Optional[Dict[str, Any]],
) -> Optional[str]:
    """The reason if this run looks blocked, else None.

    result: this run. summaries: this target's earlier runs, newest
    first (list_runs rows). last_reached: the newest earlier run that
    reached the destination (its result dict), for the destination's TTL.
    """
    flows = result.get("flows", [])
    if result.get("probe_status", STATUS_OK) != STATUS_OK or not flows:
        return None
    if any(f.get("reached_destination") for f in flows):
        return None
    if not used_to_answer(summaries) or last_reached is None:
        return None
    was = dest_ttl(last_reached)
    deepest = deepest_answer(result)
    if was is None or deepest is None or deepest < was - NEAR:
        return None
    return (f"no flow reached the destination, but routers up to TTL {deepest} still answer "
            f"(it answered at TTL {was} before): blocked, or the service is down")


def blocked_streak(summaries: Iterable[Dict[str, Any]]) -> int:
    """How many of the newest runs in a row are marked possibly blocked."""
    n = 0
    for s in summaries:
        if s.get("probe_status") != STATUS_POSSIBLY_BLOCKED:
            break
        n += 1
    return n


def backoff_interval(interval: float, streak: int) -> float:
    """The interval after `streak` blocked runs in a row."""
    if streak <= 0:
        return interval
    return min(interval * 2 ** streak, max(MAX_BACKOFF_S, interval))
