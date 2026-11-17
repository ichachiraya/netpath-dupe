"""The storage interface every backend implements.

The rest of pathprobe only ever talks to a ResultStore, never to a
database library directly, so the backend (SQLite file today,
PostgreSQL on the central server or an HTTPS uploader later) can be
swapped without touching probe code.
"""

from __future__ import annotations

import datetime

from typing import Any, Dict, List, Optional, Protocol, Union, runtime_checkable

from probe.models import TraceResult

# save_result() accepts the dataclass (from the CLI) or its to_dict()
# form (e.g. a result received over HTTPS on the server side).
ResultLike = Union[TraceResult, Dict[str, Any]]


class StorageError(ValueError):
    """Any storage failure callers should report rather than crash on
    (bad URL, unreachable database, failed save)."""


class DuplicateTargetError(StorageError):
    """add_target/update_target: another target already has this host:port."""


@runtime_checkable
class ResultStore(Protocol):
    def save_result(self, result: ResultLike) -> int:
        """Persist one full run atomically and return its run_id.

        Raises StorageError if the save fails (nothing is kept).
        """
        ...

    def list_runs(
        self,
        dst: Optional[str] = None,
        limit: int = 50,
        dst_input: Optional[str] = None,
        port: Optional[int] = None,
        src: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Run summaries (no hops, no raw result), newest first.

        Each summary includes "probe_status" ("ok",
        "local_network_down" or "no_reply_from_first_hops"), so a
        dashboard can tell "probe offline" from a real path outage.

        dst filters on the resolved destination IP, dst_input on the
        host as it was asked for (how a target's runs are found), port
        on the destination port, src on the probe's source IP.
        """
        ...

    def list_sources(self, dst_input: str, port: int) -> List[Dict[str, Any]]:
        """The source IPs the runs of host-as-asked + port were sent
        from, newest last run first: [{"src", "runs", "last_started_at"}].
        A probe moved to another network (e.g. LAN -> hotspot) has runs
        from more than one source."""
        ...

    def get_run(self, run_id: int) -> Dict[str, Any]:
        """One run: its summary fields plus "hops" (list of per-flow hop
        rows) and "result" (the full TraceResult dict as saved).

        Raises KeyError if run_id does not exist.
        """
        ...

    # ---- probe targets (docs/targets-design.md) ----
    # A target dict: id, host, port, name, enabled, interval_s, mode,
    # max_flows, flows, created_at, updated_at (ISO 8601 UTC strings). Values are stored
    # as given: callers validate with probe.targets first.

    def list_targets(self, enabled_only: bool = False) -> List[Dict[str, Any]]:
        """All targets (or only enabled ones), oldest first."""
        ...

    def add_target(
        self, host: str, port: int, name: Optional[str] = None,
        interval_s: Optional[int] = None, enabled: bool = True,
        mode: str = "quick", max_flows: Optional[int] = None, flows: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Insert a target and return it. Raises DuplicateTargetError if
        host:port exists already."""
        ...

    def update_target(self, target_id: int, **fields: Any) -> Dict[str, Any]:
        """Change some of host, port, name, enabled, interval_s, mode,
        max_flows, flows; return
        the updated target. Raises KeyError if it doesn't exist,
        DuplicateTargetError if the new host:port is taken, ValueError
        for an unknown field."""
        ...

    def delete_target(self, target_id: int) -> Dict[str, Any]:
        """Remove a target and return it as it was. Its runs stay: they
        are found by host and port, see delete_runs. Raises KeyError if
        it doesn't exist."""
        ...

    def delete_runs(self, dst_input: str, port: int) -> int:
        """Delete every run (and its hops) of host-as-asked + port, in one
        transaction; return how many runs were deleted."""
        ...

    def prune_runs(
        self, thin_before: datetime.datetime, delete_before: datetime.datetime,
        thin_from: Optional[datetime.datetime] = None, batch: int = 500,
        keep_ids: Optional[set] = None,
    ) -> Dict[str, int]:
        """Run retention (docs/multipath-design.md, decision 3).

        Deletes every run started before delete_before. Runs started in
        [delete_before (or thin_from if later), thin_before) are thinned:
        per host-as-asked + port, the first run of each UTC hour stays,
        and so does every notable run (probe_status != "ok" or not
        reached); the rest are deleted. Works in short transactions of
        `batch` runs. Returns {"deleted": n, "thinned": m}. Runs in keep_ids
        and every target's port_map_run_id are never deleted.
        """
        ...

    # ---- full discovery (docs/multipath-design.md, phase 4c) ----
    # A request dict: id, host, port, target_id, status ("queued",
    # "running", "done", "failed"), requested_at, started_at,
    # finished_at, dst_ip, run_id, message.

    def set_port_map(self, target_id: int, port_map: List[Dict[str, Any]], run_id: int) -> Dict[str, Any]:
        """Store a target's port map (list of {sport, isn, base_id, path})
        and the discovery run it came from; KeyError if no such target."""
        ...

    def add_discovery_request(self, host: str, port: int, target_id: Optional[int] = None) -> Dict[str, Any]:
        """Queue a discovery; returns the already queued/running one for
        host:port if there is one."""
        ...

    def claim_discovery_request(self) -> Optional[Dict[str, Any]]:
        """Take the oldest queued request (status -> running), or None."""
        ...

    def update_discovery_request(self, request_id: int, **fields: Any) -> Dict[str, Any]:
        """Set status / dst_ip / run_id / message; done or failed also sets
        finished_at. KeyError if no such request."""
        ...

    def list_discovery_requests(
        self, host: Optional[str] = None, port: Optional[int] = None, active_only: bool = False, limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Newest first."""
        ...

    def close(self) -> None:
        ...
