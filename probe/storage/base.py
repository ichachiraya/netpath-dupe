"""The storage interface every backend implements.

The rest of pathprobe only ever talks to a ResultStore, never to a
database library directly, so the backend (SQLite file today,
PostgreSQL on the central server or an HTTPS uploader later) can be
swapped without touching probe code.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Protocol, Union, runtime_checkable

from probe.models import TraceResult

# save_result() accepts the dataclass (from the CLI) or its to_dict()
# form (e.g. a result received over HTTPS on the server side).
ResultLike = Union[TraceResult, Dict[str, Any]]


class StorageError(ValueError):
    """Any storage failure callers should report rather than crash on
    (bad URL, unreachable database, failed save)."""


@runtime_checkable
class ResultStore(Protocol):
    def save_result(self, result: ResultLike) -> int:
        """Persist one full run atomically and return its run_id.

        Raises StorageError if the save fails (nothing is kept).
        """
        ...

    def list_runs(self, dst: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        """Run summaries (no hops, no raw result), newest first.

        Each summary includes "probe_status" ("ok",
        "local_network_down" or "no_reply_from_first_hops"), so a
        dashboard can tell "probe offline" from a real path outage.

        dst filters on the resolved destination IP.
        """
        ...

    def get_run(self, run_id: int) -> Dict[str, Any]:
        """One run: its summary fields plus "hops" (list of per-flow hop
        rows) and "result" (the full TraceResult dict as saved).

        Raises KeyError if run_id does not exist.
        """
        ...

    def close(self) -> None:
        ...
