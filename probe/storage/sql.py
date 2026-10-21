"""ResultStore backed by any SQLAlchemy-supported database (Core only).

Only portable SQL is generated here: tested on SQLite, written to run
unchanged on PostgreSQL.
"""

from __future__ import annotations

import datetime
import json
from typing import Any, Dict, List, Optional

from sqlalchemy import create_engine, insert, select
from sqlalchemy.exc import SQLAlchemyError

from probe.storage.base import ResultLike, StorageError
from probe.storage.schema import hops, runs

_SUMMARY_COLUMNS = [c for c in runs.c if c.name != "raw_json"]


def _to_dict(result: ResultLike) -> Dict[str, Any]:
    return result.to_dict() if hasattr(result, "to_dict") else dict(result)


def _parse_utc(ts: str) -> datetime.datetime:
    dt = datetime.datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _row_to_summary(row) -> Dict[str, Any]:
    d = dict(row._mapping)
    d.pop("raw_json", None)
    started = d["started_at"]
    if started.tzinfo is None:  # SQLite returns naive datetimes
        started = started.replace(tzinfo=datetime.timezone.utc)
    d["started_at"] = started.astimezone(datetime.timezone.utc).isoformat()
    d["reached"] = bool(d["reached"])
    return d


class SQLStore:
    """ResultStore over a SQLAlchemy engine built from a database URL.

    Does not create or migrate the schema itself; open_store() (or
    `alembic upgrade head`) does that.
    """

    def __init__(self, url: str, **engine_kwargs: Any) -> None:
        self.engine = create_engine(url, **engine_kwargs)

    def save_result(self, result: ResultLike) -> int:
        data = _to_dict(result)
        flows = data.get("flows", [])
        run_row = {
            "started_at": _parse_utc(data["timestamp"]),
            "dst": data["dst"],
            "dst_input": data["dst_input"],
            "port": data["port"],
            "src": data["src"],
            "flows": len(flows),
            "probes_per_hop": data.get("probes_per_hop"),
            "max_ttl": data.get("max_ttl"),
            "reached": any(f.get("reached_destination") for f in flows),
            "probe_status": data.get("probe_status") or "ok",
            "raw_json": json.dumps(data),
        }
        try:
            return self._insert(run_row, flows)
        except SQLAlchemyError as exc:
            # Prefer the driver's message: str(exc) also embeds the SQL
            # and every bound parameter, including the whole raw_json.
            raise StorageError(f"failed to save result: {getattr(exc, 'orig', None) or exc}") from exc

    def _insert(self, run_row: Dict[str, Any], flows: List[Dict[str, Any]]) -> int:
        # engine.begin(): one transaction, committed on success, rolled
        # back if any insert fails, so a run is never half-saved.
        with self.engine.begin() as conn:
            run_id = conn.execute(insert(runs).values(**run_row)).inserted_primary_key[0]
            hop_rows = [
                {
                    "run_id": run_id,
                    "sport": f["sport"],
                    "ttl": h["ttl"],
                    "responder_ip": h.get("responder_ip"),
                    "rtt_min_ms": h.get("rtt_min_ms"),
                    "rtt_avg_ms": h.get("rtt_avg_ms"),
                    "rtt_max_ms": h.get("rtt_max_ms"),
                    "loss_pct": h.get("loss_pct", 0.0),
                    "likely_rate_limited": bool(h.get("likely_rate_limited", False)),
                }
                for f in flows
                for h in f.get("hops", [])
            ]
            if hop_rows:
                conn.execute(insert(hops), hop_rows)
        return int(run_id)

    def list_runs(self, dst: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        stmt = select(*_SUMMARY_COLUMNS).order_by(runs.c.started_at.desc(), runs.c.id.desc()).limit(limit)
        if dst is not None:
            stmt = stmt.where(runs.c.dst == dst)
        with self.engine.connect() as conn:
            return [_row_to_summary(r) for r in conn.execute(stmt)]

    def get_run(self, run_id: int) -> Dict[str, Any]:
        with self.engine.connect() as conn:
            row = conn.execute(select(runs).where(runs.c.id == run_id)).first()
            if row is None:
                raise KeyError(run_id)
            hop_rows = conn.execute(
                select(hops).where(hops.c.run_id == run_id).order_by(hops.c.sport, hops.c.ttl)
            ).all()
        run = _row_to_summary(row)
        run["result"] = json.loads(row.raw_json)
        run["hops"] = []
        for h in hop_rows:
            d = dict(h._mapping)
            d.pop("run_id")
            d["likely_rate_limited"] = bool(d["likely_rate_limited"])
            run["hops"].append(d)
        return run

    def close(self) -> None:
        self.engine.dispose()
