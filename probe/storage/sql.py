"""ResultStore backed by any SQLAlchemy-supported database (Core only).

Only portable SQL is generated here: tested on SQLite, written to run
unchanged on PostgreSQL.
"""

from __future__ import annotations

import datetime
import json
from typing import Any, Dict, List, Optional

from sqlalchemy import create_engine, delete, func, insert, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from probe.storage.base import DuplicateTargetError, ResultLike, StorageError
from probe.storage.schema import discovery_requests, hops, runs, targets

_SUMMARY_COLUMNS = [c for c in runs.c if c.name != "raw_json"]


def _to_dict(result: ResultLike) -> Dict[str, Any]:
    return result.to_dict() if hasattr(result, "to_dict") else dict(result)


def _parse_utc(ts: str) -> datetime.datetime:
    dt = datetime.datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _utc_iso(value: datetime.datetime) -> str:
    if value.tzinfo is None:  # SQLite returns naive datetimes
        value = value.replace(tzinfo=datetime.timezone.utc)
    return value.astimezone(datetime.timezone.utc).isoformat()


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _row_to_target(row) -> Dict[str, Any]:
    d = dict(row._mapping)
    d["enabled"] = bool(d["enabled"])
    d["created_at"] = _utc_iso(d["created_at"])
    d["updated_at"] = _utc_iso(d["updated_at"])
    d["port_map"] = json.loads(d["port_map"]) if d.get("port_map") else None
    d["port_map_at"] = _utc_iso(d["port_map_at"]) if d.get("port_map_at") else None
    return d


def _row_to_request(row) -> Dict[str, Any]:
    d = dict(row._mapping)
    for k in ("requested_at", "started_at", "finished_at"):
        d[k] = _utc_iso(d[k]) if d[k] is not None else None
    return d


_TARGET_FIELDS = {"host", "port", "name", "enabled", "interval_s", "mode", "max_flows", "flows"}


def _utc_iso(started) -> str:
    if isinstance(started, str):  # SQLite returns MAX() of a datetime as text
        started = datetime.datetime.fromisoformat(started)
    if started.tzinfo is None:  # SQLite returns naive datetimes
        started = started.replace(tzinfo=datetime.timezone.utc)
    return started.astimezone(datetime.timezone.utc).isoformat()


def _row_to_summary(row) -> Dict[str, Any]:
    d = dict(row._mapping)
    d.pop("raw_json", None)
    d["started_at"] = _utc_iso(d["started_at"])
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

    def list_runs(
        self,
        dst: Optional[str] = None,
        limit: int = 50,
        dst_input: Optional[str] = None,
        port: Optional[int] = None,
        src: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        stmt = select(*_SUMMARY_COLUMNS).order_by(runs.c.started_at.desc(), runs.c.id.desc()).limit(limit)
        if dst is not None:
            stmt = stmt.where(runs.c.dst == dst)
        if dst_input is not None:
            stmt = stmt.where(runs.c.dst_input == dst_input)
        if port is not None:
            stmt = stmt.where(runs.c.port == port)
        if src is not None:
            stmt = stmt.where(runs.c.src == src)
        with self.engine.connect() as conn:
            return [_row_to_summary(r) for r in conn.execute(stmt)]

    def list_sources(self, dst_input: str, port: int) -> List[Dict[str, Any]]:
        last = func.max(runs.c.started_at)
        stmt = (select(runs.c.src, func.count().label("runs"), last.label("last_started_at"))
                .where(runs.c.dst_input == dst_input, runs.c.port == port)
                .group_by(runs.c.src).order_by(last.desc(), runs.c.src))
        with self.engine.connect() as conn:
            rows = conn.execute(stmt).all()
        return [{"src": r.src, "runs": r.runs, "last_started_at": _utc_iso(r.last_started_at)} for r in rows]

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

    def list_targets(self, enabled_only: bool = False) -> List[Dict[str, Any]]:
        stmt = select(targets).order_by(targets.c.id)
        if enabled_only:
            stmt = stmt.where(targets.c.enabled == True)  # noqa: E712 (SQL expression)
        try:
            with self.engine.connect() as conn:
                return [_row_to_target(r) for r in conn.execute(stmt)]
        except SQLAlchemyError as exc:
            raise StorageError(f"failed to list targets: {getattr(exc, 'orig', None) or exc}") from exc

    def add_target(
        self, host: str, port: int, name: Optional[str] = None,
        interval_s: Optional[int] = None, enabled: bool = True,
        mode: str = "quick", max_flows: Optional[int] = None, flows: Optional[int] = None,
    ) -> Dict[str, Any]:
        now = _now()
        row = {"host": host, "port": port, "name": name, "enabled": enabled,
               "interval_s": interval_s, "mode": mode, "max_flows": max_flows, "flows": flows,
               "created_at": now, "updated_at": now}
        try:
            with self.engine.begin() as conn:
                target_id = conn.execute(insert(targets).values(**row)).inserted_primary_key[0]
                return _row_to_target(conn.execute(select(targets).where(targets.c.id == target_id)).one())
        except IntegrityError as exc:
            raise DuplicateTargetError(f"{host}:{port} is already a target") from exc
        except SQLAlchemyError as exc:
            raise StorageError(f"failed to add target: {getattr(exc, 'orig', None) or exc}") from exc

    def update_target(self, target_id: int, **fields: Any) -> Dict[str, Any]:
        unknown = set(fields) - _TARGET_FIELDS
        if unknown:
            raise ValueError(f"unknown target field(s): {', '.join(sorted(unknown))}")
        try:
            with self.engine.begin() as conn:
                current = conn.execute(select(targets).where(targets.c.id == target_id)).first()
                if current is None:
                    raise KeyError(target_id)
                if fields:
                    conn.execute(update(targets).where(targets.c.id == target_id).values(**fields, updated_at=_now()))
                return _row_to_target(conn.execute(select(targets).where(targets.c.id == target_id)).one())
        except IntegrityError as exc:
            new = {**dict(current._mapping), **fields}
            raise DuplicateTargetError(f"{new['host']}:{new['port']} is already a target") from exc
        except SQLAlchemyError as exc:
            raise StorageError(f"failed to update target: {getattr(exc, 'orig', None) or exc}") from exc

    def delete_target(self, target_id: int) -> Dict[str, Any]:
        try:
            with self.engine.begin() as conn:
                row = conn.execute(select(targets).where(targets.c.id == target_id)).first()
                if row is None:
                    raise KeyError(target_id)
                conn.execute(delete(targets).where(targets.c.id == target_id))
                return _row_to_target(row)
        except SQLAlchemyError as exc:
            raise StorageError(f"failed to delete target: {getattr(exc, 'orig', None) or exc}") from exc

    def delete_runs(self, dst_input: str, port: int) -> int:
        ids = select(runs.c.id).where(runs.c.dst_input == dst_input, runs.c.port == port)
        try:
            with self.engine.begin() as conn:
                conn.execute(delete(hops).where(hops.c.run_id.in_(ids)))
                return conn.execute(delete(runs).where(runs.c.dst_input == dst_input, runs.c.port == port)).rowcount
        except SQLAlchemyError as exc:
            raise StorageError(f"failed to delete runs: {getattr(exc, 'orig', None) or exc}") from exc

    def prune_runs(
        self, thin_before: datetime.datetime, delete_before: datetime.datetime,
        thin_from: Optional[datetime.datetime] = None, batch: int = 500,
        keep_ids: Optional[set] = None,
    ) -> Dict[str, int]:
        keep = set(keep_ids or ())
        try:
            with self.engine.connect() as conn:
                keep |= {r.port_map_run_id for r in conn.execute(select(targets.c.port_map_run_id))
                         if r.port_map_run_id is not None}
            old = select(runs.c.id).where(runs.c.started_at < delete_before)
            if keep:
                old = old.where(runs.c.id.not_in(keep))
            deleted = self._delete_ids(lambda conn: [r.id for r in conn.execute(old.limit(batch))])
            start = max(delete_before, thin_from) if thin_from is not None else delete_before
            thinned = 0
            day = datetime.timedelta(days=1)
            # One day at a time, so a long window never loads at once.
            while start < thin_before:
                end = min(start + day, thin_before)
                thinned += self._thin(start, end, batch, keep)
                start = end
            return {"deleted": deleted, "thinned": thinned}
        except SQLAlchemyError as exc:
            raise StorageError(f"failed to prune runs: {getattr(exc, 'orig', None) or exc}") from exc

    def _thin(self, start: datetime.datetime, end: datetime.datetime, batch: int, keep: set) -> int:
        stmt = (select(runs.c.id, runs.c.dst_input, runs.c.port, runs.c.started_at, runs.c.probe_status, runs.c.reached)
                .where(runs.c.started_at >= start, runs.c.started_at < end)
                .order_by(runs.c.started_at, runs.c.id))
        with self.engine.connect() as conn:
            rows = conn.execute(stmt).all()
        seen, drop = set(), []
        for r in rows:
            started = r.started_at
            if started.tzinfo is not None:  # PostgreSQL; SQLite gives naive UTC
                started = started.astimezone(datetime.timezone.utc).replace(tzinfo=None)
            hour = (r.dst_input, r.port, started.replace(minute=0, second=0, microsecond=0))
            notable = r.probe_status != "ok" or not r.reached or r.id in keep
            if notable:
                continue
            if hour in seen:
                drop.append(r.id)
            else:
                seen.add(hour)  # the first ordinary run of each hour stays
        for i in range(0, len(drop), batch):
            self._delete_run_ids(drop[i:i + batch])
        return len(drop)

    def _delete_ids(self, next_batch) -> int:
        total = 0
        while True:
            with self.engine.connect() as conn:
                ids = next_batch(conn)
            if not ids:
                return total
            self._delete_run_ids(ids)
            total += len(ids)

    def _delete_run_ids(self, ids: List[int]) -> None:
        # One short transaction per batch, so SQLite isn't locked for long.
        with self.engine.begin() as conn:
            conn.execute(delete(hops).where(hops.c.run_id.in_(ids)))
            conn.execute(delete(runs).where(runs.c.id.in_(ids)))

    # ---- full discovery (phase 4c) ----

    def set_port_map(self, target_id: int, port_map: List[Dict[str, Any]], run_id: int) -> Dict[str, Any]:
        try:
            with self.engine.begin() as conn:
                n = conn.execute(update(targets).where(targets.c.id == target_id).values(
                    port_map=json.dumps(port_map), port_map_run_id=run_id, port_map_at=_now())).rowcount
                if not n:
                    raise KeyError(target_id)
                return _row_to_target(conn.execute(select(targets).where(targets.c.id == target_id)).one())
        except SQLAlchemyError as exc:
            raise StorageError(f"failed to save port map: {getattr(exc, 'orig', None) or exc}") from exc

    def add_discovery_request(self, host: str, port: int, target_id: Optional[int] = None) -> Dict[str, Any]:
        try:
            with self.engine.begin() as conn:
                open_ = conn.execute(select(discovery_requests).where(
                    discovery_requests.c.host == host, discovery_requests.c.port == port,
                    discovery_requests.c.status.in_(("queued", "running")))).first()
                if open_ is not None:
                    return _row_to_request(open_)
                rid = conn.execute(insert(discovery_requests).values(
                    host=host, port=port, target_id=target_id, status="queued", requested_at=_now()
                )).inserted_primary_key[0]
                return _row_to_request(conn.execute(select(discovery_requests).where(discovery_requests.c.id == rid)).one())
        except SQLAlchemyError as exc:
            raise StorageError(f"failed to queue discovery: {getattr(exc, 'orig', None) or exc}") from exc

    def claim_discovery_request(self) -> Optional[Dict[str, Any]]:
        try:
            with self.engine.begin() as conn:
                row = conn.execute(select(discovery_requests).where(discovery_requests.c.status == "queued")
                                   .order_by(discovery_requests.c.requested_at, discovery_requests.c.id).limit(1)).first()
                if row is None:
                    return None
                n = conn.execute(update(discovery_requests).where(
                    discovery_requests.c.id == row.id, discovery_requests.c.status == "queued"
                ).values(status="running", started_at=_now())).rowcount
                if not n:
                    return None  # another worker took it
                return _row_to_request(conn.execute(select(discovery_requests).where(discovery_requests.c.id == row.id)).one())
        except SQLAlchemyError as exc:
            raise StorageError(f"failed to claim discovery: {getattr(exc, 'orig', None) or exc}") from exc

    def update_discovery_request(self, request_id: int, **fields: Any) -> Dict[str, Any]:
        allowed = {"status", "dst_ip", "run_id", "message"}
        if set(fields) - allowed:
            raise ValueError(f"unknown request field(s): {', '.join(sorted(set(fields) - allowed))}")
        if fields.get("status") in ("done", "failed"):
            fields["finished_at"] = _now()
        try:
            with self.engine.begin() as conn:
                n = conn.execute(update(discovery_requests).where(discovery_requests.c.id == request_id)
                                 .values(**fields)).rowcount
                if not n:
                    raise KeyError(request_id)
                return _row_to_request(conn.execute(select(discovery_requests).where(discovery_requests.c.id == request_id)).one())
        except SQLAlchemyError as exc:
            raise StorageError(f"failed to update discovery: {getattr(exc, 'orig', None) or exc}") from exc

    def list_discovery_requests(
        self, host: Optional[str] = None, port: Optional[int] = None, active_only: bool = False, limit: int = 50,
    ) -> List[Dict[str, Any]]:
        stmt = select(discovery_requests).order_by(discovery_requests.c.id.desc()).limit(limit)
        if host is not None:
            stmt = stmt.where(discovery_requests.c.host == host)
        if port is not None:
            stmt = stmt.where(discovery_requests.c.port == port)
        if active_only:
            stmt = stmt.where(discovery_requests.c.status.in_(("queued", "running")))
        try:
            with self.engine.connect() as conn:
                return [_row_to_request(r) for r in conn.execute(stmt)]
        except SQLAlchemyError as exc:
            raise StorageError(f"failed to list discoveries: {getattr(exc, 'orig', None) or exc}") from exc

    def close(self) -> None:
        self.engine.dispose()
