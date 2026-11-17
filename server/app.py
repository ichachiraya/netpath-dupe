"""pathprobe server: read-only JSON API + the static UI page.

    pathprobe-server --db sqlite:///data/pathprobe.db

Endpoints:

    GET   /v1/targets               targets table + hosts that only have runs, each with its last run
    POST  /v1/targets               add a target            (needs --allow-edits)
    PATCH /v1/targets/{id}          change / turn on or off (needs --allow-edits)
    DELETE /v1/targets/{id}         delete a target and all its runs (needs --allow-edits)
    POST  /v1/targets/{id}/discover queue a full discovery (needs --allow-edits)
    DELETE /v1/runs?host=&port=     delete the runs of a host that isn't a target (needs --allow-edits)
    GET   /v1/runs?host=&port=&limit=24   timeline entries, oldest first, plus
                                    the target's latest full discovery run
    /v1/runs/{id}                   one run as ResultStore.get_run() returns it
    /v1/runs/{id}/graph?sport=      merged path graph with per-node stats
    /                               the UI (server/static/)

Storage only through probe.storage.open_store / ResultStore. Phase 3
adds POST /v1/traces to this same app.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from probe.storage import DuplicateTargetError, ResultStore, StorageError, check_schema, open_store
from probe.targets import (
    AVAILABLE_MODES, DEFAULT_INTERVAL, DEFAULT_MAX_FLOWS, DEFAULT_PORT, MAX_ENABLED_TARGETS, MAX_FLOWS, MIN_MAX_FLOWS,
    QUICK_BUDGET_S, TargetError, check_mode_fields, normalize_flows, normalize_host, normalize_interval,
    normalize_max_flows, normalize_mode, normalize_name, normalize_port,
)
from server import views
from server.asn import ASN_FILE_ENV, DEFAULT_ASN_FILE, AsnSource

STATIC_DIR = Path(__file__).parent / "static"
DB_URL_ENV = "PATHPROBE_DB_URL"  # same variable as pathprobe-scheduler
MAX_LIMIT = 200
# Summaries fetched per run shown, so a port filter on top of the store's
# dst filter still finds enough runs, plus older runs for path-change context.
_LOOKBACK_RUNS = views.LOOKBACK + 4
# Discovery requests checked for the latest finished one (newer ones may
# be queued, running or failed).
_DISCOVERY_LOOKBACK = 20


class TargetIn(BaseModel):
    # Loose types on purpose: probe.targets does the validation and
    # gives the messages the form shows.
    host: Optional[str] = None
    port: Optional[object] = None
    name: Optional[str] = None
    interval_s: Optional[object] = None
    enabled: Optional[bool] = None
    mode: Optional[str] = None
    max_flows: Optional[object] = None
    flows: Optional[object] = None


def _field_error(status: int, field: str, message: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"message": message, "field": field})


def create_app(store: ResultStore, allow_edits: bool = False, default_interval: int = DEFAULT_INTERVAL,
               asn: Optional[AsnSource] = None) -> FastAPI:
    # Without a file only private / carrier NAT addresses get a network.
    asn = asn or AsnSource(None)
    app = FastAPI(title="cute-netpath", version="0.1.0", docs_url="/docs", redoc_url=None)

    @app.middleware("http")
    async def _writes_need_json(request: Request, call_next):
        # A JSON content type forces a CORS preflight, which this server
        # never answers, so other web pages can't make a visitor's
        # browser change targets (there is no login yet).
        if request.method in ("POST", "PATCH", "PUT", "DELETE"):
            if request.headers.get("content-type", "").split(";")[0].strip() != "application/json":
                return JSONResponse(status_code=415, content={"detail": "send application/json"})
        response = await call_next(request)
        # Browsers must check for a new page/script after every upgrade
        # (304 if unchanged), instead of guessing how long to cache it.
        if not request.url.path.startswith("/v1/") and request.url.path != "/docs":
            response.headers["Cache-Control"] = "no-cache"
        return response

    def _require_edits() -> None:
        if not allow_edits:
            raise HTTPException(status_code=403, detail="Editing is off. Start pathprobe-server with --allow-edits.")

    def _enabled_count(exclude_id: Optional[int] = None) -> int:
        return sum(1 for t in store.list_targets(enabled_only=True) if t["id"] != exclude_id)

    @app.exception_handler(StorageError)
    def _storage_error(request: Request, exc: StorageError):
        # StorageError messages are already redacted (no URL, no password).
        return JSONResponse(status_code=503, content={"detail": str(exc)})

    @app.get("/v1/targets")
    def list_targets():
        out = views.targets(store.list_targets(), store.list_runs(limit=1000))
        for t in out:
            # The port map itself stays server-side; the page needs its size.
            pm = t.pop("port_map", None)
            t["port_map_size"] = len(pm) if pm else 0
            if t["managed"]:
                last_req = store.list_discovery_requests(host=t["host"], port=t["port"], limit=1)
                t["discovery"] = last_req[0] if last_req else None
                found = _latest_discovery_run(store, t["host"], t["port"])
                t["latest_discovery_run"] = {"id": found["id"], "started_at": found["started_at"]} if found else None
            last = store.list_runs(dst_input=t["host"], port=t["port"], limit=1)
            t["last_run"] = None
            if last:
                entry = views.timeline([store.get_run(last[0]["id"])])[0]
                t["last_run"] = {k: entry[k] for k in ("id", "started_at", "dst", "status", "label", "probe_status_reason",
                                                       "flows", "duration_s", "mode", "stop_reason", "backed_off")}
        newest = store.list_runs(limit=1)
        return {
            "targets": out, "editable": allow_edits,
            "default_interval_s": default_interval, "max_enabled": MAX_ENABLED_TARGETS,
            "modes": list(AVAILABLE_MODES), "default_max_flows": DEFAULT_MAX_FLOWS,
            "min_max_flows": MIN_MAX_FLOWS, "max_flows": MAX_FLOWS, "quick_budget_s": QUICK_BUDGET_S,
            # When any run was last saved: if that's long ago, no scheduler
            # is writing to this database and new targets will never run.
            "last_run_saved_at": newest[0]["started_at"] if newest else None,
        }

    @app.post("/v1/targets", status_code=201)
    def add_target(body: TargetIn):
        _require_edits()
        try:
            host = normalize_host(body.host or "")
            port = normalize_port(DEFAULT_PORT if body.port is None else body.port)
            interval_s = normalize_interval(body.interval_s)
            name = normalize_name(body.name)
            mode = normalize_mode(body.mode)
            max_flows = normalize_max_flows(body.max_flows)
            flows = normalize_flows(body.flows)
            check_mode_fields(mode, flows)
        except TargetError as exc:
            raise _field_error(422, exc.field, str(exc))
        enabled = True if body.enabled is None else body.enabled
        if enabled and _enabled_count() >= MAX_ENABLED_TARGETS:
            raise _field_error(422, "host", f"A probe runs at most {MAX_ENABLED_TARGETS} targets. Turn one off first.")
        try:
            target = store.add_target(host, port, name=name, interval_s=interval_s, enabled=enabled,
                                      mode=mode, max_flows=max_flows, flows=flows)
        except DuplicateTargetError:
            raise _field_error(409, "host", _duplicate_message(store, host, port))
        if mode == "full" and enabled:
            # Full discovery at creation runs once right away (Quick runs
            # meanwhile), then daily.
            store.add_discovery_request(host, port, target_id=target["id"])
        return target

    @app.post("/v1/targets/{target_id}/discover", status_code=202)
    def discover(target_id: int):
        _require_edits()
        t = next((t for t in store.list_targets() if t["id"] == target_id), None)
        if t is None:
            raise HTTPException(status_code=404, detail=f"no target {target_id}")
        return store.add_discovery_request(t["host"], t["port"], target_id=t["id"])

    @app.patch("/v1/targets/{target_id}")
    def update_target(target_id: int, body: TargetIn):
        _require_edits()
        fields = body.model_dump(exclude_unset=True)
        try:
            if "host" in fields:
                fields["host"] = normalize_host(fields["host"] or "")
            if "port" in fields:
                fields["port"] = normalize_port(fields["port"])
            if "interval_s" in fields:
                fields["interval_s"] = normalize_interval(fields["interval_s"])
            if "name" in fields:
                fields["name"] = normalize_name(fields["name"])
            if "mode" in fields:
                fields["mode"] = normalize_mode(fields["mode"])
            if "max_flows" in fields:
                fields["max_flows"] = normalize_max_flows(fields["max_flows"])
            if "flows" in fields:
                fields["flows"] = normalize_flows(fields["flows"])
            if "mode" in fields or "flows" in fields:
                current = next((t for t in store.list_targets() if t["id"] == target_id), None)
                if current is not None:
                    check_mode_fields(fields.get("mode", current["mode"]), fields.get("flows", current["flows"]))
        except TargetError as exc:
            raise _field_error(422, exc.field, str(exc))
        if fields.get("enabled") is None:
            fields.pop("enabled", None)
        elif fields["enabled"] and _enabled_count(exclude_id=target_id) >= MAX_ENABLED_TARGETS:
            raise _field_error(422, "enabled", f"A probe runs at most {MAX_ENABLED_TARGETS} targets. Turn one off first.")
        try:
            updated = store.update_target(target_id, **fields)
            if fields.get("mode") == "full" and updated["enabled"] and not updated.get("port_map"):
                store.add_discovery_request(updated["host"], updated["port"], target_id=target_id)
            return updated
        except KeyError:
            raise HTTPException(status_code=404, detail=f"no target {target_id}")
        except DuplicateTargetError:
            current = next((t for t in store.list_targets() if t["id"] == target_id), {})
            host, port = fields.get("host", current.get("host")), fields.get("port", current.get("port"))
            raise _field_error(409, "host", _duplicate_message(store, host, port))

    @app.delete("/v1/targets/{target_id}")
    def delete_target(target_id: int):
        """Delete the target, then its runs. Turning it off is the way to
        keep its history. If deleting the runs fails, they show up as a
        host that isn't a target, and can be deleted from there."""
        _require_edits()
        try:
            target = store.delete_target(target_id)
        except KeyError:
            raise HTTPException(status_code=404, detail=f"no target {target_id}")
        return {"target": target, "deleted_runs": store.delete_runs(target["host"], target["port"])}

    @app.delete("/v1/runs")
    def delete_runs(host: str, port: int):
        """Runs of a host:port that isn't a target (any more). A target's
        runs are deleted with the target."""
        _require_edits()
        if any(t["host"] == host and t["port"] == port for t in store.list_targets()):
            raise HTTPException(status_code=409, detail=f"{host}:{port} is a target: delete it on the Targets page.")
        return {"deleted_runs": store.delete_runs(host, port)}

    @app.get("/v1/runs")
    def list_runs(
        host: Optional[str] = None,
        dst: Optional[str] = None,
        port: Optional[int] = None,
        src: Optional[str] = None,
        limit: int = Query(24, ge=1, le=MAX_LIMIT),
    ):
        """host = the target's host as asked (hostname or IP); dst = the
        resolved IP. Use host for targets. src = only runs sent from this
        source IP. With host and port, "sources" lists every source IP
        that target's runs came from (whatever src is), newest first."""
        want = limit + _LOOKBACK_RUNS
        summaries = store.list_runs(dst=dst, dst_input=host, port=port, src=src, limit=want)
        # One get_run per run: fine for a timeline of a few dozen runs.
        entries = views.timeline(store.get_run(s["id"]) for s in summaries)
        out: Dict[str, Any] = {"runs": entries[-limit:]}
        if host is not None and port is not None:
            out["sources"] = store.list_sources(host, port)
            # Quick runs push a discovery off the timeline within the
            # hour, so the page gets the newest one separately (any source).
            found = _latest_discovery_run(store, host, port)
            out["latest_discovery"] = views.timeline([found])[0] if found else None
        return out

    @app.get("/v1/runs/{run_id}")
    def get_run(run_id: int):
        return _get(store, run_id)

    @app.get("/v1/runs/{run_id}/graph")
    def get_graph(run_id: int, sport: Optional[int] = None):
        run = _get(store, run_id)
        try:
            return views.run_graph(run, sport=sport, isp=asn.lookup)
        except KeyError:
            raise HTTPException(status_code=404, detail=f"run {run_id} has no flow with sport {sport}")

    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="ui")
    return app


def _duplicate_message(store: ResultStore, host: str, port: int) -> str:
    other = next((t for t in store.list_targets() if t["host"] == host and t["port"] == port), None)
    if other is not None and not other["enabled"]:
        return f"{host}:{port} is already here but turned off. Switch it back on instead."
    return f"{host}:{port} is already a target."


def _latest_discovery_run(store: ResultStore, host: str, port: int) -> Optional[Dict[str, Any]]:
    """The run of the newest finished full discovery of host:port, or
    None. Found through discovery_requests.run_id (runs have no mode
    column); requests whose run was deleted or pruned are skipped."""
    for req in store.list_discovery_requests(host=host, port=port, limit=_DISCOVERY_LOOKBACK):
        if req["status"] != "done" or req.get("run_id") is None:
            continue
        try:
            return store.get_run(req["run_id"])
        except KeyError:
            continue
    return None


def _get(store: ResultStore, run_id: int):
    try:
        return store.get_run(run_id)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"no run {run_id}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pathprobe-server", description="Serve the pathprobe UI and API.")
    p.add_argument("--db", metavar="URL", default=None,
                   help=f"Database URL to read, e.g. sqlite:///data/pathprobe.db (default: ${DB_URL_ENV})")
    p.add_argument("--host", default="127.0.0.1", help="Address to listen on (default: 127.0.0.1, this machine only)")
    p.add_argument("--port", type=int, default=8080, help="Port to listen on (default: 8080)")
    p.add_argument("--migrate", action="store_true",
                   help="Upgrade the database schema first. Off by default: the UI only reads, "
                        "so it never changes a probe's database unless asked.")
    p.add_argument("--allow-edits", action="store_true",
                   help="Let the UI add and change targets. There is no login: only use it on a "
                        "network where everyone who can reach the server may change targets.")
    p.add_argument("--asn-file", metavar="PATH", default=None,
                   help=f"iptoasn.com ip2asn-v4.tsv(.gz) file, to group hops by network (ISP). "
                        f"Reloaded when it changes. Default: ${ASN_FILE_ENV}, else {DEFAULT_ASN_FILE}")
    p.add_argument("--default-interval", type=int, default=DEFAULT_INTERVAL,
                   help=f"Shown as the default interval in the UI; set it to the scheduler's --interval "
                        f"(default: {DEFAULT_INTERVAL})")
    return p


def main(argv=None, environ=os.environ) -> int:
    args = build_parser().parse_args(argv)
    url = args.db or environ.get(DB_URL_ENV)
    if not url:
        print(f"error: no database: pass --db URL or set {DB_URL_ENV}", file=sys.stderr)
        return 2
    try:
        store = open_store(url, migrate=args.migrate)
    except StorageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        check_schema(store)
    except StorageError as exc:
        store.close()
        print(f"error: {exc}", file=sys.stderr)
        return 2

    import uvicorn

    try:
        asn = AsnSource(args.asn_file or environ.get(ASN_FILE_ENV) or DEFAULT_ASN_FILE)
        app = create_app(store, allow_edits=args.allow_edits, default_interval=args.default_interval, asn=asn)
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
