# pathprobe server -- STUB (Phase 3)

Not implemented. This file records the planned design only.

## Purpose

Central collection point for `TraceResult` JSON documents uploaded by
one or more `pathprobe` probes (see `probe/uploader.py`, Phase 4), so
path/ECMP/rate-limit history can be queried across time and across
probe hosts instead of living only in each probe's local `storage.py`.

## Planned shape

- Small HTTP API, likely FastAPI: `POST /v1/traces` to ingest a
  `TraceResult`, `GET /v1/traces?dst=...&since=...` to query.
- Storage: start with the same SQLite schema as `probe/storage.py`
  (Phase 2) so the probe-local and server-side stores are compatible;
  revisit if multi-probe concurrent writes need something else.
- Auth: per-probe API token, sent as a bearer header by
  `probe/uploader.py`.
- No aggregation/analysis logic planned for the first cut -- just
  ingest and query raw `TraceResult` JSON.

## Explicit non-goals for now

- No UI.
- No alerting.
- No multi-tenant auth model beyond per-probe tokens.
