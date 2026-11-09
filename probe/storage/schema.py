"""Table definitions (SQLAlchemy Core), shared by SQLStore and Alembic.

Portable types only, so the same schema works on SQLite and
PostgreSQL. Any change here needs a new Alembic revision in
alembic/versions/ (tests/test_storage.py checks they stay in sync).
"""

from __future__ import annotations

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    Table,
    Text,
    UniqueConstraint,
)

metadata = MetaData()

runs = Table(
    "runs",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    # Always UTC. SQLite drops the tzinfo on the way back, so readers
    # must re-attach UTC to naive values.
    Column("started_at", DateTime(timezone=True), nullable=False),
    Column("dst", Text, nullable=False),
    Column("dst_input", Text, nullable=False),
    Column("port", Integer, nullable=False),
    Column("src", Text, nullable=False),
    Column("flows", Integer, nullable=False),
    # Run parameters; NULL for results that didn't record them.
    Column("probes_per_hop", Integer, nullable=True),
    Column("max_ttl", Integer, nullable=True),
    # "ok", "local_network_down" or "no_reply_from_first_hops" (see
    # probe/models.py STATUS_*). Rows from before 0002 default to "ok".
    Column("probe_status", Text, nullable=False, server_default="ok"),
    # True if any flow got a SYN-ACK/RST from the destination.
    Column("reached", Boolean, nullable=False),
    # The full TraceResult as JSON text, so nothing is lost if the
    # summary columns don't cover a future question.
    Column("raw_json", Text, nullable=False),
)

hops = Table(
    "hops",
    metadata,
    Column("run_id", Integer, ForeignKey("runs.id"), primary_key=True),
    Column("sport", Integer, primary_key=True),
    Column("ttl", Integer, primary_key=True),
    Column("responder_ip", Text, nullable=True),
    Column("rtt_min_ms", Float, nullable=True),
    Column("rtt_avg_ms", Float, nullable=True),
    Column("rtt_max_ms", Float, nullable=True),
    Column("loss_pct", Float, nullable=False),
    Column("likely_rate_limited", Boolean, nullable=False),
)

# Probe targets, edited from the UI (docs/targets-design.md). Runs are
# not linked by id: a run records the host as asked (runs.dst_input) and
# the port, which is what a target's runs are found by.
targets = Table(
    "targets",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    # As validated by probe.targets.normalize_host: an IPv4 address or a
    # lower-case hostname.
    Column("host", Text, nullable=False),
    Column("port", Integer, nullable=False),
    Column("name", Text, nullable=True),
    Column("enabled", Boolean, nullable=False),
    # Seconds between runs; NULL = the scheduler's default.
    Column("interval_s", Integer, nullable=True),
    # How paths are discovered (docs/multipath-design.md): "quick"
    # (adaptive, default), "fixed" or "full". max_flows = Quick's flow
    # cap, flows = Fixed's flow count; NULL = the probe's default.
    Column("mode", Text, nullable=False, server_default="quick"),
    Column("max_flows", Integer, nullable=True),
    Column("flows", Integer, nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    # Full discovery's port map (docs/multipath-design.md, phase 4c):
    # JSON list of {"sport", "isn", "base_id", "path"} that together
    # cover every discovered link; the run it came from (kept by
    # retention) and when.
    Column("port_map", Text, nullable=True),
    Column("port_map_run_id", Integer, nullable=True),
    Column("port_map_at", DateTime(timezone=True), nullable=True),
    UniqueConstraint("host", "port", name="uq_targets_host_port"),
)

# Full discovery requests: written by the UI ("Run full discovery"), by
# adding a Full-mode target and by the daily schedule; claimed and run
# by pathprobe-discovery. status: queued -> running -> done | failed.
discovery_requests = Table(
    "discovery_requests",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("host", Text, nullable=False),
    Column("port", Integer, nullable=False),
    Column("target_id", Integer, nullable=True),
    Column("status", Text, nullable=False),
    Column("requested_at", DateTime(timezone=True), nullable=False),
    Column("started_at", DateTime(timezone=True), nullable=True),
    Column("finished_at", DateTime(timezone=True), nullable=True),
    # The IP being probed while running: the scheduler leaves it alone.
    Column("dst_ip", Text, nullable=True),
    Column("run_id", Integer, nullable=True),
    Column("message", Text, nullable=True),
)
Index("ix_discovery_requests_status", discovery_requests.c.status)

Index("ix_runs_dst_port_started_at", runs.c.dst, runs.c.port, runs.c.started_at)
Index("ix_hops_run_id", hops.c.run_id)
Index("ix_hops_responder_ip", hops.c.responder_ip)
Index("ix_runs_dst_input_port_started_at", runs.c.dst_input, runs.c.port, runs.c.started_at)
Index("ix_runs_started_at", runs.c.started_at)
