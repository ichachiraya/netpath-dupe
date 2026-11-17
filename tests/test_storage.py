"""Tests for probe/storage/ -- written against the ResultStore interface.

Every test runs against a fresh temp SQLite file. Set
PATHPROBE_TEST_PG_URL (e.g. postgresql://user:pw@localhost/pathprobe_test)
to run the same tests against PostgreSQL as well; that database's
pathprobe tables are dropped after each test, so point it at a
throwaway database.
"""

import datetime
import os

import pytest

from probe.models import STATUS_LOCAL_NETWORK_DOWN, STATUS_OK, FlowResult, GraphEdge, GraphNode, HopStats, PathGraph, TraceResult
from probe.storage import ResultStore, StorageError, open_store

PG_URL = os.environ.get("PATHPROBE_TEST_PG_URL")


@pytest.fixture(
    params=[
        "sqlite",
        pytest.param("postgresql", marks=pytest.mark.skipif(not PG_URL, reason="PATHPROBE_TEST_PG_URL not set")),
    ]
)
def db_url(request, tmp_path):
    if request.param == "sqlite":
        yield f"sqlite:///{tmp_path / 'sub' / 'test.db'}"
    else:
        yield PG_URL
        # Leave the shared PostgreSQL database empty for the next test.
        from probe.storage import migrations

        store = open_store(PG_URL, migrate=False)
        try:
            migrations.downgrade(store.engine, "base")
        finally:
            store.close()


@pytest.fixture
def store(db_url):
    s = open_store(db_url)
    yield s
    s.close()


def _result(dst="192.0.2.10", ts="2026-10-20T10:00:00+00:00", reached=True, sports=(40000, 40001)):
    flows = [
        FlowResult(
            sport=sport,
            dport=443,
            dst_ip=dst,
            isn=12345,
            base_ip_id=100,
            hops=[
                HopStats(ttl=1, probes_sent=3, probes_received=3, responder_ip="10.0.0.1",
                         distinct_responders=["10.0.0.1"], rtt_min_ms=1.0, rtt_avg_ms=1.5, rtt_max_ms=2.0),
                HopStats(ttl=2, probes_sent=3, probes_received=2, responder_ip="10.0.1.1",
                         distinct_responders=["10.0.1.1"], rtt_min_ms=5.0, rtt_avg_ms=6.0, rtt_max_ms=7.0,
                         loss_pct=33.3, likely_rate_limited=True),
                HopStats(ttl=3, probes_sent=3, probes_received=0, loss_pct=100.0),
            ],
            reached_destination=reached,
            dest_reply_type="dest_synack" if reached else None,
        )
        for sport in sports
    ]
    graph = PathGraph(nodes=[GraphNode(id="src", ip=None, is_source=True)], edges=[GraphEdge("src", "10.0.0.1", list(sports))])
    return TraceResult(timestamp=ts, src="192.0.2.1", dst=dst, dst_input="example.test", port=443,
                       flows=flows, graph=graph, probes_per_hop=3, max_ttl=30)


def test_open_store_returns_result_store(store):
    assert isinstance(store, ResultStore)


@pytest.mark.parametrize("url", ["mysql://x/y", "https://central.example/api", "data/pathprobe.db", ""])
def test_open_store_rejects_unknown_schemes(url):
    with pytest.raises(StorageError, match="unsupported storage URL"):
        open_store(url)


def test_unsupported_url_error_hides_password():
    with pytest.raises(StorageError) as exc_info:
        open_store("postgres://user:s3cret@db.example/pathprobe")
    assert "s3cret" not in str(exc_info.value)


def test_save_and_get_run_roundtrip(store):
    result = _result()
    run_id = store.save_result(result)
    run = store.get_run(run_id)

    assert run["id"] == run_id
    assert run["dst"] == "192.0.2.10"
    assert run["dst_input"] == "example.test"
    assert run["port"] == 443
    assert run["src"] == "192.0.2.1"
    assert run["flows"] == 2
    assert run["probes_per_hop"] == 3
    assert run["max_ttl"] == 30
    assert run["reached"] is True
    assert datetime.datetime.fromisoformat(run["started_at"]) == datetime.datetime(
        2026, 10, 20, 10, 0, tzinfo=datetime.timezone.utc
    )
    assert run["result"] == result.to_dict()


def test_hop_rows(store):
    run = store.get_run(store.save_result(_result()))
    assert len(run["hops"]) == 6
    h = run["hops"][1]
    assert (h["sport"], h["ttl"], h["responder_ip"]) == (40000, 2, "10.0.1.1")
    assert (h["rtt_min_ms"], h["rtt_avg_ms"], h["rtt_max_ms"]) == (5.0, 6.0, 7.0)
    assert h["loss_pct"] == pytest.approx(33.3)
    assert h["likely_rate_limited"] is True
    timeout = run["hops"][2]
    assert timeout["responder_ip"] is None and timeout["rtt_avg_ms"] is None
    assert timeout["likely_rate_limited"] is False


def test_save_accepts_dict(store):
    d = _result().to_dict()
    assert store.get_run(store.save_result(d))["result"] == d


def test_started_at_normalised_to_utc(store):
    run_id = store.save_result(_result(ts="2026-10-20T12:00:00+02:00"))
    started = datetime.datetime.fromisoformat(store.get_run(run_id)["started_at"])
    assert started.utcoffset() == datetime.timedelta(0)
    assert started.hour == 10


def test_reached_false_when_no_flow_reached(store):
    assert store.get_run(store.save_result(_result(reached=False)))["reached"] is False


def test_get_run_missing_raises_keyerror(store):
    with pytest.raises(KeyError):
        store.get_run(999999)


def test_list_runs_newest_first_filter_and_limit(store):
    a = store.save_result(_result(dst="192.0.2.10", ts="2026-10-20T10:00:00+00:00"))
    b = store.save_result(_result(dst="198.51.100.7", ts="2026-10-20T11:00:00+00:00"))
    c = store.save_result(_result(dst="192.0.2.10", ts="2026-10-20T12:00:00+00:00"))

    assert [r["id"] for r in store.list_runs()] == [c, b, a]
    assert [r["id"] for r in store.list_runs(dst="192.0.2.10")] == [c, a]
    assert [r["id"] for r in store.list_runs(limit=1)] == [c]
    summary = store.list_runs()[0]
    assert "raw_json" not in summary and "hops" not in summary and "result" not in summary


def test_failed_save_is_rolled_back(store):
    # Duplicate (sport, ttl) violates the hops primary key, so the hop
    # insert fails after the run row was inserted in the same transaction.
    bad = _result(sports=(40000, 40000))
    with pytest.raises(StorageError):
        store.save_result(bad)
    assert store.list_runs() == []


def test_reopen_keeps_data(db_url):
    s = open_store(db_url)
    run_id = s.save_result(_result())
    s.close()
    s = open_store(db_url)  # migrations already at head: no-op
    try:
        assert s.get_run(run_id)["flows"] == 2
    finally:
        s.close()


def test_probe_status_defaults_to_ok(store):
    run_id = store.save_result(_result())
    assert store.get_run(run_id)["probe_status"] == STATUS_OK
    d = _result().to_dict()
    del d["probe_status"]  # e.g. a result from an older probe
    assert store.get_run(store.save_result(d))["probe_status"] == STATUS_OK


def test_probe_status_in_get_run_and_list_runs(store):
    offline = TraceResult(timestamp="2026-10-20T11:00:00+00:00", src="0.0.0.0", dst="192.0.2.10",
                          dst_input="example.test", port=443, flows=[], graph=PathGraph(),
                          probes_per_hop=3, max_ttl=30, probe_status=STATUS_LOCAL_NETWORK_DOWN,
                          probe_status_reason="no route to 192.0.2.10")
    ok_id = store.save_result(_result())
    off_id = store.save_result(offline)

    run = store.get_run(off_id)
    assert run["probe_status"] == STATUS_LOCAL_NETWORK_DOWN
    assert run["hops"] == [] and run["flows"] == 0 and run["reached"] is False
    assert run["result"]["probe_status_reason"] == "no route to 192.0.2.10"
    assert [(r["id"], r["probe_status"]) for r in store.list_runs()] == [
        (off_id, STATUS_LOCAL_NETWORK_DOWN),
        (ok_id, STATUS_OK),
    ]


def test_migration_0002_marks_existing_runs_ok(db_url):
    """A database at 0001 with a run in it gets probe_status "ok"."""
    from sqlalchemy import insert

    from probe.storage import migrations
    from probe.storage.schema import runs

    store = open_store(db_url, migrate=False)
    try:
        migrations.upgrade(store.engine, "0001")
        with store.engine.begin() as conn:
            # Only 0001's columns, as an old probe would have written.
            conn.execute(insert(runs).values(
                started_at=datetime.datetime(2026, 10, 20, tzinfo=datetime.timezone.utc), dst="192.0.2.10",
                dst_input="x", port=443, src="192.0.2.1", flows=0, reached=False, raw_json="{}",
            ))
        migrations.upgrade(store.engine)
        assert [r["probe_status"] for r in store.list_runs()] == [STATUS_OK]
        migrations.downgrade(store.engine, "0001")
        migrations.upgrade(store.engine)
    finally:
        store.close()


def test_migrations_match_schema(db_url):
    from probe.storage import migrations

    open_store(db_url).close()
    assert migrations.schema_diff(db_url) == []


def test_redact_removes_url_and_password():
    from probe.storage import _redact

    url = "postgresql://user:s3cret@db.example/pathprobe"
    msg = _redact(f"could not parse {url!r}; auth failed for password s3cret", url)
    assert "s3cret" not in msg and "<database url>" in msg


def test_check_schema(db_url):
    from probe.storage import check_schema, migrations

    store = open_store(db_url)
    try:
        check_schema(store)  # freshly migrated: fine
        migrations.downgrade(store.engine, "-1")
        with pytest.raises(StorageError, match="older than this pathprobe"):
            check_schema(store)
    finally:
        store.close()


# ---------------- targets ----------------

def test_targets_add_list_update(store):
    from probe.storage import DuplicateTargetError

    assert store.list_targets() == []
    a = store.add_target("8.8.8.8", 443, name="Google DNS")
    b = store.add_target("vpn.example.com", 443, interval_s=120)
    assert (a["host"], a["port"], a["name"], a["enabled"], a["interval_s"]) == ("8.8.8.8", 443, "Google DNS", True, None)
    assert datetime.datetime.fromisoformat(a["created_at"]).utcoffset() == datetime.timedelta(0)
    assert [t["id"] for t in store.list_targets()] == [a["id"], b["id"]]

    with pytest.raises(DuplicateTargetError, match="8.8.8.8:443"):
        store.add_target("8.8.8.8", 443)
    store.add_target("8.8.8.8", 53)  # same host, other port: fine

    off = store.update_target(b["id"], enabled=False)
    assert off["enabled"] is False and off["interval_s"] == 120
    assert [t["id"] for t in store.list_targets(enabled_only=True)] == [a["id"], a["id"] + 2]

    moved = store.update_target(a["id"], host="9.9.9.9", name=None, interval_s=600)
    assert (moved["host"], moved["name"], moved["interval_s"]) == ("9.9.9.9", None, 600)
    with pytest.raises(DuplicateTargetError):
        store.update_target(moved["id"], host="8.8.8.8", port=53)
    with pytest.raises(KeyError):
        store.update_target(9999, enabled=True)
    with pytest.raises(ValueError, match="unknown target field"):
        store.update_target(a["id"], colour="red")


def test_list_runs_by_dst_input_and_port(store):
    store.save_result(_result(ts="2026-10-20T10:00:00+00:00"))
    other = _result(ts="2026-10-20T10:05:00+00:00")
    other.dst_input, other.port = "other.test", 80
    store.save_result(other)
    assert [r["dst_input"] for r in store.list_runs(dst_input="example.test")] == ["example.test"]
    assert [r["port"] for r in store.list_runs(port=80)] == [80]
    assert store.list_runs(dst_input="example.test", port=80) == []


def test_delete_target_keeps_runs_and_delete_runs_removes_them(store):
    t = store.add_target("example.test", 443)
    other = store.save_result(_result(ts="2026-10-20T10:00:00+00:00"))
    store.save_result(_result(ts="2026-10-20T10:05:00+00:00"))
    keep = _result(ts="2026-10-20T10:10:00+00:00")
    keep.port = 80
    keep_id = store.save_result(keep)

    assert store.delete_target(t["id"])["host"] == "example.test"
    assert store.list_targets() == []
    with pytest.raises(KeyError):
        store.delete_target(t["id"])
    assert len(store.list_runs(dst_input="example.test", port=443)) == 2

    assert store.delete_runs("example.test", 443) == 2
    assert store.list_runs(dst_input="example.test", port=443) == []
    with pytest.raises(KeyError):
        store.get_run(other)
    # Same host on another port, and its hops, are untouched.
    assert len(store.get_run(keep_id)["hops"]) == 6
    assert store.delete_runs("example.test", 443) == 0


def test_prune_runs_thins_old_runs_and_deletes_very_old(store):
    def save(ts, reached=True, status="ok", dst_input="example.test"):
        r = _result(ts=ts, reached=reached)
        r.probe_status = status
        r.dst_input = dst_input
        return store.save_result(r)

    very_old = save("2026-07-01T10:00:00+00:00")
    a1 = save("2026-10-01T10:00:00+00:00")              # first of the hour: kept
    a2 = save("2026-10-01T10:05:00+00:00")              # same hour: thinned
    a3 = save("2026-10-01T10:10:00+00:00", reached=False)  # notable: kept
    a4 = save("2026-10-01T10:15:00+00:00", status="possibly_blocked")  # notable: kept
    b1 = save("2026-10-01T10:20:00+00:00", dst_input="other.test")    # other target: own hour
    c1 = save("2026-10-01T11:00:00+00:00")              # next hour: kept
    c2 = save("2026-10-01T11:30:00+00:00")              # thinned
    recent = [save("2026-11-08T10:00:00+00:00"), save("2026-11-08T10:05:00+00:00")]  # full detail

    utc = datetime.datetime(2026, 11, 9, 12, tzinfo=datetime.timezone.utc)
    out = store.prune_runs(utc - datetime.timedelta(days=7), utc - datetime.timedelta(days=90), batch=2)
    assert out == {"deleted": 1, "thinned": 2}
    left = {r["id"] for r in store.list_runs(limit=100)}
    assert left == {a1, a3, a4, b1, c1, *recent}
    assert very_old not in left and a2 not in left and c2 not in left
    with pytest.raises(KeyError):
        store.get_run(a2)
    # Idempotent.
    assert store.prune_runs(utc - datetime.timedelta(days=7), utc - datetime.timedelta(days=90)) == {"deleted": 0, "thinned": 0}


def test_targets_store_mode_fields(store):
    t = store.add_target("example.test", 443)
    assert (t["mode"], t["max_flows"], t["flows"]) == ("quick", None, None)
    t = store.update_target(t["id"], max_flows=8)
    assert t["max_flows"] == 8


def test_discovery_requests_queue_claim_finish(store):
    a = store.add_discovery_request("example.test", 443, target_id=7)
    assert (a["status"], a["target_id"], a["started_at"]) == ("queued", 7, None)
    assert store.add_discovery_request("example.test", 443)["id"] == a["id"]  # one open request per host:port
    b = store.add_discovery_request("other.test", 80)
    got = store.claim_discovery_request()
    assert got["id"] == a["id"] and got["status"] == "running" and got["started_at"]
    assert store.claim_discovery_request()["id"] == b["id"]
    assert store.claim_discovery_request() is None
    done = store.update_discovery_request(a["id"], status="done", run_id=42, dst_ip="192.0.2.10")
    assert (done["status"], done["run_id"], done["dst_ip"]) == ("done", 42, "192.0.2.10") and done["finished_at"]
    assert [r["id"] for r in store.list_discovery_requests(active_only=True)] == [b["id"]]
    assert [r["id"] for r in store.list_discovery_requests(host="example.test", port=443)] == [a["id"]]
    assert store.add_discovery_request("example.test", 443)["id"] != a["id"]  # done: a new one can queue
    with pytest.raises(KeyError):
        store.update_discovery_request(999, status="failed")
    with pytest.raises(ValueError):
        store.update_discovery_request(a["id"], host="x")


def test_port_map_and_retention_keeps_its_run(store):
    t = store.add_target("example.test", 443)
    old = _result(ts="2026-01-01T10:00:00+00:00")
    old_id = store.save_result(old)
    other = store.save_result(_result(ts="2026-01-01T11:00:00+00:00"))
    pm = [{"sport": 20001, "isn": 5, "base_id": 7, "path": ["10.0.0.1", None, "192.0.2.10"]}]
    t = store.set_port_map(t["id"], pm, old_id)
    assert t["port_map"] == pm and t["port_map_run_id"] == old_id and t["port_map_at"]
    utc = datetime.datetime(2026, 11, 9, tzinfo=datetime.timezone.utc)
    out = store.prune_runs(utc - datetime.timedelta(days=7), utc - datetime.timedelta(days=90))
    assert out["deleted"] == 1
    store.get_run(old_id)  # still there: a port map comes from it
    with pytest.raises(KeyError):
        store.get_run(other)
    with pytest.raises(KeyError):
        store.set_port_map(999, pm, old_id)


def test_list_runs_src_filter_and_list_sources(store):
    def run(src, ts, port=443):
        r = _result(dst="192.0.2.10", ts=ts)
        r.src, r.dst_input, r.port = src, "example.test", port
        return store.save_result(r)

    a = run("198.51.100.7", "2026-10-20T10:00:00+00:00")
    b = run("172.20.10.2", "2026-10-20T11:00:00+00:00")
    c = run("198.51.100.7", "2026-10-20T09:00:00+00:00")
    run("10.9.9.9", "2026-10-20T12:00:00+00:00", port=80)
    assert [r["id"] for r in store.list_runs(src="198.51.100.7")] == [a, c]
    assert [r["id"] for r in store.list_runs(src="172.20.10.2", port=443)] == [b]
    assert store.list_sources("example.test", 443) == [
        {"src": "172.20.10.2", "runs": 1, "last_started_at": "2026-10-20T11:00:00+00:00"},
        {"src": "198.51.100.7", "runs": 2, "last_started_at": "2026-10-20T10:00:00+00:00"},
    ]
    assert store.list_sources("nothing.test", 443) == []
