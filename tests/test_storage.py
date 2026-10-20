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

from probe.models import FlowResult, GraphEdge, GraphNode, HopStats, PathGraph, TraceResult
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


def test_migrations_match_schema(db_url):
    from probe.storage import migrations

    open_store(db_url).close()
    assert migrations.schema_diff(db_url) == []


def test_redact_removes_url_and_password():
    from probe.storage import _redact

    url = "postgresql://user:s3cret@db.example/pathprobe"
    msg = _redact(f"could not parse {url!r}; auth failed for password s3cret", url)
    assert "s3cret" not in msg and "<database url>" in msg
