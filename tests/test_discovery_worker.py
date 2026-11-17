"""Tests for probe/discovery_worker.py and pinned ports: simulated
network, fake clock, temp SQLite. No root."""

import datetime
import random

import pytest

from probe import mda, runner as runner_mod
from probe import scheduler as sched
from probe.discovery import BatchProber, port_map, to_trace_result
from probe.discovery_worker import DiscoveryWorker
from probe.models import FlowResult, HopStats
from probe.runner import DiscoveryOptions, ProbeError, ProbeOptions, path_changed, run_pinned
from probe.storage import open_store
from server import views
from tests.test_discovery import sim_probe_batch
from tests.test_mda import D, google_like

UTC = datetime.timezone.utc


@pytest.fixture
def db(tmp_path):
    s = open_store(f"sqlite:///{tmp_path / 'disc.db'}")
    yield s
    s.close()


def sim_runner(net, calls=None):
    def run(host, port, options, on_start):
        on_start(D)
        if calls is not None:
            calls.append(host)
        p = BatchProber(D, port, rng=random.Random(1), probe=sim_probe_batch(net, []))
        return D, "192.0.2.1", mda.mda_lite(p, D), p
    return run


def worker(db, run, now=None):
    clock = [0.0]
    now = now or [datetime.datetime(2026, 11, 9, 10, tzinfo=UTC)]
    w = DiscoveryWorker(db, run, DiscoveryOptions(), clock=lambda: clock[0],
                        wait=lambda s: True, utcnow=lambda: now[0])
    return w, now


def test_worker_runs_a_request_saves_the_run_and_the_port_map(db):
    t = db.add_target("dns.google", 443, mode="full")
    db.add_discovery_request("dns.google", 443, target_id=t["id"])
    w, _ = worker(db, sim_runner(google_like(3)))
    w.run(once=True)
    req = db.list_discovery_requests()[0]
    assert req["status"] == "done" and req["message"] == "complete" and req["dst_ip"] == D
    run = db.get_run(req["run_id"])
    assert run["dst_input"] == "dns.google" and run["result"]["mode"] == "full"
    assert run["result"]["discovery"]["complete"] and run["result"]["discovery"]["ports"]
    assert all(f["kind"] == "discovery" for f in run["result"]["flows"])
    pm = db.list_targets()[0]["port_map"]
    assert pm and {e["sport"] for e in pm} == set(run["result"]["discovery"]["ports"])
    assert all(20000 <= e["sport"] <= 32767 and e["path"] for e in pm)
    # The UI draws it: every discovered link is in the graph.
    g = views.run_graph(run)
    tl = views.timeline([run])[0]
    assert tl["label"] == "Full discovery · complete" and tl["status"] == "ok"
    assert g["share_flows"] == 0  # discovery flows never count for shares
    ids = {n["id"] for n in g["nodes"]}
    assert "203.159.68.148@4" in ids and "dest" in ids


def test_worker_failures_are_recorded_not_raised(db):
    def broken(host, port, options, on_start):
        raise ProbeError("could not resolve 'nowhere.invalid'")

    db.add_discovery_request("nowhere.invalid", 443)
    w, _ = worker(db, broken)
    w.run(once=True)
    req = db.list_discovery_requests()[0]
    assert req["status"] == "failed" and "could not resolve" in req["message"]


def test_worker_restart_fails_requests_left_running(db):
    db.add_discovery_request("dns.google", 443)
    db.claim_discovery_request()
    w, _ = worker(db, sim_runner(google_like()))
    w.recover()
    assert db.list_discovery_requests()[0]["status"] == "failed"


def test_daily_schedule_for_full_mode_targets(db):
    db.add_target("dns.google", 443, mode="full")
    db.add_target("quick.test", 443)  # Quick: never discovered by schedule
    calls = []
    w, now = worker(db, sim_runner(google_like(), calls))
    w.run(once=True)
    assert calls == ["dns.google"]
    assert w.schedule() == 0  # done less than a day ago
    # requested_at is the store's real clock, not the fake one.
    now[0] = datetime.datetime.now(UTC) + datetime.timedelta(days=2)
    assert w.schedule() == 1


# --- scheduler side -----------------------------------------------------------

def test_scheduler_leaves_a_host_being_discovered_alone(db):
    db.add_target("192.0.2.1", 443)
    db.add_target("192.0.2.2", 443)
    req = db.add_discovery_request("192.0.2.1", 443)
    db.claim_discovery_request()
    db.update_discovery_request(req["id"], dst_ip="192.0.2.1")
    from tests.test_scheduler import make_managed
    s, calls, _, _ = make_managed(db, max_runs=2)
    s.run(once=True)
    assert [h for h, _, _ in calls] == ["192.0.2.2"]


def test_full_mode_runs_quick_until_pinned_ports_are_switched_on():
    pm = '[{"sport": 20001, "isn": 7, "base_id": 9, "path": ["10.0.0.1", "8.8.8.8"]}]'
    t = sched.Target("dns.google", 443, mode="full", port_map=pm)
    base = ProbeOptions()
    assert sched.options_for(base, t).adaptive  # Quick
    p = sched.options_for(base, t, pinned_ok=True)
    assert p.pinned == ((20001, 7, 9, ("10.0.0.1", "8.8.8.8")),) and not p.adaptive
    assert sched.options_for(base, sched.Target("x", 443, mode="full"), pinned_ok=True).adaptive  # no map yet


def _hops(*ips):
    return [HopStats(ttl=i + 1, probes_sent=3, probes_received=3 if ip else 0, responder_ip=ip) for i, ip in enumerate(ips)]


def test_path_changed():
    want = ["10.0.0.1", None, "10.0.2.1", D]
    assert not path_changed(want, _hops("10.0.0.1", "10.0.1.9", "10.0.2.1", D))  # silent in the map: fine
    assert not path_changed(want, _hops("10.0.0.1", None, None, D))              # silent now: fine
    assert path_changed(want, _hops("10.0.0.1", None, "10.0.2.7", D))            # another router
    assert path_changed(want, _hops("10.0.0.1", None, "10.0.2.1", "10.0.3.1", D))  # one hop longer


def test_run_pinned_reuses_isn_and_marks_stale_ports():
    seen = []

    def fake_flow(dst_ip, dport, sport, isn, base_id, **kw):
        seen.append((sport, isn, base_id))
        hops = _hops("10.0.0.1", "10.0.2.1" if sport == 20001 else "10.0.2.9", D)
        return FlowResult(sport=sport, dport=dport, dst_ip=dst_ip, isn=isn, base_ip_id=base_id, hops=hops,
                          reached_destination=True)

    opts = ProbeOptions(delay=0, pinned=((20001, 5, 6, ("10.0.0.1", "10.0.2.1", D)),
                                         (20002, 7, 8, ("10.0.0.1", "10.0.2.2", D))))
    flows, graph, stale = run_pinned(D, 443, opts, trace_flow=fake_flow)
    assert seen == [(20001, 5, 6), (20002, 7, 8)]
    assert [f.kind for f in flows] == ["pinned", "pinned"] and stale == [20002]


def test_stale_port_map_shows_in_the_timeline(db):
    from tests.test_server import result
    r = result(0)
    r.mode, r.port_map_stale = "pinned", [20002]
    run = db.get_run(db.save_result(r))
    tl = views.timeline([run])[0]
    assert tl["status"] == "warn" and "port map out of date" in tl["label"]
