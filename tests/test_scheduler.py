"""Tests for probe/scheduler.py -- fake runner, fake clock, no network.

The fake clock only moves when the fake runner "probes" or the fake
wait "sleeps", so every timing decision the loop makes is exact.
"""

import argparse
import logging
import random

import pytest

from probe import scheduler as sched
from probe.models import (
    STATUS_LOCAL_NETWORK_DOWN,
    STATUS_NO_REPLY_FROM_FIRST_HOPS,
    FlowResult,
    HopStats,
    PathGraph,
    TraceResult,
)
from probe.scheduler import JITTER, Scheduler, SportPicker, Target, parse_args, parse_target, resolve_db_url
from probe.storage import StorageError, open_store

T1 = Target("192.0.2.1", 443)
T2 = Target("192.0.2.2", 80)


def _result(target, sport_base, hops=3, reached=True):
    flow = FlowResult(
        sport=sport_base, dport=target.port, dst_ip=target.host, isn=1, base_ip_id=0,
        hops=[HopStats(ttl=t, probes_sent=1, probes_received=1, responder_ip=f"10.0.0.{t}") for t in range(1, hops + 1)],
        reached_destination=reached,
    )
    return TraceResult(timestamp="2026-10-20T10:00:00+00:00", src="192.0.2.100", dst=target.host,
                       dst_input=target.host, port=target.port, flows=[flow], graph=PathGraph())


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class FakeStore:
    def __init__(self, fail_for=()):
        self.saved = []
        self.fail_for = set(fail_for)
        self.closed = False

    def save_result(self, result):
        if result.dst in self.fail_for:
            raise StorageError("failed to save result: disk full")
        self.saved.append(result)
        return len(self.saved)

    def list_runs(self, dst=None, limit=50):
        return []

    def get_run(self, run_id):
        raise KeyError(run_id)

    def close(self):
        self.closed = True


def make(targets=(T1, T2), run_seconds=10.0, interval=300.0, max_cycles=3, fail_targets=(), store=None, seed=1):
    """Scheduler whose fake runner takes run_seconds per target and
    whose fake wait stops the loop after max_cycles cycles."""
    clock = FakeClock()
    calls, waits = [], []
    holder = {}

    def runner(target, sport_base):
        calls.append((target, sport_base))
        clock.now += run_seconds
        if target in fail_targets:
            raise RuntimeError("probe blew up")
        return _result(target, sport_base)

    def wait(seconds):
        waits.append(seconds)
        clock.now += seconds
        if holder["s"].cycles >= max_cycles:
            holder["s"].stop()
        return holder["s"].stop_event.is_set()

    s = Scheduler(list(targets), runner, store or FakeStore(), interval, flows=3,
                  clock=clock, wait=wait, rng=random.Random(seed))
    holder["s"] = s
    return s, calls, waits, clock


def test_once_runs_exactly_one_cycle():
    s, calls, waits, _ = make()
    s.run(once=True)
    assert s.cycles == 1
    assert [t for t, _ in calls] == [T1, T2]
    assert waits == []


def test_targets_run_sequentially_in_order_each_cycle():
    s, calls, _, _ = make(max_cycles=3)
    s.run()
    assert [t for t, _ in calls] == [T1, T2] * 3


def test_interval_is_start_to_start_with_bounded_jitter():
    s, calls, waits, _ = make(run_seconds=10.0, interval=300.0, max_cycles=50)
    s.run()
    assert len(waits) == 50
    for w in waits:
        period = w + 20.0  # two targets x 10s each, measured from cycle start
        assert 300.0 * (1 - JITTER) <= period <= 300.0 * (1 + JITTER)
    assert len(set(waits)) > 1  # jitter actually varies


def test_overrun_starts_next_cycle_without_sleeping(caplog):
    # Each cycle takes 2 x 200s = 400s > 330s (max jittered interval).
    s, calls, waits, _ = make(run_seconds=200.0, interval=300.0)
    orig_run_cycle = s.run_cycle

    def counting_cycle():
        orig_run_cycle()
        if s.cycles >= 2:
            s.stop()

    s.run_cycle = counting_cycle
    with caplog.at_level(logging.WARNING, logger="pathprobe.scheduler"):
        s.run()
    assert s.cycles == 3
    assert waits == []
    assert "longer than the" in caplog.text


def test_error_in_one_target_does_not_stop_loop(caplog):
    store = FakeStore()
    s, calls, _, _ = make(fail_targets={T1}, store=store, max_cycles=2)
    with caplog.at_level(logging.INFO, logger="pathprobe.scheduler"):
        s.run()
    assert [t for t, _ in calls] == [T1, T2, T1, T2]
    assert [r.dst for r in store.saved] == [T2.host, T2.host]
    assert caplog.text.count("run failed: RuntimeError: probe blew up") == 2


def test_storage_error_is_logged_and_loop_continues(caplog):
    store = FakeStore(fail_for={T1.host})
    s, calls, _, _ = make(store=store, max_cycles=2)
    with caplog.at_level(logging.INFO, logger="pathprobe.scheduler"):
        s.run()
    assert len(calls) == 4
    assert [r.dst for r in store.saved] == [T2.host, T2.host]
    assert caplog.text.count("storage error: failed to save result") == 2


def test_summary_line(caplog):
    s, _, _, _ = make(targets=(T1,), run_seconds=4.0)
    with caplog.at_level(logging.INFO, logger="pathprobe.scheduler"):
        s.run(once=True)
    assert "target=192.0.2.1:443 run_id=1 reached=yes hops=3 flows=1 duration=4.0s" in caplog.text


def test_local_network_down_logs_one_line_and_saves_run(caplog):
    store = FakeStore()

    def runner(target, sport_base):
        return TraceResult(timestamp="2026-10-20T10:00:00+00:00", src="0.0.0.0", dst=target.host,
                           dst_input=target.host, port=target.port, flows=[], graph=PathGraph(),
                           probe_status=STATUS_LOCAL_NETWORK_DOWN, probe_status_reason="no route to 192.0.2.1")

    s = Scheduler([T1], runner, store, 300.0, flows=3, clock=FakeClock(), wait=lambda _: True, rng=random.Random(1))
    with caplog.at_level(logging.INFO, logger="pathprobe.scheduler"):
        s.run(once=True)
    lines = [r.getMessage() for r in caplog.records]
    assert lines == ["local network down: no route to 192.0.2.1, skipping 192.0.2.1:443"]
    assert caplog.records[0].levelno == logging.WARNING
    assert [r.probe_status for r in store.saved] == [STATUS_LOCAL_NETWORK_DOWN]


def test_summary_line_shows_non_ok_status(caplog):
    s, _, _, _ = make(targets=(T1,), run_seconds=4.0)
    real_runner = s.runner

    def runner(target, sport_base):
        result = real_runner(target, sport_base)
        result.probe_status = STATUS_NO_REPLY_FROM_FIRST_HOPS
        return result

    s.runner = runner
    with caplog.at_level(logging.INFO, logger="pathprobe.scheduler"):
        s.run(once=True)
    assert "duration=4.0s status=no_reply_from_first_hops" in caplog.text


def test_stop_during_wait_ends_loop():
    s, calls, waits, _ = make(max_cycles=1)
    s.run()
    assert s.cycles == 1 and len(waits) == 1 and len(calls) == 2


def test_stop_during_run_skips_remaining_targets():
    clock = FakeClock()
    calls = []

    def runner(target, sport_base):
        calls.append(target)
        s.stop()  # e.g. SIGTERM arrives mid-run
        raise KeyboardInterrupt  # what tracer does once tracer.STOP is set

    s = Scheduler([T1, T2], runner, FakeStore(), 300.0, flows=3, clock=clock, wait=lambda _: pytest.fail("no wait"))
    s.run()
    assert calls == [T1]
    assert s.cycles == 1


def test_real_keyboard_interrupt_propagates_when_not_stopping():
    def runner(target, sport_base):
        raise KeyboardInterrupt

    s = Scheduler([T1], runner, FakeStore(), 300.0, flows=3, clock=FakeClock(), wait=lambda _: True)
    with pytest.raises(KeyboardInterrupt):
        s.run()


def test_every_run_gets_a_fresh_non_overlapping_sport_range():
    s, calls, _, _ = make(max_cycles=20)
    s.run()
    ranges = [range(b, b + 3) for _, b in calls]
    for i, a in enumerate(ranges):
        for b in ranges[i + 1:]:
            assert a.stop <= b.start or b.stop <= a.start


def test_sport_picker_avoids_recent_ranges_even_when_rng_repeats():
    class StuckRng:
        def __init__(self):
            self.values = [30000, 30001, 30010]

        def randint(self, a, b):
            return self.values.pop(0) if len(self.values) > 1 else self.values[0]

    picker = SportPicker(StuckRng())
    assert picker.next(4) == 30000
    assert picker.next(4) == 30010  # 30001 overlaps 30000-30003


def test_parse_target():
    assert parse_target("example.com:443") == Target("example.com", 443)
    for bad in ["example.com", ":443", "host:http", "host:0", "host:70000"]:
        with pytest.raises(argparse.ArgumentTypeError):
            parse_target(bad)


def test_parse_args_defaults_and_repeatable_target():
    args = parse_args(["--target", "a:443", "--target", "b:80"])
    assert args.target == [Target("a", 443), Target("b", 80)]
    assert args.interval == 300.0
    assert (args.flows, args.probes_per_hop, args.max_ttl, args.timeout, args.delay) == (3, 3, 30, 1.0, 0.05)
    assert args.db is None and args.once is False


def test_target_takes_several_values():
    # The systemd unit passes `--target $PATHPROBE_TARGETS`, which
    # systemd splits into one word per target.
    args = parse_args(["--target", "a:443", "b:80", "--target", "c:22"])
    assert args.target == [Target("a", 443), Target("b", 80), Target("c", 22)]


def test_target_is_optional_managed_mode():
    assert parse_args([]).target is None


def test_interval_minimum():
    with pytest.raises(SystemExit):
        parse_args(["--target", "a:443", "--interval", "30"])
    assert parse_args(["--target", "a:443", "--interval", "30", "--i-know-what-im-doing"]).interval == 30


def test_db_url_from_env_when_flag_missing():
    args = parse_args(["--target", "a:443"])
    assert resolve_db_url(args, {"PATHPROBE_DB_URL": "sqlite:///env.db"}) == "sqlite:///env.db"
    assert resolve_db_url(args, {}) is None
    args = parse_args(["--target", "a:443", "--db", "sqlite:///flag.db"])
    assert resolve_db_url(args, {"PATHPROBE_DB_URL": "sqlite:///env.db"}) == "sqlite:///flag.db"


def test_main_errors_without_db(monkeypatch, capsys):
    monkeypatch.delenv("PATHPROBE_DB_URL", raising=False)
    with pytest.raises(SystemExit) as exc:
        sched.main(["--target", "a:443", "--once"])
    assert exc.value.code == 1
    assert "PATHPROBE_DB_URL" in capsys.readouterr().err


def test_main_once_end_to_end_with_env_db(monkeypatch, tmp_path, caplog):
    """Full main(): env DB URL, --once, real SQLite store, fake probe."""
    url = f"sqlite:///{tmp_path / 'sched.db'}"
    monkeypatch.setenv("PATHPROBE_DB_URL", url)
    monkeypatch.setattr(sched, "require_raw_sockets", lambda prog: None)
    monkeypatch.setattr(sched.signal, "signal", lambda *a: None)  # leave pytest's handlers alone
    seen = []

    def fake_run_once(host, port, options, sport_base):
        seen.append((host, port, options.flows, sport_base))
        return _result(Target(host, port), sport_base)

    monkeypatch.setattr(sched, "run_once", fake_run_once)
    with caplog.at_level(logging.INFO, logger="pathprobe.scheduler"):
        sched.main(["--target", "192.0.2.1:443", "--target", "192.0.2.2:80", "--flows", "2", "--once"])

    assert [(h, p, f) for h, p, f, _ in seen] == [("192.0.2.1", 443, 2), ("192.0.2.2", 80, 2)]
    assert url not in caplog.text and "sched.db" not in caplog.text
    assert logging.getLogger("alembic").level == logging.WARNING
    store = open_store(url)
    try:
        assert sorted(r["dst"] for r in store.list_runs()) == ["192.0.2.1", "192.0.2.2"]
    finally:
        store.close()


def test_sigterm_stops_loop_and_exits_cleanly(monkeypatch, tmp_path, caplog):
    """A real SIGTERM through main()'s handler: the current run finishes,
    remaining targets are skipped, no 300s wait, main() returns (exit 0)."""
    import os
    import signal

    from probe import tracer

    url = f"sqlite:///{tmp_path / 'sched.db'}"
    monkeypatch.setattr(sched, "require_raw_sockets", lambda prog: None)
    seen = []

    def fake_run_once(host, port, options, sport_base):
        seen.append(host)
        os.kill(os.getpid(), signal.SIGTERM)
        return _result(Target(host, port), sport_base)

    monkeypatch.setattr(sched, "run_once", fake_run_once)
    old = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        with caplog.at_level(logging.INFO, logger="pathprobe.scheduler"):
            sched.main(["--target", "192.0.2.1:443", "--target", "192.0.2.2:80", "--db", url])
    finally:
        for s, h in old.items():
            signal.signal(s, h)
        assert tracer.STOP.is_set()
        tracer.STOP.clear()

    assert seen == ["192.0.2.1"]
    assert "received SIGTERM" in caplog.text
    assert "stopped after 1 cycle(s)" in caplog.text


# ---------------- managed mode (targets table) ----------------

@pytest.fixture
def db(tmp_path):
    s = open_store(f"sqlite:///{tmp_path / 'managed.db'}")
    yield s
    s.close()


def make_managed(store, run_seconds=10.0, interval=300.0, max_runs=6, on_wait=None, seed=1, on_run=None):
    clock = FakeClock()
    calls, waits = [], []
    holder = {}

    def runner(target, sport_base):
        calls.append((target.host, target.port, clock.now))
        clock.now += run_seconds
        if on_run:
            on_run(len(calls))
        if len(calls) >= max_runs:  # an overloaded loop never waits, so stop here too
            holder["s"].stop()
        return _result(Target(target.host, target.port), sport_base)

    def wait(seconds):
        waits.append(seconds)
        clock.now += seconds
        if on_wait:
            on_wait(clock.now)
        if holder["s"].cycles >= max_runs:
            holder["s"].stop()
        return holder["s"].stop_event.is_set()

    s = sched.ManagedScheduler(runner, store, interval, flows=3, clock=clock, wait=wait, rng=random.Random(seed))
    holder["s"] = s
    return s, calls, waits, clock


def test_managed_new_targets_run_at_once_then_on_their_own_interval(db):
    db.add_target("192.0.2.1", 443)                 # default 300 s
    db.add_target("192.0.2.2", 80, interval_s=120)
    s, calls, waits, clock = make_managed(db, max_runs=6)
    s.run()
    hosts = [h for h, _, _ in calls]
    assert hosts[:2] == ["192.0.2.1", "192.0.2.2"]  # both due at start, table order
    starts = {}
    for h, _, t in calls:
        starts.setdefault(h, []).append(t)
    fast = starts["192.0.2.2"]
    assert len(fast) >= 3 and len(starts["192.0.2.1"]) >= 1
    for a, b in zip(fast, fast[1:]):
        assert 120 * (1 - JITTER) - 1e-9 <= b - a <= 120 * (1 + JITTER) + RELOAD + 1e-9
    assert all(w <= sched.RELOAD_EVERY for w in waits)  # never sleeps past a table re-read


RELOAD = 0  # due times are hit exactly with the fake clock


def test_managed_does_not_save_a_target_deleted_during_its_run(db):
    t1 = db.add_target("192.0.2.1", 443)
    db.add_target("192.0.2.2", 443)

    def on_run(n):
        if n == 1:  # deleted in the UI while its first run is in progress
            db.delete_target(t1["id"])

    s, calls, _, _ = make_managed(db, max_runs=2, on_run=on_run)
    s.run()
    assert [h for h, _, _ in calls] == ["192.0.2.1", "192.0.2.2"]
    assert [r["dst_input"] for r in db.list_runs()] == ["192.0.2.2"]


def test_managed_picks_up_added_and_disabled_targets(db):
    t1 = db.add_target("192.0.2.1", 443)
    added = {}

    def on_wait(now):
        if now > 1100 and "t2" not in added:
            added["t2"] = db.add_target("192.0.2.2", 443)
            db.update_target(t1["id"], enabled=False)

    s, calls, waits, clock = make_managed(db, max_runs=3, on_wait=on_wait)
    s.run()
    hosts = [h for h, _, _ in calls]
    assert hosts[0] == "192.0.2.1"
    assert "192.0.2.2" in hosts
    assert hosts[hosts.index("192.0.2.2"):].count("192.0.2.1") == 0  # disabled: never again
    t2_start = next(t for h, _, t in calls if h == "192.0.2.2")
    assert t2_start - 1100 <= sched.RELOAD_EVERY  # picked up within seconds


def test_managed_new_target_runs_next_even_when_others_are_overdue(db):
    for i in range(1, 4):
        db.add_target(f"192.0.2.{i}", 443, interval_s=60)
    added = {}

    def runner_hook(n_calls):
        if n_calls == 4 and not added:  # all three ran once, all overdue again
            added["t"] = db.add_target("198.51.100.1", 443)

    # 3 targets x 50 s per 60 s interval: permanently overloaded.
    s, calls, _, _ = make_managed(db, run_seconds=50.0, interval=60.0, max_runs=7, on_run=runner_hook)
    s.run()
    hosts = [h for h, _, _ in calls]
    assert hosts.index("198.51.100.1") == 4  # straight after the run in progress


def test_managed_once_runs_each_enabled_target_once(db):
    db.add_target("192.0.2.1", 443)
    db.add_target("192.0.2.2", 443)
    off = db.add_target("192.0.2.3", 443)
    db.update_target(off["id"], enabled=False)
    s, calls, waits, _ = make_managed(db)
    s.run(once=True)
    assert [h for h, _, _ in calls] == ["192.0.2.1", "192.0.2.2"] and waits == []


def test_managed_empty_table_waits_and_retries(db):
    s, calls, waits, _ = make_managed(db, max_runs=0)
    s.run()
    assert calls == [] and waits == [sched.RELOAD_EVERY]


def test_managed_overload_is_logged_but_nothing_skipped(db, caplog):
    for i in range(1, 5):
        db.add_target(f"192.0.2.{i}", 443, interval_s=60)
    # 4 targets x 50 s each = 200 s of work per 60 s interval.
    s, calls, _, _ = make_managed(db, run_seconds=50.0, interval=60.0, max_runs=12)
    with caplog.at_level(logging.WARNING, logger="pathprobe.scheduler"):
        s.run()
    warnings = [r.message for r in caplog.records if "overloaded" in r.message]
    assert len(warnings) == 1  # rate limited to one per 10 min
    counts = {h: 0 for h in ("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4")}
    for h, _, _ in calls:
        counts[h] += 1
    assert min(counts.values()) >= 2  # late, but every target keeps running


def test_seed_targets_only_into_an_empty_table(db, caplog):
    with caplog.at_level(logging.WARNING, logger="pathprobe.scheduler"):
        n = sched.seed_targets(db, "1.1.1.1:443 8.8.8.8:443 127.0.0.1:443 nonsense 1.1.1.1:443")
    assert n == 2
    assert [(t["host"], t["port"]) for t in db.list_targets()] == [("1.1.1.1", 443), ("8.8.8.8", 443)]
    assert "127.0.0.1" in caplog.text and "nonsense" in caplog.text
    assert sched.seed_targets(db, "9.9.9.9:443") == 0  # not empty any more: env ignored
    assert sched.seed_targets(db, None) == 0


def test_main_managed_seeds_from_env_and_runs_once(monkeypatch, tmp_path, caplog):
    url = f"sqlite:///{tmp_path / 'm.db'}"
    monkeypatch.setattr(sched, "require_raw_sockets", lambda prog: None)
    monkeypatch.setattr(sched.signal, "signal", lambda *a: None)
    seen = []
    monkeypatch.setattr(sched, "run_once", lambda host, port, options, sport_base: (
        seen.append((host, port)) or _result(Target(host, port), sport_base)))
    env = {"PATHPROBE_DB_URL": url, "PATHPROBE_TARGETS": "192.0.2.1:443 192.0.2.2:80"}
    with caplog.at_level(logging.INFO, logger="pathprobe.scheduler"):
        sched.main(["--once"], environ=env)
    assert seen == [("192.0.2.1", 443), ("192.0.2.2", 80)]
    assert "seeded 2 target(s)" in caplog.text and "stopped after 2 run(s)" in caplog.text


# --- Phase 2: modes, block detection / back-off, retention --------------------

def test_options_for_quick_and_backoff():
    base = sched.ProbeOptions(flows=3, max_pps=20.0)
    assert sched.options_for(base, Target("h", 443)) is base  # fixed mode: --flows
    q = sched.options_for(base, Target("h", 443, mode="quick", max_flows=8))
    assert (q.adaptive, q.flows, q.step, q.max_flows, q.budget_s, q.max_pps) == (True, 4, 4, 8, 60.0, 20.0)
    b = sched.options_for(base, Target("h", 443, mode="quick", backed_off=True))
    assert (b.adaptive, b.flows, b.max_flows) == (True, 2, 2)
    fx = sched.options_for(base, Target("h", 443, mode="fixed", flows=12))
    assert (fx.adaptive, fx.flows, fx.ports_needed) == (False, 12, 12)
    fb = sched.options_for(base, Target("h", 443, mode="fixed", flows=12, backed_off=True))
    assert (fb.adaptive, fb.flows) == (False, 2)


def test_managed_targets_carry_mode_and_reserve_16_ports(db):
    db.add_target("192.0.2.1", 443, max_flows=8)
    seen = []

    def on_run(n):
        pass

    s, calls, _, _ = make_managed(db, max_runs=1)
    real = s.runner
    s.runner = lambda t, base: (seen.append((t, base)), real(t, base))[1]
    s.run()
    t, base = seen[0]
    assert (t.mode, t.max_flows, t.backed_off) == ("quick", 8, False)
    assert s.sports.recent[0] == range(base, base + 16)
    assert 10000 <= base and base + 15 <= 19999


def test_managed_marks_possibly_blocked_and_backs_off(db, caplog):
    db.add_target("192.0.2.1", 443)
    t = Target("192.0.2.1", 443)
    for _ in range(3):
        db.save_result(_result(t, 10000, hops=3, reached=True))  # destination answered at TTL 3
    seen = []
    clock = FakeClock()
    holder = {}

    def runner(target, sport_base):
        seen.append((target.backed_off, clock.now))
        clock.now += 10
        n = len(seen)
        if n >= 4:
            holder["s"].stop()
        # Runs 1-2: routers up to TTL 2 answer, the destination doesn't.
        return _result(target, sport_base, hops=2, reached=n >= 3)

    def wait(seconds):
        clock.now += seconds
        return holder["s"].stop_event.is_set()

    s = sched.ManagedScheduler(runner, db, 300.0, flows=3, clock=clock, wait=wait, rng=random.Random(1))
    holder["s"] = s
    with caplog.at_level(logging.INFO, logger="pathprobe.scheduler"):
        s.run()
    statuses = [r["probe_status"] for r in db.list_runs(limit=10)][:4]
    assert statuses == ["ok", "ok", "possibly_blocked", "possibly_blocked"]
    assert [b for b, _ in seen] == [False, True, True, False]
    gaps = [b - a for (_, a), (_, b) in zip(seen, seen[1:])]
    assert 600 * (1 - JITTER) <= gaps[0] <= 600 * (1 + JITTER) + 10   # doubled after 1 blocked run
    assert 1200 * (1 - JITTER) <= gaps[1] <= 1200 * (1 + JITTER) + 10  # 4x after 2
    assert "possibly blocked" in caplog.text and "no longer looks blocked" in caplog.text
    saved = db.get_run(db.list_runs(limit=10)[2]["id"])["result"]
    assert saved["backed_off"] is True and "service is down" in saved["probe_status_reason"]


def test_managed_reads_the_backoff_streak_after_a_restart(db):
    db.add_target("192.0.2.1", 443)
    r = _result(Target("192.0.2.1", 443), 10000, reached=False)
    r.probe_status = "possibly_blocked"
    db.save_result(r)
    s, _, _, _ = make_managed(db, max_runs=1)
    s.load_targets()
    assert s.blocked[("192.0.2.1", 443)] == 1
    assert s.interval_of(s.load_targets()[0]) == 600


def test_retention_prunes_at_start_then_hourly():
    calls = []

    class Store(FakeStore):
        def prune_runs(self, thin_before, delete_before, thin_from=None):
            calls.append((thin_before, delete_before, thin_from))
            return {"deleted": 0, "thinned": 0}

    import datetime as dt
    utc = dt.datetime(2026, 11, 9, tzinfo=dt.timezone.utc)
    clock = FakeClock()
    s = Scheduler([T1], lambda t, b: _result(t, b), Store(), 300.0, flows=3, clock=clock, wait=lambda _: True,
                  retention=sched.Retention(7, 90), utcnow=lambda: utc)
    s.maybe_prune()
    s.maybe_prune()            # within the hour: skipped
    clock.now += sched.PRUNE_EVERY
    s.maybe_prune()
    assert len(calls) == 2
    assert calls[0] == (utc - dt.timedelta(days=7), utc - dt.timedelta(days=90), None)
    assert calls[1][2] == utc - dt.timedelta(days=9)  # later passes only thin the newest slice
    off = Scheduler([T1], None, Store(), 300.0, flows=3, retention=sched.Retention(7, 0))
    off.maybe_prune()
    assert len(calls) == 2  # keep_days 0 = keep everything


def test_parse_args_retention_and_pps_from_env():
    a = parse_args([], {"PATHPROBE_KEEP_FULL_DAYS": "3", "PATHPROBE_KEEP_DAYS": "30", "PATHPROBE_MAX_PPS_PER_DST": "10"})
    assert (a.keep_full_days, a.keep_days, a.max_pps) == (3, 30, 10.0)
    a = parse_args(["--keep-days", "0", "--max-pps", "5"], {"PATHPROBE_MAX_PPS_PER_DST": "10"})
    assert (a.keep_full_days, a.keep_days, a.max_pps) == (7, 0, 5.0)
    with pytest.raises(SystemExit):
        parse_args(["--keep-full-days", "10", "--keep-days", "5"], {})


def test_managed_fixed_target_carries_its_flows(db):
    db.add_target("192.0.2.1", 443, mode="fixed", flows=12)
    s, _, _, _ = make_managed(db, max_runs=1)
    t = s.load_targets()[0]
    assert (t.mode, t.flows) == ("fixed", 12)
