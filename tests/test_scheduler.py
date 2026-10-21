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
    assert "target=192.0.2.1:443 run_id=1 reached=yes hops=3 duration=4.0s" in caplog.text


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


def test_parse_args_requires_target():
    with pytest.raises(SystemExit):
        parse_args([])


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
