"""Tests for probe/runner.py: the raw-socket capability check and
run_once()'s local-network handling.

socket.socket, DNS, routes and probing are mocked, so no real raw
socket is ever opened and nothing is sent.
"""

import errno
import socket

import pytest

from probe import runner
from probe.models import (
    STATUS_LOCAL_NETWORK_DOWN,
    STATUS_NO_REPLY_FROM_FIRST_HOPS,
    STATUS_OK,
    FlowResult,
    PathGraph,
)


class FakeSocket:
    def __init__(self, opened, *args):
        self.args = args
        self.closed = False
        opened.append(self)

    def close(self):
        self.closed = True


def _fake_socket_module(monkeypatch, fail_family=None, has_af_packet=True):
    """Patch runner.socket.socket; return the list of sockets it opened."""
    opened = []

    def fake_socket(family, type_, proto):
        if family == fail_family:
            raise PermissionError(errno.EPERM, "Operation not permitted")
        return FakeSocket(opened, family, type_, proto)

    monkeypatch.setattr(runner.socket, "socket", fake_socket)
    if has_af_packet:
        monkeypatch.setattr(runner.socket, "AF_PACKET", getattr(socket, "AF_PACKET", 17), raising=False)
    else:
        monkeypatch.delattr(runner.socket, "AF_PACKET", raising=False)
    return opened


def test_ok_when_both_sockets_open_and_they_are_closed(monkeypatch):
    opened = _fake_socket_module(monkeypatch)
    assert runner.raw_socket_error() is None
    assert [s.args[:2] for s in opened] == [
        (socket.AF_INET, socket.SOCK_RAW),
        (runner.socket.AF_PACKET, socket.SOCK_RAW),
    ]
    assert opened[0].args[2] == socket.IPPROTO_TCP
    assert all(s.closed for s in opened)


def test_raw_inet_socket_denied(monkeypatch):
    _fake_socket_module(monkeypatch, fail_family=socket.AF_INET)
    error = runner.raw_socket_error()
    assert "AF_INET/SOCK_RAW" in error and "Operation not permitted" in error


def test_af_packet_socket_denied(monkeypatch):
    opened = _fake_socket_module(monkeypatch, fail_family=getattr(socket, "AF_PACKET", 17))
    error = runner.raw_socket_error()
    assert "AF_PACKET/SOCK_RAW" in error
    assert opened[0].closed  # the AF_INET one that did open was still closed


def test_no_af_packet_platform_checks_only_inet(monkeypatch):
    opened = _fake_socket_module(monkeypatch, has_af_packet=False)
    assert runner.raw_socket_error() is None
    assert [s.args[0] for s in opened] == [socket.AF_INET]


def test_require_raw_sockets_passes_silently(monkeypatch, capsys):
    _fake_socket_module(monkeypatch)
    runner.require_raw_sockets("pathprobe-scheduler")
    assert capsys.readouterr().err == ""


def test_require_raw_sockets_exits_with_sudo_and_cap_net_raw_hint(monkeypatch, capsys):
    _fake_socket_module(monkeypatch, fail_family=socket.AF_INET)
    monkeypatch.setattr(runner.sys, "argv", ["pathprobe-scheduler", "--target", "a:443"])
    with pytest.raises(SystemExit) as exc:
        runner.require_raw_sockets("pathprobe-scheduler")
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "sudo pathprobe-scheduler --target a:443" in err
    assert "CAP_NET_RAW" in err
    assert "Operation not permitted" in err


def test_unprivileged_user_is_refused_for_real():
    """Without mocks: as a normal user (no CAP_NET_RAW) the check fails."""
    import os

    if os.geteuid() == 0:
        pytest.skip("running as root")
    try:
        runner._open_close(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except PermissionError:
        assert runner.raw_socket_error() is not None
    else:
        pytest.skip("this process has CAP_NET_RAW")


# --- run_once: local network check (DNS, routes, probing all faked) ---------

def _fake_network(monkeypatch, down_reason=None, flow_statuses=(STATUS_OK,), src_error=None):
    """Fake everything run_once touches; returns a log of what ran."""
    calls = []
    monkeypatch.setattr(runner.socket, "gethostbyname", lambda host: "192.0.2.10")
    monkeypatch.setattr(runner.tracer, "refresh_routes", lambda: calls.append("resync"))

    def check(dst_ip):
        calls.append(("check", dst_ip))
        return down_reason

    def src_ip(dst_ip, port):
        if src_error:
            raise OSError(src_error)
        return "192.0.2.1"

    def multipath(**kwargs):
        calls.append("probe")
        flows = [FlowResult(sport=kwargs["sport_base"] + i, dport=443, dst_ip="192.0.2.10", isn=1, base_ip_id=0,
                            status=st) for i, st in enumerate(flow_statuses)]
        return flows, PathGraph()

    monkeypatch.setattr(runner.tracer, "local_network_error", check)
    monkeypatch.setattr(runner, "_local_src_ip", src_ip)
    monkeypatch.setattr(runner, "run_multipath", multipath)
    return calls


def test_run_once_refreshes_routes_then_checks_then_probes(monkeypatch):
    calls = _fake_network(monkeypatch)
    result = runner.run_once("example.test", 443, runner.ProbeOptions(), sport_base=40000)
    assert calls == ["resync", ("check", "192.0.2.10"), "probe"]
    assert result.probe_status == STATUS_OK and result.probe_status_reason is None
    assert len(result.flows) == 1


def test_run_once_local_network_down_does_not_probe(monkeypatch):
    calls = _fake_network(monkeypatch, down_reason="no route to 192.0.2.10", src_error="Network is unreachable")
    result = runner.run_once("example.test", 443, runner.ProbeOptions(), sport_base=40000)
    assert "probe" not in calls
    assert result.probe_status == STATUS_LOCAL_NETWORK_DOWN
    assert result.probe_status_reason == "no route to 192.0.2.10"
    assert result.flows == [] and result.graph.nodes == []
    assert result.src == "0.0.0.0"  # no route, so no source address either
    assert (result.dst, result.dst_input, result.port) == ("192.0.2.10", "example.test", 443)


def test_run_once_local_network_down_keeps_src_when_route_exists(monkeypatch):
    _fake_network(monkeypatch, down_reason="no ARP reply from next hop 192.168.1.1 on eth0")
    assert runner.run_once("example.test", 443, runner.ProbeOptions()).src == "192.0.2.1"


def test_run_once_every_flow_silent_at_first_hops_marks_run(monkeypatch):
    _fake_network(monkeypatch, flow_statuses=[STATUS_NO_REPLY_FROM_FIRST_HOPS] * 3)
    result = runner.run_once("example.test", 443, runner.ProbeOptions(), sport_base=40000)
    assert result.probe_status == STATUS_NO_REPLY_FROM_FIRST_HOPS


def test_run_once_one_flow_through_is_still_ok(monkeypatch):
    _fake_network(monkeypatch, flow_statuses=[STATUS_NO_REPLY_FROM_FIRST_HOPS, STATUS_OK])
    assert runner.run_once("example.test", 443, runner.ProbeOptions(), sport_base=40000).probe_status == STATUS_OK


def test_cli_prints_local_network_down_line_and_still_saves(monkeypatch, tmp_path, capsys):
    from probe import __main__ as cli
    from probe.storage import open_store

    _fake_network(monkeypatch, down_reason="no route to 192.0.2.10")
    monkeypatch.setattr(cli, "require_raw_sockets", lambda: None)
    monkeypatch.setattr(cli.signal, "signal", lambda *a: None)
    url = f"sqlite:///{tmp_path / 'cli.db'}"
    cli.main(["example.test", "--db", url])
    out = capsys.readouterr()
    assert "local network down: no route to 192.0.2.10, skipping example.test" in out.err
    assert "probe status: local_network_down" in out.out
    store = open_store(url)
    try:
        assert [r["probe_status"] for r in store.list_runs()] == [STATUS_LOCAL_NETWORK_DOWN]
    finally:
        store.close()


def test_sport_range_is_outside_the_linux_ephemeral_range(tmp_path):
    f = tmp_path / "range"
    f.write_text("32768\t60999\n")
    assert runner.sport_range_conflict(str(f)) is None
    f.write_text("15000 60999\n")
    assert "overlap" in runner.sport_range_conflict(str(f))
    assert runner.sport_range_conflict(str(tmp_path / "missing")) is None
    import random as _r
    rng = _r.Random(3)
    for _ in range(200):
        base = runner.random_sport_base(rng, ports=16)
        assert runner.SPORT_RANGE[0] <= base and base + 15 <= runner.SPORT_RANGE[1]


def test_run_once_quick_uses_run_quick_and_records_mode(monkeypatch):
    calls = _fake_network(monkeypatch)
    seen = {}

    def quick(**kw):
        seen.update(kw)
        flows = [FlowResult(sport=kw["sport_base"], dport=443, dst_ip="192.0.2.10", isn=1, base_ip_id=0)]
        return flows, PathGraph(), "nothing_new"

    monkeypatch.setattr(runner, "run_quick", quick)
    opts = runner.ProbeOptions.quick(runner.ProbeOptions(), max_flows=8)
    result = runner.run_once("example.test", 443, opts, sport_base=10000)
    assert "probe" not in calls  # run_multipath not used
    assert (seen["first"], seen["step"], seen["max_flows"], seen["budget_s"]) == (4, 4, 8, 60.0)
    assert (result.mode, result.stop_reason) == ("quick", "nothing_new")
    assert result.duration_s is not None
    fixed = runner.run_once("example.test", 443, runner.ProbeOptions(), sport_base=10000)
    assert (fixed.mode, fixed.stop_reason) == ("fixed", None)


def test_max_pps_cap(capsys):
    import argparse
    args = argparse.Namespace(probes_per_hop=3, flows=3, max_pps=80.0, i_know_what_im_doing=False)
    runner.apply_safety_caps(args)
    assert args.max_pps == runner.MAX_SAFE_PPS and "capped" in capsys.readouterr().err
