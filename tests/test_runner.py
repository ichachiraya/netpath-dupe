"""Tests for the raw-socket capability check in probe/runner.py.

socket.socket is mocked, so no real raw socket is ever opened.
"""

import errno
import socket

import pytest

from probe import runner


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
