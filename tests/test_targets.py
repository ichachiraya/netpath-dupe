"""Tests for probe/targets.py (pure target validation)."""

import pytest

from probe.targets import (
    MIN_INTERVAL, TargetError, normalize_host, normalize_interval, normalize_name, normalize_port, normalize_target,
)


@pytest.mark.parametrize("host,expected", [
    ("8.8.8.8", "8.8.8.8"),
    ("  10.1.2.3 ", "10.1.2.3"),          # private addresses are fine: internal paths matter too
    ("WWW.Example.ORG", "www.example.org"),
    ("vpn-1.corp.example", "vpn-1.corp.example"),
    ("host", "host"),
])
def test_valid_hosts(host, expected):
    assert normalize_host(host) == expected


@pytest.mark.parametrize("host,fragment", [
    ("", "Enter an IP"),
    ("2001:db8::1", "IPv6"),
    ("1.2.3", "valid IPv4"),
    ("1.2.3.256", "valid IPv4"),
    ("0.0.0.0", "isn't a real destination"),
    ("127.0.0.1", "this machine"),
    ("localhost", "this machine"),
    ("224.0.0.1", "multicast"),
    ("255.255.255.255", "broadcast"),
    ("169.254.1.1", "Link-local"),
    ("240.0.0.1", "reserved"),
    ("bad_host!", "valid hostname"),
    ("-lead.example", "valid hostname"),
])
def test_invalid_hosts(host, fragment):
    with pytest.raises(TargetError, match=fragment) as exc:
        normalize_host(host)
    assert exc.value.field == "host"


@pytest.mark.parametrize("port", ["0", "65536", "x", None, "4.5"])
def test_invalid_ports(port):
    with pytest.raises(TargetError) as exc:
        normalize_port(port)
    assert exc.value.field == "port"


def test_ports_and_intervals():
    assert normalize_port(" 443 ") == 443 and normalize_port(65535) == 65535
    assert normalize_interval(None) is None and normalize_interval("") is None
    assert normalize_interval(MIN_INTERVAL) == MIN_INTERVAL
    for bad in (MIN_INTERVAL - 1, 86401, "soon"):
        with pytest.raises(TargetError) as exc:
            normalize_interval(bad)
        assert exc.value.field == "interval_s"


def test_name_and_target():
    assert normalize_name("  ") is None and normalize_name(" DNS ") == "DNS"
    with pytest.raises(TargetError):
        normalize_name("x" * 101)
    assert normalize_target("1.1.1.1", "443", "120") == ("1.1.1.1", 443, 120)


def test_modes_and_flow_cap():
    from probe.runner import MAX_SAFE_FLOWS
    from probe.targets import MAX_FLOWS, normalize_max_flows, normalize_mode

    assert MAX_FLOWS == MAX_SAFE_FLOWS
    assert normalize_mode(None) == normalize_mode(" Quick ") == "quick"
    assert normalize_mode("fixed") == "fixed" and normalize_mode("full") == "full"
    for mode, fragment in (("turbo", "Unknown mode"),):
        with pytest.raises(TargetError) as e:
            normalize_mode(mode)
        assert e.value.field == "mode" and fragment in str(e.value)
    assert normalize_max_flows(None) is None and normalize_max_flows("8") == 8
    for bad in (2, 17, "x"):
        with pytest.raises(TargetError) as e:
            normalize_max_flows(bad)
        assert e.value.field == "max_flows"


def test_fixed_flows():
    from probe.targets import check_mode_fields, normalize_flows

    assert normalize_flows(None) is None and normalize_flows("16") == 16 and normalize_flows(1) == 1
    for bad in (0, 17, "x"):
        with pytest.raises(TargetError) as e:
            normalize_flows(bad)
        assert e.value.field == "flows"
    check_mode_fields("fixed", 8)
    check_mode_fields("quick", None)
    with pytest.raises(TargetError) as e:
        check_mode_fields("fixed", None)
    assert e.value.field == "flows" and "16" in str(e.value)
