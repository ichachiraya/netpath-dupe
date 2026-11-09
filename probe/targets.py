"""Rules for a probe target (host + port + interval), shared by the
scheduler (seeding from PATHPROBE_TARGETS) and the server (UI edits).

Pure: no DNS lookups, no network. A hostname that doesn't resolve is a
failed run at probe time, not an invalid target. See
docs/targets-design.md.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Optional, Tuple

DEFAULT_PORT = 443
DEFAULT_INTERVAL = 300  # seconds; also the scheduler's default
MIN_INTERVAL = 60       # same floor as the scheduler's --interval
MAX_INTERVAL = 86400
MAX_ENABLED_TARGETS = 50

# Discovery modes (docs/multipath-design.md). Quick: QUICK_FIRST random
# flows, QUICK_STEP more per round while a round finds new routers or
# links, up to max_flows (default DEFAULT_MAX_FLOWS) and QUICK_BUDGET_S.
MODE_QUICK, MODE_FIXED, MODE_FULL = "quick", "fixed", "full"
MODES = (MODE_QUICK, MODE_FIXED, MODE_FULL)
# Built so far; the others are refused until their phase is built.
AVAILABLE_MODES = (MODE_QUICK, MODE_FIXED, MODE_FULL)
QUICK_FIRST = 4
QUICK_STEP = 4
DEFAULT_MAX_FLOWS = 16
MIN_MAX_FLOWS = QUICK_FIRST
MAX_FLOWS = 16  # = probe.runner.MAX_SAFE_FLOWS (a test keeps them equal)
QUICK_BUDGET_S = 60.0

_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(\.{_LABEL})*$", re.IGNORECASE)


class TargetError(ValueError):
    """An invalid target. `field` names the form field to show it on
    ("host", "port", "interval_s" or "name"); str() is shown as-is."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


def normalize_host(host: str) -> str:
    """Strip/lowercase and check a host; raise TargetError if it can't
    be a probe destination."""
    host = (host or "").strip().lower()
    if not host:
        raise TargetError("host", "Enter an IP address or hostname.")
    if ":" in host:
        raise TargetError("host", "IPv6 isn't supported yet: pathprobe keeps its probe IDs in the IPv4 ID field.")
    if re.fullmatch(r"[\d.]+", host):
        try:
            ip = ipaddress.IPv4Address(host)
        except ValueError:
            raise TargetError("host", "Not a valid IPv4 address.") from None
        if ip.is_unspecified:
            raise TargetError("host", f"{host} isn't a real destination.")
        if ip.is_loopback:
            raise TargetError("host", f"{host} is this machine, not a target.")
        if ip.is_multicast:
            raise TargetError("host", "That's a multicast address; probes need a single host.")
        if ip == ipaddress.IPv4Address("255.255.255.255"):
            raise TargetError("host", "That's the broadcast address; probes need a single host.")
        if ip.is_link_local:
            raise TargetError("host", "Link-local address: it only exists on one network segment, there is no path to probe.")
        if ip.is_reserved:
            raise TargetError("host", f"{host} is in a reserved range and can't be a destination.")
        return str(ip)
    if host == "localhost" or host.endswith(".localhost"):
        raise TargetError("host", f"{host} is this machine, not a target.")
    if not _HOSTNAME.match(host):
        raise TargetError("host", "Not a valid hostname (letters, digits, hyphens and dots only).")
    return host


def normalize_port(port) -> int:
    try:
        value = int(str(port).strip())
    except (TypeError, ValueError):
        raise TargetError("port", "Port must be a number from 1 to 65535.") from None
    if not 1 <= value <= 65535:
        raise TargetError("port", "Port must be a number from 1 to 65535.")
    return value


def normalize_interval(interval_s) -> Optional[int]:
    """None means "use the probe's default"."""
    if interval_s is None or interval_s == "":
        return None
    try:
        value = int(interval_s)
    except (TypeError, ValueError):
        raise TargetError("interval_s", "Interval must be a whole number of seconds.") from None
    if not MIN_INTERVAL <= value <= MAX_INTERVAL:
        raise TargetError("interval_s", f"Interval must be between {MIN_INTERVAL} s and {MAX_INTERVAL // 3600} h.")
    return value


def normalize_name(name) -> Optional[str]:
    name = (name or "").strip()
    if len(name) > 100:
        raise TargetError("name", "Name must be 100 characters or fewer.")
    return name or None


def normalize_mode(mode) -> str:
    mode = (mode or MODE_QUICK).strip().lower()
    if mode not in MODES:
        raise TargetError("mode", f"Unknown mode {mode!r}: use quick, fixed or full.")
    if mode not in AVAILABLE_MODES:
        raise TargetError("mode", "Full discovery isn't available yet; use Quick or Fixed flows.")
    return mode


def normalize_max_flows(value) -> Optional[int]:
    """Quick's flow cap; None means DEFAULT_MAX_FLOWS."""
    if value is None or value == "":
        return None
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise TargetError("max_flows", "Flow cap must be a whole number.") from None
    if not MIN_MAX_FLOWS <= n <= MAX_FLOWS:
        raise TargetError("max_flows", f"Flow cap must be between {MIN_MAX_FLOWS} and {MAX_FLOWS}.")
    return n


def normalize_flows(value) -> Optional[int]:
    """Fixed mode's exact flow count (1..MAX_FLOWS); None if not given."""
    if value is None or value == "":
        return None
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise TargetError("flows", "Flows must be a whole number.") from None
    if not 1 <= n <= MAX_FLOWS:
        raise TargetError("flows", f"Flows must be between 1 and {MAX_FLOWS}.")
    return n


def check_mode_fields(mode: str, flows: Optional[int]) -> None:
    """Fixed needs its flow count."""
    if mode == MODE_FIXED and flows is None:
        raise TargetError("flows", "Fixed flows needs a number of flows (4 paths: about 16).")


def normalize_target(host, port=DEFAULT_PORT, interval_s=None) -> Tuple[str, int, Optional[int]]:
    return normalize_host(host), normalize_port(port), normalize_interval(interval_s)
