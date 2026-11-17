"""IP -> network (ISP / ASN) lookup for grouping hops by provider.

Reads an offline iptoasn.com file (ip2asn-v4.tsv[.gz]: range start, range
end, AS number, country, AS description; tab separated, sorted) so no hop
IP is ever sent to an outside service. deploy/update-asn.sh downloads a
fresh copy weekly; the table reloads itself when the file changes.

Pure (no FastAPI, no Scapy) so views.py and the tests can use it.
"""

import bisect
import gzip
import ipaddress
import logging
import os
import threading
from array import array
from typing import Dict, Optional

log = logging.getLogger(__name__)

ASN_FILE_ENV = "PATHPROBE_ASN_FILE"
DEFAULT_ASN_FILE = "/var/lib/pathprobe/ip2asn-v4.tsv.gz"

# Not on the internet's routing table, so the file can't name them.
# Checked first, and work without any file.
_SPECIAL = [
    (ipaddress.ip_network("100.64.0.0/10"), "cgnat", "Carrier NAT"),
    (ipaddress.ip_network("10.0.0.0/8"), "private", "Private network"),
    (ipaddress.ip_network("172.16.0.0/12"), "private", "Private network"),
    (ipaddress.ip_network("192.168.0.0/16"), "private", "Private network"),
    (ipaddress.ip_network("169.254.0.0/16"), "private", "Private network"),
    (ipaddress.ip_network("127.0.0.0/8"), "private", "Private network"),
]


def short_name(description: str) -> str:
    """'GOOGLE - Google LLC' -> 'Google LLC'; else the description as is."""
    head, sep, tail = description.partition(" - ")
    return (tail if sep and tail.strip() else head).strip() or description


def special(ip: str) -> Optional[Dict[str, object]]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for net, key, name in _SPECIAL:
        if addr.version == net.version and addr in net:
            return {"key": key, "asn": None, "name": name}
    return None


class AsnTable:
    """Sorted, non-overlapping IPv4 ranges -> AS number, with names."""

    def __init__(self) -> None:
        self.starts = array("L")
        self.ends = array("L")
        self.asns = array("L")
        self.names: Dict[int, str] = {}

    @classmethod
    def load(cls, path: str) -> "AsnTable":
        t = cls()
        opener = gzip.open if path.endswith(".gz") else open
        last = -1
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 5:
                    continue
                try:
                    lo = int(ipaddress.IPv4Address(parts[0]))
                    hi = int(ipaddress.IPv4Address(parts[1]))
                    asn = int(parts[2])
                except ValueError:
                    continue
                if asn == 0 or lo <= last:  # "Not routed", or out of order
                    continue
                t.starts.append(lo)
                t.ends.append(hi)
                t.asns.append(asn)
                t.names.setdefault(asn, short_name(parts[4]))
                last = hi
        return t

    def __len__(self) -> int:
        return len(self.starts)

    def lookup(self, ip: str) -> Optional[Dict[str, object]]:
        """{"key": "AS15169", "asn": 15169, "name": "Google LLC"}; special
        ranges as {"key": "private"/"cgnat", "asn": None, ...}; None if
        unknown (not announced, not IPv4, or not in the file)."""
        sp = special(ip)
        if sp is not None:
            return sp
        try:
            n = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return None
        i = bisect.bisect_right(self.starts, n) - 1
        if i < 0 or n > self.ends[i]:
            return None
        asn = self.asns[i]
        return {"key": f"AS{asn}", "asn": asn, "name": self.names.get(asn, f"AS{asn}")}


class AsnSource:
    """An AsnTable read from a file, reloaded when the file's mtime
    changes (the weekly download replaces it). Without a readable file
    only the special ranges (private, carrier NAT) are known."""

    def __init__(self, path: Optional[str]) -> None:
        self.path = path
        self._table = AsnTable()
        self._mtime: Optional[float] = None
        self._lock = threading.Lock()
        self._warned = False

    def _current(self) -> AsnTable:
        if not self.path:
            return self._table
        try:
            mtime = os.stat(self.path).st_mtime
        except OSError:
            if not self._warned:
                log.warning("no IP-to-network file at %s: hops are grouped only for private / carrier NAT "
                            "addresses (run deploy/update-asn.sh)", self.path)
                self._warned = True
            return self._table
        if mtime != self._mtime:
            with self._lock:
                if mtime != self._mtime:
                    try:
                        self._table = AsnTable.load(self.path)
                        log.info("loaded %d IP ranges from %s", len(self._table), self.path)
                    except (OSError, EOFError) as exc:  # half-written / corrupt: keep the old table
                        log.warning("could not read %s: %s", self.path, exc)
                    self._mtime = mtime
                    self._warned = False
        return self._table

    def lookup(self, ip: str) -> Optional[Dict[str, object]]:
        return self._current().lookup(ip)
