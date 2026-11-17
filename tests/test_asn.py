"""Tests for server/asn.py (IP -> network lookup) on a small file."""

import gzip
import os

from server import views
from server.asn import AsnSource, AsnTable, short_name
from tests.test_server import DST, as_run, result, store  # noqa: F401

ROWS = [
    "1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET - Cloudflare, Inc.",
    "1.0.1.0\t1.0.3.255\t0\tNone\tNot routed",
    "8.8.8.0\t8.8.8.255\t15169\tUS\tGOOGLE - Google LLC",
    "198.51.100.0\t198.51.100.255\t64500\tTH\tEXAMPLE-AS",
    "203.0.113.0\t203.0.113.255\t64501\tTH\tDOC-AS - Documentation Net",
]


def write(path, rows, gz=True):
    data = "\n".join(rows) + "\n"
    if gz:
        with gzip.open(path, "wt") as f:
            f.write(data)
    else:
        path.write_text(data)
    return str(path)


def test_lookup_ranges_names_and_special_addresses(tmp_path):
    t = AsnTable.load(write(tmp_path / "a.tsv.gz", ROWS))
    assert len(t) == 4  # "Not routed" skipped
    assert t.lookup("8.8.8.8") == {"key": "AS15169", "asn": 15169, "name": "Google LLC"}
    assert t.lookup("1.0.0.0")["key"] == "AS13335" and t.lookup("1.0.0.255")["key"] == "AS13335"
    assert t.lookup("1.0.2.1") is None  # not routed
    assert t.lookup("9.9.9.9") is None and t.lookup("0.0.0.1") is None
    assert t.lookup("198.51.100.7")["name"] == "EXAMPLE-AS"
    assert t.lookup("10.1.2.3") == {"key": "private", "asn": None, "name": "Private network"}
    assert t.lookup("172.20.10.1")["key"] == "private"
    assert t.lookup("100.64.0.1") == {"key": "cgnat", "asn": None, "name": "Carrier NAT"}
    assert t.lookup("2001:db8::1") is None and t.lookup("not an ip") is None


def test_short_name():
    assert short_name("GOOGLE - Google LLC") == "Google LLC"
    assert short_name("EXAMPLE-AS") == "EXAMPLE-AS"
    assert short_name("A - ") == "A"


def test_source_without_file_knows_only_special_ranges(tmp_path):
    src = AsnSource(str(tmp_path / "missing.tsv.gz"))
    assert src.lookup("8.8.8.8") is None and src.lookup("192.168.1.1")["key"] == "private"
    assert AsnSource(None).lookup("100.100.1.1")["key"] == "cgnat"


def test_source_reloads_when_the_file_changes(tmp_path):
    path = write(tmp_path / "a.tsv", ROWS[:2], gz=False)
    src = AsnSource(path)
    assert src.lookup("8.8.8.8") is None
    write(tmp_path / "a.tsv", ROWS, gz=False)
    st = os.stat(path)
    os.utime(path, (st.st_atime, st.st_mtime + 10))
    assert src.lookup("8.8.8.8")["key"] == "AS15169"


def test_run_graph_names_each_router_and_the_destination(store):
    nets = {"10.0.0.1": {"key": "private", "asn": None, "name": "Private network"},
            DST: {"key": "AS64500", "asn": 64500, "name": "Dest Net"}}
    g = views.run_graph(as_run(store, result()), isp=nets.get)
    by = {n["id"]: n for n in g["nodes"]}
    assert by["10.0.0.1@1"]["isp"]["key"] == "private"
    assert by["10.0.2.1@2"]["isp"] is None
    assert by["dest"]["isp"]["name"] == "Dest Net"
    assert "isp" not in by["src"] and all("isp" not in n for n in g["nodes"] if n["kind"] == "seed")
    # Without a lookup every router still has the field, as None.
    assert all(n["isp"] is None for n in views.run_graph(as_run(store, result(5)))["nodes"] if n["kind"] == "hop")
