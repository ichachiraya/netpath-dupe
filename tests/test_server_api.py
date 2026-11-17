"""Tests for the read-only API (server/app.py). Need the [server] extra
(fastapi + httpx); skipped without it."""

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient  # noqa: E402

from probe.models import STATUS_LOCAL_NETWORK_DOWN  # noqa: E402
from server.app import create_app, main  # noqa: E402
from tests.test_server import DST, default_flows, result, store  # noqa: E402,F401


@pytest.fixture
def client(store):
    store.save_result(result(0))
    store.save_result(result(5, status=STATUS_LOCAL_NETWORK_DOWN, flows=[], reason="no carrier on eth0"))
    store.save_result(result(10, flows=default_flows(mid_b="10.0.2.9")))
    store.save_result(result(12, dst="198.51.100.99", port=80))
    store.save_result(result(13, dst=DST, port=8443))
    return TestClient(create_app(store))


def test_api_targets_without_table_rows_come_from_runs(client):
    body = client.get("/v1/targets").json()
    t = body["targets"]
    assert [(x["host"], x["port"], x["managed"]) for x in t] == [
        (DST, 443, False), (DST, 8443, False), ("198.51.100.99", 80, False)]
    assert t[0]["last_run"]["status"] == "ok" and body["editable"] is False
    assert body["last_run_saved_at"].startswith("2026-11-09T10:13")


def test_api_runs_filters_by_dst_and_port(client):
    runs = client.get("/v1/runs", params={"host": DST, "port": 443}).json()["runs"]
    assert [r["status"] for r in runs] == ["ok", "off", "ok"]
    assert runs[2]["new_hops"] == [{"ttl": 2, "ip": "10.0.2.9"}]
    assert all(r["port"] == 443 for r in runs)
    last2 = client.get("/v1/runs", params={"host": DST, "port": 443, "limit": 2}).json()["runs"]
    assert [r["id"] for r in last2] == [r["id"] for r in runs[1:]]
    # The oldest shown run still got compared with the run before it.
    assert last2[1]["new_hops"] == [{"ttl": 2, "ip": "10.0.2.9"}]
    assert client.get("/v1/runs", params={"limit": 0}).status_code == 422


def test_api_run_and_graph(client):
    rid = client.get("/v1/runs", params={"host": DST, "port": 443}).json()["runs"][0]["id"]
    run = client.get(f"/v1/runs/{rid}").json()
    assert run["id"] == rid and run["hops"] and run["result"]["flows"]
    g = client.get(f"/v1/runs/{rid}/graph").json()
    assert g["sports"] == [40000, 40001] and any(n["kind"] == "dest" for n in g["nodes"])
    one = client.get(f"/v1/runs/{rid}/graph", params={"sport": 40001}).json()
    assert one["sports"] == [40001]
    assert client.get(f"/v1/runs/{rid}/graph", params={"sport": 1}).status_code == 404
    assert client.get("/v1/runs/99999").status_code == 404
    assert client.get("/v1/runs/99999/graph").status_code == 404


def test_api_offline_run_graph_is_just_the_probe(client):
    off = client.get("/v1/runs", params={"host": DST, "port": 443}).json()["runs"][1]
    g = client.get(f"/v1/runs/{off['id']}/graph").json()
    assert g["run"]["probe_status"] == STATUS_LOCAL_NETWORK_DOWN
    assert [n["kind"] for n in g["nodes"]] == ["src"] and g["edges"] == []


def test_api_serves_the_page(client):
    page = client.get("/")
    assert page.status_code == 200 and "pathprobe" in page.text and "app.js" in page.text
    for asset in ("/app.js", "/draw.js", "/style.css"):
        assert client.get(asset).status_code == 200


def test_api_storage_error_is_503_without_url(store):
    from probe.storage import StorageError

    class Broken:
        def list_runs(self, *a, **k):
            raise StorageError("cannot open storage: <database url>")

        list_targets = list_runs

    r = TestClient(create_app(Broken())).get("/v1/targets")
    assert r.status_code == 503 and "database url" in r.json()["detail"]


def test_main_needs_a_database(capsys):
    assert main([], environ={}) == 2
    assert "PATHPROBE_DB_URL" in capsys.readouterr().err


# ---------------- editing targets ----------------

@pytest.fixture
def editor(store):
    return TestClient(create_app(store, allow_edits=True))


def test_edits_are_off_by_default(client):
    r = client.post("/v1/targets", json={"host": "9.9.9.9"})
    assert r.status_code == 403 and "--allow-edits" in r.json()["detail"]


def test_writes_must_be_json(editor):
    # A plain form/text POST (what another web page could send without a
    # CORS preflight) is refused.
    r = editor.post("/v1/targets", content='{"host": "9.9.9.9"}', headers={"content-type": "text/plain"})
    assert r.status_code == 415
    assert editor.get("/v1/targets").json()["targets"] == []


def test_add_list_edit_disable(editor, store):
    r = editor.post("/v1/targets", json={"host": " WWW.Example.ORG ", "port": "443", "name": "Example", "interval_s": "120"})
    assert r.status_code == 201
    t = r.json()
    assert (t["host"], t["port"], t["name"], t["interval_s"], t["enabled"]) == ("www.example.org", 443, "Example", 120, True)

    body = editor.get("/v1/targets").json()
    assert body["editable"] is True and body["max_enabled"] == 50 and body["default_interval_s"] == 300
    listed = body["targets"][0]
    assert listed["managed"] is True and listed["last_run"] is None

    r = editor.patch(f"/v1/targets/{t['id']}", json={"enabled": False, "interval_s": None})
    assert r.status_code == 200 and r.json()["enabled"] is False and r.json()["interval_s"] is None
    assert store.list_targets(enabled_only=True) == []
    assert editor.patch("/v1/targets/999", json={"enabled": True}).status_code == 404


@pytest.mark.parametrize("body,field,fragment", [
    ({"host": "127.0.0.1"}, "host", "this machine"),
    ({"host": "2001:db8::1"}, "host", "IPv6"),
    ({"host": "9.9.9.9", "port": 70000}, "port", "1 to 65535"),
    ({"host": "9.9.9.9", "interval_s": 30}, "interval_s", "between 60"),
    ({}, "host", "Enter an IP"),
])
def test_invalid_targets_say_which_field(editor, body, field, fragment):
    r = editor.post("/v1/targets", json=body)
    assert r.status_code == 422
    assert r.json()["detail"]["field"] == field and fragment in r.json()["detail"]["message"]


def test_duplicates(editor):
    a = editor.post("/v1/targets", json={"host": "9.9.9.9"}).json()
    r = editor.post("/v1/targets", json={"host": "9.9.9.9", "port": 443})
    assert r.status_code == 409 and "already a target" in r.json()["detail"]["message"]
    editor.patch(f"/v1/targets/{a['id']}", json={"enabled": False})
    r = editor.post("/v1/targets", json={"host": "9.9.9.9"})
    assert "turned off" in r.json()["detail"]["message"]
    b = editor.post("/v1/targets", json={"host": "1.1.1.1"}).json()
    r = editor.patch(f"/v1/targets/{b['id']}", json={"host": "9.9.9.9"})
    assert r.status_code == 409


def test_enabled_limit(editor, monkeypatch):
    import server.app as appmod
    monkeypatch.setattr(appmod, "MAX_ENABLED_TARGETS", 2)
    editor.post("/v1/targets", json={"host": "9.9.9.1"})
    editor.post("/v1/targets", json={"host": "9.9.9.2"})
    r = editor.post("/v1/targets", json={"host": "9.9.9.3"})
    assert r.status_code == 422 and "at most 2" in r.json()["detail"]["message"]
    off = editor.post("/v1/targets", json={"host": "9.9.9.3", "enabled": False})
    assert off.status_code == 201  # adding it turned off is fine
    assert editor.patch(f"/v1/targets/{off.json()['id']}", json={"enabled": True}).status_code == 422


def test_managed_target_finds_its_runs_by_host(editor, store):
    t = editor.post("/v1/targets", json={"host": DST, "port": 443, "name": "Lab"}).json()
    store.save_result(result(20))
    listed = next(x for x in editor.get("/v1/targets").json()["targets"] if x["id"] == t["id"])
    assert listed["last_run"]["dst"] == DST


def test_delete_target_deletes_its_runs(editor, store):
    t = editor.post("/v1/targets", json={"host": DST, "port": 443}).json()
    store.save_result(result(0))
    store.save_result(result(5))
    store.save_result(result(6, port=8443))
    r = editor.request("DELETE", f"/v1/targets/{t['id']}", json={})
    assert r.status_code == 200 and r.json()["deleted_runs"] == 2 and r.json()["target"]["id"] == t["id"]
    left = editor.get("/v1/targets").json()["targets"]
    assert [(x["host"], x["port"], x["managed"]) for x in left] == [(DST, 8443, False)]
    assert editor.request("DELETE", f"/v1/targets/{t['id']}", json={}).status_code == 404


def test_delete_runs_only_for_hosts_that_are_not_targets(editor, store):
    editor.post("/v1/targets", json={"host": DST, "port": 443})
    store.save_result(result(0))
    store.save_result(result(1, port=8443))
    r = editor.request("DELETE", f"/v1/runs?host={DST}&port=443", json={})
    assert r.status_code == 409 and "Targets page" in r.json()["detail"]
    r = editor.request("DELETE", f"/v1/runs?host={DST}&port=8443", json={})
    assert r.status_code == 200 and r.json()["deleted_runs"] == 1
    assert [x["port"] for x in editor.get("/v1/targets").json()["targets"]] == [443]


def test_deletes_need_edits_and_json(client, editor, store):
    t = store.add_target(DST, 443)
    assert client.request("DELETE", f"/v1/targets/{t['id']}", json={}).status_code == 403
    assert client.request("DELETE", f"/v1/runs?host={DST}&port=80", json={}).status_code == 403
    # No JSON content type (what another web page could send): refused.
    assert editor.request("DELETE", f"/v1/targets/{t['id']}").status_code == 415
    assert store.list_targets() != []


def test_target_mode_and_flow_cap(editor):
    t = editor.post("/v1/targets", json={"host": "9.9.9.9", "max_flows": "8"}).json()
    assert (t["mode"], t["max_flows"]) == ("quick", 8)
    r = editor.post("/v1/targets", json={"host": "9.9.9.8", "mode": "turbo"})
    assert r.status_code == 422 and r.json()["detail"]["field"] == "mode"
    r = editor.patch(f"/v1/targets/{t['id']}", json={"max_flows": 40})
    assert r.status_code == 422 and r.json()["detail"]["field"] == "max_flows"
    assert editor.patch(f"/v1/targets/{t['id']}", json={"max_flows": None}).json()["max_flows"] is None
    body = editor.get("/v1/targets").json()
    assert body["modes"] == ["quick", "fixed", "full"] and body["default_max_flows"] == 16 and body["quick_budget_s"] == 60.0


def test_page_is_never_cached_blindly(client):
    assert client.get("/").headers["cache-control"] == "no-cache"
    assert client.get("/app.js").headers["cache-control"] == "no-cache"
    assert "cache-control" not in client.get("/v1/targets").headers


def test_possibly_blocked_run_in_timeline_and_meta(client, store):
    r = result(20, flows=[], status="possibly_blocked", reason="blocked, or the service is down")
    r.mode, r.backed_off = "quick", True
    store.save_result(r)
    runs = client.get(f"/v1/runs?host={DST}&port=443").json()["runs"]
    last = runs[-1]
    assert (last["status"], last["label"], last["mode"], last["backed_off"]) == ("loss", "Possibly blocked", "quick", True)


def test_fixed_flows_target(editor):
    r = editor.post("/v1/targets", json={"host": "9.9.9.9", "mode": "fixed"})
    assert r.status_code == 422 and r.json()["detail"]["field"] == "flows"
    t = editor.post("/v1/targets", json={"host": "9.9.9.9", "mode": "fixed", "flows": "12"}).json()
    assert (t["mode"], t["flows"]) == ("fixed", 12)
    # Switching to Fixed later also needs flows; Quick back keeps them stored.
    q = editor.post("/v1/targets", json={"host": "9.9.9.8"}).json()
    r = editor.patch(f"/v1/targets/{q['id']}", json={"mode": "fixed"})
    assert r.status_code == 422 and r.json()["detail"]["field"] == "flows"
    assert editor.patch(f"/v1/targets/{q['id']}", json={"mode": "fixed", "flows": 4}).json()["flows"] == 4
    assert editor.patch(f"/v1/targets/{t['id']}", json={"flows": 40}).status_code == 422
    assert editor.patch(f"/v1/targets/{t['id']}", json={"mode": "quick"}).json()["mode"] == "quick"


def test_full_discovery_requests_from_the_api(editor, store):
    t = editor.post("/v1/targets", json={"host": "9.9.9.9", "mode": "full"}).json()
    reqs = store.list_discovery_requests()
    assert [(r["host"], r["status"], r["target_id"]) for r in reqs] == [("9.9.9.9", "queued", t["id"])]
    listed = next(x for x in editor.get("/v1/targets").json()["targets"] if x["id"] == t["id"])
    assert listed["discovery"]["status"] == "queued" and listed["port_map_size"] == 0 and "port_map" not in listed
    # The button: same open request, not a second one.
    r = editor.post(f"/v1/targets/{t['id']}/discover", json={})
    assert r.status_code == 202 and r.json()["id"] == reqs[0]["id"]
    assert editor.post("/v1/targets/999/discover", json={}).status_code == 404
    q = editor.post("/v1/targets", json={"host": "9.9.9.8"}).json()
    editor.patch(f"/v1/targets/{q['id']}", json={"mode": "full"})
    assert len(store.list_discovery_requests(active_only=True)) == 2


def test_discover_needs_edits(client, store):
    t = store.add_target("9.9.9.9", 443, mode="full")
    assert client.post(f"/v1/targets/{t['id']}/discover", json={}).status_code == 403


def test_api_runs_sources_and_src_filter(client, store):
    from tests.test_server import HOTSPOT
    one = client.get("/v1/runs", params={"host": DST, "port": 443}).json()
    assert [x["src"] for x in one["sources"]] == ["198.51.100.7"] and one["sources"][0]["runs"] == 3
    store.save_result(result(20, src=HOTSPOT))
    body = client.get("/v1/runs", params={"host": DST, "port": 443}).json()
    assert [(x["src"], x["runs"]) for x in body["sources"]] == [(HOTSPOT, 1), ("198.51.100.7", 3)]
    assert body["sources"][0]["last_started_at"].startswith("2026-11-09T10:20")
    assert len(body["runs"]) == 4 and body["runs"][-1]["status"] == "ok"
    hot = client.get("/v1/runs", params={"host": DST, "port": 443, "src": HOTSPOT}).json()
    assert [r["src"] for r in hot["runs"]] == [HOTSPOT] and len(hot["sources"]) == 2
    assert "sources" not in client.get("/v1/runs", params={"dst": DST}).json()


def test_api_latest_full_discovery_run(client, store):
    # Quick runs push a discovery off the timeline; the page still gets it.
    host = {"host": DST, "port": 443}
    assert client.get("/v1/runs", params=host).json()["latest_discovery"] is None
    t = store.add_target(DST, 443, mode="full")
    disc = result(1)
    disc.mode = "full"
    disc_id = store.save_result(disc)
    old = store.add_discovery_request(DST, 443, target_id=t["id"])
    store.update_discovery_request(old["id"], status="done", run_id=disc_id, message="complete")
    # A newer request that failed, and one whose run is gone: both skipped.
    failed = store.add_discovery_request(DST, 443, target_id=t["id"])
    store.update_discovery_request(failed["id"], status="failed", message="boom")
    gone = store.add_discovery_request(DST, 443, target_id=t["id"])
    store.update_discovery_request(gone["id"], status="done", run_id=99999)
    for m in range(30, 33):
        store.save_result(result(m))
    body = client.get("/v1/runs", params={**host, "limit": 2}).json()
    assert disc_id not in [r["id"] for r in body["runs"]]
    latest = body["latest_discovery"]
    assert latest["id"] == disc_id and latest["mode"] == "full" and latest["src"] == "198.51.100.7"
    listed = next(x for x in client.get("/v1/targets").json()["targets"] if x.get("id") == t["id"])
    assert listed["latest_discovery_run"]["id"] == disc_id and listed["discovery"]["status"] == "done"
    # Another port of the same host has no discovery.
    assert client.get("/v1/runs", params={"host": DST, "port": 8443}).json()["latest_discovery"] is None
