"""Tests for probe/blocking.py (pure block detection and back-off)."""

from probe.blocking import (
    backoff_interval, blocked_streak, dest_ttl, possibly_blocked, used_to_answer,
)

DST = "192.0.2.10"


def res(reached, answered_up_to, dest_at=5, status="ok"):
    """A result dict: one flow; routers answer up to TTL answered_up_to."""
    hops = [{"ttl": t, "responder_ip": f"10.0.0.{t}" if t <= answered_up_to else None} for t in range(1, dest_at)]
    if reached:
        hops.append({"ttl": dest_at, "responder_ip": DST})
    return {"probe_status": status, "flows": [{"reached_destination": reached, "hops": hops}]}


def summ(*reached, status="ok"):
    return [{"id": i, "reached": r, "probe_status": status} for i, r in enumerate(reached)]


def test_blocked_when_it_used_to_answer_and_the_path_still_does():
    reason = possibly_blocked(res(False, 4), summ(True, True, False), res(True, 4))
    assert "TTL 4" in reason and "TTL 5" in reason and "service is down" in reason
    assert possibly_blocked(res(False, 3), summ(True, True), res(True, 4)) is not None  # dest TTL 5 - 2


def test_not_blocked_cases():
    last = res(True, 4)
    assert possibly_blocked(res(True, 4), summ(True, True), last) is None             # reached
    assert possibly_blocked(res(False, 2), summ(True, True), last) is None            # path broken earlier
    assert possibly_blocked(res(False, 4), summ(True, False, False), last) is None    # only 1 of 3 answered
    assert possibly_blocked(res(False, 4), summ(), None) is None                      # never answered
    assert possibly_blocked(res(False, 4, status="local_network_down"), summ(True, True), last) is None
    assert possibly_blocked({"probe_status": "ok", "flows": []}, summ(True, True), last) is None


def test_history_skips_blocked_and_offline_runs():
    s = summ(False, False, False, status="possibly_blocked") + summ(True, True)
    assert used_to_answer(s)  # still "used to answer" after 3 blocked runs
    s = [{"reached": False, "probe_status": "local_network_down"}] * 5 + summ(True, False, True)
    assert used_to_answer(s)


def test_streak_and_backoff_interval():
    assert blocked_streak(summ(False, False, status="possibly_blocked") + summ(False)) == 2
    assert blocked_streak(summ(True) + summ(False, status="possibly_blocked")) == 0
    assert backoff_interval(300, 0) == 300
    assert backoff_interval(300, 1) == 600
    assert backoff_interval(300, 3) == 2400
    assert backoff_interval(300, 4) == 3600   # capped at 1 h
    assert backoff_interval(7200, 2) == 7200  # never below the target's own interval
    assert dest_ttl(res(True, 4, dest_at=7)) == 7
