import pytest

from netdrift.storage import Store


@pytest.fixture
def store():
    s = Store(":memory:")
    yield s
    s.close()


def kinds(store):
    return [e["kind"] for e in reversed(store.events())]


def test_state_machine_only_records_changes(store):
    store.record_check("r1", "clean", "2026-12-01T00:00:00Z")
    store.record_check("r1", "clean", "2026-12-01T01:00:00Z")  # nothing new
    store.record_check("r1", "drift", "2026-12-01T02:00:00Z", severity="high", drift_hash="A", summary="x")
    store.record_check("r1", "drift", "2026-12-01T03:00:00Z", severity="high", drift_hash="A", summary="x")  # same drift
    store.record_check("r1", "drift", "2026-12-01T04:00:00Z", severity="critical", drift_hash="B", summary="y")
    store.record_check("r1", "clean", "2026-12-01T05:00:00Z")
    store.record_check("r1", "error", "2026-12-01T06:00:00Z", summary="timeout")
    store.record_check("r1", "error", "2026-12-01T07:00:00Z", summary="timeout")  # still down
    store.record_check("r1", "clean", "2026-12-01T08:00:00Z")
    assert kinds(store) == [
        "monitoring_started",
        "drift_detected",
        "drift_changed",
        "drift_resolved",
        "error",
        "recovered",
    ]


def test_record_check_returns_event_only_on_change(store):
    assert store.record_check("r1", "drift", "t1", severity="low", drift_hash="A", summary="s")["kind"] == "drift_detected"
    assert store.record_check("r1", "drift", "t2", severity="low", drift_hash="A", summary="s") is None


def test_event_details_and_device_state(store):
    store.record_check(
        "r1", "drift", "2026-12-01T00:00:00Z", severity="high", drift_hash="A", summary="1 change",
        diff="+x", changes=[{"op": "+", "rule_id": "acl"}],
    )
    [state] = store.device_states()
    assert state["status"] == "drift" and state["severity"] == "high"
    assert state["last_event_kind"] == "drift_detected"
    event = store.event(store.events()[0]["id"])
    assert event["diff"] == "+x"
    assert event["changes"] == [{"op": "+", "rule_id": "acl"}]


def test_baseline_accepted_resets_state(store):
    store.record_check("r1", "drift", "t1", severity="high", drift_hash="A", summary="s")
    store.record_baseline_accepted("r1", "t2", "accepted")
    assert store.device_states()[0]["status"] == "clean"
    # The next clean check is not a "resolved" event: the baseline was deliberately changed.
    assert store.record_check("r1", "clean", "t3") is None


def test_severity_filter(store):
    store.record_check("low1", "drift", "t1", severity="low", drift_hash="A", summary="s")
    store.record_check("crit1", "drift", "t2", severity="critical", drift_hash="B", summary="s")
    assert [e["device"] for e in store.events(min_severity="high")] == ["crit1"]
    assert len(store.events(min_severity="low")) == 2


def test_snapshots_deduplicated(store):
    assert store.save_snapshot("r1", "h1", "cfg", "t1") is True
    assert store.save_snapshot("r1", "h1", "cfg", "t2") is False
    assert store.save_snapshot("r1", "h2", "cfg2", "t3") is True
    assert store.snapshot_count("r1") == 2
