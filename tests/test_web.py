import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from netdrift.config import load_inventory, load_rules  # noqa: E402
from netdrift.demo import seed_demo  # noqa: E402
from netdrift.storage import Store  # noqa: E402
from netdrift.web.app import create_app  # noqa: E402


@pytest.fixture
def client(project):
    db = project / "demo.db"
    store = Store(db)
    seed_demo(store, load_inventory(project / "config" / "inventory.yaml"), load_rules(project / "config" / "rules.yaml"))
    store.close()
    return TestClient(create_app(str(db)))


def test_index_page(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "netdrift" in response.text


def test_devices_and_events(client):
    devices = {d["device"]: d for d in client.get("/api/devices").json()}
    assert devices["core-r1"]["status"] == "drift"
    assert devices["branch-r2"]["status"] == "clean"

    events = client.get("/api/events", params={"device": "core-r1"}).json()
    assert events and all(e["device"] == "core-r1" for e in events)

    high = client.get("/api/events", params={"min_severity": "high"}).json()
    assert high and all(e["severity"] in ("high", "critical") for e in high)


def test_event_detail_and_404(client):
    drift = next(e for e in client.get("/api/events").json() if e["kind"] == "drift_detected")
    detail = client.get(f"/api/events/{drift['id']}").json()
    assert detail["diff"] and detail["changes"]
    assert client.get("/api/events/999999").status_code == 404


def test_rejects_bad_severity(client):
    assert client.get("/api/events", params={"min_severity": "urgent"}).status_code == 422
