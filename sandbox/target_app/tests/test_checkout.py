from fastapi.testclient import TestClient

from app import app

client = TestClient(app, raise_server_exceptions=False)


def test_health_ok():
    assert client.get("/health").json() == {"status": "ok"}


def test_checkout_success():
    items = client.get("/items").json()
    assert items, "seed items missing"
    item_id = items[0]["id"]
    r = client.post("/checkout", json={"item_id": item_id, "qty": 1})
    assert r.status_code == 200, r.text
    assert r.json()["total_cents"] > 0


def test_checkout_unknown_item_404():
    assert client.post("/checkout", json={"item_id": 99999, "qty": 1}).status_code == 404
