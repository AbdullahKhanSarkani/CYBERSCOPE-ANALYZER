"""Tests for optional local FastAPI endpoints."""

from fastapi.testclient import TestClient

from api.local_api import create_app


def test_local_api_health_and_auth_enforcement():
    app = create_app()
    client = TestClient(app)

    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"

    # Must reject scan without explicit authorized=true
    blocked = client.post(
        "/api/scans",
        json={"target": "example.com", "authorized": False},
    )
    assert blocked.status_code == 403

    # Must reject private target by default
    priv = client.post(
        "/api/scans",
        json={"target": "127.0.0.1", "authorized": True},
    )
    assert priv.status_code == 400
