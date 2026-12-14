import io
import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sample_data"))

from generate_alerts import generate  # noqa: E402
from wazuh_dashboard.api import create_app  # noqa: E402


def client():
    return TestClient(create_app(":memory:"))


def upload(c, alerts):
    body = "\n".join(json.dumps(a) for a in alerts).encode()
    return c.post("/api/ingest", files={"file": ("alerts.json", io.BytesIO(body), "application/json")})


def test_health_and_dashboard():
    c = client()
    assert c.get("/api/health").json()["status"] == "ok"
    r = c.get("/")
    assert r.status_code == 200 and "Wazuh" in r.text


def test_ingest_and_query_endpoints():
    c = client()
    r = upload(c, generate(300, seed=1))
    assert r.status_code == 200 and r.json()["inserted"] == 300
    assert c.get("/api/summary").json()["total_alerts"] == 300
    for path in ["/api/devices", "/api/rules", "/api/timeline", "/api/cves", "/api/incidents", "/api/groups"]:
        assert c.get(path).status_code == 200, path
    report = c.get("/api/report").text
    assert report.startswith("# Security Operations Report")


def test_incident_patch_validation():
    c = client()
    upload(c, generate(300, seed=1))
    inc = c.get("/api/incidents").json()
    assert inc, "sample data should produce incidents"
    assert c.patch(f"/api/incidents/{inc[0]['id']}", json={"status": "resolved"}).status_code == 200
    assert c.patch(f"/api/incidents/{inc[0]['id']}", json={"status": "bogus"}).status_code == 422
    assert c.patch("/api/incidents/99999", json={"status": "resolved"}).status_code == 404
