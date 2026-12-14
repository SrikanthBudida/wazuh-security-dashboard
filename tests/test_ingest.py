import sys
from datetime import timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sample_data"))

from generate_alerts import generate  # noqa: E402
from wazuh_dashboard import analytics  # noqa: E402
from wazuh_dashboard.db import connect  # noqa: E402
from wazuh_dashboard.ingest import ingest_alerts, level_to_severity, parse_alert  # noqa: E402


def alert(ts="2026-12-01T10:00:00.000+0000", wid="1", rule_id="5710", level=5, agent="DEMO-LT-0001", **extra):
    a = {
        "id": wid,
        "timestamp": ts,
        "rule": {"id": rule_id, "level": level, "description": "test rule", "groups": ["test"]},
        "agent": {"id": "001", "name": agent, "ip": "10.0.0.1"},
        "data": {"srcip": "203.0.113.1"},
    }
    a.update(extra)
    return a


@pytest.fixture
def conn():
    return connect(":memory:")


def test_parse_vulnerability_alert():
    a = parse_alert(alert(data={"vulnerability": {"cve": "CVE-2024-0001", "severity": "High", "package": {"name": "pkg", "version": "1.0"}}}))
    assert a.cve == "CVE-2024-0001"
    assert a.cve_severity == "high"
    assert a.package == "pkg 1.0"
    assert a.subject == "CVE-2024-0001"


def test_parse_rejects_missing_fields():
    with pytest.raises(ValueError):
        parse_alert({"timestamp": "2026-12-01T10:00:00Z"})


def test_duplicates_within_window_are_folded(conn):
    res = ingest_alerts(conn, [
        alert(wid="1", ts="2026-12-01T10:00:00.000+0000"),
        alert(wid="2", ts="2026-12-01T10:20:00.000+0000"),
        alert(wid="3", ts="2026-12-01T10:50:00.000+0000"),
    ], dedup_window=timedelta(minutes=60))
    assert res.inserted == 3
    assert res.duplicates_folded == 2
    groups = analytics.alert_groups(conn)
    assert len(groups) == 1 and groups[0]["occurrences"] == 3


def test_alert_outside_window_starts_new_group(conn):
    ingest_alerts(conn, [
        alert(wid="1", ts="2026-12-01T10:00:00.000+0000"),
        alert(wid="2", ts="2026-12-01T12:30:00.000+0000"),
    ], dedup_window=timedelta(minutes=60))
    assert len(analytics.alert_groups(conn)) == 2


def test_different_device_is_not_a_duplicate(conn):
    ingest_alerts(conn, [alert(wid="1"), alert(wid="2", agent="DEMO-LT-0002")])
    assert len(analytics.alert_groups(conn)) == 2


def test_reingest_is_idempotent(conn):
    batch = [alert(wid="1"), alert(wid="2", ts="2026-12-01T10:05:00.000+0000")]
    ingest_alerts(conn, batch)
    res = ingest_alerts(conn, batch)
    assert res.already_ingested == 2 and res.inserted == 0
    assert analytics.summary(conn)["total_alerts"] == 2


def test_invalid_alerts_counted_not_fatal(conn):
    res = ingest_alerts(conn, [None, {"bad": True}, alert()])
    assert res.invalid == 2 and res.inserted == 1


def test_high_level_alert_creates_incident(conn):
    res = ingest_alerts(conn, [alert(level=13, rule_id="23506")], incident_min_level=12)
    assert res.new_incidents == 1
    inc = analytics.incidents(conn)[0]
    assert inc["severity"] == "high" and inc["status"] == "open"


def test_cve_tracking_and_status_update(conn):
    v = {"vulnerability": {"cve": "CVE-2024-0002", "severity": "Critical", "package": {"name": "x"}}}
    ingest_alerts(conn, [alert(wid="1", data=v), alert(wid="2", agent="DEMO-LT-0009", data=v)])
    rows = analytics.cves(conn)
    assert rows[0]["affected_devices"] == 2
    assert analytics.set_cve_status(conn, "CVE-2024-0002", "mitigated") == 2
    assert analytics.cves(conn, status="open") == []
    with pytest.raises(ValueError):
        analytics.set_cve_status(conn, "CVE-2024-0002", "deleted")


def test_device_aggregation_with_generated_data(conn):
    ingest_alerts(conn, generate(800, seed=7))
    s = analytics.summary(conn)
    assert s["total_alerts"] == 800
    assert 0 < s["unique_alerts"] < 800
    devices = analytics.alerts_by_device(conn)
    assert sum(d["alerts"] for d in devices) == 800


@pytest.mark.parametrize("level,sev", [(3, "low"), (7, "medium"), (12, "high"), (15, "critical")])
def test_level_to_severity(level, sev):
    assert level_to_severity(level) == sev
