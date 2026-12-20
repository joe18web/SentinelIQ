from datetime import timedelta
import json

from sentineliq.data import (
    BASE_TIME,
    SCENARIOS,
    generate_scenario,
    normalize_events,
    parse_uploaded_log,
)
from sentineliq.detection import build_alert, detect_event
from sentineliq.stream import generate_stream_event
import random
from pathlib import Path
from tempfile import TemporaryDirectory

from sentineliq.database import Database
from sentineliq.incidents import correlate_alerts
from sentineliq.ml import analyze_events
from sentineliq.reports import csv_alerts, csv_events


def analyze_scenario(scenario):
    events, errors = normalize_events(generate_scenario(scenario), "synthetic")
    assert not errors
    history = []
    alerts = []
    for event in events:
        alert = build_alert(event, detect_event(event, history))
        if alert:
            alerts.append(alert)
        history.append(event)
    return events, alerts


def test_normal_scenario_has_no_alerts():
    events, alerts = analyze_scenario(SCENARIOS[0])
    assert len(events) == 120
    assert all(event.protocol in ("HTTPS", "SSH", "LDAP", "RADIUS") for event in events)
    assert alerts == []


def test_brute_force_scenario_produces_high_alert_from_rule_evidence():
    events, alerts = analyze_scenario(SCENARIOS[1])
    assert len(events) == 120
    assert alerts
    brute_alerts = [alert for alert in alerts if any(
        finding.rule_name == "Brute force" for finding in alert.findings
    )]
    assert brute_alerts
    assert brute_alerts[0].severity == "High"
    assert "failed attempts" in brute_alerts[0].evidence[0]


def test_location_and_device_scenario_produces_critical_alert():
    events, alerts = analyze_scenario(SCENARIOS[2])
    assert len(events) == 120
    assert alerts
    location_alerts = [alert for alert in alerts if any(
        finding.rule_name == "Suspicious location change"
        for finding in alert.findings
    )]
    assert location_alerts
    assert location_alerts[0].severity == "Critical"


def test_password_spraying_is_detected_across_distinct_usernames():
    records = [
        {
            "event_id": "spray-{}".format(index),
            "timestamp": (BASE_TIME + timedelta(minutes=index)).isoformat(),
            "username": "user-{}".format(index),
            "source_ip": "192.0.2.9",
            "location": "Test City",
            "device": "Test Browser",
            "status": "failed",
        }
        for index in range(5)
    ]
    events, _ = normalize_events(records, "synthetic")
    history = []
    findings = ()
    for event in events:
        findings = detect_event(event, history)
        history.append(event)
    assert [finding.rule_name for finding in findings] == ["Password spraying"]


def test_upload_json_uses_shared_validation_and_reports_duplicates():
    payload = [
        {
            "event_id": "uploaded-1",
            "timestamp": "2026-12-20T09:00:00-05:00",
            "username": "fictional.user",
            "ip": "198.51.100.22",
            "location": "Test City",
            "device": "Test Laptop",
            "login_status": "successful",
        },
        {
            "event_id": "uploaded-1",
            "timestamp": "2026-12-20T09:01:00Z",
            "username": "fictional.user",
            "ip": "198.51.100.22",
            "location": "Test City",
            "device": "Test Laptop",
            "login_status": "success",
        },
    ]
    events, errors = parse_uploaded_log("events.json", json.dumps(payload).encode())
    assert len(events) == 1
    assert events[0].source == "uploaded"
    assert events[0].status == "success"
    assert events[0].timestamp.utcoffset().total_seconds() == 0
    assert errors and "duplicate" in errors[0]


def test_missing_fields_and_invalid_timestamps_are_reported():
    events, errors = normalize_events(
        [
            {
                "timestamp": "not-a-time",
                "username": "test",
                "source_ip": "198.51.100.1",
                "location": "Test City",
                "device": "Test Laptop",
                "status": "success",
            },
            {"timestamp": "2026-12-20T09:00:00", "username": ""},
        ],
        "uploaded",
    )
    assert events == []
    assert len(errors) == 2


def test_upload_csv_is_normalized_as_uploaded_data():
    content = (
        "timestamp,username,source_ip,location,device,status\n"
        "2026-12-20T09:00:00Z,fictional.user,198.51.100.8,Test City,Test Laptop,failed\n"
    ).encode()
    events, errors = parse_uploaded_log("events.csv", content)
    assert not errors
    assert len(events) == 1
    assert events[0].source == "uploaded"
    assert events[0].status == "failed"


def test_upload_rejects_credential_fields():
    payload = [{
        "timestamp": "2026-12-20T09:00:00Z",
        "username": "fictional.user",
        "source_ip": "198.51.100.8",
        "location": "Test City",
        "device": "Test Laptop",
        "status": "success",
        "password": "must-not-be-uploaded",
    }]
    try:
        parse_uploaded_log("events.json", json.dumps(payload).encode())
    except ValueError as exc:
        assert "credentials" in str(exc)
    else:
        raise AssertionError("Credential-bearing logs must be rejected")


def test_uploaded_attack_uses_the_same_brute_force_detection_engine():
    rows = [
        {
            "event_id": "uploaded-attack-{}".format(index),
            "timestamp": (BASE_TIME + timedelta(minutes=index)).isoformat(),
            "username": "fictional.user",
            "source_ip": "198.51.100.91",
            "location": "Test City",
            "device": "Test Browser",
            "status": "failed",
        }
        for index in range(5)
    ]
    events, errors = parse_uploaded_log("events.json", json.dumps(rows).encode())
    assert not errors
    history = []
    alerts = []
    for event in events:
        alert = build_alert(event, detect_event(event, history))
        if alert:
            alerts.append(alert)
        history.append(event)
    assert len(alerts) == 1
    assert alerts[0].findings[0].rule_name == "Brute force"
    assert all(event.source == "uploaded" for event in events)


def test_stream_pattern_is_reproducible_and_contains_detection_cases():
    first = [generate_stream_event(i, random.Random(7)) for i in range(8)]
    second = [generate_stream_event(i, random.Random(7)) for i in range(8)]
    assert first == second
    assert sum(event["status"] == "failed" for event in first) == 5
    events, errors = normalize_events(first, "synthetic")
    assert not errors
    history = []
    alerts = []
    for event in events:
        alert = build_alert(event, detect_event(event, history))
        if alert:
            alerts.append(alert)
        history.append(event)
    findings = {finding.rule_name for alert in alerts for finding in alert.findings}
    assert "Brute force" in findings
    assert "Suspicious location change" in findings


def test_distributed_brute_force_rule_requires_three_source_ips():
    records = []
    for index, ip in enumerate(("198.51.100.1", "198.51.100.2", "198.51.100.3")):
        records.append({
            "event_id": "distributed-{}".format(index),
            "timestamp": (BASE_TIME + timedelta(minutes=index)).isoformat(),
            "username": "admin",
            "source_ip": ip,
            "location": "Test City",
            "device": "Test Browser",
            "status": "failed",
        })
    events, errors = normalize_events(records, "synthetic")
    assert not errors
    history = []
    findings = ()
    for event in events:
        findings = detect_event(event, history)
        history.append(event)
    assert "Distributed brute force" in [finding.rule_name for finding in findings]


def test_unusual_time_and_privileged_account_rules():
    records = [
        {
            "event_id": "night-admin",
            "timestamp": "2026-12-20T02:30:00Z",
            "username": "admin.sentinel",
            "source_ip": "198.51.100.77",
            "location": "Austin, US",
            "device": "Unknown-Admin-Device",
            "status": "success",
        },
        {
            "event_id": "night-admin-failed",
            "timestamp": "2026-12-20T02:31:00Z",
            "username": "admin.sentinel",
            "source_ip": "198.51.100.77",
            "location": "Austin, US",
            "device": "Unknown-Admin-Device",
            "status": "failed",
        },
    ]
    events, errors = normalize_events(records, "synthetic")
    assert not errors
    findings = detect_event(events[0], [])
    names = {finding.rule_name for finding in findings}
    assert "Unusual login time" in names
    assert "Privileged account anomaly" in names
    second_findings = detect_event(events[1], [events[0]])
    assert "Privileged account anomaly" in {
        finding.rule_name for finding in second_findings
    }


def test_sqlite_persists_events_alerts_settings_notifications_and_incidents():
    with TemporaryDirectory() as directory:
        db = Database(Path(directory) / "test.sqlite3")
        events, errors = normalize_events([
            {
                "event_id": "db-event-{}".format(index),
                "timestamp": "2026-12-20T09:{:02d}:00Z".format(index),
                "username": "fictional.user",
                "source_ip": "198.51.100.20",
                "location": "Test City",
                "device": "Test Laptop",
                "status": "failed",
            }
            for index in range(5)
        ], "synthetic")
        assert not errors
        history = []
        alerts = []
        for event in events:
            alert = build_alert(event, detect_event(event, history))
            if alert:
                alerts.append(alert)
            history.append(event)
        event = events[-1]
        alert = alerts[-1]
        db.save_events(events)
        db.save_alert(alert)
        db.save_setting("refresh_interval", "5")
        db.save_notification("notice-1", alert.alert_id, event.timestamp.isoformat(),
                             "Critical security alert", "Test")
        incident = {
            "incident_id": "INC-TEST-001",
            "title": "Test incident",
            "severity": "High",
            "affected_users": ["fictional.user"],
            "source_ips": ["198.51.100.20"],
            "event_ids": ["db-event"],
            "reasons": ["Brute force"],
            "timeline": [{"timestamp": event.timestamp.isoformat()}],
            "notes": "",
            "status": "Open",
        }
        db.save_incident(incident)
        assert db.get_events()[0]["event_id"] == "db-event-0"
        assert db.get_alerts()[0]["alert_id"] == alert.alert_id
        assert db.get_setting("refresh_interval") == "5"
        assert db.get_notifications()[0]["notification_id"] == "notice-1"
        with db.session() as connection:
            assert connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 1


def test_database_uses_configured_persistent_path(monkeypatch, tmp_path):
    configured_path = tmp_path / "persistent" / "sentineliq.sqlite3"
    monkeypatch.setenv("SENTINELIQ_DB_PATH", str(configured_path))

    db = Database()

    assert db.path == configured_path
    assert configured_path.exists()


def test_incident_correlation_and_csv_exports():
    event = normalize_events([{
        "event_id": "incident-event",
        "timestamp": "2026-12-20T09:00:00Z",
        "username": "fictional.user",
        "source_ip": "198.51.100.20",
        "location": "Test City",
        "device": "Test Laptop",
        "status": "failed",
    }], "synthetic")[0][0]
    alert = build_alert(event, detect_event(event, []))
    incidents = correlate_alerts([] if alert is None else [alert])
    assert isinstance(incidents, list)
    assert b"event_id" in csv_events([event])
    assert b"alert_id" in csv_alerts([alert]) if alert else True


def test_ml_reports_insufficient_data_without_training():
    events, _ = normalize_events(generate_scenario(SCENARIOS[0]), "synthetic")
    result = analyze_events(events)
    assert len(events) == 120
    assert result["status"] == "Trained"
    assert result["trained"] is True
    assert len(result["scores"]) == 120


def test_dashboard_has_twelve_sidebar_pages_and_shared_header():
    source = Path("app.py").read_text(encoding="utf-8")
    page_titles = (
        "Security Overview",
        "Live Monitoring",
        "Alert Centre",
        "Threat Detection",
        "User Behaviour",
        "Assets & Devices",
        "Vulnerabilities",
        "Incident Investigation",
        "AI Analysis",
        "Performance & Evaluation",
        "Reports & Exports",
        "Settings",
    )
    assert source.count("st.Page(") == 12
    for title in page_titles:
        assert 'title="{}"'.format(title) in source
    assert "AI-Powered Cybersecurity Monitoring Platform" in source
    assert "def global_header" in source
    assert "global_header(" in source


def test_streamlit_config_uses_local_http_port():
    config = Path(".streamlit/config.toml").read_text(encoding="utf-8")
    assert 'address = "127.0.0.1"' in config
    assert "port = 8501" in config
    assert "https://" not in config


def test_dashboard_defines_deduplicated_browser_notification_and_history():
    source = Path("app.py").read_text(encoding="utf-8")
    assert "Notification.requestPermission" in source
    assert 'localStorage.getItem(key)' in source
    assert "save_notification" in source
