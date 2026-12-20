"""SQLite persistence for the SentinelIQ dashboard."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from sentineliq.models import Alert, AuthEvent


DEFAULT_DB = Path("data") / "sentineliq.sqlite3"


class Database:
    def __init__(self, path: Path | None = None) -> None:
        configured_path = os.environ.get("SENTINELIQ_DB_PATH")
        self.path = path or (Path(configured_path) if configured_path else DEFAULT_DB)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        return connection

    @contextmanager
    def session(self):
        connection = self.connect()
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self.session() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL,
                    username TEXT NOT NULL, source_ip TEXT NOT NULL,
                    location TEXT NOT NULL, device TEXT NOT NULL,
                    status TEXT NOT NULL, source TEXT NOT NULL,
                    ground_truth TEXT, protocol TEXT NOT NULL DEFAULT 'HTTPS'
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY, event_id TEXT NOT NULL,
                    username TEXT NOT NULL, timestamp TEXT NOT NULL,
                    risk_score INTEGER NOT NULL, severity TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'Open',
                    classification TEXT,
                    feedback TEXT,
                    findings_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY, title TEXT NOT NULL,
                    severity TEXT NOT NULL, affected_users TEXT NOT NULL,
                    source_ips TEXT NOT NULL, event_ids TEXT NOT NULL,
                    reasons TEXT NOT NULL, timeline_json TEXT NOT NULL,
                    notes TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'Open',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS notifications (
                    notification_id TEXT PRIMARY KEY, alert_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL, title TEXT NOT NULL,
                    message TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY, value TEXT NOT NULL
                );
                """
            )
            columns = {
                row["name"]
                for row in db.execute("PRAGMA table_info(events)").fetchall()
            }
            if "protocol" not in columns:
                db.execute("ALTER TABLE events ADD COLUMN protocol TEXT NOT NULL DEFAULT 'HTTPS'")

    def save_events(self, events: Iterable[AuthEvent]) -> None:
        with self.session() as db:
            db.executemany(
                """
                INSERT OR IGNORE INTO events
                (event_id,timestamp,username,source_ip,location,device,status,source,ground_truth,protocol)
                VALUES (:event_id,:timestamp,:username,:source_ip,:location,:device,:status,:source,:ground_truth,:protocol)
                """,
                [
                    {
                        **event.as_dict(),
                        "timestamp": event.timestamp.isoformat(),
                    }
                    for event in events
                ],
            )

    def save_alert(self, alert: Alert) -> None:
        findings = [
            {
                "rule_name": finding.rule_name,
                "severity": finding.severity,
                "risk_points": finding.risk_points,
                "explanation": finding.explanation,
                "evidence": list(finding.evidence),
                "event_ids": list(finding.event_ids),
            }
            for finding in alert.findings
        ]
        with self.session() as db:
            db.execute(
                """
                INSERT OR IGNORE INTO alerts
                (alert_id,event_id,username,timestamp,risk_score,severity,status,classification,feedback,findings_json)
                VALUES (?,?,?,?,?,?,'Open',NULL,'',?)
                """,
                (
                    alert.alert_id,
                    alert.event_id,
                    alert.username,
                    alert.timestamp.isoformat(),
                    alert.risk_score,
                    alert.severity,
                    json.dumps(findings),
                ),
            )

    def update_alert(self, alert_id: str, status: str, classification: str | None, feedback: str) -> None:
        with self.session() as db:
            db.execute(
                "UPDATE alerts SET status=?, classification=?, feedback=? WHERE alert_id=?",
                (status, classification, feedback, alert_id),
            )

    def get_alerts(self) -> list[dict]:
        with self.session() as db:
            return [dict(row) for row in db.execute("SELECT * FROM alerts ORDER BY timestamp DESC").fetchall()]

    def get_events(self) -> list[dict]:
        with self.session() as db:
            return [dict(row) for row in db.execute("SELECT * FROM events ORDER BY timestamp").fetchall()]

    def save_setting(self, key: str, value: str) -> None:
        with self.session() as db:
            db.execute(
                "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )

    def save_notification(self, notification_id: str, alert_id: str, timestamp: str,
                          title: str, message: str, delivered: bool = True) -> None:
        with self.session() as db:
            db.execute(
                """
                INSERT OR IGNORE INTO notifications
                (notification_id,alert_id,timestamp,title,message,delivered)
                VALUES (?,?,?,?,?,?)
                """,
                (notification_id, alert_id, timestamp, title, message, 1 if delivered else 0),
            )

    def get_notifications(self) -> list[dict]:
        with self.session() as db:
            return [dict(row) for row in db.execute(
                "SELECT * FROM notifications ORDER BY timestamp DESC"
            ).fetchall()]

    def save_incident(self, incident: dict) -> None:
        import json
        with self.session() as db:
            db.execute(
                """
                INSERT INTO incidents
                (incident_id,title,severity,affected_users,source_ips,event_ids,reasons,timeline_json,notes,status,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    severity=excluded.severity, affected_users=excluded.affected_users,
                    source_ips=excluded.source_ips, event_ids=excluded.event_ids,
                    reasons=excluded.reasons, timeline_json=excluded.timeline_json,
                    notes=excluded.notes, status=excluded.status, updated_at=excluded.updated_at
                """,
                (
                    incident["incident_id"], incident["title"], incident["severity"],
                    json.dumps(incident["affected_users"]), json.dumps(incident["source_ips"]),
                    json.dumps(incident["event_ids"]), json.dumps(incident["reasons"]),
                    json.dumps(incident["timeline"]), incident["notes"],
                    incident["status"], incident["timeline"][-1]["timestamp"]
                    if incident["timeline"] else datetime.now(timezone.utc).isoformat(),
                ),
            )

    def get_setting(self, key: str, default: str = "") -> str:
        with self.session() as db:
            row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
            return row["value"] if row else default
