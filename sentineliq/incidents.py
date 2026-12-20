"""Incident correlation for related authentication alerts."""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Iterable
import re

from sentineliq.models import Alert


def correlate_alerts(alerts: Iterable[Alert]) -> list[dict]:
    alerts = [alert for alert in alerts if alert is not None]
    groups: dict[str, list[Alert]] = defaultdict(list)
    ordered = sorted(alerts, key=lambda alert: alert.timestamp)
    for alert in ordered:
        groups[alert.username].append(alert)

    incidents = []
    for username, user_alerts in groups.items():
        cluster: list[list[Alert]] = []
        for alert in user_alerts:
            if not cluster:
                cluster.append([alert])
                continue
            if alert.timestamp - cluster[-1][-1].timestamp <= timedelta(hours=6):
                cluster[-1].append(alert)
            else:
                cluster.append([alert])
        for index, alerts_in_cluster in enumerate(cluster, start=1):
            reasons = sorted({
                finding.rule_name
                for alert in alerts_in_cluster
                for finding in alert.findings
            })
            severity = max(
                (alert.severity for alert in alerts_in_cluster),
                key=lambda value: {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}[value],
            )
            event_ids = sorted({
                event_id
                for alert in alerts_in_cluster
                for finding in alert.findings
                for event_id in finding.event_ids
            })
            incidents.append({
                "incident_id": "INC-{}-{:03d}".format(username.upper().replace(".", "-"), index),
                "title": "{} authentication activity".format(username),
                "severity": severity,
                "affected_users": [username],
                "source_ips": sorted({
                    match
                    for alert in alerts_in_cluster
                    for finding in alert.findings
                    for evidence in finding.evidence
                    for match in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", evidence)
                }),
                "event_ids": event_ids,
                "reasons": reasons,
                "timeline": [
                    {
                        "timestamp": alert.timestamp.isoformat(),
                        "alert_id": alert.alert_id,
                        "severity": alert.severity,
                        "risk_score": alert.risk_score,
                    }
                    for alert in alerts_in_cluster
                ],
                "status": "Open",
                "notes": "",
            })
    return incidents
