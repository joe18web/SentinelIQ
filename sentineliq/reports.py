"""CSV and PDF report exports."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Iterable

from sentineliq.models import Alert, AuthEvent


def csv_events(events: Iterable[AuthEvent]) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["event_id", "timestamp", "username", "source_ip", "location", "device", "status", "source"])
    for event in events:
        writer.writerow([
            event.event_id, event.timestamp.isoformat(), event.username,
            event.source_ip, event.location, event.device, event.status, event.source,
        ])
    return buffer.getvalue().encode("utf-8")


def csv_alerts(alerts: Iterable[Alert]) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["alert_id", "event_id", "timestamp", "username", "severity", "risk_score", "category", "evidence"])
    for alert in alerts:
        evidence = " | ".join(alert.evidence)
        writer.writerow([
            alert.alert_id, alert.event_id, alert.timestamp.isoformat(), alert.username,
            alert.severity, alert.risk_score,
            " | ".join(finding.rule_name for finding in alert.findings),
            evidence,
        ])
    return buffer.getvalue().encode("utf-8")


def pdf_executive_summary(events: list[AuthEvent], alerts: list[Alert], incidents: list[dict]) -> bytes:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError:
        raise RuntimeError("reportlab is required for PDF export")

    buffer = io.BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=letter)
    styles = getSampleStyleSheet()
    content = [
        Paragraph("SentinelIQ Executive Security Summary", styles["Title"]),
        Paragraph(
            "Synthetic or uploaded authentication analysis — generated {}".format(
                datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            ),
            styles["Normal"],
        ),
        Spacer(1, 12),
        Paragraph(
            "Authentication events: {} | Alerts: {} | Incidents: {}".format(
                len(events), len(alerts), len(incidents)
            ),
            styles["Heading2"],
        ),
    ]
    critical = [alert for alert in alerts if alert.severity == "Critical"]
    content.append(Paragraph("Critical alerts: {}".format(len(critical)), styles["Heading2"]))
    for alert in critical[:20]:
        content.append(Paragraph(
            "{} — {} — risk {} — {}".format(
                alert.timestamp.isoformat(),
                alert.username,
                alert.risk_score,
                " | ".join(alert.evidence),
            ),
            styles["Normal"],
        ))
    content.append(Spacer(1, 12))
    content.append(Paragraph("Detection explanations", styles["Heading2"]))
    for alert in alerts[:30]:
        content.append(Paragraph(
            "{}: {}".format(
                ", ".join(finding.rule_name for finding in alert.findings),
                " | ".join(finding.explanation for finding in alert.findings),
            ),
            styles["Normal"],
        ))
    document.build(content)
    return buffer.getvalue()
