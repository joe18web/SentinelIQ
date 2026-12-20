"""Explainable rule-based authentication detection."""

from __future__ import annotations

from datetime import timedelta
from typing import Iterable

from sentineliq.models import Alert, AuthEvent, Finding


def _finding(
    rule: str,
    severity: str,
    points: int,
    explanation: str,
    evidence: list[str],
    event_ids: list[str],
) -> Finding:
    return Finding(rule, severity, points, explanation, tuple(evidence), tuple(event_ids))


def detect_event(
    event: AuthEvent,
    history: Iterable[AuthEvent],
    *,
    brute_force_threshold: int = 5,
    spray_user_threshold: int = 5,
    window_minutes: int = 10,
    unusual_hours: tuple[int, int] = (0, 5),
    privileged_users: tuple[str, ...] = ("admin", "root", "security"),
    distributed_brute_force_threshold: int = 3,
) -> tuple[Finding, ...]:
    """Return findings supported by the current event and preceding events."""
    prior = list(history)
    window_start = event.timestamp - timedelta(minutes=window_minutes)
    recent = [
        item for item in prior
        if window_start <= item.timestamp <= event.timestamp
    ]
    findings: list[Finding] = []

    if event.status == "failed":
        same_user = [
            item for item in recent
            if item.username == event.username and item.status == "failed"
            and item.source_ip == event.source_ip
        ]
        if len(same_user) + 1 == brute_force_threshold:
            ids = [item.event_id for item in same_user] + [event.event_id]
            findings.append(_finding(
                "Brute force", "high", 60,
                "Repeated failed logins targeted one account from the same IP.",
                [
                    "{} failed attempts for {} from {} within {} minutes.".format(
                        len(ids), event.username, event.source_ip, window_minutes
                    )
                ],
                ids,
            ))
        spray = [
            item for item in recent
            if item.source_ip == event.source_ip and item.status == "failed"
        ]
        targeted_users = {item.username for item in spray}
        targeted_users.add(event.username)
        if len(targeted_users) == spray_user_threshold:
            ids = [item.event_id for item in spray] + [event.event_id]
            findings.append(_finding(
                "Password spraying", "high", 55,
                "One source IP produced failed logins against several accounts.",
                [
                    "{} distinct usernames targeted from {} within {} minutes.".format(
                        len(targeted_users), event.source_ip, window_minutes
                    )
                ],
                ids,
            ))
        distributed_ips = {
            item.source_ip for item in recent
            if item.username == event.username and item.status == "failed"
        }
        distributed_ips.add(event.source_ip)
        if len(distributed_ips) == distributed_brute_force_threshold:
            ids = [
                item.event_id for item in recent
                if item.username == event.username and item.status == "failed"
            ] + [event.event_id]
            findings.append(_finding(
                "Distributed brute force", "high", 55,
                "One account received failed logins from several source IP addresses.",
                ["{} distinct source IPs targeted {} within {} minutes.".format(
                    len(distributed_ips), event.username, window_minutes
                )],
                ids,
            ))

    if unusual_hours[0] <= event.timestamp.hour < unusual_hours[1]:
        findings.append(_finding(
            "Unusual login time", "medium", 30,
            "Authentication occurred during the configured quiet hours (00:00-04:59 UTC).",
            ["Event time is {} UTC.".format(event.timestamp.strftime("%H:%M"))],
            [event.event_id],
        ))
    privileged = any(
        name in event.username.lower()
        for name in privileged_users
    )
    if privileged:
        findings.append(_finding(
            "Privileged account anomaly", "high", 55,
            "Authentication activity involved a privileged account.",
            ["Account {} is listed as privileged; this event requires review.".format(
                event.username
            )],
            [event.event_id],
        ))

    if event.status == "success":
        user_history = [item for item in prior if item.username == event.username]
        known_devices = {item.device for item in user_history}
        if user_history and event.device not in known_devices:
            findings.append(_finding(
                "Unfamiliar device", "medium", 30,
                "A successful login used a device not seen previously for this account.",
                ["{} has not appeared in the prior device history for {}.".format(
                    event.device, event.username
                )],
                [event.event_id],
            ))
        previous_locations = [
            item for item in user_history
            if item.location != event.location and item.timestamp <= event.timestamp
        ]
        if previous_locations:
            previous = max(previous_locations, key=lambda item: item.timestamp)
            minutes = (event.timestamp - previous.timestamp).total_seconds() / 60
            if 0 <= minutes <= 360:
                findings.append(_finding(
                    "Suspicious location change", "critical", 80,
                    "The account changed locations within a short time window.",
                    [
                        "{} at {} followed by {} at {} after {} minutes.".format(
                            previous.location,
                            previous.timestamp.isoformat(),
                            event.location,
                            event.timestamp.isoformat(),
                            int(minutes),
                        )
                    ],
                    [previous.event_id, event.event_id],
                ))
    return tuple(findings)


def build_alert(event: AuthEvent, findings: tuple[Finding, ...]) -> Alert | None:
    """Create an alert only when one or more detection rules matched."""
    if not findings:
        return None
    strongest_signal = max(finding.risk_points for finding in findings)
    score = min(100, strongest_signal + 10 * (len(findings) - 1))
    if score >= 80:
        severity = "Critical"
    elif score >= 55:
        severity = "High"
    elif score >= 30:
        severity = "Medium"
    else:
        severity = "Low"
    return Alert(
        alert_id="alert-{}".format(event.event_id),
        event_id=event.event_id,
        username=event.username,
        timestamp=event.timestamp,
        risk_score=score,
        severity=severity,
        findings=findings,
    )
