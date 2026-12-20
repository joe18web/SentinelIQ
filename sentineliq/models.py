"""Shared types used by the authentication monitoring pipeline."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class AuthEvent:
    event_id: str
    timestamp: datetime
    username: str
    source_ip: str
    location: str
    device: str
    status: str
    source: str = "synthetic"
    ground_truth: str | None = None
    protocol: str = "HTTPS"

    def as_dict(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "username": self.username,
            "source_ip": self.source_ip,
            "location": self.location,
            "device": self.device,
            "status": self.status,
            "source": self.source,
            "ground_truth": self.ground_truth,
            "protocol": self.protocol,
        }


@dataclass(frozen=True)
class Finding:
    rule_name: str
    severity: str
    risk_points: int
    explanation: str
    evidence: tuple[str, ...]
    event_ids: tuple[str, ...]


@dataclass(frozen=True)
class Alert:
    alert_id: str
    event_id: str
    username: str
    timestamp: datetime
    risk_score: int
    severity: str
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    @property
    def evidence(self) -> tuple[str, ...]:
        return tuple(
            evidence
            for finding in self.findings
            for evidence in finding.evidence
        )
