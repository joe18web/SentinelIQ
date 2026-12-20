"""Optional Isolation Forest anomaly detection."""

from __future__ import annotations

from typing import Iterable

try:
    import numpy as np
    from sklearn.ensemble import IsolationForest
except ImportError:
    np = None
    IsolationForest = None

from sentineliq.models import AuthEvent


def analyze_events(events: Iterable[AuthEvent]) -> dict:
    rows = list(events)
    if len(rows) < 12 or np is None or IsolationForest is None:
        return {
            "status": "Insufficient data",
            "trained": False,
            "scores": [],
            "anomalous": 0,
            "message": "At least 12 events and scikit-learn are required.",
        }
    usernames = sorted({event.username for event in rows})
    devices = sorted({event.device for event in rows})
    locations = sorted({event.location for event in rows})
    features = np.array([
        [
            1 if event.status == "failed" else 0,
            event.timestamp.hour,
            usernames.index(event.username),
            devices.index(event.device),
            locations.index(event.location),
        ]
        for event in rows
    ], dtype=float)
    model = IsolationForest(n_estimators=100, contamination="auto", random_state=42)
    labels = model.fit_predict(features)
    raw = model.decision_function(features)
    scores = [round(max(0, min(100, (1 - float(value)) * 50)), 1) for value in raw]
    return {
        "status": "Trained",
        "trained": True,
        "scores": scores,
        "labels": [int(label) for label in labels],
        "anomalous": sum(label == -1 for label in labels),
        "message": "Synthetic normal-like and suspicious events were analysed together.",
    }
