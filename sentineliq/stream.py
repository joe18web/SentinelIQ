"""Reproducible fictional event generator for synthetic streaming mode."""

from __future__ import annotations

from datetime import timedelta
from random import Random
from typing import Any

from sentineliq.data import BASE_TIME


USERS = ("alex.chen", "jamie.park", "sam.rivera", "morgan.lee", "taylor.kim")
LOCATIONS = ("Portland, US", "Toronto, CA", "Dublin, IE", "Denver, US")
DEVICES = ("Laptop-A", "Laptop-B", "Tablet-C")
IPS = ("198.51.100.10", "203.0.113.12", "203.0.113.18", "192.0.2.77")


def generate_stream_event(index: int, rng: Random) -> dict[str, Any]:
    """Generate one deterministic event from the supplied random generator."""
    phase = index % 20
    timestamp = (BASE_TIME + timedelta(minutes=index)).isoformat()
    if phase == 0:
        return {
            "event_id": "stream-{:06d}".format(index),
            "timestamp": timestamp,
            "username": "taylor.kim",
            "source_ip": "198.51.100.45",
            "location": "Seattle, US",
            "device": "Workstation-7",
            "status": "success",
            "ground_truth": "normal",
        }
    if 1 <= phase <= 5:
        return {
            "event_id": "stream-{:06d}".format(index),
            "timestamp": timestamp,
            "username": "morgan.lee",
            "source_ip": "192.0.2.77",
            "location": "Denver, US",
            "device": "Unknown-Browser",
            "status": "failed",
            "ground_truth": "brute_force",
        }
    if phase == 6:
        return {
            "event_id": "stream-{:06d}".format(index),
            "timestamp": timestamp,
            "username": "morgan.lee",
            "source_ip": "192.0.2.77",
            "location": "Denver, US",
            "device": "Unknown-Browser",
            "status": "success",
            "ground_truth": "brute_force",
        }
    if phase == 7:
        return {
            "event_id": "stream-{:06d}".format(index),
            "timestamp": timestamp,
            "username": "taylor.kim",
            "source_ip": "203.0.113.205",
            "location": "Singapore, SG",
            "device": "Unrecognized-Phone",
            "status": "success",
            "ground_truth": "suspicious_location_device",
        }
    username = USERS[index % len(USERS)]
    return {
        "event_id": "stream-{:06d}".format(index),
        "timestamp": timestamp,
        "username": username,
        "source_ip": rng.choice(IPS[:3]),
        "location": rng.choice(LOCATIONS),
        "device": rng.choice(DEVICES),
        "status": rng.choices(
            ("success", "failed"), weights=(9, 1), k=1
        )[0],
        "ground_truth": "normal",
    }
