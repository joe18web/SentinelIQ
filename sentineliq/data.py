"""Synthetic scenarios and normalization for uploaded authentication logs."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import random
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from sentineliq.models import AuthEvent


SCENARIOS = (
    "Normal login activity",
    "Brute-force attack simulation",
    "Suspicious location and device activity",
)
SENSITIVE_FIELDS = {
    "password",
    "passwd",
    "passphrase",
    "otp",
    "pin",
    "credential",
    "credentials",
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "confidential_evidence",
}

BASE_TIME = datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc)


def _event(
    event_id: str,
    minutes: int,
    username: str,
    source_ip: str,
    location: str,
    device: str,
    status: str,
    ground_truth: str = "normal",
) -> dict[str, Any]:
    return {
        "event_id": event_id,
        "timestamp": (BASE_TIME + timedelta(minutes=minutes)).isoformat(),
        "username": username,
        "source_ip": source_ip,
        "location": location,
        "device": device,
        "status": status,
        "ground_truth": ground_truth,
    }


def generate_scenario(scenario: str) -> list[dict[str, Any]]:
    """Return a reproducible fictional dataset for the selected scenario."""
    rng = random.Random(20261220)
    users = ("alex.chen", "jamie.park", "sam.rivera", "morgan.lee",
             "taylor.kim", "admin.sentinel", "root.demo")
    normal_users = ("alex.chen", "jamie.park", "sam.rivera", "morgan.lee", "taylor.kim")
    locations = ("Portland, US", "Toronto, CA", "Dublin, IE", "Denver, US",
                 "Seattle, US", "Austin, US")
    devices = ("Laptop-A", "Laptop-B", "Tablet-C", "Workstation-7", "Managed-Phone")
    ips = ("198.51.100.10", "198.51.100.20", "198.51.100.77",
           "203.0.113.12", "203.0.113.18", "203.0.113.205")
    protocols = ("HTTPS", "SSH", "LDAP", "RADIUS")
    events: list[dict[str, Any]] = []
    baseline_locations = {
        "alex.chen": ("Portland, US", "Laptop-A"),
        "jamie.park": ("Toronto, CA", "Laptop-B"),
        "sam.rivera": ("Dublin, IE", "Tablet-C"),
        "morgan.lee": ("Denver, US", "Managed-Phone"),
        "taylor.kim": ("Seattle, US", "Workstation-7"),
        "admin.sentinel": ("Austin, US", "Managed-Admin"),
        "root.demo": ("Austin, US", "Managed-Admin"),
    }

    for index in range(120):
        username = rng.choice(users)
        location = rng.choice(locations)
        device = rng.choice(devices)
        ip = rng.choice(ips)
        status = "failed" if rng.random() < 0.22 else "success"
        minute = index * 2
        ground_truth = "normal"

        if scenario == SCENARIOS[0]:
            username = rng.choice(normal_users)
            location, device = baseline_locations[username]
            ip = "198.51.100.10"
            status = "failed" if index in (13, 14, 27) else "success"
        elif scenario == SCENARIOS[1] and 36 <= index <= 43:
            username = "morgan.lee"
            ip = "192.0.2.77"
            location = "Denver, US"
            device = "Unknown-Browser"
            status = "failed"
            ground_truth = "brute_force"
        elif scenario == SCENARIOS[1] and 44 <= index <= 47:
            username = "user{}".format(index - 43)
            ip = "192.0.2.88"
            location = "Chicago, US"
            device = "Unknown-Terminal"
            status = "failed"
            ground_truth = "password_spray"
        elif scenario == SCENARIOS[2] and 68 <= index <= 69:
            username = "taylor.kim"
            ip = "203.0.113.205"
            location = "Singapore, SG" if index == 69 else "Seattle, US"
            device = "Unrecognized-Phone" if index == 69 else "Workstation-7"
            status = "success"
            ground_truth = "suspicious_location_device" if index == 69 else "normal"
        elif scenario == SCENARIOS[1] and index in (88, 89, 90):
            username = "admin.sentinel"
            ip = "198.51.100.77"
            location = rng.choice(locations)
            device = "Unknown-Admin-Device"
            status = "failed" if index < 90 else "success"
            ground_truth = "privileged_account"
        elif scenario == SCENARIOS[1] and index in (108, 109, 110):
            username = "root.demo"
            ip = ("198.51.100.90", "198.51.100.91", "198.51.100.92")[index - 108]
            location = "Toronto, CA"
            device = "Unknown-Admin-Device"
            status = "failed"
            ground_truth = "distributed_brute_force"
        else:
            if scenario in (SCENARIOS[1], SCENARIOS[2]):
                username = rng.choice(users)
                location, device = baseline_locations[username]
                ip = "198.51.100.10"
                status = "failed" if rng.random() < 0.12 else "success"

        events.append({
            "event_id": "{}-{:03d}".format(
                "normal" if scenario == SCENARIOS[0]
                else "brute" if scenario == SCENARIOS[1]
                else "travel",
                index + 1,
            ),
            "timestamp": (BASE_TIME + timedelta(minutes=minute)).isoformat(),
            "username": username,
            "source_ip": ip,
            "location": location,
            "device": device,
            "status": status,
            "protocol": rng.choice(protocols),
            "ground_truth": ground_truth,
        })
    return events


def parse_timestamp(value: Any) -> datetime:
    """Parse an ISO timestamp and normalize it to UTC."""
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value).strip()
        if not text:
            raise ValueError("timestamp is required")
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("invalid timestamp {!r}".format(text)) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def normalize_events(
    records: Iterable[dict[str, Any]], source: str
) -> tuple[list[AuthEvent], list[str]]:
    """Validate, normalize and de-duplicate log records."""
    events: list[AuthEvent] = []
    errors: list[str] = []
    seen: set[str] = set()
    aliases = {
        "source_ip": ("source_ip", "ip", "src_ip"),
        "status": ("status", "login_status", "result"),
    }

    for row_number, raw in enumerate(records, start=1):
        if not isinstance(raw, dict):
            errors.append("Row {}: expected an object".format(row_number))
            continue
        record = dict(raw)
        for canonical, candidates in aliases.items():
            if canonical not in record:
                for candidate in candidates:
                    if candidate in record:
                        record[canonical] = record[candidate]
                        break
        protocol = str(record.get("protocol") or "HTTPS").strip()
        required = ("timestamp", "username", "source_ip", "location", "device", "status")
        missing = [key for key in required if record.get(key) in (None, "")]
        if missing:
            errors.append("Row {}: missing {}".format(row_number, ", ".join(missing)))
            continue
        try:
            timestamp = parse_timestamp(record["timestamp"])
        except ValueError as exc:
            errors.append("Row {}: {}".format(row_number, exc))
            continue

        status = str(record["status"]).strip().lower()
        if status in ("successful", "succeeded", "passed", "true", "1"):
            status = "success"
        elif status in ("failure", "unsuccessful", "denied", "false", "0"):
            status = "failed"
        if status not in ("success", "failed"):
            errors.append("Row {}: status must be success or failed".format(row_number))
            continue
        username = str(record["username"]).strip()
        source_ip = str(record["source_ip"]).strip()
        location = str(record["location"]).strip()
        device = str(record["device"]).strip()
        if not all((username, source_ip, location, device)):
            errors.append("Row {}: required values cannot be blank".format(row_number))
            continue

        event_id = str(record.get("event_id") or "").strip()
        if not event_id:
            fingerprint = "|".join(
                (timestamp.isoformat(), username, source_ip, location, device, status)
            )
            event_id = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:16]
        if event_id in seen:
            errors.append("Row {}: duplicate event_id {!r} skipped".format(row_number, event_id))
            continue
        seen.add(event_id)
        events.append(
            AuthEvent(
                event_id=event_id,
                timestamp=timestamp,
                username=username,
                source_ip=source_ip,
                location=location,
                device=device,
                status=status,
                source=source,
                ground_truth=record.get("ground_truth"),
                protocol=protocol,
            )
        )
    events.sort(key=lambda event: (event.timestamp, event.event_id))
    return events, errors


def _contains_sensitive_field(value: Any) -> bool:
    if isinstance(value, dict):
        for key, child in value.items():
            normalized_key = str(key).strip().lower().replace("-", "_")
            if normalized_key in SENSITIVE_FIELDS or _contains_sensitive_field(child):
                return True
    elif isinstance(value, list):
        return any(_contains_sensitive_field(item) for item in value)
    return False


def parse_uploaded_log(filename: str, content: bytes) -> tuple[list[AuthEvent], list[str]]:
    """Load a CSV or JSON upload and apply the common validation pipeline."""
    name = filename.lower()
    if name.endswith(".csv"):
        try:
            text = content.decode("utf-8-sig")
            reader = csv.DictReader(io.StringIO(text))
            if any(
                str(field).strip().lower().replace("-", "_") in SENSITIVE_FIELDS
                for field in (reader.fieldnames or [])
            ):
                raise ValueError(
                    "Remove credentials and confidential evidence before upload."
                )
            records = list(reader)
        except UnicodeDecodeError as exc:
            raise ValueError("CSV must be UTF-8 encoded") from exc
    elif name.endswith(".json"):
        try:
            payload = json.loads(content.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("JSON file could not be parsed") from exc
        if isinstance(payload, list):
            records = payload
        elif isinstance(payload, dict):
            records = payload.get("events")
        else:
            records = None
        if not isinstance(records, list):
            raise ValueError("JSON must contain an array of event objects")
        if _contains_sensitive_field(records):
            raise ValueError(
                "Remove credentials and confidential evidence before upload."
            )
    else:
        raise ValueError("Upload a .csv or .json authentication log")
    return normalize_events(records, source="uploaded")
