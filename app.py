"""SentinelIQ professional SOC dashboard."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import random
from datetime import datetime, timezone, timedelta
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st
import streamlit.components.v1 as components

from sentineliq.data import SCENARIOS, generate_scenario, normalize_events, parse_uploaded_log
from sentineliq.database import Database
from sentineliq.detection import build_alert, detect_event
from sentineliq.incidents import correlate_alerts
from sentineliq.ml import analyze_events
from sentineliq.models import Alert, AuthEvent, Finding
from sentineliq.stream import generate_stream_event
from sentineliq.reports import csv_alerts, csv_events, pdf_executive_summary


st.set_page_config(
    page_title="SentinelIQ",
    page_icon="SI",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    :root { --navy:#12233f; --blue:#1e5bdb; --light:#eef5ff; --border:#dfe7f3; }
    .stApp { background:#f7f9fc; }
    header, [data-testid="stHeader"] { height:0; min-height:0; }
    [data-testid="stToolbar"] { visibility:hidden; height:0; }
    .block-container { padding-top:0.75rem !important; padding-bottom:1rem; max-width:100%; }
    [data-testid="stSidebar"] > div:first-child { padding-top:0.5rem; }
    [data-testid="stSidebar"] { background:#ffffff; border-right:1px solid #dfe7f3; }
    [data-testid="stSidebarNav"] a { border-radius:8px; padding:8px 10px; margin:2px 0; }
    [data-testid="stSidebarNav"] a[aria-current="page"] { background:#edf4ff; color:#1e5bdb; font-weight:700; }
    .global-header { background:linear-gradient(135deg,#12233f,#1e5bdb); color:white;
                     border-radius:10px; padding:12px 16px; margin:0 0 12px 0; }
    .global-header h1 { color:white; font-size:23px; margin:0 0 2px 0; }
    .global-header .subtitle { color:#dbe8ff; font-size:13px; }
    .header-status { display:flex; gap:18px; align-items:center; margin-top:8px;
                     color:#edf4ff; font-size:12px; flex-wrap:wrap; }
    .sim-label { background:#edf4ff; color:#174c9c; border:1px solid #bdcff0; border-radius:8px;
                 padding:8px 12px; font-weight:700; margin-bottom:12px; }
    [data-testid="stMetric"] { background:white; border:1px solid #dfe7f3; border-radius:10px;
                               padding:14px; box-shadow:0 2px 8px rgba(18,35,63,.04); }
    .status-open { color:#c14b36; } .status-healthy { color:#18835a; }
    </style>
    """,
    unsafe_allow_html=True,
)


def database() -> Database:
    return Database()


def load_persisted_session(source: str) -> None:
    db = database()
    monitor = st.session_state.monitor
    events: list[AuthEvent] = []
    for row in db.get_events():
        if source == "synthetic" and row["source"] != "synthetic":
            continue
        timestamp = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        events.append(AuthEvent(
            event_id=row["event_id"],
            timestamp=timestamp.astimezone(timezone.utc),
            username=row["username"],
            source_ip=row["source_ip"],
            location=row["location"],
            device=row["device"],
            status=row["status"],
            source=row["source"],
            ground_truth=row["ground_truth"],
            protocol=row["protocol"] if "protocol" in row.keys() else "HTTPS",
        ))
    monitor["events"] = events
    monitor["processed_ids"] = {event.event_id for event in events}
    alerts: list[Alert] = []
    for row in db.get_alerts():
        findings = []
        for item in json.loads(row["findings_json"]):
            findings.append(Finding(
                rule_name=item["rule_name"],
                severity=item["severity"],
                risk_points=item["risk_points"],
                explanation=item["explanation"],
                evidence=tuple(item["evidence"]),
                event_ids=tuple(item["event_ids"]),
            ))
        timestamp = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        alerts.append(Alert(
            alert_id=row["alert_id"],
            event_id=row["event_id"],
            username=row["username"],
            timestamp=timestamp.astimezone(timezone.utc),
            risk_score=row["risk_score"],
            severity=row["severity"],
            findings=tuple(findings),
        ))
    monitor["alerts"] = alerts


def initialize_state() -> None:
    if "monitor" not in st.session_state:
        st.session_state.monitor = {
            "mode": "Demo Replay",
            "scenario": "Brute-force attack simulation",
            "events": [],
            "alerts": [],
            "processed_ids": set(),
            "cursor": 0,
            "stream_index": 0,
            "stream_rng": random.Random(20261220),
            "pending": [],
            "monitor_key": None,
            "status": "Ready",
            "last_event": None,
            "last_alert_notification": None,
            "notifications": [],
        }
    if "settings" not in st.session_state:
        db = database()
        st.session_state.settings = {
            "refresh_interval": int(db.get_setting("refresh_interval", "2")),
            "brute_force_threshold": int(db.get_setting("brute_force_threshold", "5")),
            "spray_threshold": int(db.get_setting("spray_threshold", "5")),
            "window_minutes": int(db.get_setting("window_minutes", "10")),
            "notifications_enabled": db.get_setting("notifications_enabled", "true") == "true",
        }


initialize_state()


def set_monitor_source(mode: str, scenario: str, upload_name: str | None, upload_bytes: bytes | None) -> None:
    digest = hashlib.sha256(upload_bytes).hexdigest() if upload_bytes else "empty"
    key = "|".join((mode, scenario, upload_name or "", digest))
    monitor = st.session_state.monitor
    if monitor["monitor_key"] == key:
        return
    monitor["monitor_key"] = key
    monitor["mode"] = mode
    monitor["scenario"] = scenario
    monitor["events"] = []
    monitor["alerts"] = []
    monitor["processed_ids"] = set()
    monitor["cursor"] = 0
    monitor["stream_index"] = 0
    monitor["stream_rng"] = random.Random(20261220)
    monitor["pending"] = []
    monitor["status"] = "Ready"
    monitor["last_event"] = None
    database().save_setting("data_source", mode)
    if mode == "Demo Replay":
        events, errors = normalize_events(generate_scenario(scenario), "synthetic")
        monitor["pending"] = events
        monitor["status"] = "Running" if not errors else "Input warning"
        monitor["errors"] = errors
        bootstrap_count = min(24, len(events))
        for event in events[:bootstrap_count]:
            process_event(event)
            monitor["cursor"] += 1
        monitor["status"] = "Running" if monitor["cursor"] < len(events) else "Completed"
    elif mode == "Synthetic Stream":
        monitor["pending"] = []
        monitor["status"] = "Running"
        for index in range(24):
            record = generate_stream_event(index, monitor["stream_rng"])
            events, errors = normalize_events([record], "synthetic")
            if events:
                process_event(events[0])
            monitor["stream_index"] = index + 1
        if errors:
            monitor["errors"] = errors
    elif mode == "Uploaded Log Analysis":
        if upload_bytes and upload_name:
            try:
                events, errors = parse_uploaded_log(upload_name, upload_bytes)
                monitor["pending"] = events
                monitor["status"] = "Analyzed" if events else "Waiting"
                monitor["errors"] = errors
            except ValueError as exc:
                monitor["pending"] = []
                monitor["status"] = "Invalid input"
                monitor["errors"] = [str(exc)]
        else:
            monitor["pending"] = []
            monitor["status"] = "Waiting for upload"


def process_event(event: AuthEvent) -> Alert | None:
    monitor = st.session_state.monitor
    if event.event_id in monitor["processed_ids"]:
        return None
    settings = st.session_state.settings
    findings = detect_event(
        event,
        monitor["events"],
        brute_force_threshold=settings["brute_force_threshold"],
        spray_user_threshold=settings["spray_threshold"],
        window_minutes=settings["window_minutes"],
    )
    alert = build_alert(event, findings)
    monitor["events"].append(event)
    monitor["processed_ids"].add(event.event_id)
    monitor["last_event"] = event
    database().save_events([event])
    if alert:
        monitor["alerts"].append(alert)
        database().save_alert(alert)
        if (
            alert.severity == "Critical"
            and settings["notifications_enabled"]
            and monitor["last_alert_notification"] != alert.alert_id
        ):
            st.toast(
                "{}: {} - {}".format(alert.severity, alert.username, ", ".join(
                    finding.rule_name for finding in alert.findings
                )),
                icon="!",
            )
            monitor["last_alert_notification"] = alert.alert_id
            monitor["notifications"].append({
                "id": alert.alert_id,
                "timestamp": alert.timestamp.isoformat(),
                "title": "{} security alert".format(alert.severity),
                "message": "{} · risk {}".format(alert.username, alert.risk_score),
            })
            database().save_notification(
                alert.alert_id,
                alert.alert_id,
                alert.timestamp.isoformat(),
                "{} security alert".format(alert.severity),
                "{} · risk {}".format(alert.username, alert.risk_score),
            )
        if (
            alert.severity in ("Critical", "High")
            and settings["notifications_enabled"]
        ):
            notification_payload = json.dumps({
                "id": alert.alert_id,
                "title": "{} security alert".format(alert.severity),
                "body": "{}: {} · risk {}".format(
                    alert.username,
                    ", ".join(finding.rule_name for finding in alert.findings),
                    alert.risk_score,
                ),
            })
            components.html(
                """
                <script>
                const payload = __PAYLOAD__;
                if ("Notification" in window) {
                  if (Notification.permission === "granted") {
                    const key = "sentineliq-" + payload.id;
                    if (!localStorage.getItem(key)) {
                      new Notification(payload.title, {body: payload.body});
                      localStorage.setItem(key, "notified");
                    }
                  }
                }
                </script>
                """.replace("__PAYLOAD__", notification_payload),
                height=0,
            )
    return alert


def advance_monitor() -> None:
    monitor = st.session_state.monitor
    mode = monitor["mode"]
    if mode == "Demo Replay":
        cursor = monitor["cursor"]
        if cursor < len(monitor["pending"]):
            process_event(monitor["pending"][cursor])
            monitor["cursor"] = cursor + 1
        monitor["status"] = "Running" if monitor["cursor"] < len(monitor["pending"]) else "Completed"
    elif mode == "Synthetic Stream":
        index = monitor["stream_index"]
        record = generate_stream_event(index, monitor["stream_rng"])
        events, errors = normalize_events([record], "synthetic")
        if events:
            process_event(events[0])
        monitor["stream_index"] = index + 1
        monitor["status"] = "Running"
        if errors:
            monitor["errors"] = errors
    else:
        for event in monitor["pending"]:
            process_event(event)
        monitor["pending"] = []
        monitor["status"] = "Analyzed"


def event_table(events: list[AuthEvent], alerts: list[Alert]) -> pd.DataFrame:
    detection: dict[str, set[str]] = {}
    risk: dict[str, int] = {}
    for alert in alerts:
        for finding in alert.findings:
            for event_id in finding.event_ids:
                detection.setdefault(event_id, set()).add(finding.rule_name)
                risk[event_id] = max(risk.get(event_id, 0), alert.risk_score)
    rows = []
    for event in reversed(events):
        rows.append({
            "Timestamp": event.timestamp.strftime("%Y-%m-%d %H:%M UTC"),
            "Username": event.username,
            "Source IP": event.source_ip,
            "Location": event.location,
            "Device": event.device,
            "Protocol": event.protocol,
            "Result": event.status.title(),
            "Event type": "Login",
            "Risk score": risk.get(event.event_id, 0),
            "Detection": ", ".join(sorted(detection.get(event.event_id, set()))) or "Normal",
            "Source": "Uploaded log" if event.source == "uploaded" else "Synthetic",
            "Event ID": event.event_id,
        })
    return pd.DataFrame(rows)


def source_label() -> str:
    monitor = st.session_state.monitor
    if monitor["mode"] == "Demo Replay":
        return "Synthetic demo replay — " + monitor["scenario"]
    if monitor["mode"] == "Synthetic Stream":
        return "Synthetic event stream"
    return "Uploaded log — user-supplied data"


def global_header(page_title: str) -> None:
    monitor = st.session_state.monitor
    critical = sum(alert.severity == "Critical" for alert in monitor["alerts"])
    st.markdown(
        '<div class="global-header">'
        '<h1>SentinelIQ</h1>'
        '<div class="subtitle">AI-Powered Cybersecurity Monitoring Platform</div>'
        '<div class="header-status">'
        '<span><strong>Page:</strong> {}</span>'
        '<span><strong>Monitoring:</strong> {}</span>'
        '<span><strong>Data source:</strong> {}</span>'
        '<span><strong>Critical alerts:</strong> {}</span>'
        '</div></div>'.format(
            page_title,
            monitor["status"],
            source_label(),
            critical,
        ),
        unsafe_allow_html=True,
    )


def filter_events_by_time(events: list[AuthEvent]) -> list[AuthEvent]:
    if not events:
        return []
    choice = st.selectbox(
        "Analytics time window",
        ["All available history", "Last 5 minutes", "Last 15 minutes", "Last 1 hour", "Last 24 hours"],
        index=0,
        key="analytics_time_window",
    )
    if choice == "All available history":
        return events
    minutes = {
        "Last 5 minutes": 5,
        "Last 15 minutes": 15,
        "Last 1 hour": 60,
        "Last 24 hours": 1440,
    }[choice]
    latest = max(event.timestamp for event in events)
    cutoff = latest - timedelta(minutes=minutes)
    return [event for event in events if event.timestamp >= cutoff]


def sidebar_status() -> None:
    monitor = st.session_state.monitor
    critical = sum(alert.severity == "Critical" for alert in monitor["alerts"])
    with st.sidebar:
        st.markdown("### SentinelIQ")
        st.caption("Authentication security operations")
        healthy = monitor["status"] in ("Running", "Completed", "Analyzed")
        if healthy:
            st.success("System healthy")
        else:
            st.warning("Status: " + monitor["status"])
        st.caption("Monitoring: **{}**".format(monitor["status"]))
        st.caption("Critical alerts: **{}**".format(critical))
        st.markdown("---")


@st.fragment(run_every=st.session_state.settings["refresh_interval"])
def global_monitoring_fragment() -> None:
    monitor = st.session_state.monitor
    if monitor["mode"] in ("Demo Replay", "Synthetic Stream"):
        advance_monitor()


def security_overview() -> None:
    monitor = st.session_state.monitor
    events = monitor["events"]
    alerts = monitor["alerts"]
    global_header("Security Overview")
    st.markdown('<div class="sim-label">SIMULATED AUTHENTICATION ENVIRONMENT — SYNTHETIC DATA</div>', unsafe_allow_html=True)
    st.caption("Active source: **{}** · Status: **{}**".format(source_label(), monitor["status"]))
    filtered_events = filter_events_by_time(events)

    success = sum(event.status == "success" for event in events)
    failed = sum(event.status == "failed" for event in events)
    suspicious = len({event_id for alert in alerts for finding in alert.findings for event_id in finding.event_ids})
    critical = sum(alert.severity == "Critical" for alert in alerts)
    high = sum(alert.severity == "High" for alert in alerts)
    medium = sum(alert.severity == "Medium" for alert in alerts)
    low = sum(alert.severity == "Low" for alert in alerts)
    high_risk = len({alert.username for alert in alerts if alert.risk_score >= 55})
    devices = len({event.device for event in events})
    ips = len({event.source_ip for event in events})
    users = len({event.username for event in events})
    detection_rate = (suspicious / len(events) * 100) if events else 0.0
    columns = st.columns(4)
    metrics = (
        ("Authentication events", len(events)),
        ("Successful logins", success),
        ("Failed logins", failed),
        ("Suspicious events", suspicious),
        ("Critical alerts", critical),
        ("High-risk accounts", high_risk),
        ("Monitored devices", devices),
        ("Unique source IPs", ips),
        ("Unique users", users),
        ("High alerts", high),
        ("Medium alerts", medium),
        ("Low alerts", low),
        ("Detection rate", "{:.1f}%".format(detection_rate)),
    )
    for index, (label, value) in enumerate(metrics):
        with columns[index % 4]:
            st.metric(label, value)

    chart_left, chart_right = st.columns(2)
    if filtered_events:
        trend = pd.DataFrame([
            {
                "Timestamp": event.timestamp,
                "Result": event.status.title(),
                "Risk score": max(
                    (alert.risk_score for alert in alerts
                     if any(event.event_id in finding.event_ids for finding in alert.findings)),
                    default=0,
                ),
                "Category": "Suspicious"
                if event.event_id in suspicious_event_ids(alerts)
                else "Normal",
            }
            for event in filtered_events
        ])
        grouped = trend.groupby([trend["Timestamp"].dt.floor("5min"), "Result"], as_index=False).size()
        grouped = grouped.rename(columns={"Timestamp": "Timestamp", "size": "Count"})
        chart_left.plotly_chart(
            px.line(grouped, x="Timestamp", y="Count", color="Result", markers=True,
                    title="Successful versus failed login trend",
                    labels={"Timestamp": "Timestamp (UTC)", "Count": "Login events"}),
            width="stretch",
        )
        suspicious_trend = trend.groupby(
            [trend["Timestamp"].dt.floor("5min"), "Category"], as_index=False
        ).size().rename(columns={"size": "Count"})
        chart_right.plotly_chart(
            px.line(suspicious_trend, x="Timestamp", y="Count", color="Category",
                    markers=True, title="Suspicious event trend",
                    labels={"Timestamp": "Timestamp (UTC)", "Count": "Events"}),
            width="stretch",
        )
        risk_chart, account_chart = st.columns(2)
        risk_chart.plotly_chart(
            px.histogram(trend, x="Risk score", nbins=10,
                         title="Risk-score distribution",
                         labels={"Risk score": "Risk score (0-100)", "count": "Events"}),
            width="stretch",
        )
        account_frame = (
            pd.DataFrame([
                {
                    "Username": event.username,
                    "Risk score": max(
                        (alert.risk_score for alert in alerts
                         if any(event.event_id in finding.event_ids for finding in alert.findings)),
                        default=0,
                    ),
                }
                for event in filtered_events
            ])
            .query("`Risk score` > 0")
            .groupby("Username", as_index=False)["Risk score"].max()
            .sort_values("Risk score", ascending=False)
            .head(10)
        )
        if account_frame.empty:
            account_chart.info("No suspicious accounts in this time window.")
        else:
            account_chart.plotly_chart(
                px.bar(account_frame, x="Risk score", y="Username", orientation="h",
                       title="Top suspicious accounts",
                       labels={"Risk score": "Maximum risk score"}),
                width="stretch",
            )
        ip_chart, attack_chart = st.columns(2)
        suspicious_events = [
            event for event in filtered_events
            if event.event_id in suspicious_event_ids(alerts)
        ]
        ip_frame = pd.DataFrame(
            [{"Source IP": event.source_ip} for event in suspicious_events]
        )
        if ip_frame.empty:
            ip_chart.info("No suspicious source IPs in this time window.")
        else:
            ip_frame = ip_frame.value_counts().rename("Events").reset_index()
            ip_chart.plotly_chart(
                px.bar(ip_frame, x="Events", y="Source IP", orientation="h",
                       title="Top suspicious source IP addresses"),
                width="stretch",
            )
        attack_frame = pd.DataFrame([
            {"Attack type": finding.rule_name}
            for alert in alerts
            for finding in alert.findings
            if any(event.event_id in finding.event_ids for event in filtered_events)
        ])
        if attack_frame.empty:
            attack_chart.info("No attack-rule matches in this time window.")
        else:
            attack_frame = attack_frame.value_counts().rename("Alerts").reset_index()
            attack_chart.plotly_chart(
                px.bar(attack_frame, x="Attack type", y="Alerts",
                       title="Threat distribution by attack type"),
                width="stretch",
            )
    else:
        chart_left.info("No authentication activity available yet.")
        chart_right.info("No threat distribution available yet.")
    if alerts:
        severity = pd.DataFrame([{"Severity": alert.severity} for alert in alerts])
        severity = severity.value_counts().rename("Alerts").reset_index()
        st.plotly_chart(px.bar(severity, x="Severity", y="Alerts", title="Threat severity distribution"),
                        width="stretch")
        st.subheader("Recent security alerts")
        st.dataframe(pd.DataFrame([
            {
                "Timestamp": alert.timestamp.strftime("%Y-%m-%d %H:%M UTC"),
                "User": alert.username,
                "Severity": alert.severity,
                "Category": ", ".join(finding.rule_name for finding in alert.findings),
                "Risk": alert.risk_score,
            }
            for alert in reversed(alerts[-10:])
        ]), width="stretch", hide_index=True)
    else:
        st.info("No security alerts have been generated by the detection rules.")
    st.subheader("Recent authentication activity")
    table = event_table(events, alerts)
    if table.empty:
        st.info("No authentication activity available yet.")
    else:
        st.dataframe(table.head(10), width="stretch", hide_index=True)


def suspicious_event_ids(alerts: list[Alert]) -> set[str]:
    return {
        event_id
        for alert in alerts
        for finding in alert.findings
        for event_id in finding.event_ids
    }


def live_monitoring() -> None:
    monitor = st.session_state.monitor
    global_header("Live Monitoring")
    mode = st.radio(
        "Data source",
        ("Demo Replay", "Synthetic Stream", "Uploaded Log Analysis"),
        index=("Demo Replay", "Synthetic Stream", "Uploaded Log Analysis").index(monitor["mode"]),
        horizontal=True,
    )
    scenario = monitor["scenario"]
    upload = None
    if mode == "Demo Replay":
        scenario = st.selectbox("Demonstration scenario", SCENARIOS,
                                index=SCENARIOS.index(monitor["scenario"]))
    if mode == "Uploaded Log Analysis":
        upload = st.file_uploader("Upload authentication log", type=["csv", "json"])
        st.caption("Only use authorized, non-sensitive CSV or JSON records.")
    upload_name = upload.name if upload else None
    upload_bytes = upload.getvalue() if upload else None
    set_monitor_source(mode, scenario, upload_name, upload_bytes)

    @st.fragment(run_every=st.session_state.settings["refresh_interval"] if mode != "Uploaded Log Analysis" else None)
    def refresh_events() -> None:
        st.markdown('<div class="sim-label">SIMULATED AUTHENTICATION ENVIRONMENT — SYNTHETIC DATA</div>', unsafe_allow_html=True)
        st.caption("Source: **{}** · Status: **{}** · Events: **{}**".format(
            source_label(), monitor["status"], len(monitor["events"])
        ))
        filtered_events = filter_events_by_time(monitor["events"])
        table = event_table(filtered_events, monitor["alerts"])
        if table.empty:
            st.info("No authentication activity available yet.")
        else:
            st.dataframe(table, width="stretch", hide_index=True)

    refresh_events()


def alert_centre() -> None:
    monitor = st.session_state.monitor
    global_header("Alert Centre")
    alerts = monitor["alerts"]
    search = st.text_input("Search alerts")
    severity = st.multiselect("Severity", ["Critical", "High", "Medium", "Low"], default=["Critical", "High", "Medium", "Low"])
    visible = [
        alert for alert in alerts
        if alert.severity in severity
        and (not search or search.lower() in (alert.username + " " + " ".join(f.rule_name for f in alert.findings)).lower())
    ]
    counts = {name: sum(alert.severity == name for alert in alerts) for name in ("Critical", "High", "Medium", "Low")}
    columns = st.columns(4)
    for index, name in enumerate(("Critical", "High", "Medium", "Low")):
        columns[index].metric(name + " alerts", counts[name])
    if not visible:
        st.info("No alerts match the current filter.")
        return
    db = database()
    db_rows = {row["alert_id"]: row for row in db.get_alerts()}
    for alert in reversed(visible):
        row = db_rows.get(alert.alert_id, {})
        with st.expander("{} · {} · risk {} · {}".format(
            alert.severity, alert.username, alert.risk_score,
            alert.timestamp.strftime("%Y-%m-%d %H:%M UTC")
        ), expanded=False):
            st.write("**Event ID:** " + alert.event_id)
            for finding in alert.findings:
                st.markdown("**{}** — {}".format(finding.rule_name, finding.explanation))
                for evidence in finding.evidence:
                    st.write("- " + evidence)
            status = st.selectbox("Alert status", ["Open", "Investigating", "Resolved", "Closed"],
                                  index=["Open", "Investigating", "Resolved", "Closed"].index(row.get("status", "Open")),
                                  key="status-" + alert.alert_id)
            classification = st.selectbox("Classification", ["", "True positive", "False positive", "Needs review"],
                                          index=max(0, ["", "True positive", "False positive", "Needs review"].index(row.get("classification") or "")),
                                          key="class-" + alert.alert_id)
            feedback = st.text_area("Analyst feedback", row.get("feedback") or "",
                                    key="feedback-" + alert.alert_id)
            if st.button("Save workflow", key="save-" + alert.alert_id):
                db.update_alert(alert.alert_id, status, classification or None, feedback)
                st.success("Alert workflow saved.")


def threat_detection() -> None:
    global_header("Threat Detection")
    rules = (
        ("Brute-force login", "Repeated failures for one account and source IP.",
         "5 failures within 10 minutes.", "Investigate the account and source IP; review account lockout."),
        ("Password spraying", "One source IP tries several usernames.",
         "5 usernames within 10 minutes.", "Block or challenge the source IP; review targeted accounts."),
        ("Distributed brute force", "One account receives failures from several IP addresses.",
         "3 source IPs in the configured window.", "Correlate source networks and protect the account."),
        ("Unusual login time", "Login occurs during quiet hours.",
         "00:00–04:59 UTC.", "Verify whether the activity matches the user's normal schedule."),
        ("Unfamiliar device", "Successful login uses a device not previously seen.",
         "Device is absent from the user's history.", "Require a second check and confirm device ownership."),
        ("Suspicious location change", "A short-time location change is detected.",
         "Different location within 6 hours.", "Confirm travel and inspect the related authentication events."),
        ("Privileged account anomaly", "Activity involves a privileged account.",
         "Account name matches privileged-name policy.", "Prioritize account review and enforce stronger controls."),
    )
    alerts = st.session_state.monitor["alerts"]
    for title, what, trigger, action in rules:
        count = sum(
            finding.rule_name.lower().replace("-", " ") in title.lower()
            or title.lower() in finding.rule_name.lower()
            for alert in alerts for finding in alert.findings
        )
        with st.expander("{} · {} actual detection(s)".format(title, count)):
            st.write("**What happened?** " + what)
            st.write("**Why suspicious?** " + trigger)
            st.write("**Which events?** Linked evidence and event IDs are available in Alert Centre.")
            st.write("**Risk score:** Rule-based 0–100, reported in the originating alert.")
            st.write("**Analyst action:** " + action)


def user_behaviour() -> None:
    events = st.session_state.monitor["events"]
    alerts = st.session_state.monitor["alerts"]
    global_header("User Behaviour")
    if not events:
        st.info("No authentication activity available yet.")
        return
    df = event_table(events, alerts)
    users = sorted(df["Username"].unique())
    selected = st.selectbox("Fictional username", users)
    user_events = [event for event in events if event.username == selected]
    successful = sum(event.status == "success" for event in user_events)
    failed = sum(event.status == "failed" for event in user_events)
    risk = len({alert.alert_id for alert in alerts if alert.username == selected}) * 25
    risk = min(100, risk)
    columns = st.columns(4)
    for column, label, value in zip(columns, ("Attempts", "Successful", "Failed", "Behaviour risk"),
                                    (len(user_events), successful, failed, risk)):
        column.metric(label, value)
    st.write("Known devices: " + ", ".join(sorted({event.device for event in user_events})) )
    st.write("Known locations: " + ", ".join(sorted({event.location for event in user_events})) )
    timeline = pd.DataFrame([
        {"Timestamp": event.timestamp, "Status": event.status.title()}
        for event in user_events
    ])
    st.plotly_chart(px.scatter(timeline, x="Timestamp", y="Status", color="Status",
                               title="User activity timeline"),
                    width="stretch")


def assets_devices() -> None:
    events = st.session_state.monitor["events"]
    alerts = st.session_state.monitor["alerts"]
    global_header("Assets & Devices")
    if not events:
        st.info("No authentication activity available yet.")
        return
    devices = sorted({event.device for event in events})
    ips = sorted({event.source_ip for event in events})
    search = st.text_input("Filter devices or IP addresses")
    filtered_devices = [device for device in devices if not search or search.lower() in device.lower()]
    risk_by_device = {
        event.device: sum(alert.risk_score for alert in alerts if any(
            event.event_id in finding.event_ids
            for finding in alert.findings
        ))
        for event in events
    }
    rows = []
    for device in filtered_devices:
        device_events = [event for event in events if event.device == device]
        rows.append({
            "Device": device,
            "Users": ", ".join(sorted({event.username for event in device_events})),
            "Source IPs": ", ".join(sorted({event.source_ip for event in device_events})),
            "Events": len(device_events),
            "Last observed": max(event.timestamp for event in device_events).strftime("%Y-%m-%d %H:%M UTC"),
            "Risk": "High" if risk_by_device.get(device, 0) >= 55 else "Medium" if risk_by_device.get(device, 0) > 0 else "Low",
        })
    st.subheader("Observed devices")
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
    st.subheader("Observed source IP addresses")
    st.write(", ".join(ips))
    st.caption("These are synthetic or uploaded authentication observations, not verified network asset discovery.")


def vulnerabilities() -> None:
    global_header("Vulnerabilities")
    alerts = st.session_state.monitor["alerts"]
    if not alerts:
        st.info("No authentication weakness findings are available yet.")
        return
    remediation = {
        "Brute force": "Apply rate limits and account lockout controls.",
        "Password spraying": "Review source-IP controls and MFA coverage.",
        "Distributed brute force": "Correlate source networks and protect the account.",
        "Unusual login time": "Confirm user working patterns and require challenge.",
        "Unfamiliar device": "Confirm the device and require additional verification.",
        "Suspicious location change": "Verify travel and inspect recent account activity.",
        "Privileged account anomaly": "Prioritize privileged-account review and MFA.",
    }
    rows = []
    for alert in reversed(alerts):
        for finding in alert.findings:
            rows.append({
                "Finding": finding.rule_name,
                "Severity": alert.severity,
                "Affected account": alert.username,
                "Evidence": " | ".join(finding.evidence),
                "Risk explanation": finding.explanation,
                "Recommended remediation": remediation.get(finding.rule_name, "Investigate the activity."),
                "Status": "Open",
            })
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
    st.caption("These findings indicate authentication risk; they are not verified software vulnerabilities, CVEs, or CVSS scores.")


def incident_investigation() -> None:
    global_header("Incident Investigation")
    incidents = correlate_alerts(st.session_state.monitor["alerts"])
    if not incidents:
        st.info("No correlated incidents are available yet.")
        return
    options = {item["incident_id"]: item for item in incidents}
    selected = st.selectbox("Incident", list(options))
    incident = options[selected]
    if "incident_status" not in st.session_state:
        st.session_state.incident_status = {}
    if "incident_notes" not in st.session_state:
        st.session_state.incident_notes = {}
    columns = st.columns(4)
    columns[0].metric("Severity", incident["severity"])
    columns[1].metric("Affected users", len(incident["affected_users"]))
    columns[2].metric("Source IPs", len(incident["source_ips"]))
    columns[3].metric("Related events", len(incident["event_ids"]))
    st.write("**Detection reasons:** " + ", ".join(incident["reasons"]))
    st.write("**Affected users:** " + ", ".join(incident["affected_users"]))
    st.write("**Source IPs:** " + (", ".join(incident["source_ips"]) or "Not separately identified"))
    st.write("**Related event IDs:** " + ", ".join(incident["event_ids"]))
    st.subheader("Incident timeline")
    st.dataframe(pd.DataFrame(incident["timeline"]), width="stretch", hide_index=True)
    status = st.selectbox("Incident status", ["Open", "Investigating", "Resolved", "Closed"],
                          index=["Open", "Investigating", "Resolved", "Closed"].index(
                              st.session_state.incident_status.get(selected, "Open")
                          ))
    notes = st.text_area("Investigation notes", st.session_state.incident_notes.get(selected, ""))
    if st.button("Save incident"):
        st.session_state.incident_status[selected] = status
        st.session_state.incident_notes[selected] = notes
        incident["status"] = status
        incident["notes"] = notes
        database().save_incident(incident)
        st.success("Incident updated.")


def ai_analysis() -> None:
    global_header("AI Analysis")
    model = analyze_events(st.session_state.monitor["events"])
    st.metric("Model status", model["status"])
    st.write(model["message"])
    if not model["trained"]:
        st.info("The model is not trained. It is not acceptable to claim ML anomaly accuracy at this stage.")
        return
    events = st.session_state.monitor["events"]
    frame = pd.DataFrame([
        {
            "Event ID": event.event_id,
            "Anomaly score": model["scores"][index],
            "Classification": "Anomalous" if model["labels"][index] == -1 else "Normal",
        }
        for index, event in enumerate(events)
    ])
    st.metric("Anomalous events", model["anomalous"])
    st.plotly_chart(px.histogram(frame, x="Anomaly score", color="Classification",
                                 title="ML anomaly-score distribution"),
                    width="stretch")
    st.dataframe(frame, width="stretch", hide_index=True)
    st.caption("Isolation Forest scores are anomaly indicators, not confirmed attack probabilities.")
    st.subheader("Rule-based versus ML detection")
    rule_ids = suspicious_event_ids(st.session_state.monitor["alerts"])
    comparison = pd.DataFrame([
        {
            "Event ID": event.event_id,
            "Rule detection": "Flagged" if event.event_id in rule_ids else "Normal",
            "ML detection": "Anomalous" if model["labels"][index] == -1 else "Normal",
        }
        for index, event in enumerate(events)
    ])
    st.dataframe(comparison, width="stretch", hide_index=True)


def performance_evaluation() -> None:
    global_header("Performance & Evaluation")
    events = st.session_state.monitor["events"]
    if not events or not any(event.ground_truth for event in events):
        st.info("No labelled synthetic evaluation dataset is loaded.")
        return
    suspicious_ids = suspicious_event_ids(st.session_state.monitor["alerts"])
    tp = fp = tn = fn = 0
    scenario_rows = {}
    for event in events:
        positive = event.ground_truth not in (None, "normal")
        predicted = event.event_id in suspicious_ids
        if positive and predicted:
            tp += 1
        elif not positive and predicted:
            fp += 1
        elif not positive:
            tn += 1
        else:
            fn += 1
        label = event.ground_truth or "normal"
        row = scenario_rows.setdefault(label, [0, 0, 0, 0])
        if positive and predicted:
            row[0] += 1
        elif not positive and predicted:
            row[1] += 1
        elif not positive:
            row[2] += 1
        else:
            row[3] += 1
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    accuracy = (tp + tn) / max(1, tp + fp + tn + fn)
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    false_positive_rate = fp / (fp + tn) if fp + tn else 0.0
    columns = st.columns(5)
    for column, label, value in zip(columns,
                                    ("Accuracy", "Precision", "Recall", "F1-score", "False-positive rate"),
                                    (accuracy, precision, recall, f1, false_positive_rate)):
        column.metric(label, "{:.1%}".format(value))
    st.subheader("Confusion matrix")
    st.dataframe(pd.DataFrame(
        [[tn, fp], [fn, tp]],
        index=["Actual normal", "Actual suspicious"],
        columns=["Predicted normal", "Predicted suspicious"],
    ), width="stretch")
    st.subheader("Scenario-wise evaluation")
    rows = []
    for label, (scenario_tp, scenario_fp, scenario_tn, scenario_fn) in scenario_rows.items():
        scenario_precision = scenario_tp / (scenario_tp + scenario_fp) if scenario_tp + scenario_fp else 0.0
        scenario_recall = scenario_tp / (scenario_tp + scenario_fn) if scenario_tp + scenario_fn else 0.0
        rows.append({"Label": label, "TP": scenario_tp, "FP": scenario_fp,
                     "TN": scenario_tn, "FN": scenario_fn,
                     "Precision": round(scenario_precision, 3), "Recall": round(scenario_recall, 3)})
    st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)


def reports_exports() -> None:
    global_header("Reports & Exports")
    monitor = st.session_state.monitor
    incidents = correlate_alerts(monitor["alerts"])
    columns = st.columns(3)
    columns[0].download_button(
        "Download authentication events CSV",
        data=csv_events(monitor["events"]),
        file_name="sentineliq_authentication_events.csv",
        mime="text/csv",
    )
    columns[1].download_button(
        "Download alert report CSV",
        data=csv_alerts(monitor["alerts"]),
        file_name="sentineliq_alerts.csv",
        mime="text/csv",
    )
    incident_rows = []
    for incident in incidents:
        incident_rows.append({
            "incident_id": incident["incident_id"],
            "title": incident["title"],
            "severity": incident["severity"],
            "affected_users": " | ".join(incident["affected_users"]),
            "source_ips": " | ".join(incident["source_ips"]),
            "event_ids": " | ".join(incident["event_ids"]),
            "reasons": " | ".join(incident["reasons"]),
            "status": incident["status"],
        })
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=[
        "incident_id", "title", "severity", "affected_users", "source_ips", "event_ids", "reasons", "status"
    ])
    writer.writeheader()
    writer.writerows(incident_rows)
    columns[2].download_button(
        "Download incident report CSV",
        data=buffer.getvalue().encode("utf-8"),
        file_name="sentineliq_incidents.csv",
        mime="text/csv",
    )
    st.subheader("Executive PDF summary")
    if st.button("Generate PDF"):
        try:
            pdf = pdf_executive_summary(monitor["events"], monitor["alerts"], incidents)
            st.download_button(
                "Download executive PDF",
                data=pdf,
                file_name="sentineliq_executive_summary.pdf",
                mime="application/pdf",
            )
        except RuntimeError as exc:
            st.error(str(exc))


def settings_page() -> None:
    global_header("Settings")
    settings = st.session_state.settings
    db = database()
    st.subheader("Monitoring")
    source = st.selectbox(
        "Dataset source",
        ("Demo Replay", "Synthetic Stream", "Uploaded Log Analysis"),
        index=("Demo Replay", "Synthetic Stream", "Uploaded Log Analysis").index(
            st.session_state.monitor["mode"]
        ),
    )
    refresh = st.slider("Synthetic refresh interval (seconds)", 1, 10, settings["refresh_interval"])
    st.subheader("Detection thresholds")
    brute = st.slider("Brute-force failed attempts", 3, 10, settings["brute_force_threshold"])
    spray = st.slider("Password-spray distinct users", 3, 10, settings["spray_threshold"])
    window = st.slider("Detection window (minutes)", 5, 60, settings["window_minutes"])
    st.subheader("Desktop notifications")
    notifications_enabled = st.toggle(
        "Enable in-dashboard critical-alert notifications",
        settings["notifications_enabled"],
    )
    st.caption("Browser and operating-system permission restrictions are handled gracefully. No email or Telegram integration is added.")
    components.html(
        """
        <div style="font-family:sans-serif">
          <button id="notify" style="padding:8px 12px;border-radius:6px;border:1px solid #1e5bdb;background:#fff;color:#1e5bdb">
            Ask browser for notification permission
          </button>
          <span id="status" style="margin-left:10px;color:#445"></span>
        </div>
        <script>
          const status = document.getElementById("status");
          const update = () => status.textContent = "Notification permission: " + (("Notification" in window) ? Notification.permission : "unsupported");
          update();
          document.getElementById("notify").onclick = async () => {
            if ("Notification" in window) {
              await Notification.requestPermission();
              update();
            }
          };
        </script>
        """,
        height=55,
    )
    st.subheader("Database and application health")
    st.write("SQLite database: **{}**".format(db.path))
    st.write("Database path exists: **{}**".format("Yes" if db.path.exists() else "No"))
    st.write("Dataset source: **{}**".format(source_label()))
    st.write("Notification history entries: **{}**".format(len(st.session_state.monitor["notifications"])))
    if st.button("Save settings"):
        settings.update({
            "refresh_interval": refresh,
            "brute_force_threshold": brute,
            "spray_threshold": spray,
            "window_minutes": window,
            "notifications_enabled": notifications_enabled,
        })
        for key, value in (
            ("refresh_interval", str(refresh)),
            ("brute_force_threshold", str(brute)),
            ("spray_threshold", str(spray)),
            ("window_minutes", str(window)),
            ("notifications_enabled", "true" if notifications_enabled else "false"),
        ):
            db.save_setting(key, value)
        st.session_state.monitor["mode"] = source
        st.session_state.monitor["monitor_key"] = None
        st.success("Settings saved and connected to detection and refresh behaviour.")


def notification_centre() -> None:
    monitor = st.session_state.monitor
    st.markdown('<div class="hero"><h2>Notification Centre</h2><div>Critical-alert fallback history</div></div>', unsafe_allow_html=True)
    notifications = monitor["notifications"]
    if not notifications:
        st.info("No critical alert notifications have been generated.")
        return
    st.dataframe(pd.DataFrame(reversed(notifications)), width="stretch", hide_index=True)


sidebar_status()

pages = [
    st.Page(security_overview, title="Security Overview", icon=":material/dashboard:", default=True),
    st.Page(live_monitoring, title="Live Monitoring", icon=":material/sensors:"),
    st.Page(alert_centre, title="Alert Centre", icon=":material/crisis_alert:"),
    st.Page(threat_detection, title="Threat Detection", icon=":material/radar:"),
    st.Page(user_behaviour, title="User Behaviour", icon=":material/person_search:"),
    st.Page(assets_devices, title="Assets & Devices", icon=":material/devices:"),
    st.Page(vulnerabilities, title="Vulnerabilities", icon=":material/security:"),
    st.Page(incident_investigation, title="Incident Investigation", icon=":material/travel_explore:"),
    st.Page(ai_analysis, title="AI Analysis", icon=":material/psychology:"),
    st.Page(performance_evaluation, title="Performance & Evaluation", icon=":material/monitoring:"),
    st.Page(reports_exports, title="Reports & Exports", icon=":material/summarize:"),
    st.Page(settings_page, title="Settings", icon=":material/settings:"),
]

navigation = st.navigation(pages, position="sidebar", expanded=True)

set_monitor_source(
    st.session_state.monitor["mode"],
    st.session_state.monitor["scenario"],
    None,
    None,
)

global_monitoring_fragment()
navigation.run()
