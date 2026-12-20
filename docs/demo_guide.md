# Judge demonstration

Start the app with `streamlit run app.py`. The default page is Security Overview
and Demo Replay begins automatically; no play/pause button is required.

The persistent left sidebar opens dedicated pages for monitoring, alerts,
threat detection, users, assets, vulnerabilities, incident investigation,
AI analysis, evaluation, reports, and settings.

The compact global header remains visible across navigation. Use the
`Analytics time window` control to compare All available history, 5 minutes,
15 minutes, 1 hour, or 24 hours. Activity charts use actual event timestamps
and do not create values for missing periods.

## Reproducible scenarios

Choose a scenario in the sidebar. Each replay is reset when its source or
scenario changes.

| Scenario | Expected result |
|---|---|
| Normal login activity | 120 deterministic normal-like events and no attack-rule alerts |
| Brute-force attack simulation | 120 events with a repeated-failure cluster, spraying, distributed failures, and privileged activity |
| Suspicious location and device activity | 120 events with an unfamiliar-phone and location-change sequence |

The stream mode advances at the chosen interval. Its deterministic sequence
includes the same brute-force and location/device patterns. Alerts and toast
notifications appear only when the rule engine produces findings.

## Uploaded logs

Select Uploaded Log Analysis and upload a CSV or JSON event list. Required event
fields are `timestamp`, `username`, `source_ip`, `location`, `device`, and
`status`; `ip` and `login_status` are accepted aliases. Timestamps are
normalized to UTC. The dashboard identifies imported records as user-supplied.

Use only authorized, non-sensitive test data. Never upload passwords, OTPs,
PINs, tokens, secrets, or confidential evidence; such fields are rejected.

