# SentinelIQ — FOR04 Cybercrime Log Anomaly Detector

Authentication monitoring for transparent, fictional demonstrations and
user-supplied log analysis. The built-in examples do not monitor a real network
and contain no real account credentials.

The official FOR04 statement describes suspicious account access hidden among
ordinary logins. Its suggested features are synthetic login-log analysis,
anomaly scoring, identification of unusual attempts or location changes, and
false-positive evaluation. The hackathon guide describes those features as
guidance rather than a mandatory checklist; see
[`docs/compliance_matrix.md`](docs/compliance_matrix.md) for what this prototype
implements and what remains incomplete.

## What is included

- **Demo Replay** starts automatically with a reproducible synthetic scenario.
- Demo Replay contains 120 deterministic fictional events with protocols,
  normal activity, repeated failures, password spraying, distributed attacks,
  unfamiliar devices, location changes, and privileged-account activity.
- **Synthetic Stream** produces fictional login events at a selectable refresh interval.
- **Uploaded Log Analysis** accepts CSV and JSON and uses the same validation and
  rule engine as the synthetic sources.
- A persistent 12-page Streamlit sidebar: Security Overview, Live Monitoring,
  Alert Centre, Threat Detection, User Behaviour, Assets & Devices,
  Vulnerabilities, Incident Investigation, AI Analysis, Performance & Evaluation,
  Reports & Exports, and Settings.
- Evidence-backed brute-force, distributed brute-force, password-spraying,
  unusual-time, unfamiliar-device, privileged-account, and suspicious-location rules.
- Risk scores and dashboard notifications are created only from actual rule matches.
- Duplicate event IDs are processed once per monitoring session.
- SQLite persistence for events, alerts, settings, incidents, and notification history.
- Alert workflow feedback, incident status/notes, Isolation Forest analysis,
  labelled rule evaluation, and CSV/PDF exports.

All built-in accounts, locations, and devices are fictional. Source IPs use
documentation-only address ranges. Uploaded records are clearly identified as
user-supplied rather than synthetic. Only upload authorized, non-sensitive
events; never include passwords, OTPs, PINs, tokens, secrets, or confidential
evidence. The importer rejects files with those fields.

## Run locally

Python 3.11 or newer is recommended.

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
py -3.13 -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501
```

Open `http://localhost:8501` or `http://127.0.0.1:8501`. HTTPS is not required
for local development. No port 8501 process should be left running before
starting SentinelIQ; if needed, stop the existing process, then launch again.

The app is designed for local, offline demonstrations after dependencies have
been installed. No external API or credentials are required.

## Deploy publicly

For a free public HTTPS demonstration, use the configured **Render Python Web
Service** in [`render.yaml`](render.yaml). Beginner deployment steps, platform
comparison, and troubleshooting are in [`docs/deployment.md`](docs/deployment.md).
The free service's local SQLite file is ephemeral and may reset after idle
spin-down, restart, or redeploy. A persistent disk requires a paid Render plan.

## Try the three data sources

1. **Demo Replay** is the default. Choose Normal login activity,
   Brute-force attack simulation, or Suspicious location and device activity.
   The feed advances automatically. The normal scenario raises no alerts; the
   attack scenarios raise alerts only when rules match processed events.
2. Select **Synthetic Stream** to continuously generate fictional events. The
   generator repeats reproducible normal, brute-force, and location/device patterns.
3. Select **Uploaded Log Analysis**, then choose a `.csv` or `.json` file.
   Required fields are `timestamp`, `username`, `source_ip` (or `ip`),
   `location`, `device`, and `status` (or `login_status`). Timestamps should be
   ISO-8601; naive timestamps are interpreted as UTC. Duplicate event IDs are
   skipped and reported.

## Test

```powershell
pytest -q
```

## Important limitations

This is a local demonstration, not production monitoring or an authentication
provider integration. Rule thresholds are illustrative and use UTC for the
unusual-hours rule. Replay pause/stop/step controls are not implemented.
Operating-system desktop notifications are not directly requested or guaranteed
from a browser process; critical-alert toast and notification history act as
the fallback. Browser permission can be requested from Settings, and critical/high
alerts use deduplicated browser notifications with a local notification history.
Session UI restoration after a complete restart is partial because
SQLite persistence is implemented but not yet used to reconstruct every UI object.
Uploaded log quality and field meaning remain the user's responsibility.
The official statement includes no specific technology, framework, or
programming-language restriction; simulations are accepted.
