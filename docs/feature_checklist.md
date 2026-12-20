# Feature checklist

Status for the current focused monitoring implementation:

## Implemented and tested

- [x] Demo replay starts automatically and processes each event ID once.
- [x] Three deterministic scenarios: normal, brute force, suspicious location/device.
- [x] Default 120-event deterministic synthetic replay dataset. Normal, brute-force,
  password-spraying, location/device, privileged-account, and distributed patterns
  are reproducible and labelled with synthetic ground truth.
- [x] Default 120-event deterministic synthetic dataset with protocol and
  realistic authentication-context fields.
- [x] Synthetic stream with configurable refresh interval and predictable attack patterns.
- [x] CSV and JSON import, UTC timestamp normalization, validation, duplicate-ID handling.
- [x] Credential-bearing uploads are rejected.
- [x] Shared brute-force, distributed brute-force, password-spraying, unusual-time,
  unfamiliar-device, privileged-account, and
  suspicious-location detection rules for synthetic and uploaded events.
- [x] Evidence-backed alerts and rule-derived 0–100 risk scores.
- [x] Compact persistent header with product name, subtitle, page title,
  monitoring status, active source, and critical-alert count.
- [x] Reduced Streamlit top padding and consistent 12-page light-theme layout.
- [x] Global automatic monitoring fragment advances replay and synthetic stream
  on every page rather than only from Live Monitoring.
- [x] Time-window controls and timestamp-based activity, success/failure,
  suspicious-event, risk-score, and suspicious-account charts.
- [x] Persistent left-sidebar SOC navigation with 12 dedicated pages.
- [x] Security Overview, Live Monitoring, Alert Centre, Threat Detection,
  User Behaviour, Assets & Devices, Vulnerabilities, Incident Investigation,
  AI Analysis, Performance & Evaluation, Reports & Exports, and Settings.
- [x] Activity feed, alert explanations, charts, source labels, empty states,
  and in-dashboard critical-alert toasts.
- [x] SQLite persistence for events, alerts, settings, notifications, and incidents.
- [x] Alert acknowledgement/status, classification, feedback, and persisted workflow state.
- [x] Incident grouping and investigation status/notes.
- [x] Isolation Forest support with an explicit insufficient-data state.
- [x] Genuine rule-based label evaluation with accuracy, precision, recall, F1,
  false-positive rate, confusion matrix, and scenario rows.
- [x] CSV event/alert/incident exports and executive PDF export.
- [x] Focused tests for all three data sources and the required scenarios.
- [x] Database, distributed-rule, incident, ML, CSV, and persistence tests.

## Incomplete / future work

- [ ] Replay pause, resume, stop, step, and reset controls.
- [ ] Trusted IP/device allowlists and configurable duplicate-alert cooldown policy.
- [ ] Automatic operating-system desktop notifications from the browser process.
- [ ] Behavioral baselines and trained-normal Isolation Forest data separation.
- [ ] Restore every session event and alert into the UI after a complete application restart.
- [ ] External email or Telegram integrations (not currently required).

This checklist distinguishes implemented behavior from partial or future work.
