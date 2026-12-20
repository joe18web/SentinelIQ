# Public deployment guide

## Recommended host

SentinelIQ is a long-running Streamlit application, so deploy it as a Python
web service rather than converting it to a serverless API.

| Platform | Streamlit/Python fit | HTTPS | SQLite persistence | Notes |
|---|---|---|---|---|
| Streamlit Community Cloud | Native Streamlit deployment | Provided | Local database files are not durable | Easiest for a disposable demo; use an external database if state must persist. |
| Render | Python web service | Managed HTTPS | Persistent disk requires a paid service | Recommended here; the repository includes a free-service `render.yaml`. |
| Railway | Python service | Managed HTTPS | Persistent volumes | Also suitable; configure a volume and its mount path. |
| Vercel | Serverless functions/static hosting | Provided | Not a durable local filesystem | Not a direct host for this continuously running Streamlit server. |

The included Render configuration uses the free service plan. Its filesystem is
ephemeral, and the service spins down after 15 minutes without inbound traffic.
SQLite-backed settings, alerts, event history, and other local file changes can
be lost on spin-down, restart, or redeploy. The synthetic demonstration
reinitializes when the app starts. This free configuration does not provide
durable database persistence or always-on availability.

To preserve local SQLite across restarts, change the service to a paid plan,
attach a persistent disk mounted at `/var/data`, and set
`SENTINELIQ_DB_PATH=/var/data/sentineliq.sqlite3`. Confirm the current Render
pricing before enabling paid resources.

## Deploy with Render

1. Make sure the project is in the GitHub repository and branch you want to
   deploy. Render builds from GitHub; local, unpushed changes are not included.
2. Sign in to [Render](https://dashboard.render.com/) and connect the GitHub
   account that can access `joe18web/SentinelIQ`.
3. In Render, choose **New > Blueprint**, select `joe18web/SentinelIQ`, and
   choose the branch containing `render.yaml`.
4. Review the proposed free service. It runs Python 3.13, installs
   `requirements.txt`, and binds Streamlit to Render's `$PORT` on `0.0.0.0`.
   Keep one service instance because the app uses a local SQLite database.
5. Create/apply the Blueprint. No application secrets or API keys are required.
6. Wait for the build and deploy to report **Live**. Open the `onrender.com`
   URL shown on the service page; Render supplies HTTPS automatically.
7. Verify the page loads and check
   `https://YOUR-SERVICE.onrender.com/_stcore/health` returns `200 ok`.
   Confirm the overview shows synthetic demonstration data, then test a CSV or
   JSON upload in **Live Monitoring > Uploaded Log Analysis**.

The public website is not live merely because a Blueprint or service URL exists.
Confirm the deploy status and test the actual HTTPS URL before sharing it with
judges.

## Common deployment errors

- **No port detected / service fails health checks:** Keep the configured start
  command. Streamlit must bind to `0.0.0.0` and the port in `$PORT`, not only
  localhost or fixed port 8501.
- **Database resets after restart:** This is expected on the free service. To
  retain SQLite data, upgrade to a paid service, attach a persistent disk at
  `/var/data`, and set `SENTINELIQ_DB_PATH` to its database file.
- **Blueprint cannot find the app:** Select the repository root and the branch
  containing `render.yaml`; the Python entry point is `app.py` at the root.
- **Dependency/build failure:** Open the failed deploy's build logs, check
  `requirements.txt` and Python version `3.13.5`, then use **Clear build cache &
  deploy** after fixing a stale or corrupted environment.
- **App sleeps on the free tier:** Free Render services spin down after 15
  minutes without inbound traffic and can take about a minute to wake. Load the
  URL before a judge session; an always-on service requires a paid plan.
- **Upload looks empty:** Choose **Uploaded Log Analysis**, select a CSV or JSON
  file, and use the required fields documented in the README. Upload records
  are processed separately from the synthetic demo dataset.

## Local development

The Render start command overrides the local-only server binding and port.
For local HTTP development on Windows, use:

```powershell
py -3.13 -m streamlit run app.py
```

Local development continues to use `.streamlit/config.toml` and the default
`data/sentineliq.sqlite3`. Set `SENTINELIQ_DB_PATH` only when you want SQLite to
use a different location.
