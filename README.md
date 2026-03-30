# SOC Dashboard — SOAR Pipeline

A Security Operations Center dashboard with an integrated SOAR-style pipeline. Python detection scripts feed into n8n workflow automation, which routes enriched alerts to a real-time browser dashboard.

![SOC Dashboard](soc-screenshot.png)

## Architecture

```
┌─────────────────┐     webhook POST      ┌─────────────────┐
│  Python/Bash    │──────────────────────▶│    n8n SOAR     │
│  Detection      │   /webhook/soc-alert  │    Workflow     │
│  Scripts        │                       │                 │
└─────────────────┘                       │  1. Validate    │
                                          │  2. Enrich IP   │
┌─────────────────┐     POST /alerts      │  3. Route       │
│  SOC Dashboard  │◀─────────────────────│  4. Notify      │
│  index.html     │                       └────────┬────────┘
│                 │     GET /alerts                │
│  GET every 10s  │──────────────────────▶┌────────▼────────┐
│  PUT on action  │◀──────────────────────│   Flask API     │
│                 │                       │   app.py        │
└─────────────────┘                       │   :5000         │
                                          │   alerts.json   │
                                          └─────────────────┘
```

## File Structure

```
soc-pipeline/
├── app.py                 Flask API — central data layer
├── alert_sender.py        Python module for detection scripts
├── test_alerts.py         Pipeline verification script
├── n8n_workflow.json      n8n workflow (import directly)
├── alerts.json            Auto-created on first Flask run
├── requirements.txt       Python dependencies
├── README.md              This file
└── index.html             SOC Dashboard (works standalone or with API)
```

## Prerequisites

- Python 3.8+
- n8n installed (`npm install -g n8n`)
- A modern browser (Chrome, Firefox, Edge)

## Quick Start

### Step 1: Install Python dependencies

```bash
pip install -r requirements.txt
```

### Step 2: Start Flask API

```bash
python app.py
```

Verify: open http://localhost:5000/health — should return:
```json
{"status": "ok", "alerts_count": 15, "timestamp": "..."}
```

### Step 3: Start n8n

```bash
n8n start
```

1. Open http://localhost:5678
2. Go to **Settings → Import Workflow**
3. Paste or upload `n8n_workflow.json`
4. **Activate the workflow** (toggle in top right)
5. Verify the webhook is listening — the workflow should show the URL as `http://localhost:5678/webhook/soc-alert`

### Step 4: Open Dashboard

Open `index.html` in your browser. The sidebar shows a green **LIVE** pill if Flask is running.

### Step 5: Test the pipeline

```bash
python test_alerts.py
```

Five test alerts should appear in the dashboard alert queue within a few seconds.

## How It Works

### Data Flow

1. Detection scripts (Python/Bash) detect anomalies in logs
2. Scripts use `AlertSender` to POST alerts to the n8n webhook
3. n8n validates, normalizes severity, enriches IP reputation, and routes by severity
4. Critical alerts trigger simulated notifications (PagerDuty, Slack, email)
5. n8n POSTs enriched alerts to Flask API
6. Flask stores alerts in `alerts.json`
7. Dashboard polls Flask every 10 seconds and displays alerts with enrichment data

### Fallback Mode

If Flask is offline, the dashboard falls back to simulated data. The connection pill turns red and shows **SIMULATED**, a warning banner appears, and simulated alerts continue generating locally. The dashboard retries the API connection every 30 seconds.

### Using AlertSender in Your Scripts

```python
from alert_sender import AlertSender

sender = AlertSender(
    n8n_webhook_url="http://localhost:5678/webhook/soc-alert",
    fallback_flask_url="http://localhost:5000/alerts"
)

# Tries n8n first, falls back to Flask
sender.send({
    "name": "SSH Brute Force",
    "severity": "CRITICAL",
    "source_ip": "192.168.1.45",
    "destination": "SRV-DC01",
    "raw_log": "sshd[2847]: Failed password for root ...",
})
```

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/health` | Health check |
| `GET` | `/alerts` | All alerts (supports `?severity=` and `?status=` filters) |
| `GET` | `/alerts/stats` | Summary stats for dashboard cards |
| `POST` | `/alerts` | Create a new alert |
| `PUT` | `/alerts/<id>` | Update alert status/notes |

## Full Pipeline Verification Checklist

- [ ] Flask API returns 200 on `/health`
- [ ] Flask `/alerts` returns the 15 seed alerts
- [ ] n8n workflow is active and webhook is listening
- [ ] `test_alerts.py` sends 5 alerts without errors
- [ ] All 5 test alerts appear in dashboard alert queue
- [ ] CRITICAL alert (SSH Brute Force) shows `escalated=true`
- [ ] Enrichment data shows on alert detail panel (IP reputation, tags)
- [ ] Alert status update (click Investigating) persists after page refresh
- [ ] Dashboard shows green **LIVE** pill
- [ ] Stopping Flask causes dashboard to switch to red **SIMULATED** mode
