"""
SOC Dashboard Flask API — Central data layer for the SOAR pipeline.
Stores alerts in alerts.json, provides REST endpoints for dashboard and n8n.
"""

import json
import os
import logging
from datetime import datetime, timezone

from flask import Flask, request, jsonify
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger(__name__)

ALERTS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "alerts.json")
alerts = []
alert_counter = 0


# ── Seed Data ────────────────────────────────────────────────────────────────

SEED_ALERTS = [
    {"severity": "CRITICAL", "name": "SSH Brute Force", "source_ip": "192.168.1.45", "destination": "SRV-DC01", "raw_log": "sshd[2847]: Failed password for root from 192.168.1.45 port 52341 ssh2 (attempt 12)", "status": "Investigating", "source": "python"},
    {"severity": "HIGH", "name": "Port Scan Detected", "source_ip": "45.33.32.156", "destination": "10.0.0.1", "raw_log": "kernel: iptables DROP IN=eth0 SRC=45.33.32.156 DPT=22,80,443,3389 multiple ports scanned", "status": "Open", "source": "python"},
    {"severity": "HIGH", "name": "Malware Detected", "source_ip": "10.0.1.50", "destination": "WKSTN-042", "raw_log": "defender: Threat detected Trojan:Win32/Emotet.AG path C:/Users/jsmith/Downloads/invoice.exe", "status": "Investigating", "source": "python"},
    {"severity": "CRITICAL", "name": "Privilege Escalation", "source_ip": "10.0.2.88", "destination": "SRV-DC01", "raw_log": "audit[4104]: user=jdoe elevated to root via sudo on SRV-DC01 — no sudo history for this user", "status": "Open", "source": "python"},
    {"severity": "MEDIUM", "name": "Failed Auth x5", "source_ip": "10.0.1.23", "destination": "SRV-AUTH01", "raw_log": "auth: 5 failed login attempts user admin from 10.0.1.23 in 60 seconds", "status": "Open", "source": "python"},
    {"severity": "MEDIUM", "name": "Suspicious Outbound DNS", "source_ip": "10.0.3.14", "destination": "WKSTN-019", "raw_log": "named[1922]: query: a]x7k.data.evil-domain.ru IN TXT from 10.0.3.14 — possible DNS tunneling", "status": "Open", "source": "python"},
    {"severity": "LOW", "name": "After-Hours Login", "source_ip": "10.0.2.11", "destination": "SRV-FILE01", "raw_log": "sshd: Accepted password for jsmith from 10.0.2.11 port 44821 at 02:31 (outside business hours)", "status": "Closed", "source": "python"},
    {"severity": "HIGH", "name": "Data Exfiltration Attempt", "source_ip": "10.0.1.50", "destination": "185.220.101.45", "raw_log": "proxy: CONNECT 185.220.101.45:443 from WKSTN-042 — 450MB transferred in 12 minutes", "status": "Open", "source": "python"},
    {"severity": "CRITICAL", "name": "C2 Beacon Detected", "source_ip": "10.0.3.14", "destination": "91.215.85.209", "raw_log": "proxy: periodic POST https://cdn-static.evil-domain.ru/api/beacon every 60s from 10.0.3.14", "status": "Investigating", "source": "n8n"},
    {"severity": "HIGH", "name": "RDP Brute Force", "source_ip": "203.0.113.42", "destination": "SRV-WEB02", "raw_log": "EventID=4625 Logon failure account=Administrator from 203.0.113.42 — 23 attempts in 5 minutes", "status": "Open", "source": "python"},
    {"severity": "MEDIUM", "name": "Suspicious PowerShell", "source_ip": "10.0.2.88", "destination": "WKSTN-087", "raw_log": "powershell: encoded command executed -enc UwB0AGEAcgB0... by user jdoe on WKSTN-087", "status": "Open", "source": "python"},
    {"severity": "LOW", "name": "Unauthorized File Access", "source_ip": "10.0.2.11", "destination": "SRV-FILE01", "raw_log": "audit: user jsmith accessed /finance/payroll/Q4_salaries.xlsx — outside normal access pattern", "status": "Closed", "source": "python"},
    {"severity": "HIGH", "name": "DNS Tunneling Attempt", "source_ip": "10.0.3.14", "destination": "8.8.4.4", "raw_log": "named: excessive TXT queries to *.tunnel.evil-domain.ru from WKSTN-019 — 342 queries in 10 minutes", "status": "Open", "source": "n8n"},
    {"severity": "MEDIUM", "name": "Lateral Movement Detected", "source_ip": "10.0.1.50", "destination": "SRV-DB01", "raw_log": "audit: SMB connection from WKSTN-042 (10.0.1.50) to SRV-DB01 admin$ share — first time observed", "status": "Open", "source": "python"},
    {"severity": "CRITICAL", "name": "Ransomware Indicator", "source_ip": "10.0.2.88", "destination": "WKSTN-087", "raw_log": "defender: Ransom:Win32/Conti.A!MTB detected — rapid file encryption activity on WKSTN-087", "status": "Open", "source": "python"},
]


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_alerts():
    """Load alerts from JSON file, or create seed data if missing."""
    global alerts, alert_counter
    if os.path.exists(ALERTS_FILE):
        try:
            with open(ALERTS_FILE, "r") as f:
                alerts = json.load(f)
            if alerts:
                nums = []
                for a in alerts:
                    try:
                        nums.append(int(a["id"].replace("ALT-", "")))
                    except (ValueError, KeyError):
                        pass
                alert_counter = max(nums) if nums else 0
            log.info("Loaded %d alerts from %s", len(alerts), ALERTS_FILE)
            return
        except (json.JSONDecodeError, IOError) as e:
            log.warning("Failed to read %s: %s — recreating with seed data", ALERTS_FILE, e)

    # Create seed data
    alerts = []
    alert_counter = 0
    for i, seed in enumerate(SEED_ALERTS):
        alert_counter += 1
        base = datetime(2026, 3, 21, 2, 14, 0, tzinfo=timezone.utc)
        from datetime import timedelta
        ts = (base + timedelta(minutes=i * 7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        alert = {
            "id": f"ALT-{alert_counter:04d}",
            "timestamp": ts,
            "severity": seed["severity"],
            "name": seed["name"],
            "source_ip": seed["source_ip"],
            "destination": seed["destination"],
            "raw_log": seed["raw_log"],
            "status": seed["status"],
            "source": seed["source"],
            "enriched": {
                "ip_reputation": 0,
                "country": "",
                "isp": "",
                "tags": [],
                "malware_families": [],
            },
            "analyst_notes": "",
            "escalated": seed["severity"] == "CRITICAL",
            "created_at": ts,
            "updated_at": ts,
        }
        alerts.append(alert)
    save_alerts()
    log.info("Created %s with %d seed alerts", ALERTS_FILE, len(alerts))


def save_alerts():
    """Write alerts list to JSON file."""
    try:
        with open(ALERTS_FILE, "w") as f:
            json.dump(alerts, f, indent=2)
    except IOError as e:
        log.error("Failed to save alerts: %s", e)


# ── Routes ───────────────────────────────────────────────────────────────────


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "alerts_count": len(alerts), "timestamp": now_iso()})


@app.route("/alerts", methods=["GET"])
def get_alerts():
    result = list(alerts)

    severity = request.args.get("severity")
    if severity:
        result = [a for a in result if a["severity"].upper() == severity.upper()]

    status = request.args.get("status")
    if status:
        result = [a for a in result if a["status"].lower() == status.lower()]

    # Return newest first
    result.sort(key=lambda a: a.get("timestamp", ""), reverse=True)
    return jsonify(result)


@app.route("/alerts/stats", methods=["GET"])
def get_stats():
    open_alerts = sum(1 for a in alerts if a["status"] not in ("Closed", "Resolved"))
    critical = sum(1 for a in alerts if a["severity"] == "CRITICAL" and a["status"] not in ("Closed", "Resolved"))
    closed = [a for a in alerts if a["status"] in ("Closed", "Resolved")]
    total_closed = len(closed)
    false_positives = sum(1 for a in closed if "false positive" in a.get("analyst_notes", "").lower() or a.get("status") == "Closed")
    fp_rate = round((false_positives / total_closed * 100), 1) if total_closed > 0 else 0

    return jsonify({
        "open_alerts": open_alerts,
        "critical_incidents": critical,
        "avg_response_time": "4m 32s",
        "false_positive_rate": fp_rate,
        "total_alerts": len(alerts),
        "closed_alerts": total_closed,
    })


@app.route("/alerts", methods=["POST"])
def create_alert():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Request body must be JSON"}), 400

    required = ["name", "severity"]
    missing = [f for f in required if f not in data]
    if missing:
        return jsonify({"error": f"Missing required fields: {', '.join(missing)}"}), 400

    global alert_counter
    alert_counter += 1
    ts = now_iso()

    alert = {
        "id": data.get("id") or f"ALT-{alert_counter:04d}",
        "timestamp": data.get("timestamp", ts),
        "severity": data["severity"].upper(),
        "name": data["name"],
        "source_ip": data.get("source_ip", "unknown"),
        "destination": data.get("destination", "unknown"),
        "raw_log": data.get("raw_log", ""),
        "status": data.get("status", "Open"),
        "source": data.get("source", "manual"),
        "enriched": data.get("enriched", {
            "ip_reputation": 0,
            "country": "",
            "isp": "",
            "tags": [],
            "malware_families": [],
        }),
        "analyst_notes": data.get("analyst_notes", ""),
        "escalated": data.get("escalated", False),
        "created_at": ts,
        "updated_at": ts,
    }

    # Don't duplicate the ID if it was auto-generated but already provided
    if data.get("id") and any(a["id"] == data["id"] for a in alerts):
        alert_counter -= 1
        alert["id"] = f"ALT-{alert_counter + 1:04d}"
        alert_counter += 1

    alerts.append(alert)
    save_alerts()

    log.info("NEW ALERT %s [%s] %s — %s → %s (source: %s)",
             alert["id"], alert["severity"], alert["name"],
             alert["source_ip"], alert["destination"], alert["source"])

    return jsonify(alert), 201


@app.route("/alerts/<alert_id>", methods=["PUT"])
def update_alert(alert_id):
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "Request body must be JSON"}), 400

    alert = next((a for a in alerts if a["id"] == alert_id), None)
    if not alert:
        return jsonify({"error": f"Alert {alert_id} not found"}), 404

    updatable = ["status", "analyst_notes", "escalated", "enriched", "severity"]
    for field in updatable:
        if field in data:
            alert[field] = data[field]

    alert["updated_at"] = now_iso()
    save_alerts()

    log.info("UPDATED %s — %s", alert_id, {k: data[k] for k in updatable if k in data})
    return jsonify(alert)


# ── Main ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    load_alerts()
    log.info("Flask SOC API starting on http://localhost:5000")
    app.run(host="0.0.0.0", port=5000, debug=True)
